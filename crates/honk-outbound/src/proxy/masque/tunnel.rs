//! Shared MASQUE tunnel state: a packet device plus the liveness of its
//! carrier.
//!
//! Both carriers (HTTP/2 and HTTP/3) end up with the same thing: a packet
//! device fed by a pair of shuttle tasks, and a flag that says whether the
//! carrier behind those tasks is still there. Keeping the state here means the
//! runtime in [`super`] caches one type whichever `network` a node picked, and
//! neither carrier has to know about the other's transport.
//!
//! The packet device ([`TunnelDevice`]) is backend-agnostic: the kernel
//! backend pins kernel sockets to a TUN device, the userspace backend opens
//! smoltcp sockets. The tunnel resolves the source address and dispatches the
//! dial, so the carriers and the dial side never branch on the backend.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use super::bind;
use super::device::TunnelDevice;
use crate::proxy::AsyncReadWrite;
use crate::proxy::PacketTransport;
use crate::proxy::QuicSendToken;
use crate::proxy::UdpSocketTransport;

/// Clears a tunnel's liveness flag when the task owning it exits, whichever
/// way it exits.
pub(super) struct LivenessGuard(pub(super) Arc<AtomicBool>);

impl LivenessGuard {
    pub(super) fn new(flag: Arc<AtomicBool>) -> Self {
        Self(flag)
    }
}

impl Drop for LivenessGuard {
    fn drop(&mut self) {
        self.store_dead();
    }
}

impl LivenessGuard {
    fn store_dead(&self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

/// An established IP tunnel: a packet device fed by a MASQUE carrier.
pub struct MasqueTunnel {
    pub(super) device: TunnelDevice,
    /// Source addresses the endpoint (or the configuration) gave us.
    pub(super) addresses: Vec<IpAddr>,
    /// Cleared by whichever direction notices the carrier is gone, so the
    /// runtime can rebuild the tunnel instead of handing out a dead one.
    pub(super) alive: Arc<AtomicBool>,
    /// Releases the shuttle tasks. Both of them wait on the carrier or on the
    /// packet device, and neither would notice on its own that the tunnel is
    /// over.
    pub(super) shutdown: watch::Sender<bool>,
}

impl Drop for MasqueTunnel {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

impl MasqueTunnel {
    /// Assemble the shared state after a carrier has connected and configured
    /// the packet device.
    pub(super) fn new(
        device: TunnelDevice,
        addresses: Vec<IpAddr>,
        alive: Arc<AtomicBool>,
        shutdown: watch::Sender<bool>,
    ) -> Self {
        Self {
            device,
            addresses,
            alive,
            shutdown,
        }
    }

    /// Fresh liveness state for a carrier that is about to connect.
    pub(super) fn liveness() -> (Arc<AtomicBool>, watch::Sender<bool>, watch::Receiver<bool>) {
        let alive = Arc::new(AtomicBool::new(true));
        let (shutdown, receiver) = watch::channel(false);
        (alive, shutdown, receiver)
    }

    /// Whether the carrier is still running. A tunnel whose carrier died is
    /// unusable: the runtime replaces it rather than dialling through a device
    /// that no longer forwards packets.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    /// A stable label for logs and errors (the TUN name, or a synthetic id for
    /// the userspace backend).
    pub fn label(&self) -> String {
        self.device.label()
    }

    /// Wrap a stream dialled through this tunnel so it fails as soon as the
    /// carrier dies, instead of feeding a packet device nobody reads.
    pub fn bind_stream<S>(&self, stream: S) -> TunnelBoundIo<S>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + fmt::Debug + 'static,
    {
        TunnelBoundIo::new(
            stream,
            Arc::clone(&self.alive),
            self.shutdown.subscribe(),
            self.label(),
        )
    }

    /// Wrap a UDP transport dialled through this tunnel with the same
    /// fail-fast liveness.
    pub fn bind_packet_transport(
        &self,
        transport: Arc<dyn PacketTransport>,
    ) -> Arc<dyn PacketTransport> {
        Arc::new(TunnelBoundPacket::new(
            transport,
            Arc::clone(&self.alive),
            self.shutdown.subscribe(),
            self.label(),
        ))
    }

    /// Source address of the same family as `target`, which dialled sockets
    /// must bind: the endpoint routes by source, so a mismatched family is a
    /// dead flow.
    pub fn source_for(&self, target: SocketAddr) -> Option<IpAddr> {
        self.addresses
            .iter()
            .copied()
            .find(|address| address.is_ipv4() == target.is_ipv4())
    }

    /// Open a TCP connection through the tunnel to `target`.
    ///
    /// The backend decides how: the kernel binds a real socket to the TUN
    /// device; the userspace backend opens the connection inside smoltcp and
    /// hands back a stream. Both return the same `Box<dyn AsyncReadWrite>`,
    /// so everything above this point is backend-agnostic.
    pub async fn dial(
        &self,
        target: SocketAddr,
        connect_timeout: Duration,
    ) -> io::Result<Box<dyn AsyncReadWrite>> {
        let source = self.source_for(target).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "masque tunnel {} has no {} source address for {target}",
                    self.label(),
                    if target.is_ipv4() { "IPv4" } else { "IPv6" },
                ),
            )
        })?;
        match &self.device {
            TunnelDevice::Kernel(tun) => {
                bind::connect_via_tun(tun.name(), source, target, connect_timeout)
                    .await
                    .map(|stream| Box::new(stream) as Box<dyn AsyncReadWrite>)
            }
            TunnelDevice::Userspace(device) => {
                bind::connect_via_userspace(device, source, target, connect_timeout).await
            }
        }
    }

    /// Open a UDP socket through the tunnel to `target`.
    pub async fn dial_udp(
        &self,
        target: SocketAddr,
        connect_timeout: Duration,
    ) -> io::Result<Arc<dyn PacketTransport>> {
        let source = self.source_for(target).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "masque tunnel {} has no {} source address for UDP {target}",
                    self.label(),
                    if target.is_ipv4() { "IPv4" } else { "IPv6" },
                ),
            )
        })?;
        match &self.device {
            TunnelDevice::Kernel(tun) => {
                let socket = bind::udp_via_tun(tun.name(), source)?;
                let socket = UdpSocket::from_std(socket)?;
                socket.connect(target).await?;
                Ok(Arc::new(UdpSocketTransport::new(Arc::new(socket), target)))
            }
            TunnelDevice::Userspace(device) => {
                bind::udp_via_userspace(device, source, target, connect_timeout).await
            }
        }
    }
}

/// A stream dialled through a tunnel, which fails as soon as the tunnel's
/// carrier dies.
///
/// A dialled socket is bound to the tunnel's packet device, and the device
/// outlives the carrier: once the shuttles exit, nobody reads the device
/// anymore, so a flow that keeps its socket just feeds packets into a black
/// hole until the kernel's retransmit timers give up minutes later. Failing
/// the stream here ends the relay at once, so the client re-dials through a
/// rebuilt tunnel (or another node) instead.
pub struct TunnelBoundIo<S> {
    inner: S,
    alive: Arc<AtomicBool>,
    /// The carrier-death watch, owned as one future: it must stay alive
    /// between polls, because polling `changed()` fresh each time and
    /// dropping it unregisters the waiter and the wakeup is lost.
    death: Pin<Box<dyn Future<Output = ()> + Send>>,
    death_seen: bool,
    label: String,
}

impl<S> fmt::Debug for TunnelBoundIo<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelBoundIo").finish_non_exhaustive()
    }
}

impl<S> TunnelBoundIo<S> {
    fn new(
        inner: S,
        alive: Arc<AtomicBool>,
        shutdown: watch::Receiver<bool>,
        label: String,
    ) -> Self {
        let mut shutdown = shutdown;
        Self {
            inner,
            alive,
            death: Box::pin(async move {
                let _ = shutdown.changed().await;
            }),
            death_seen: false,
            label,
        }
    }

    fn is_dead(&self) -> bool {
        !self.alive.load(Ordering::Relaxed)
    }

    fn dead_error(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("masque tunnel {} is dead", self.label),
        )
    }

    /// Whether the carrier died while the inner stream was parked. The
    /// owned death future stays registered between polls, so a shutdown
    /// wakes this task; once seen it is never polled again.
    fn poll_carrier_death(&mut self, cx: &mut Context<'_>) -> bool {
        if self.death_seen {
            return true;
        }
        if self.death.as_mut().poll(cx).is_ready() {
            self.death_seen = true;
            return true;
        }
        false
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TunnelBoundIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.is_dead() {
            return Poll::Ready(Err(this.dead_error()));
        }
        let ready = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Pending = ready
            && this.poll_carrier_death(cx)
        {
            return Poll::Ready(Err(this.dead_error()));
        }
        ready
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TunnelBoundIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.is_dead() {
            return Poll::Ready(Err(this.dead_error()));
        }
        let ready = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Pending = ready
            && this.poll_carrier_death(cx)
        {
            return Poll::Ready(Err(this.dead_error()));
        }
        ready
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.is_dead() {
            return Poll::Ready(Err(this.dead_error()));
        }
        let ready = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Pending = ready
            && this.poll_carrier_death(cx)
        {
            return Poll::Ready(Err(this.dead_error()));
        }
        ready
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.is_dead() {
            return Poll::Ready(Err(this.dead_error()));
        }
        let ready = Pin::new(&mut this.inner).poll_flush(cx);
        if let Poll::Pending = ready
            && this.poll_carrier_death(cx)
        {
            return Poll::Ready(Err(this.dead_error()));
        }
        ready
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.is_dead() {
            return Poll::Ready(Err(this.dead_error()));
        }
        let ready = Pin::new(&mut this.inner).poll_shutdown(cx);
        if let Poll::Pending = ready
            && this.poll_carrier_death(cx)
        {
            return Poll::Ready(Err(this.dead_error()));
        }
        ready
    }
}

/// A UDP transport dialled through a tunnel, which fails as soon as the
/// tunnel's carrier dies.
///
/// The same black hole as the TCP side: a dead carrier leaves the packet
/// device unread, so a datagram flow would wait out its reply timeouts
/// instead of retiring and re-dialling. A failed receive retires the
/// endpoint; a failed send keeps the first datagram from ever leaving.
#[derive(Debug)]
pub struct TunnelBoundPacket {
    inner: Arc<dyn PacketTransport>,
    alive: Arc<AtomicBool>,
    shutdown: tokio::sync::Mutex<watch::Receiver<bool>>,
    label: String,
}

impl TunnelBoundPacket {
    fn new(
        inner: Arc<dyn PacketTransport>,
        alive: Arc<AtomicBool>,
        shutdown: watch::Receiver<bool>,
        label: String,
    ) -> Self {
        Self {
            inner,
            alive,
            shutdown: tokio::sync::Mutex::new(shutdown),
            label,
        }
    }

    fn is_dead(&self) -> bool {
        !self.alive.load(Ordering::Relaxed)
    }

    fn dead_error(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("masque tunnel {} is dead", self.label),
        )
    }
}

#[async_trait]
impl PacketTransport for TunnelBoundPacket {
    fn relay_addr(&self) -> SocketAddr {
        self.inner.relay_addr()
    }

    fn allows_full_cone_replies(&self) -> bool {
        self.inner.allows_full_cone_replies()
    }

    fn send_timeout(&self) -> Duration {
        self.inner.send_timeout()
    }

    fn record_quic_send_started(&self) -> QuicSendToken {
        self.inner.record_quic_send_started()
    }

    fn record_quic_send_success(&self, token: QuicSendToken) {
        self.inner.record_quic_send_success(token);
    }

    fn record_quic_send_timeout(&self, token: QuicSendToken) {
        self.inner.record_quic_send_timeout(token);
    }

    fn record_quic_send_failure(&self, token: QuicSendToken) {
        self.inner.record_quic_send_failure(token);
    }

    fn quic_path_stalled(&self) -> bool {
        self.inner.quic_path_stalled()
    }

    fn send_timeout_is_congestion(&self) -> bool {
        self.inner.send_timeout_is_congestion()
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        if self.is_dead() {
            return Err(self.dead_error());
        }
        self.inner.send_packet(data).await
    }

    async fn send_packet_confirmed(&self, data: &[u8]) -> io::Result<()> {
        if self.is_dead() {
            return Err(self.dead_error());
        }
        self.inner.send_packet_confirmed(data).await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if self.is_dead() {
            return Err(self.dead_error());
        }
        let mut shutdown = self.shutdown.lock().await;
        tokio::select! {
            result = self.inner.recv_packet(buf) => result,
            _ = shutdown.changed() => Err(self.dead_error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A stream that never produces or accepts anything, standing in for a
    /// socket bound to a packet device nobody reads anymore.
    struct PendingStream;

    impl AsyncRead for PendingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for PendingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    fn liveness() -> (Arc<AtomicBool>, watch::Sender<bool>, watch::Receiver<bool>) {
        MasqueTunnel::liveness()
    }

    /// The flow that matters: a read parked on an idle socket must fail as
    /// soon as the carrier dies, not wait out the kernel's retransmit
    /// timers. Without the shutdown poll the read stays pending forever.
    #[tokio::test]
    async fn parked_read_fails_when_the_carrier_dies() {
        let (alive, shutdown, signal) = liveness();
        let mut bound = TunnelBoundIo::new(PendingStream, alive, signal, "test".into());
        let read = tokio::spawn(async move {
            let mut buf = [0u8; 1];
            bound.read(&mut buf).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!read.is_finished(), "read must park on the idle stream");
        let _ = shutdown.send(true);
        let result = tokio::time::timeout(Duration::from_secs(2), read)
            .await
            .expect("carrier death must fail the parked read promptly")
            .unwrap();
        assert!(result.is_err(), "a dead carrier must fail the read");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }

    /// Control for the test above: while the carrier is alive the parked
    /// read stays parked — the wrapper must not invent failures.
    #[tokio::test]
    async fn parked_read_stays_parked_while_the_carrier_lives() {
        let (alive, _shutdown, signal) = liveness();
        let mut bound = TunnelBoundIo::new(PendingStream, alive, signal, "test".into());
        let result = tokio::time::timeout(Duration::from_millis(100), async {
            let mut buf = [0u8; 1];
            bound.read(&mut buf).await
        })
        .await;
        assert!(result.is_err(), "a live carrier must leave the read parked");
    }

    /// A write parked on a full socket fails the same way when the carrier
    /// dies underneath it.
    #[tokio::test]
    async fn parked_write_fails_when_the_carrier_dies() {
        let (alive, shutdown, signal) = liveness();
        let mut bound =
            TunnelBoundIo::new(PendingStream, Arc::clone(&alive), signal, "test".into());
        let write = tokio::spawn(async move { bound.write_all(b"x").await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!write.is_finished(), "write must park on the idle stream");
        alive.store(false, Ordering::Relaxed);
        let _ = shutdown.send(true);
        let result = tokio::time::timeout(Duration::from_secs(2), write)
            .await
            .expect("carrier death must fail the parked write promptly")
            .unwrap();
        assert!(result.is_err(), "a dead carrier must fail the write");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }

    /// A stream opened after the carrier died fails on first use, without
    /// waiting for anything.
    #[tokio::test]
    async fn already_dead_tunnel_fails_on_first_use() {
        let (alive, _shutdown, signal) = liveness();
        alive.store(false, Ordering::Relaxed);
        let mut bound = TunnelBoundIo::new(PendingStream, alive, signal, "test".into());
        let mut buf = [0u8; 1];
        let result = tokio::time::timeout(Duration::from_secs(2), bound.read(&mut buf)).await;
        assert!(result.is_ok(), "an already-dead tunnel must fail at once");
        assert_eq!(
            result.unwrap().unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    /// Stand-in for a UDP socket bound to a dead tunnel: receives never
    /// arrive, sends are accepted by the device.
    #[derive(Debug)]
    struct PendingPacket {
        addr: SocketAddr,
    }

    #[async_trait]
    impl PacketTransport for PendingPacket {
        fn relay_addr(&self) -> SocketAddr {
            self.addr
        }

        async fn send_packet(&self, _data: &[u8]) -> io::Result<()> {
            Ok(())
        }

        async fn recv_packet(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
    }

    /// A datagram receive parked on a dead tunnel must fail as soon as the
    /// carrier dies, so the endpoint retires instead of waiting out its
    /// reply timeouts.
    #[tokio::test]
    async fn parked_udp_receive_fails_when_the_carrier_dies() {
        let (alive, shutdown, signal) = liveness();
        let bound = TunnelBoundPacket::new(
            Arc::new(PendingPacket {
                addr: "127.0.0.1:53".parse().unwrap(),
            }),
            alive,
            signal,
            "test".into(),
        );
        let recv = tokio::spawn(async move {
            let mut buf = [0u8; 1];
            bound.recv_packet(&mut buf).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!recv.is_finished(), "receive must park on the idle socket");
        let _ = shutdown.send(true);
        let result = tokio::time::timeout(Duration::from_secs(2), recv)
            .await
            .expect("carrier death must fail the parked receive promptly")
            .unwrap();
        assert!(result.is_err(), "a dead carrier must fail the receive");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }

    /// A send through a dead tunnel fails instead of feeding the device.
    #[tokio::test]
    async fn udp_send_fails_once_the_carrier_is_dead() {
        let (alive, _shutdown, signal) = liveness();
        alive.store(false, Ordering::Relaxed);
        let bound = TunnelBoundPacket::new(
            Arc::new(PendingPacket {
                addr: "127.0.0.1:53".parse().unwrap(),
            }),
            alive,
            signal,
            "test".into(),
        );
        let result = bound.send_packet(b"query").await;
        assert!(result.is_err(), "a dead carrier must fail the send");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }
}
