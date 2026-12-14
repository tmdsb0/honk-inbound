use std::time::Instant;

use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use rand::{Rng, RngExt};
#[cfg(target_os = "linux")]
use tokio::io::Interest;

use crate::quic::MAX_QUIC_GSO_SEGMENTS;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
use linux::BatchIo;

use super::*;

// BLAKE2b-256 (RFC 7693) — salamander obfuscation key derivation.

pub(super) const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

pub(super) const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[allow(clippy::many_single_char_names)]
pub(super) fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
        m[i] = u64::from_le_bytes(*chunk);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for round in &BLAKE2B_SIGMA {
        #[inline(always)]
        fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        }
        g(&mut v, 0, 4, 8, 12, m[round[0]], m[round[1]]);
        g(&mut v, 1, 5, 9, 13, m[round[2]], m[round[3]]);
        g(&mut v, 2, 6, 10, 14, m[round[4]], m[round[5]]);
        g(&mut v, 3, 7, 11, 15, m[round[6]], m[round[7]]);
        g(&mut v, 0, 5, 10, 15, m[round[8]], m[round[9]]);
        g(&mut v, 1, 6, 11, 12, m[round[10]], m[round[11]]);
        g(&mut v, 2, 7, 8, 13, m[round[12]], m[round[13]]);
        g(&mut v, 3, 4, 9, 14, m[round[14]], m[round[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// BLAKE2b with a 32-byte digest and no key (what Go's `blake2b.Sum256`
/// computes, `salamander.go:50`).
pub(super) fn blake2b256(data: &[u8]) -> [u8; 32] {
    let mut h = BLAKE2B_IV;
    // Parameter block: digest length 32, key length 0, fanout 1, depth 1.
    h[0] ^= 0x0101_0000 ^ 32;
    let mut t = 0u128;
    // Compress all full 128-byte blocks except the trailing chunk, which is
    // zero-padded into the final block and gets the finalization flag.
    let full_blocks = data.len() / 128;
    let head_len = if data.len().is_multiple_of(128) && full_blocks > 0 {
        (full_blocks - 1) * 128
    } else {
        full_blocks * 128
    };
    let (head, tail) = data.split_at(head_len);
    for chunk in head.as_chunks::<128>().0 {
        t += 128;
        blake2b_compress(&mut h, chunk, t, false);
    }
    let mut last_block = [0u8; 128];
    last_block[..tail.len()].copy_from_slice(tail);
    t += tail.len() as u128;
    blake2b_compress(&mut h, &last_block, t, true);
    let mut out = [0u8; 32];
    for (i, word) in h[..4].iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

// Salamander obfuscation (sing-quic hysteria2/salamander.go).

pub(super) const SALAMANDER_SALT_LEN: usize = 8;
pub(super) const SALAMANDER_MIN_PSK_LEN: usize = 4;

#[inline]
fn salamander_key(password: &[u8], salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; 32] {
    // Hysteria passwords are normally short. Keep the common key derivation
    // allocation-free; retain the heap fallback for unusually long secrets.
    const STACK_INPUT_LEN: usize = 128;
    if password.len() <= STACK_INPUT_LEN - SALAMANDER_SALT_LEN {
        let mut input = [0u8; STACK_INPUT_LEN];
        input[..password.len()].copy_from_slice(password);
        input[password.len()..password.len() + SALAMANDER_SALT_LEN].copy_from_slice(salt);
        return blake2b256(&input[..password.len() + SALAMANDER_SALT_LEN]);
    }
    let mut input = Vec::with_capacity(password.len() + SALAMANDER_SALT_LEN);
    input.extend_from_slice(password);
    input.extend_from_slice(salt);
    blake2b256(&input)
}

fn salamander_seal_slice(
    password: &[u8],
    salt: [u8; SALAMANDER_SALT_LEN],
    data: &[u8],
    out: &mut [u8],
) {
    assert_eq!(out.len(), SALAMANDER_SALT_LEN + data.len());
    out[..SALAMANDER_SALT_LEN].copy_from_slice(&salt);
    let key = salamander_key(password, &salt);
    for (index, byte) in data.iter().enumerate() {
        out[SALAMANDER_SALT_LEN + index] = byte ^ key[index % 32];
    }
}

fn salamander_seal_into(password: &[u8], data: &[u8], out: &mut Vec<u8>) {
    out.resize(SALAMANDER_SALT_LEN + data.len(), 0);
    let salt = rand::rng().random::<u64>().to_ne_bytes();
    salamander_seal_slice(password, salt, data, out);
}

/// Encrypt one datagram: 8-byte random salt, then payload XORed with
/// BLAKE2b-256(password ++ salt) cycled (`salamander.go:57-70`).
#[cfg(test)]
pub(super) fn salamander_seal(password: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + data.len());
    salamander_seal_into(password, data, &mut out);
    out
}

/// Decrypt a datagram in place, returning the payload length (the salt is
/// compacted away), or `None` for malformed packets (`salamander.go:42-55`).
pub(super) fn salamander_open(password: &[u8], buf: &mut [u8]) -> Option<usize> {
    if buf.len() <= SALAMANDER_SALT_LEN {
        return None;
    }
    let salt: [u8; SALAMANDER_SALT_LEN] = buf[..SALAMANDER_SALT_LEN].try_into().ok()?;
    let key = salamander_key(password, &salt);
    let len = buf.len() - SALAMANDER_SALT_LEN;
    for i in 0..len {
        buf[i] = buf[i + SALAMANDER_SALT_LEN] ^ key[i % 32];
    }
    Some(len)
}

struct Obfuscation {
    password: Arc<[u8]>,
    send: Mutex<Vec<u8>>,
}

/// Quinn socket with optional Salamander obfuscation and port hopping.
/// Receive buffers still carry one datagram each; GSO changes only the send path.
pub(super) struct Hy2UdpSocket {
    socket: Arc<tokio::net::UdpSocket>,
    obfs: Option<Obfuscation>,
    hop: Option<Mutex<HopState>>,
    #[cfg(target_os = "linux")]
    batch: Option<BatchIo>,
}

impl std::fmt::Debug for Hy2UdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("Hy2UdpSocket");
        debug
            .field("socket", &self.socket)
            .field("obfuscated", &self.obfs.is_some())
            .field("hop", &self.hop);
        #[cfg(target_os = "linux")]
        debug.field("batch", &self.batch);
        debug.finish_non_exhaustive()
    }
}

impl Hy2UdpSocket {
    fn new(
        ipv6: bool,
        obfs: Option<Arc<[u8]>>,
        hop: Option<(Arc<[u16]>, Duration)>,
        mtu: u16,
    ) -> io::Result<Self> {
        let socket = tokio::net::UdpSocket::from_std(crate::quic::marked_udp_socket(ipv6)?)?;
        #[cfg(target_os = "linux")]
        let batch = match BatchIo::new(
            ipv6,
            crate::quic::quic_gso_enabled(mtu),
            mtu,
            obfs.is_some(),
        ) {
            Ok(batch) => Some(batch),
            Err(error) => {
                tracing::warn!(
                    %error,
                    ipv6,
                    mtu,
                    "Hysteria2 UDP batch I/O init failed; falling back to single-packet socket"
                );
                None
            }
        };
        #[cfg(not(target_os = "linux"))]
        let _ = mtu;
        Ok(Self::with_socket(
            socket,
            obfs,
            hop,
            #[cfg(target_os = "linux")]
            batch,
        ))
    }

    #[cfg(test)]
    pub(super) fn from_socket(
        socket: tokio::net::UdpSocket,
        obfs: Option<Arc<[u8]>>,
        hop: Option<(Arc<[u16]>, Duration)>,
        gso: bool,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let batch = match BatchIo::new(socket.local_addr()?.is_ipv6(), gso, 1252, obfs.is_some()) {
            Ok(batch) => Some(batch),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "Hysteria2 UDP batch I/O init failed; falling back to single-packet socket"
                );
                None
            }
        };
        #[cfg(not(target_os = "linux"))]
        let _ = gso;
        Ok(Self::with_socket(
            socket,
            obfs,
            hop,
            #[cfg(target_os = "linux")]
            batch,
        ))
    }

    fn with_socket(
        socket: tokio::net::UdpSocket,
        obfs: Option<Arc<[u8]>>,
        hop: Option<(Arc<[u16]>, Duration)>,
        #[cfg(target_os = "linux")] batch: Option<BatchIo>,
    ) -> Self {
        Self {
            socket: Arc::new(socket),
            obfs: obfs.map(|password| Obfuscation {
                password,
                send: Mutex::new(Vec::with_capacity(2048)),
            }),
            hop: hop.map(|(ports, interval)| Mutex::new(HopState::new(ports, interval))),
            #[cfg(target_os = "linux")]
            batch,
        }
    }

    fn send(&self, transmit: &Transmit<'_>) -> io::Result<bool> {
        let len = transmit.contents.len();
        let (stride, segments) = match transmit.segment_size {
            Some(0) => return Ok(false),
            Some(stride) if stride < len => (stride, len.div_ceil(stride)),
            _ => (len, 1),
        };
        if segments > 1 && segments > self.max_transmit_segments() {
            return Ok(false);
        }

        let mut wire = transmit.clone();
        if let Some(hop) = &self.hop {
            wire.destination
                .set_port(hop.lock().port(wire.destination.port()));
        }

        let Some(obfs) = &self.obfs else {
            wire.segment_size = (segments > 1).then_some(stride);
            return self.send_wire(wire);
        };
        let wire_stride = stride + SALAMANDER_SALT_LEN;
        let wire_len = len + segments * SALAMANDER_SALT_LEN;
        let mut buffer = obfs.send.lock();
        if buffer.len() < wire_len {
            buffer.resize(wire_len, 0);
        }
        let buffer = &mut buffer[..wire_len];
        if segments == 1 {
            let salt = rand::rng().random::<u64>().to_ne_bytes();
            salamander_seal_slice(&obfs.password, salt, transmit.contents, buffer);
        } else {
            let mut salts = [[0; SALAMANDER_SALT_LEN]; MAX_QUIC_GSO_SEGMENTS];
            rand::rng().fill_bytes(salts[..segments].as_flattened_mut());
            for ((src, dst), salt) in transmit
                .contents
                .chunks(stride)
                .zip(buffer.chunks_mut(wire_stride))
                .zip(salts)
            {
                salamander_seal_slice(&obfs.password, salt, src, dst);
            }
        }
        self.send_wire(Transmit {
            segment_size: (segments > 1).then_some(wire_stride),
            contents: buffer,
            ..wire
        })
    }

    fn send_wire(&self, transmit: Transmit<'_>) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        if transmit.segment_size.is_some()
            && let Some(batch) = &self.batch
        {
            return batch.send(&self.socket, transmit);
        }
        match self
            .socket
            .try_send_to(transmit.contents, transmit.destination)
        {
            Ok(sent) => Ok(sent == transmit.contents.len()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            // Align single-packet Linux send errors (e.g. EMSGSIZE, ENOBUFS)
            // with `UdpSocketState::send_with_status` so transient UDP errors
            // do not tear down the QUIC connection.
            #[cfg(target_os = "linux")]
            Err(_) => Ok(false),
            #[cfg(not(target_os = "linux"))]
            Err(error) => Err(error),
        }
    }

    fn decode(
        &self,
        buf: &mut [u8],
        mut addr: SocketAddr,
        base_port: Option<u16>,
    ) -> Option<RecvMeta> {
        let len = match &self.obfs {
            Some(obfs) => salamander_open(&obfs.password, buf)?,
            None => buf.len(),
        };
        // QUIC has no valid 0-byte datagrams; drop empty packets on plain
        // port-hopping sockets as well as obfuscated ones.
        if len == 0 {
            return None;
        }
        if let Some(port) = base_port {
            addr.set_port(port);
        }
        Some(RecvMeta {
            addr,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        })
    }

    #[cfg(target_os = "linux")]
    fn poll_recv_batch(
        &self,
        cx: &mut Context<'_>,
        batch: &BatchIo,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        base_port: Option<u16>,
    ) -> Option<Poll<io::Result<usize>>> {
        self.poll_recv_batch_with(cx, batch, bufs, meta, base_port, |socket, bufs, meta| {
            batch.recv(socket, bufs, meta)
        })
    }

    #[cfg(target_os = "linux")]
    fn poll_recv_batch_with(
        &self,
        cx: &mut Context<'_>,
        batch: &BatchIo,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        base_port: Option<u16>,
        mut recv: impl FnMut(
            &tokio::net::UdpSocket,
            &mut [IoSliceMut<'_>],
            &mut [RecvMeta],
        ) -> io::Result<usize>,
    ) -> Option<Poll<io::Result<usize>>> {
        if !batch.recv_batch_enabled() {
            return None;
        }
        loop {
            match self.socket.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Some(Poll::Ready(Err(error))),
                Poll::Pending => return Some(Poll::Pending),
            }
            match self
                .socket
                .try_io(Interest::READABLE, || recv(&self.socket, bufs, meta))
            {
                Ok(received) => {
                    let mut count = 0;
                    for i in 0..received {
                        let wire = meta[i];
                        let (prior, current) = bufs.split_at_mut(i);
                        let Some(packet) = current[0].get_mut(..wire.len) else {
                            continue;
                        };
                        if wire.stride != wire.len {
                            continue;
                        }
                        if let Some(decoded) = self.decode(packet, wire.addr, base_port) {
                            if count != i {
                                let Some(dst) = prior[count].get_mut(..decoded.len) else {
                                    continue;
                                };
                                dst.copy_from_slice(&packet[..decoded.len]);
                            }
                            meta[count] = decoded;
                            count += 1;
                        }
                    }
                    return Some(Poll::Ready(Ok(count)));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    batch.disable_recv_batch(&error);
                    return None;
                }
                Err(error) => return Some(Poll::Ready(Err(error))),
            }
        }
    }

    fn poll_recv_single(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        base_port: Option<u16>,
    ) -> Poll<io::Result<usize>> {
        let mut count = 0;
        for _ in 0..bufs.len() {
            let mut read_buf = ReadBuf::new(&mut bufs[count]);
            match self.socket.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(addr)) => {
                    if let Some(decoded) = self.decode(read_buf.filled_mut(), addr, base_port) {
                        meta[count] = decoded;
                        count += 1;
                    }
                }
                Poll::Ready(Err(_)) | Poll::Pending if count != 0 => break,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(count))
    }
}

/// Client-side port hopping state: every `interval` the next outbound
/// batch goes to a random different port from the hopping list (the
/// official client's `hopLoop`; the server side is expected to DNAT the
/// whole range onto its listen port).
#[derive(Debug)]
pub(super) struct HopState {
    ports: Arc<[u16]>,
    interval: Duration,
    pub(super) last_hop: Instant,
    current: Option<u16>,
    /// The connection's nominal remote port (learned from the first send).
    /// Received packets have their source port rewritten to it: with
    /// server-side DNAT, reply sources are rewritten to the hop port by
    /// conntrack, and QUIC must see a stable peer address (sing-quic's
    /// hopping conn does the same substitution).
    base: Option<u16>,
}

impl HopState {
    pub(super) fn new(ports: Arc<[u16]>, interval: Duration) -> Self {
        Self {
            ports,
            interval,
            last_hop: Instant::now(),
            current: None,
            base: None,
        }
    }

    /// Destination port for the next outbound batch. The very first call
    /// already hops, so the connection never mixes the base port with the
    /// redirected range.
    pub(super) fn port(&mut self, base: u16) -> u16 {
        if self.ports.is_empty() {
            return base;
        }
        self.base.get_or_insert(base);
        if let Some(current) = self.current
            && self.last_hop.elapsed() < self.interval
        {
            return current;
        }
        let next = if self.ports.len() == 1 {
            self.ports[0]
        } else {
            let mut rng = rand::rng();
            loop {
                let port = self.ports[rng.random_range(0..self.ports.len())];
                if Some(port) != self.current {
                    break port;
                }
            }
        };
        self.current = Some(next);
        self.last_hop = Instant::now();
        next
    }

    /// Nominal remote port for receive-side source rewriting (see above).
    pub(super) fn base_port(&self) -> Option<u16> {
        self.base
    }
}

#[derive(Debug)]
pub(super) struct Hy2UdpPoller {
    socket: Arc<tokio::net::UdpSocket>,
}

impl UdpPoller for Hy2UdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Hy2UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Hy2UdpPoller {
            socket: Arc::clone(&self.socket),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.send(transmit).map(|_| ())
    }

    fn try_send_with_status(&self, transmit: &Transmit<'_>) -> io::Result<bool> {
        self.send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let budget = bufs.len().min(meta.len());
        if budget == 0 {
            return Poll::Ready(Ok(0));
        }
        let bufs = &mut bufs[..budget];
        let meta = &mut meta[..budget];
        let base_port = self.hop.as_ref().and_then(|hop| hop.lock().base_port());

        #[cfg(target_os = "linux")]
        if let Some(batch) = &self.batch
            && let Some(poll) = self.poll_recv_batch(cx, batch, bufs, meta, base_port)
        {
            return poll;
        }
        self.poll_recv_single(cx, bufs, meta, base_port)
    }

    fn max_transmit_segments(&self) -> usize {
        #[cfg(target_os = "linux")]
        if let Some(batch) = &self.batch {
            return batch.max_segments().min(MAX_QUIC_GSO_SEGMENTS);
        }
        1
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    /// Salamander adds eight wire bytes, and quic-go can send 1280-byte
    /// handshake packets despite a smaller advertised peer maximum. Giving
    /// Quinn two receive segments enlarges its buffer without raising that
    /// advertised steady-state MTU; each `RecvMeta` still describes one packet.
    fn max_receive_segments(&self) -> usize {
        2
    }

    /// The traffic socket retains its fragmentation settings; reporting `true`
    /// also keeps QUIC MTU discovery off the obfuscated path, where the salt
    /// would skew probe sizes.
    fn may_fragment(&self) -> bool {
        true
    }
}

/// Endpoint factory for hysteria2 QUIC connections with optional salamander
/// obfuscation and/or port hopping (`client.go:275-277`).
pub(super) fn hy2_endpoint_factory(
    obfs: Option<Arc<[u8]>>,
    hop: Option<(Arc<[u16]>, Duration)>,
    mtu: u16,
) -> impl Fn(bool) -> io::Result<Endpoint> + Send + Sync {
    move |ipv6| {
        let socket = Arc::new(Hy2UdpSocket::new(ipv6, obfs.clone(), hop.clone(), mtu)?);
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime available for QUIC"))?;
        Endpoint::new_with_abstract_socket(
            crate::quic::endpoint_config_with_mtu(mtu)?,
            None,
            socket,
            runtime,
        )
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[tokio::test]
    async fn recvmmsg_unsupported_and_permission_denied_latch_to_single_recv() {
        for kind in [io::ErrorKind::Unsupported, io::ErrorKind::PermissionDenied] {
            let raw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = Hy2UdpSocket::from_socket(raw, None, None, false).unwrap();
            let batch = socket.batch.as_ref().expect("Linux BatchIo initialized");
            assert!(batch.recv_batch_enabled());

            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sender
                .send_to(b"after-latch", socket.local_addr().unwrap())
                .await
                .unwrap();

            let mut buf = [0u8; 64];
            let mut meta = [RecvMeta::default()];
            let mut calls = 0usize;
            {
                let mut bufs = [IoSliceMut::new(&mut buf)];
                let result = std::future::poll_fn(|cx| {
                    match socket.poll_recv_batch_with(
                        cx,
                        batch,
                        &mut bufs,
                        &mut meta,
                        None,
                        |_, _, _| {
                            calls += 1;
                            Err(io::Error::from(kind))
                        },
                    ) {
                        Some(Poll::Pending) => Poll::Pending,
                        other => Poll::Ready(other),
                    }
                })
                .await;
                assert!(result.is_none(), "{kind:?} must fall back to single recv");
            }
            assert_eq!(calls, 1);
            assert!(!batch.recv_batch_enabled(), "{kind:?} must latch batch off");

            {
                let mut bufs = [IoSliceMut::new(&mut buf)];
                let result = std::future::poll_fn(|cx| {
                    Poll::Ready(socket.poll_recv_batch_with(
                        cx,
                        batch,
                        &mut bufs,
                        &mut meta,
                        None,
                        |_, _, _| panic!("latched recvmmsg must not be called again"),
                    ))
                })
                .await;
                assert!(result.is_none());
            }

            let count = {
                let mut bufs = [IoSliceMut::new(&mut buf)];
                std::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta))
                    .await
                    .unwrap()
            };
            assert_eq!(count, 1);
            assert_eq!(&buf[..meta[0].len], b"after-latch");
        }
    }

    #[tokio::test]
    async fn hy2_udp_socket_new_respects_mtu_gso_thresholds() {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let kernel_max = quinn::udp::UdpSocketState::new((&probe).into())
            .unwrap()
            .max_gso_segments();
        let password: Arc<[u8]> = Arc::from(&b"threshold-test-password"[..]);
        let env_override = std::env::var_os("HONK_QUIC_GSO").is_some();

        for (mtu, obfs, full_gso_expected) in [
            (1252u16, false, 1usize),
            (1252, true, 1),
            (1253, false, 16),
            (1253, true, 16),
            (4086, false, 16),
            (4086, true, 16),
            (4087, false, 16),
            (4087, true, 15),
            (32746, false, 2),
            (32746, true, 1),
        ] {
            let gso = crate::quic::quic_gso_enabled(mtu);
            if !env_override {
                assert_eq!(
                    gso,
                    mtu > 1252,
                    "unexpected default GSO policy for mtu {mtu}"
                );
            }
            let socket =
                Hy2UdpSocket::new(false, obfs.then(|| Arc::clone(&password)), None, mtu).unwrap();
            let expected = if !env_override && kernel_max >= MAX_QUIC_GSO_SEGMENTS {
                full_gso_expected
            } else {
                let wire_mtu = usize::from(crate::quic::clamp_quic_payload_size(mtu))
                    + usize::from(obfs) * SALAMANDER_SALT_LEN;
                crate::quic::gso_transmit_segments(gso, kernel_max)
                    .min((65507 / wire_mtu).max(1))
                    .min(MAX_QUIC_GSO_SEGMENTS)
            };
            assert_eq!(
                socket.max_transmit_segments(),
                expected,
                "mtu={mtu}, obfs={obfs}"
            );
        }
    }
}

/// Salamander obfuscation for a fronted path.
///
/// On a direct dial `Hy2UdpSocket` seals and opens datagrams at the socket
/// boundary. A detour hands back a framed UDP transport instead of a socket,
/// so the same transform has to happen one layer up: every QUIC datagram is
/// sealed before the front node forwards it, and opened on the way back. The
/// QUIC endpoint above sees plain datagrams either way, and the server still
/// sees exactly the obfuscated wire format the node was configured with.
pub(super) struct SalamanderPacketTransport {
    inner: Arc<dyn crate::proxy::PacketTransport>,
    password: Arc<[u8]>,
}

impl std::fmt::Debug for SalamanderPacketTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderPacketTransport")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

/// Build the `QuicClient` hook that keeps obfuscation on fronted paths.
pub(super) fn salamander_transport_transform(
    password: Arc<[u8]>,
) -> crate::quic::DetourTransportTransform {
    let transform: crate::quic::DetourTransportTransform = Arc::new(move |inner| {
        Arc::new(SalamanderPacketTransport {
            inner,
            password: Arc::clone(&password),
        })
    });
    transform
}

#[async_trait::async_trait]
impl crate::proxy::PacketTransport for SalamanderPacketTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.inner.relay_addr()
    }

    fn allows_full_cone_replies(&self) -> bool {
        self.inner.allows_full_cone_replies()
    }

    fn send_timeout(&self) -> Duration {
        self.inner.send_timeout()
    }

    fn send_timeout_is_congestion(&self) -> bool {
        self.inner.send_timeout_is_congestion()
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        let mut sealed = Vec::with_capacity(SALAMANDER_SALT_LEN + data.len());
        salamander_seal_into(self.password.as_ref(), data, &mut sealed);
        self.inner.send_packet(&sealed).await
    }

    async fn send_packet_confirmed(&self, data: &[u8]) -> io::Result<()> {
        let mut sealed = Vec::with_capacity(SALAMANDER_SALT_LEN + data.len());
        salamander_seal_into(self.password.as_ref(), data, &mut sealed);
        self.inner.send_packet_confirmed(&sealed).await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (length, peer) = self.inner.recv_packet(buf).await?;
        // A malformed datagram is not a transport failure: a front node may
        // forward stray packets. Report an empty payload so quinn drops it
        // without tearing down the adapter workers.
        match salamander_open(self.password.as_ref(), &mut buf[..length]) {
            Some(length) => Ok((length, peer)),
            None => Ok((0, peer)),
        }
    }
}
