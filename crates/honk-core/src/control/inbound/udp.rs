//! SOCKS5 UDP ASSOCIATE relay (RFC 1928 section 7).
//!
//! Design: the relay socket shares the listener's IP **and port** with the TCP
//! listener (TCP and UDP port spaces are independent). A single dispatcher task
//! owns `recv_from` and fans datagrams out to per-control-connection sessions
//! keyed by the client IP and the association's UDP source port, so NAT clients
//! whose UDP source port differs from their TCP source port still work and one
//! client may hold several associations at once. The port is taken from the
//! RFC 1928 handshake hint when the client declares one, otherwise the first
//! datagram of the association claims it. A new association declaring the
//! same port replaces the older session, which is closed right away. That is
//! why one shared socket is used instead of a socket per association: a
//! per-association socket would get an ephemeral port that a fixed public
//! port-forward can never reach.
//!
//! The association is only a send/receive window. Each datagram is stripped
//! of its SOCKS5 header and handed to the shared UDP pipeline
//! (`reserve_payload_or_enqueue_at` with the stateless owner, token 0), the
//! same path tproxy datagrams take: the pipeline sniffs the QUIC SNI,
//! routes, dials, tracks and pumps replies. Replies come back through the
//! SOCKS5 reply sink on the relay socket, wrapped in a SOCKS5 header. No
//! routing, dialing or sniffing lives here.
//!
//! Unification trade-off, stated so it is not mistaken for an oversight:
//! the pipeline has no listener slot, so `inbound(name)` rules do not apply,
//! exactly like a tproxy datagram. A domain in the SOCKS5 header resolves the
//! target IP and is also handed to the shared pipeline as a routing hint;
//! it is used only when QUIC SNI sniffing yields no domain (i.e. non-QUIC
//! UDP), so such traffic can match `domain(...)` rules instead of falling
//! back to IP-only routing. A sniffed QUIC SNI always takes precedence.
//!
//! **The connection is the UDP ASSOCIATE session, not a destination.** One
//! association can carry datagrams for hundreds of targets (DNS, QUIC, STUN,
//! network discovery). The session owns no observation row of its own: only
//! the per-target flows live in the shared pool with their own tracker rows,
//! each carrying its outbound, rule, domain and bytes. A session-level row
//! would show up in the panel as a connection with no rule and no bytes,
//! so there is none; the panel closes flows, not the session.
//!
//! Lifecycle: the TCP control connection owns the session (RFC 1928 says the
//! UDP association terminates when the control connection closes). Closing it
//! retires every flow the session still owns in the pool, so reload/teardown
//! leaves no zombie observation. Ownership follows the association that last
//! reserved or enqueued onto a flow: a session never retires a flow another
//! association has taken over. A flow whose record the sweep already dropped
//! is left to the pool's own idle timeout (see the sweep below).

use super::super::connection::ControlPlaneHandle;
use super::param::InboundTarget;
use crate::control::udp_endpoint::{DatagramPayload, EndpointReservation, queue_now};
use crate::control::udp_ingress::try_admit_udp_slow_path;
use crate::ebpf::UdpFlowOwner;
use honk_config::UdpHost;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::Instant;

/// Idle flow timeout. Long enough for QUIC keep-alives, short enough that a
/// client that disappears does not pin a proxy transport forever.
const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Per-session flow cap; bounds a single client's transport/FD consumption.
const MAX_FLOWS_PER_SESSION: usize = 256;
/// RFC 1928 datagrams are bounded by UDP itself; cap the buffer we allocate.
const MAX_DATAGRAM: usize = 65535;
/// Sweep interval for idle flows.
const SWEEP_INTERVAL: Duration = Duration::from_secs(15);
/// Renewal interval for one UDP ASSOCIATE control connection. At each
/// interval boundary the association is kept alive for another interval
/// while a live pooled UDP flow remains under it, and reclaimed when none
/// does; this is not a per-datagram sliding expiry.
const SESSION_RENEWAL_INTERVAL: Duration = Duration::from_secs(3600);

/// Encode a SOCKS5 address (`ATYP` + `ADDR`) into `out`.
pub(super) fn encode_address(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
}

/// Address advertised in a SOCKS5 reply: either an IP or a hostname.
/// A hostname is encoded ATYP=0x03 verbatim — the client resolves it with
/// whatever DNS it is configured to use. This keeps the choice on the client
/// side: sing-box/Xray resolve a DDNS name themselves, while clients that
/// cannot handle a domain here simply omit `udp_host` and get `0.0.0.0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ReplyAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl ReplyAddr {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        match self {
            ReplyAddr::Ip(addr) => {
                encode_address(out, addr.ip());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            ReplyAddr::Domain(name, port) => {
                out.push(0x03);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }
}

/// Parse `ATYP + ADDR + PORT` out of a SOCKS5 message. Returns the target,
/// port and the offset of the first payload byte.
fn parse_address(bytes: &[u8], start: usize) -> Option<(InboundTarget, u16, usize)> {
    let atyp = *bytes.get(start)?;
    let (target, next) = match atyp {
        0x01 => {
            let octets: [u8; 4] = bytes.get(start + 1..start + 5)?.try_into().ok()?;
            (
                InboundTarget::Ip(IpAddr::V4(Ipv4Addr::from(octets))),
                start + 5,
            )
        }
        0x04 => {
            let octets: [u8; 16] = bytes.get(start + 1..start + 17)?.try_into().ok()?;
            (
                InboundTarget::Ip(IpAddr::V6(Ipv6Addr::from(octets))),
                start + 17,
            )
        }
        0x03 => {
            let len = *bytes.get(start + 1)? as usize;
            if len == 0 {
                return None;
            }
            let raw = bytes.get(start + 2..start + 2 + len)?;
            let domain = std::str::from_utf8(raw)
                .ok()?
                .trim_end_matches('.')
                .to_owned();
            (InboundTarget::Domain(domain), start + 2 + len)
        }
        _ => return None,
    };
    let port_bytes: [u8; 2] = bytes.get(next..next + 2)?.try_into().ok()?;
    let port = u16::from_be_bytes(port_bytes);
    Some((target, port, next + 2))
}

/// Wrap an upstream reply in a SOCKS5 UDP request header. The source is the
/// **real peer returned by `PacketTransport::recv_packet`**, never a captured
/// request target: the packet contract requires replies to carry the genuine
/// peer, and faking it makes clients treat a reply as a new association.
pub(in crate::control) fn wrap_reply_addr(source: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_address(&mut out, source.ip());
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

type Datagram = (SocketAddr, Vec<u8>);

/// How the association's UDP source port is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SourcePort {
    /// Nothing declared yet: the first datagram from this client IP claims it.
    Unclaimed,
    /// RFC 1928 handshake hint; the first datagram from another port re-claims
    /// the association.
    Hinted(u16),
    /// Port observed on the association's own datagrams.
    Claimed(u16),
}

impl SourcePort {
    fn port(self) -> Option<u16> {
        match self {
            Self::Unclaimed => None,
            Self::Hinted(port) | Self::Claimed(port) => Some(port),
        }
    }
}

/// One UDP ASSOCIATE session on the shared relay socket, identified by the
/// client IP plus its UDP source port.
struct SessionEntry {
    id: u64,
    port: SourcePort,
    sender: mpsc::UnboundedSender<Datagram>,
}

type SessionTable = Arc<Mutex<HashMap<IpAddr, Vec<SessionEntry>>>>;

/// Which association currently drives a pooled flow. Only the latest session
/// that reserved or enqueued onto the endpoint may retire it on close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FlowClaim {
    session: u64,
    token: u32,
    generation: u64,
}

/// Association ids only grow, so a session id orders replacements: a newer
/// id may take a flow over from an older one, never the other way round.
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// One shared UDP socket per listener plus the session registry.
pub(super) struct UdpRelay {
    socket: Arc<UdpSocket>,
    sessions: SessionTable,
    claims: parking_lot::Mutex<HashMap<(SocketAddr, SocketAddr), FlowClaim>>,
    local_addr: SocketAddr,
}

impl UdpRelay {
    pub(super) fn new(socket: std::net::UdpSocket) -> std::io::Result<Arc<Self>> {
        socket.set_nonblocking(true)?;
        let local_addr = socket.local_addr()?;
        let socket = Arc::new(UdpSocket::from_std(socket)?);
        Ok(Arc::new(Self {
            socket,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            claims: parking_lot::Mutex::new(HashMap::new()),
            local_addr,
        }))
    }

    #[cfg(test)]
    pub(super) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Address advertised in the SOCKS5 `UDP ASSOCIATE` reply (BND.ADDR).
    ///
    /// RFC 1928 requires the client to send datagrams to exactly this address.
    /// Strict clients (sing-box/NekoBox/Xray) dial it verbatim; lenient ones
    /// (Shadowrocket) ignore it and use the TCP peer. sing-box dials
    /// `0.0.0.0:port` as localhost with no fallback, so a public listener must
    /// advertise a reachable address.
    ///
    /// `udp_host` (Xray/3x-ui's `ip` field) is advertised VERBATIM: an IP as
    /// ATYP=1/4, a hostname as ATYP=0x03. The client resolves a hostname with
    /// its own DNS, so a DDNS name tracks a changing public IP and the server
    /// never needs to know (or guess) its own public IP — which is impossible
    /// behind DNAT. This also leaves the choice to the client: sing-box/Xray
    /// accept a domain here; mihomo rejects ATYP=3, so it should omit
    /// `udp_host` and rely on its own fallback from a `0.0.0.0` reply.
    ///
    /// Missing `udp_host` -> the real bind address (correct for LAN clients).
    pub(super) fn associate_bind_for(&self, udp_host: Option<&UdpHost>) -> ReplyAddr {
        let port = self.local_addr.port();
        match udp_host {
            Some(UdpHost::Ip(ip)) => ReplyAddr::Ip(SocketAddr::new(*ip, port)),
            Some(UdpHost::Domain(name)) => ReplyAddr::Domain(name.clone(), port),
            None => ReplyAddr::Ip(self.local_addr),
        }
    }

    fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket)
    }

    /// Record (or renew) this session's ownership of a pooled flow so only the
    /// association currently driving it retires it when its session ends. An
    /// older session (already replaced on the same source port) cannot take a
    /// flow back from the newer one.
    fn claim_flow(&self, key: (SocketAddr, SocketAddr), session: u64, token: u32, generation: u64) {
        let mut claims = self.claims.lock();
        let claim = FlowClaim {
            session,
            token,
            generation,
        };
        match claims.get_mut(&key) {
            Some(existing) if existing.session > session => {}
            Some(existing) => *existing = claim,
            None => {
                claims.insert(key, claim);
            }
        }
    }

    /// Release this session's claim on a flow. Returns whether this session
    /// still owned it, i.e. whether ending the session may retire the flow.
    fn release_flow(
        &self,
        key: (SocketAddr, SocketAddr),
        session: u64,
        token: u32,
        generation: u64,
    ) -> bool {
        let mut claims = self.claims.lock();
        let owned = claims.get(&key)
            == Some(&FlowClaim {
                session,
                token,
                generation,
            });
        if owned {
            claims.remove(&key);
        }
        owned
    }

    /// Dispatcher loop. Returned as a future so the listener's `JoinSet` owns
    /// it and `abort_all()` during teardown actually cancels the recv loop.
    pub(super) async fn run_dispatcher(
        self: &Arc<Self>,
        mut phase: watch::Receiver<super::ListenerPhase>,
    ) {
        let socket = self.socket();
        let sessions = Arc::clone(&self.sessions);
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            tokio::select! {
                biased;
                changed = phase.changed() => {
                    if changed.is_err() || *phase.borrow() != super::ListenerPhase::Running {
                        break;
                    }
                }
                received = socket.recv_from(&mut buf) => {
                    let (size, peer) = match received {
                        Ok(value) => value,
                        Err(error) => {
                            // A transient error must not spin the loop.
                            tracing::debug!(%error, "入站 UDP relay 接收失败");
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    let sender = {
                        let mut table = sessions.lock().await;
                        route_datagram(&mut table, peer)
                    };
                    if let Some(sender) = sender {
                        // UDP has no backpressure: drop rather than block
                        // the single dispatcher on one slow session.
                        let _ = sender.send((peer, buf[..size].to_vec()));
                    }
                }
            }
        }
    }
}

/// Pick the association that owns a datagram from `peer` and assign the
/// source port when the association did not have one yet.
fn route_datagram(
    table: &mut HashMap<IpAddr, Vec<SessionEntry>>,
    peer: SocketAddr,
) -> Option<mpsc::UnboundedSender<Datagram>> {
    let list = table.get_mut(&peer.ip())?;
    let port = peer.port();
    if let Some(entry) = list.iter().find(|entry| entry.port.port() == Some(port)) {
        return Some(entry.sender.clone());
    }
    // An unknown source port for this client IP: the first datagram names the
    // port of an unclaimed association, or corrects a handshake hint the
    // client did not actually use. A lone association on this IP follows any
    // new source port (a NAT rebind keeps the control connection alive).
    let index = list
        .iter()
        .rposition(|entry| entry.port == SourcePort::Unclaimed)
        .or_else(|| {
            list.iter()
                .rposition(|entry| matches!(entry.port, SourcePort::Hinted(_)))
        })
        .or_else(|| (list.len() == 1).then_some(0))?;
    list[index].port = SourcePort::Claimed(port);
    Some(list[index].sender.clone())
}

/// Guard that removes the session from the registry on drop. `session_id`
/// makes sure a session cannot unregister a newer session that replaced it.
struct Registration {
    sessions: SessionTable,
    ip: IpAddr,
    session_id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let sessions = Arc::clone(&self.sessions);
        let ip = self.ip;
        let session_id = self.session_id;
        tokio::spawn(async move {
            let mut table = sessions.lock().await;
            if let Some(list) = table.get_mut(&ip) {
                list.retain(|entry| entry.id != session_id);
                if list.is_empty() {
                    table.remove(&ip);
                }
            }
        });
    }
}

/// One flow this window opened in the shared pool: just enough to retire
/// exactly this incarnation when the association ends. The pool owns the
/// endpoint, the driver and the idle timeout; the window only remembers
/// which tuples are its own.
struct WindowFlow {
    token: u32,
    generation: u64,
    last_active: Instant,
}

/// Window record key: peer, resolved target and the optional header domain
/// that distinguishes routing hints for the same tuple.
type WindowFlowKey = (SocketAddr, SocketAddr, Option<String>);

/// Evict the window record that has been idle longest when the window is at
/// `MAX_FLOWS_PER_SESSION`, returning the evicted flow's tuple. Only this
/// window's bookkeeping and its claim are removed: the pooled flow stays
/// alive until the pool's own idle timeout, and a later datagram for it
/// rejoins through the `Enqueued` path without redialing.
fn evict_oldest_window_flow(
    flows: &mut HashMap<WindowFlowKey, WindowFlow>,
    relay: &UdpRelay,
    session_id: u64,
) -> Option<(SocketAddr, SocketAddr)> {
    let oldest = flows
        .iter()
        .min_by_key(|(_, flow)| flow.last_active)
        .map(|(key, _)| (key.0, key.1, key.2.clone()))?;
    let flow = flows.remove(&oldest)?;
    relay.release_flow(
        (oldest.0, oldest.1),
        session_id,
        flow.token,
        flow.generation,
    );
    Some((oldest.0, oldest.1))
}

/// Resolve a SOCKS5 header target to a dialable address. A domain is
/// resolved for the sending peer and returned alongside the IP so the shared
/// pipeline can use it as a routing hint for non-QUIC datagrams.
async fn resolve_target(
    target: &InboundTarget,
    port: u16,
    peer: SocketAddr,
    handle: &ControlPlaneHandle,
) -> anyhow::Result<(SocketAddr, Option<String>)> {
    match target {
        InboundTarget::Ip(ip) => Ok((SocketAddr::new(*ip, port), None)),
        InboundTarget::Domain(domain) => {
            let resolved = handle
                .dns_controller
                .resolve_domain_for_source(domain, peer)
                .await?;
            let ip = resolved
                .iter()
                .copied()
                .find(IpAddr::is_ipv4)
                .or_else(|| resolved.first().copied())
                .ok_or_else(|| anyhow::anyhow!("DNS 解析 '{domain}' 无结果"))?;
            Ok((SocketAddr::new(ip, port), Some(domain.clone())))
        }
    }
}

/// Whether the association still carries a live pooled UDP flow when its
/// session renewal boundary arrives.
///
/// Liveness is read from the shared pool rather than from the window
/// bookkeeping: a window record can be evicted at `MAX_FLOWS_PER_SESSION` or
/// swept after `FLOW_IDLE_TIMEOUT` while its pooled endpoint is still alive,
/// and a record can briefly outlive an endpoint that is already retiring.
/// Every datagram routed to this session carries the association's UDP
/// source socket as its peer, and the pool keys endpoints by that client
/// socket, so any live pooled endpoint under a peer this session served is a
/// live flow under this association.
fn association_has_live_flow(handle: &ControlPlaneHandle, peers: &HashSet<SocketAddr>) -> bool {
    peers
        .iter()
        .any(|peer| handle.udp_pool.has_live_endpoint_for_client(*peer))
}

/// Serve one UDP ASSOCIATE control connection. Returns when the client closes
/// the TCP control connection (which terminates the association), or at a
/// renewal boundary when the association no longer carries any live pooled
/// UDP flow. Each boundary with a live flow renews the association for a
/// full `SESSION_RENEWAL_INTERVAL` rather than ending it. The loop is only a
/// window: it parses the header, resolves the target IP, admits against the
/// shared slow-path budget and hands the datagram to the shared UDP
/// pipeline. Routing, dialing, tracking and replies all live there.
pub(super) async fn serve_udp_associate(
    stream: &mut tokio::net::TcpStream,
    client_addr: SocketAddr,
    hint: Option<SocketAddr>,
    handle: &ControlPlaneHandle,
    relay: &Arc<UdpRelay>,
    deadline: Instant,
) -> anyhow::Result<()> {
    serve_udp_associate_with_lifetime(
        stream,
        client_addr,
        hint,
        handle,
        relay,
        deadline,
        SESSION_RENEWAL_INTERVAL,
    )
    .await
}

async fn serve_udp_associate_with_lifetime(
    stream: &mut tokio::net::TcpStream,
    client_addr: SocketAddr,
    hint: Option<SocketAddr>,
    handle: &ControlPlaneHandle,
    relay: &Arc<UdpRelay>,
    deadline: Instant,
    lifetime: Duration,
) -> anyhow::Result<()> {
    let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel::<Datagram>();
    // RFC 1928 lets the handshake declare the source the client will send
    // from. The port is honoured only when the declared address is unspecified
    // or equals the control peer, so a session cannot claim another client's
    // datagrams by hinting its address.
    let hint_port = hint
        .filter(|addr| addr.ip().is_unspecified() || addr.ip() == client_addr.ip())
        .map(|addr| addr.port())
        .filter(|port| *port != 0);
    {
        let mut table = relay.sessions.lock().await;
        let list = table.entry(client_addr.ip()).or_default();
        // A new association using the same (IP, UDP port) key replaces the old
        // session: dropping its sender closes the old session right away so it
        // drains only the flows it still owns.
        if let Some(hinted) = hint_port {
            list.retain(|entry| entry.port.port() != Some(hinted));
        }
        list.push(SessionEntry {
            id: session_id,
            port: hint_port.map_or(SourcePort::Unclaimed, SourcePort::Hinted),
            sender: tx,
        });
    }
    let _registration = Registration {
        sessions: Arc::clone(&relay.sessions),
        ip: client_addr.ip(),
        session_id,
    };

    // Flows this window opened in the shared pool, keyed by the pool's own
    // (client, destination) tuple. The pool owns the endpoint and retires
    // idle flows itself; the window only remembers enough to retire its own
    // flows when the association ends.
    let mut flows: HashMap<WindowFlowKey, WindowFlow> = HashMap::new();
    // UDP source sockets this association served datagrams from (a NAT rebind
    // changes the port, so remember every one). The pool keys endpoints by
    // this client socket; liveness checks scan these peers.
    let mut seen_peers: HashSet<SocketAddr> = HashSet::new();
    let mut control_byte = [0u8; 1];
    let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Never let the control connection outlive the handshake deadline plus a
    // hard ceiling; a client that parks the TCP channel forever must not pin
    // transports indefinitely. At the boundary the association is renewed
    // for another interval while it still carries a live pooled UDP flow.
    let mut session_deadline = deadline + lifetime;

    loop {
        tokio::select! {
            biased;
            read = stream.read(&mut control_byte) => {
                // RFC 1928: any data on the control channel is ignored; only
                // EOF (or an error) terminates the association.
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            _ = tokio::time::sleep_until(session_deadline) => {
                if association_has_live_flow(handle, &seen_peers) {
                    session_deadline += lifetime;
                    tracing::debug!(session_id, "入站 UDP 关联到达整点仍有活跃流，续期");
                    continue;
                }
                break;
            }
            _ = sweep.tick() => {
                let now = Instant::now();
                // Only the window's own records go; the pool retires its
                // flows on its own idle timeout. A record dropped here is
                // not restored if a later datagram re-joins that flow, so
                // such a flow is left to the pool on close instead of being
                // retired by this window; the pool reclaims it after at most
                // one idle timeout, and its replies still reach this peer
                // through the shared relay socket.
                flows.retain(|(peer, target, _), flow| {
                    if now.duration_since(flow.last_active) < FLOW_IDLE_TIMEOUT {
                        return true;
                    }
                    relay.release_flow(
                        (*peer, *target),
                        session_id,
                        flow.token,
                        flow.generation,
                    );
                    false
                });
            }
            datagram = rx.recv() => {
                // A closed channel means a newer association replaced this one
                // (or the listener is tearing down): stop serving at once so
                // buffered datagrams cannot re-claim flows the newer session
                // already owns.
                if rx.is_closed() {
                    break;
                }
                let Some((peer, bytes)) = datagram else { break; };
                seen_peers.insert(peer);
                let prepared = match parse_udp_datagram(&bytes) {
                    Ok(value) => value,
                    Err(reason) => {
                        tracing::debug!(%reason, %peer, "入站 UDP 数据报格式错误，丢弃");
                        continue;
                    }
                };
                // The header domain resolves the target IP and is kept as a
                // routing hint for the shared pipeline (non-QUIC datagrams).
                let (target, header_domain) =
                    match resolve_target(&prepared.target, prepared.port, peer, handle).await {
                        Ok(value) => value,
                        Err(error) => {
                            tracing::debug!(%error, %peer, "入站 UDP 目标解析失败，丢弃");
                            continue;
                        }
                    };
                let key = (peer, target, header_domain.clone());
                let needs_eviction =
                    !flows.contains_key(&key) && flows.len() >= MAX_FLOWS_PER_SESSION;
                // Take the slow-path permit first: when the slow path is full
                // there is no point evicting a live window record for a
                // datagram that is going to be dropped anyway.
                let Some(permit) =
                    try_admit_udp_slow_path(&handle.stats, &handle.udp_concurrency_limit)
                else {
                    tracing::debug!(%peer, "入站 UDP 慢路径许可满，丢弃数据报");
                    continue;
                };
                if needs_eviction {
                    // The window is full: evict the record idle the longest
                    // instead of dropping the new datagram. Only the window
                    // record and its claim go; the pooled flow stays alive
                    // until the pool's idle timeout, and a later datagram for
                    // it rejoins through `Enqueued` without redialing.
                    let evicted = evict_oldest_window_flow(&mut flows, relay, session_id);
                    tracing::debug!(
                        %peer,
                        ?evicted,
                        "入站 UDP 会话 flow 数达上限，淘汰最久未活动记录"
                    );
                }
                match handle.udp_pool.reserve_payload_or_enqueue_at(
                    peer,
                    target,
                    DatagramPayload::Borrowed(prepared.payload.as_slice()),
                    None,
                    UdpFlowOwner::new(0, None).expect("model UDP owner"),
                    handle.udp_pool.initialization_epoch(),
                    permit,
                    queue_now(),
                    &handle.stats,
                ) {
                    EndpointReservation::Initializing(mut lease) => {
                        lease.set_socks5_relay(relay.socket());
                        if let Some(domain) = header_domain {
                            lease.set_socks5_domain(domain);
                        }
                        let token = lease.decision_token();
                        let generation = lease.generation();
                        relay.claim_flow((peer, target), session_id, token, generation);
                        flows.insert(
                            key,
                            WindowFlow {
                                token,
                                generation,
                                last_active: Instant::now(),
                            },
                        );
                        let serve_handle = handle.clone();
                        tokio::spawn(async move {
                            if let Err(error) =
                                serve_handle.serve_udp_connection(lease).await
                            {
                                tracing::debug!(%error, "入站 UDP 共享管线初始化失败");
                            }
                        });
                    }
                    EndpointReservation::Enqueued => {
                        // Joining an endpoint this association did not create:
                        // record its (token, generation) and take the flow over
                        // so only the association now driving it can retire it.
                        match handle.udp_pool.endpoint_identity(peer, target) {
                            Some((token, generation)) => {
                                relay.claim_flow((peer, target), session_id, token, generation);
                                let flow = flows.entry(key).or_insert(WindowFlow {
                                    token,
                                    generation,
                                    last_active: Instant::now(),
                                });
                                flow.token = token;
                                flow.generation = generation;
                                flow.last_active = Instant::now();
                            }
                            None => {
                                if let Some(flow) = flows.get_mut(&key) {
                                    flow.last_active = Instant::now();
                                }
                            }
                        }
                    }
                    EndpointReservation::CapacityRejected
                    | EndpointReservation::QueueFull
                    | EndpointReservation::QueueClosed
                    | EndpointReservation::IdentityMismatch => {
                        tracing::debug!(
                            %peer,
                            target = %target,
                            "入站 UDP reserve 拒绝，丢弃数据报"
                        );
                    }
                }
            }
        }
    }

    for ((peer, target, _), flow) in flows.drain() {
        // Retire only a flow this session still owns: a newer association may
        // have taken it over, and killing a live flow it is using would
        // restart the client's stream (the SOCKS-only stall amplification).
        if relay.release_flow((peer, target), session_id, flow.token, flow.generation) {
            handle
                .udp_pool
                .close_exact(peer, target, flow.token, flow.generation);
        }
    }
    Ok(())
}

struct PreparedDatagram {
    target: InboundTarget,
    port: u16,
    payload: Vec<u8>,
}

fn parse_udp_datagram(bytes: &[u8]) -> Result<PreparedDatagram, &'static str> {
    if bytes.len() < 10 {
        return Err("数据报过短");
    }
    if bytes[0] != 0x00 || bytes[1] != 0x00 {
        return Err("RSV 非零");
    }
    if bytes[2] != 0x00 {
        // Fragmentation is explicitly optional in RFC 1928; drop fragments.
        return Err("不支持分片");
    }
    let (target, port, offset) = parse_address(bytes, 3).ok_or("目标地址解析失败")?;
    if port == 0 {
        return Err("目标端口为零");
    }
    if offset > bytes.len() {
        return Err("数据报截断");
    }
    Ok(PreparedDatagram {
        target,
        port,
        payload: bytes[offset..].to_vec(),
    })
}

/// Bind the UDP half of a listener on the same address as the TCP half. A
/// failure here degrades to TCP-only instead of breaking an existing listener.
pub(super) fn bind_udp(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.set_reuse_address(true)?;
    honk_outbound::util::set_udp_socket_buffers(&socket);
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn relay_bound_to_private() -> std::sync::Arc<UdpRelay> {
        // A bound std socket supplies the local_addr; the socket itself is not
        // used by associate_bind_for.
        let socket = std::net::UdpSocket::bind("172.20.1.128:0")
            .or_else(|_| std::net::UdpSocket::bind("127.0.0.1:0"))
            .unwrap();
        UdpRelay::new(socket).unwrap()
    }

    #[test]
    fn bind_udp_requests_large_receive_buffer() {
        // Same 208 KiB default as the QUIC sockets had before the shared
        // helper: without the request, the mixed listener drops client UDP
        // under load (RcvbufErrors). The kernel clamps the request to
        // rmem_max, so assert against a plain socket, not an absolute size.
        let bound = bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let plain = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bound_buf = socket2::SockRef::from(&bound).recv_buffer_size().unwrap();
        let plain_buf = socket2::SockRef::from(&plain).recv_buffer_size().unwrap();
        assert!(
            bound_buf > plain_buf,
            "bind_udp SO_RCVBUF {bound_buf} must exceed the untouched default {plain_buf}"
        );
    }

    #[tokio::test]
    async fn associate_advertises_concrete_bind_without_udp_host() {
        let relay = relay_bound_to_private();
        assert_eq!(
            relay.associate_bind_for(None),
            ReplyAddr::Ip(relay.local_addr())
        );
    }

    #[tokio::test]
    async fn associate_honors_explicit_udp_host_ip() {
        let relay = relay_bound_to_private();
        let host: IpAddr = "117.174.205.95".parse().unwrap();
        assert_eq!(
            relay.associate_bind_for(Some(&UdpHost::Ip(host))),
            ReplyAddr::Ip(SocketAddr::new(host, relay.local_addr().port()))
        );
    }

    #[tokio::test]
    async fn associate_advertises_domain_verbatim() {
        let relay = relay_bound_to_private();
        // A hostname is returned as ATYP=3 verbatim; the CLIENT resolves it.
        let name = "home.example.com".to_owned();
        assert_eq!(
            relay.associate_bind_for(Some(&UdpHost::Domain(name.clone()))),
            ReplyAddr::Domain(name, relay.local_addr().port())
        );
    }

    #[test]
    fn reply_addr_encodes_domain_as_atyp3() {
        let mut out = Vec::new();
        ReplyAddr::Domain("home.example.com".to_owned(), 12001).encode(&mut out);
        assert_eq!(out[0], 0x03);
        assert_eq!(out[1] as usize, "home.example.com".len());
        assert_eq!(&out[2..2 + "home.example.com".len()], b"home.example.com");
        assert_eq!(
            &out[2 + "home.example.com".len()..],
            &12001u16.to_be_bytes()
        );
    }

    #[test]
    fn wrap_reply_addr_pins_socks5_wire_format() {
        // The driver-side SOCKS5 sink reuses this encoder; pin the bytes
        // here so a format drift fails fast without a live UDP round trip.
        let source: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let wrapped = wrap_reply_addr(source, b"reply");
        let mut expected = vec![0u8, 0, 0, 0x01, 127, 0, 0, 1];
        expected.extend_from_slice(&5353u16.to_be_bytes());
        expected.extend_from_slice(b"reply");
        assert_eq!(wrapped, expected);
    }

    #[test]
    fn parses_ipv4_udp_datagram() {
        let mut bytes = vec![0x00, 0x00, 0x00, 0x01, 8, 8, 8, 8, 0x00, 0x35];
        bytes.extend_from_slice(b"dns-query");
        let parsed = parse_udp_datagram(&bytes).unwrap();
        assert_eq!(
            parsed.target,
            InboundTarget::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        );
        assert_eq!(parsed.port, 53);
        assert_eq!(parsed.payload, b"dns-query");
    }

    #[test]
    fn parses_domain_udp_datagram() {
        let mut bytes = vec![0x00, 0x00, 0x00, 0x03, 0x0b];
        bytes.extend_from_slice(b"example.com");
        bytes.extend_from_slice(&443u16.to_be_bytes());
        bytes.extend_from_slice(b"payload");
        let parsed = parse_udp_datagram(&bytes).unwrap();
        assert_eq!(
            parsed.target,
            InboundTarget::Domain("example.com".to_owned())
        );
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.payload, b"payload");
    }

    #[test]
    fn rejects_fragments_and_bad_rsv() {
        let base = vec![0x00, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x35];
        assert!(parse_udp_datagram(&base).is_ok());
        let mut fragment = base.clone();
        fragment[2] = 0x01;
        assert!(parse_udp_datagram(&fragment).is_err());
        let mut bad_rsv = base;
        bad_rsv[1] = 0x01;
        assert!(parse_udp_datagram(&bad_rsv).is_err());
    }

    #[test]
    fn reply_header_uses_real_peer() {
        let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443);
        let reply = wrap_reply_addr(source, b"ok");
        let parsed = parse_udp_datagram(&reply).unwrap();
        assert_eq!(
            parsed.target,
            InboundTarget::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
        );
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.payload, b"ok");
    }

    #[test]
    fn reply_header_handles_ipv6_peer() {
        let source: SocketAddr = "[2001:db8::1]:5353".parse().unwrap();
        let reply = wrap_reply_addr(source, b"x");
        assert_eq!(reply[3], 0x04);
        let parsed = parse_udp_datagram(&reply).unwrap();
        assert_eq!(
            parsed.target,
            InboundTarget::Ip("2001:db8::1".parse::<IpAddr>().unwrap())
        );
        assert_eq!(parsed.port, 5353);
        assert_eq!(parsed.payload, b"x");
    }

    #[test]
    fn encode_address_handles_v6() {
        let mut out = Vec::new();
        encode_address(&mut out, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(out[0], 0x04);
        assert_eq!(out.len(), 17);
    }

    // End-to-end window tests: datagrams are injected straight into the
    // session channel, so no real UDP send is involved and the sandbox
    // loopback block does not apply. The reply path (real UDP send from
    // the relay socket) is step 1's territory and stays CI/gateway-gated.
    use crate::control::quic::test_utils;
    use crate::control::tests::support::{
        CapturedTcpTarget, UdpTestMode, udp_test_config, udp_test_handle, udp_test_node,
    };
    use tokio::net::{TcpListener, TcpStream};

    const WINDOW_TEST_TARGET: &str = "203.0.113.2:443";
    const WINDOW_TEST_PEER: &str = "127.0.0.1:40001";

    fn socks5_datagram(target: &InboundTarget, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8, 0, 0];
        match target {
            InboundTarget::Ip(ip) => {
                let mut addr = Vec::new();
                encode_address(&mut addr, *ip);
                bytes.extend_from_slice(&addr);
            }
            InboundTarget::Domain(name) => {
                bytes.push(0x03);
                bytes.push(name.len() as u8);
                bytes.extend_from_slice(name.as_bytes());
            }
        }
        bytes.extend_from_slice(&port.to_be_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    struct AssociateHarness {
        serve_task: tokio::task::JoinHandle<anyhow::Result<()>>,
        control_client: TcpStream,
        sender: mpsc::UnboundedSender<Datagram>,
        session_id: u64,
    }

    async fn start_associate(
        handle: &ControlPlaneHandle,
        relay: &Arc<UdpRelay>,
        peer: SocketAddr,
    ) -> AssociateHarness {
        start_associate_with_hint(handle, relay, peer, None).await
    }

    async fn start_associate_with_hint(
        handle: &ControlPlaneHandle,
        relay: &Arc<UdpRelay>,
        peer: SocketAddr,
        hint: Option<SocketAddr>,
    ) -> AssociateHarness {
        start_associate_with_lifetime(handle, relay, peer, hint, SESSION_RENEWAL_INTERVAL).await
    }

    async fn start_associate_with_lifetime(
        handle: &ControlPlaneHandle,
        relay: &Arc<UdpRelay>,
        peer: SocketAddr,
        hint: Option<SocketAddr>,
        lifetime: Duration,
    ) -> AssociateHarness {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move { TcpStream::connect(local).await.unwrap() });
        let (mut server_stream, _) = listener.accept().await.unwrap();
        let control_client = connect.await.unwrap();
        // Record the highest session id already present for this peer before
        // spawning, so the poll below waits for the session this call starts
        // instead of picking up an earlier entry that has not been replaced yet.
        let prev_max_id = relay
            .sessions
            .lock()
            .await
            .get(&peer.ip())
            .map_or(0, |list| {
                list.iter().map(|entry| entry.id).max().unwrap_or(0)
            });
        let serve_handle = handle.clone();
        let serve_relay = Arc::clone(relay);
        let serve_task = tokio::spawn(async move {
            serve_udp_associate_with_lifetime(
                &mut server_stream,
                peer,
                hint,
                &serve_handle,
                &serve_relay,
                Instant::now(),
                lifetime,
            )
            .await
        });
        // The session registers its channel before reading datagrams; the
        // entry with an id above the pre-spawn maximum is the session just
        // started.
        let (session_id, sender) = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(entry) = relay
                    .sessions
                    .lock()
                    .await
                    .get(&peer.ip())
                    .and_then(|list| list.iter().rev().find(|entry| entry.id > prev_max_id))
                {
                    return (entry.id, entry.sender.clone());
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session did not register");
        AssociateHarness {
            serve_task,
            control_client,
            sender,
            session_id,
        }
    }

    async fn poll_until(timeout: Duration, mut cond: impl FnMut() -> bool) {
        tokio::time::timeout(timeout, async {
            loop {
                if cond() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition not met in time");
    }

    async fn end_associate(harness: AssociateHarness) {
        drop(harness.control_client);
        tokio::time::timeout(Duration::from_secs(2), harness.serve_task)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();
    }

    /// An IP-target datagram carrying a QUIC Initial reaches the shared
    /// pipeline, which sniffs the SNI and dials with the domain: the header
    /// supplies the IP, the SNI supplies the routing domain, exactly as
    /// tproxy does. `domain++` keeps the sniffed domain without a live-DNS
    /// reality check, so the test does not depend on real DNS.
    #[tokio::test]
    async fn socks5_window_routes_ip_target_by_quic_sni() {
        let captured: CapturedTcpTarget = Arc::new(std::sync::Mutex::new(None));
        let mut config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        config.global.dial_mode = "domain++".into();
        let handle = udp_test_handle(
            config,
            UdpTestMode::UdpCaptureTarget(Arc::clone(&captured)),
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let harness = start_associate(&handle, &relay, peer).await;
        let datagram = socks5_datagram(
            &InboundTarget::Ip(target.ip()),
            target.port(),
            &test_utils::rfc9001_client_initial(),
        );
        harness.sender.send((peer, datagram)).unwrap();
        poll_until(Duration::from_secs(2), || {
            captured.lock().unwrap().is_some()
        })
        .await;
        let (dial_target, dial_domain) = captured.lock().unwrap().clone().unwrap();
        assert_eq!(dial_target, target, "header target is the dial target");
        assert_eq!(
            dial_domain.as_deref(),
            Some("example.com"),
            "QUIC SNI from the shared pipeline must reach the dial"
        );
        end_associate(harness).await;
        handle.udp_pool.remove(peer, target);
    }

    /// A second datagram for the same tuple joins the existing pool flow:
    /// one dial, two sends.
    #[tokio::test]
    async fn socks5_window_second_packet_joins_existing_flow() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let harness = start_associate(&handle, &relay, peer).await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"first"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 1
        })
        .await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"second"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 2
        })
        .await;
        assert_eq!(
            dials.load(Ordering::Relaxed),
            1,
            "second packet must reuse the flow, not redial"
        );
        end_associate(harness).await;
        handle.udp_pool.remove(peer, target);
    }

    /// A window flow is a model flow: its tuple never traversed the
    /// datapath, so no kernel conn state exists for it. The shared
    /// pipeline must admit it without kernel state and retire it
    /// userspace-only when the association closes.
    #[tokio::test]
    async fn socks5_window_model_flow_admits_without_kernel_state() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let harness = start_associate(&handle, &relay, peer).await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"first"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 1
        })
        .await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"second"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 2
        })
        .await;
        assert_eq!(
            dials.load(Ordering::Relaxed),
            1,
            "second packet must reuse the flow, not redial"
        );
        end_associate(harness).await;
        poll_until(Duration::from_secs(2), || {
            !handle.udp_pool.contains(peer, target)
        })
        .await;
        handle.udp_pool.remove(peer, target);
    }

    /// The association registers no session row: every tracker row for the
    /// peer is a per-flow row from the shared pipeline. A session row would
    /// show up in the panel as a connection with no rule and no bytes.
    #[tokio::test]
    async fn socks5_association_registers_no_session_row() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let harness = start_associate(&handle, &relay, peer).await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"first"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 1
        })
        .await;
        // The pipeline records the outbound per flow, so a row with no
        // proxy is a session row, and there must not be one.
        let tracker = Arc::clone(&handle.connection_tracker);
        poll_until(Duration::from_secs(2), || {
            tracker
                .snapshot()
                .iter()
                .any(|row| row.source == peer.to_string())
        })
        .await;
        for row in tracker.snapshot() {
            if row.source != peer.to_string() {
                continue;
            }
            assert!(
                !row.proxy.is_empty(),
                "association must not register a session row (empty proxy)"
            );
        }
        end_associate(harness).await;
        // The pool flow retires on close, and no session row lingers.
        poll_until(Duration::from_secs(2), || {
            !handle.udp_pool.contains(peer, target)
        })
        .await;
        assert!(
            !tracker
                .snapshot()
                .iter()
                .any(|row| row.source == peer.to_string() && row.proxy.is_empty()),
            "no session row may linger after close"
        );
        handle.udp_pool.remove(peer, target);
    }

    /// Closing the control channel retires the pool flow: a fresh
    /// association to the same tuple redials instead of joining a stale flow.
    #[tokio::test]
    async fn socks5_window_control_close_retires_pool_flow() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let harness = start_associate(&handle, &relay, peer).await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"first"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 1
        })
        .await;
        assert!(handle.udp_pool.contains(peer, target));
        end_associate(harness).await;
        poll_until(Duration::from_secs(2), || {
            !handle.udp_pool.contains(peer, target)
        })
        .await;
        let harness = start_associate(&handle, &relay, peer).await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"again"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 2
        })
        .await;
        assert_eq!(
            dials.load(Ordering::Relaxed),
            2,
            "retired flow must not be reused by a new association"
        );
        end_associate(harness).await;
        handle.udp_pool.remove(peer, target);
    }

    fn routed(table: &mut HashMap<IpAddr, Vec<SessionEntry>>, peer: SocketAddr) -> Option<u64> {
        // The sender identity is the session id it was registered with.
        let sender = route_datagram(table, peer)?;
        table
            .get(&peer.ip())
            .and_then(|list| list.iter().find(|entry| entry.sender.same_channel(&sender)))
            .map(|entry| entry.id)
    }

    fn test_session(
        id: u64,
        port: SourcePort,
    ) -> (SessionEntry, mpsc::UnboundedReceiver<Datagram>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        (SessionEntry { id, port, sender }, receiver)
    }

    #[test]
    fn route_claims_unclaimed_port_and_matches_by_ip_port() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (a, _rx_a) = test_session(1, SourcePort::Unclaimed);
        let (b, _rx_b) = test_session(2, SourcePort::Unclaimed);
        let mut table = HashMap::from([(ip, vec![a, b])]);
        let first = route_datagram(&mut table, "127.0.0.1:41001".parse().unwrap()).unwrap();
        assert!(
            first.same_channel(&table[&ip][1].sender),
            "newest unclaimed claims"
        );
        assert_eq!(table[&ip][1].port, SourcePort::Claimed(41001));
        assert_eq!(table[&ip][0].port, SourcePort::Unclaimed);
        // A datagram from the claimed port always returns to that session.
        let again = route_datagram(&mut table, "127.0.0.1:41001".parse().unwrap()).unwrap();
        assert!(again.same_channel(&table[&ip][1].sender));
        // The other association claims its own port from its first datagram.
        let other = route_datagram(&mut table, "127.0.0.1:41002".parse().unwrap()).unwrap();
        assert!(other.same_channel(&table[&ip][0].sender));
        assert_eq!(table[&ip][0].port, SourcePort::Claimed(41002));
        // An unknown port with both claimed is dropped.
        assert!(route_datagram(&mut table, "127.0.0.1:41003".parse().unwrap()).is_none());
        // Another client IP has no association.
        assert!(route_datagram(&mut table, "127.0.0.2:41001".parse().unwrap()).is_none());
    }

    #[test]
    fn route_rebinds_hinted_or_single_association_to_observed_port() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        // A declared hint routes exactly; a datagram from another port
        // re-claims the hinted association.
        let (hinted, _rx) = test_session(1, SourcePort::Hinted(42001));
        let mut table = HashMap::from([(ip, vec![hinted])]);
        assert_eq!(
            routed(&mut table, "127.0.0.1:42001".parse().unwrap()),
            Some(1)
        );
        assert_eq!(
            routed(&mut table, "127.0.0.1:42002".parse().unwrap()),
            Some(1)
        );
        assert_eq!(table[&ip][0].port, SourcePort::Claimed(42002));
        // A lone claimed association follows a NAT rebind to a new port.
        assert_eq!(
            routed(&mut table, "127.0.0.1:42003".parse().unwrap()),
            Some(1)
        );
        assert_eq!(table[&ip][0].port, SourcePort::Claimed(42003));
    }

    /// Two associations from one client IP (different UDP source ports)
    /// coexist; closing one retires only the flow it created.
    #[tokio::test]
    async fn socks5_two_associations_same_ip_close_independently() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer_a: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let target_a: SocketAddr = "203.0.113.2:443".parse().unwrap();
        let target_b: SocketAddr = "203.0.113.3:443".parse().unwrap();
        let harness_a = start_associate(&handle, &relay, peer_a).await;
        let harness_b = start_associate(&handle, &relay, peer_b).await;
        assert_eq!(
            relay.sessions.lock().await.get(&peer_a.ip()).unwrap().len(),
            2,
            "same IP must hold both associations"
        );
        harness_a
            .sender
            .send((
                peer_a,
                socks5_datagram(
                    &InboundTarget::Ip(target_a.ip()),
                    target_a.port(),
                    b"from-a",
                ),
            ))
            .unwrap();
        harness_b
            .sender
            .send((
                peer_b,
                socks5_datagram(
                    &InboundTarget::Ip(target_b.ip()),
                    target_b.port(),
                    b"from-b",
                ),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 2
        })
        .await;
        assert!(handle.udp_pool.contains(peer_a, target_a));
        assert!(handle.udp_pool.contains(peer_b, target_b));
        end_associate(harness_a).await;
        poll_until(Duration::from_secs(2), || {
            !handle.udp_pool.contains(peer_a, target_a)
        })
        .await;
        assert!(
            handle.udp_pool.contains(peer_b, target_b),
            "closing A must not retire B's flow"
        );
        harness_b
            .sender
            .send((
                peer_b,
                socks5_datagram(&InboundTarget::Ip(target_b.ip()), target_b.port(), b"more"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 3
        })
        .await;
        end_associate(harness_b).await;
        poll_until(Duration::from_secs(2), || {
            !handle.udp_pool.contains(peer_b, target_b)
        })
        .await;
        assert_eq!(dials.load(Ordering::Relaxed), 2);
    }

    /// A new association declaring the same UDP source port in its handshake
    /// replaces the older session: the old one ends without its control TCP
    /// closing, and the new one serves that source port.
    #[tokio::test]
    async fn socks5_hinted_association_replaces_old_session() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let harness_a = start_associate(&handle, &relay, peer).await;
        // The dispatcher claims A's source port from its first datagram; the
        // injection below bypasses it, so claim explicitly.
        {
            let mut table = relay.sessions.lock().await;
            assert!(
                route_datagram(&mut table, peer)
                    .is_some_and(|sender| sender.same_channel(&harness_a.sender))
            );
        }
        harness_a
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"first"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 1
        })
        .await;
        assert!(handle.udp_pool.contains(peer, target));
        let harness_b = start_associate_with_hint(&handle, &relay, peer, Some(peer)).await;
        // The registry now holds only the new association on that port.
        {
            let table = relay.sessions.lock().await;
            let list = table.get(&peer.ip()).unwrap();
            assert_eq!(list.len(), 1, "the replaced session is deregistered");
            assert_eq!(list[0].id, harness_b.session_id);
        }
        // The harness keeps its own sender clone; production holds only the
        // registry's, which replacement dropped. Releasing it lets the old
        // session notice the closed channel and return before its TCP closes.
        let AssociateHarness {
            serve_task,
            control_client,
            sender,
            ..
        } = harness_a;
        drop(sender);
        tokio::time::timeout(Duration::from_secs(2), serve_task)
            .await
            .expect("replaced session did not return")
            .unwrap()
            .unwrap();
        drop(control_client);
        poll_until(Duration::from_secs(2), || {
            !handle.udp_pool.contains(peer, target)
        })
        .await;
        harness_b
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"again"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 2
        })
        .await;
        end_associate(harness_b).await;
        handle.udp_pool.remove(peer, target);
    }

    /// A session whose flow was taken over by a newer association must not
    /// retire that flow when it closes.
    #[tokio::test]
    async fn socks5_close_spares_flow_claimed_by_newer_association() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let harness = start_associate(&handle, &relay, peer).await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"first"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 1
        })
        .await;
        let (token, generation) = handle
            .udp_pool
            .endpoint_identity(peer, target)
            .expect("the association must have a live endpoint");
        // A newer association enqueues onto the same endpoint (what the
        // Enqueued path does) and takes the flow over.
        let newer = harness.session_id + 1;
        relay.claim_flow((peer, target), newer, token, generation);
        end_associate(harness).await;
        assert!(
            handle.udp_pool.contains(peer, target),
            "the old association's close must not retire a flow a newer one owns"
        );
        assert!(relay.release_flow((peer, target), newer, token, generation));
        handle.udp_pool.close_exact(peer, target, token, generation);
        poll_until(Duration::from_secs(2), || {
            !handle.udp_pool.contains(peer, target)
        })
        .await;
        handle.udp_pool.remove(peer, target);
    }

    /// The window evicts the record that has been idle the longest: its
    /// record and claim go, while newer records keep theirs.
    #[tokio::test]
    async fn evict_oldest_window_flow_drops_oldest_record_and_claim() {
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let oldest: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let middle: SocketAddr = "203.0.113.11:443".parse().unwrap();
        let newest: SocketAddr = "203.0.113.12:443".parse().unwrap();
        let base = Instant::now();
        let mut flows = HashMap::new();
        for (index, target) in [oldest, middle, newest].into_iter().enumerate() {
            let token = 100 + index as u32;
            let generation = 1_000 + index as u64;
            flows.insert(
                (peer, target, None),
                WindowFlow {
                    token,
                    generation,
                    last_active: base + Duration::from_millis(index as u64 * 10),
                },
            );
            relay.claim_flow((peer, target), 7, token, generation);
        }
        let evicted = evict_oldest_window_flow(&mut flows, &relay, 7);
        assert_eq!(evicted, Some((peer, oldest)));
        assert_eq!(flows.len(), 2);
        assert!(!flows.contains_key(&(peer, oldest, None)));
        assert!(flows.contains_key(&(peer, middle, None)));
        assert!(flows.contains_key(&(peer, newest, None)));
        assert!(
            !relay.claims.lock().contains_key(&(peer, oldest)),
            "evicted record's claim must be released"
        );
        assert!(relay.claims.lock().contains_key(&(peer, middle)));
        assert!(relay.claims.lock().contains_key(&(peer, newest)));
        assert!(relay.release_flow((peer, middle), 7, 101, 1_001));
        assert!(relay.release_flow((peer, newest), 7, 102, 1_002));
        assert_eq!(
            evict_oldest_window_flow(&mut flows, &relay, 7),
            Some((peer, middle))
        );
        assert_eq!(
            evict_oldest_window_flow(&mut flows, &relay, 7),
            Some((peer, newest))
        );
        assert_eq!(evict_oldest_window_flow(&mut flows, &relay, 7), None);
    }

    /// At the session cap a new target is still admitted: the window evicts
    /// its oldest record (claim only) while the pooled flow stays alive, and
    /// a later datagram for that flow rejoins it through `Enqueued` without
    /// redialing.
    #[tokio::test]
    async fn socks5_window_at_cap_evicts_oldest_flow_but_keeps_pool_flow() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            MAX_FLOWS_PER_SESSION + 16,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target_at = |index: usize| -> SocketAddr {
            SocketAddr::from(([203, 0, 113, 2], 10_000 + index as u16))
        };
        let harness = start_associate(&handle, &relay, peer).await;
        let slow_permits = handle.udp_concurrency_limit.available_permits();
        for index in 0..MAX_FLOWS_PER_SESSION {
            let target = target_at(index);
            harness
                .sender
                .send((
                    peer,
                    socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"fill"),
                ))
                .unwrap();
            poll_until(Duration::from_secs(5), || {
                sends.load(Ordering::Relaxed) == index + 1
            })
            .await;
            // The slow-path permit is held until the initializer returns;
            // wait for it before sending the next datagram.
            poll_until(Duration::from_secs(5), || {
                handle.udp_concurrency_limit.available_permits() == slow_permits
            })
            .await;
        }
        assert_eq!(dials.load(Ordering::Relaxed), MAX_FLOWS_PER_SESSION);
        let oldest = target_at(0);
        let oldest_identity = handle
            .udp_pool
            .endpoint_identity(peer, oldest)
            .expect("oldest flow must be live in the pool");
        let newest = target_at(MAX_FLOWS_PER_SESSION);
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(newest.ip()), newest.port(), b"overflow"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(5), || {
            sends.load(Ordering::Relaxed) == MAX_FLOWS_PER_SESSION + 1
        })
        .await;
        // (a) The 257th flow is admitted and dialed, not dropped.
        assert!(
            handle.udp_pool.contains(peer, newest),
            "flow past the session cap must not be dropped"
        );
        assert_eq!(dials.load(Ordering::Relaxed), MAX_FLOWS_PER_SESSION + 1);
        // (b) The oldest record's claim is released, but its pooled flow is
        // still alive with the same identity.
        assert!(
            !relay.claims.lock().contains_key(&(peer, oldest)),
            "evicted record's claim must be released"
        );
        assert!(relay.claims.lock().contains_key(&(peer, newest)));
        assert_eq!(
            handle.udp_pool.endpoint_identity(peer, oldest),
            Some(oldest_identity),
            "evicted flow must stay alive in the pool"
        );
        // (c) A later datagram for the evicted flow rejoins it without a new
        // dial and re-claims it for this session.
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(oldest.ip()), oldest.port(), b"rejoin"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(5), || {
            sends.load(Ordering::Relaxed) == MAX_FLOWS_PER_SESSION + 2
        })
        .await;
        assert_eq!(
            dials.load(Ordering::Relaxed),
            MAX_FLOWS_PER_SESSION + 1,
            "rejoined flow must not redial"
        );
        assert_eq!(
            handle.udp_pool.endpoint_identity(peer, oldest),
            Some(oldest_identity),
            "rejoined flow must be the same live endpoint"
        );
        assert_eq!(
            relay.claims.lock().get(&(peer, oldest)),
            Some(&FlowClaim {
                session: harness.session_id,
                token: oldest_identity.0,
                generation: oldest_identity.1,
            }),
            "rejoined flow must be re-claimed by this session"
        );
        end_associate(harness).await;
        for index in 0..MAX_FLOWS_PER_SESSION + 1 {
            let target = target_at(index);
            poll_until(Duration::from_secs(5), || {
                !handle.udp_pool.contains(peer, target)
            })
            .await;
        }
        for index in 0..MAX_FLOWS_PER_SESSION + 1 {
            handle.udp_pool.remove(peer, target_at(index));
        }
    }

    /// At the session renewal boundary a live pooled flow keeps the
    /// association alive for another interval instead of ending it.
    #[tokio::test]
    async fn socks5_associate_renews_deadline_while_flow_is_alive() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let lifetime = Duration::from_millis(120);
        let harness = start_associate_with_lifetime(&handle, &relay, peer, None, lifetime).await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"alive"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 1
        })
        .await;
        // Cross two renewal boundaries: a live flow must renew each time.
        tokio::time::sleep(lifetime * 2 + Duration::from_millis(100)).await;
        assert!(
            !harness.serve_task.is_finished(),
            "a live pooled flow must renew the association past its deadline"
        );
        assert!(handle.udp_pool.contains(peer, target));
        assert!(
            relay
                .sessions
                .lock()
                .await
                .get(&peer.ip())
                .is_some_and(|list| list.iter().any(|entry| entry.id == harness.session_id)),
            "the renewed association must stay registered"
        );
        end_associate(harness).await;
        poll_until(Duration::from_secs(2), || {
            !handle.udp_pool.contains(peer, target)
        })
        .await;
        handle.udp_pool.remove(peer, target);
    }

    /// At the session renewal boundary with no live pooled flow the
    /// association is reclaimed (the control connection ends and its flows
    /// are retired), even while a fresh window record still names the flow.
    #[tokio::test]
    async fn socks5_associate_reclaims_at_deadline_without_live_flow() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let lifetime = Duration::from_millis(150);
        let harness = start_associate_with_lifetime(&handle, &relay, peer, None, lifetime).await;
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"gone"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 1
        })
        .await;
        let session_id = harness.session_id;
        // The pooled endpoint dies before the boundary while the window
        // record is still recent: only the pool decides liveness.
        handle.udp_pool.remove(peer, target);
        poll_until(Duration::from_secs(2), || {
            handle.udp_pool.endpoint_identity(peer, target).is_none()
        })
        .await;
        let AssociateHarness {
            serve_task,
            control_client,
            ..
        } = harness;
        let result = tokio::time::timeout(Duration::from_secs(2), serve_task)
            .await
            .expect("association without a live flow must end at the boundary")
            .expect("serve task must not panic");
        assert!(result.is_ok());
        assert!(
            !handle.udp_pool.contains(peer, target),
            "no live flow may remain after reclaim"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let registered = relay
                    .sessions
                    .lock()
                    .await
                    .get(&peer.ip())
                    .is_some_and(|list| list.iter().any(|entry| entry.id == session_id));
                if !registered {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("registration must be removed after reclaim");
        drop(control_client);
    }

    /// With no UDP flow ever opened, the association ends at its renewal
    /// boundary without waiting for the client to close the control channel.
    #[tokio::test]
    async fn socks5_associate_reclaims_at_deadline_with_no_flows() {
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                sends: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let lifetime = Duration::from_millis(80);
        let harness = start_associate_with_lifetime(&handle, &relay, peer, None, lifetime).await;
        let AssociateHarness {
            serve_task,
            control_client,
            ..
        } = harness;
        let result = tokio::time::timeout(Duration::from_secs(2), serve_task)
            .await
            .expect("association without flows must end at its deadline")
            .expect("serve task must not panic");
        assert!(result.is_ok());
        drop(control_client);
    }

    /// Association liveness is read from the pool, not from the window: a
    /// pooled flow whose window record and claim were released still keeps
    /// the association alive, and another peer does not.
    #[tokio::test]
    async fn association_liveness_reads_live_pool_not_window_record() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = udp_test_config("udp-test", vec![udp_test_node()], vec![]);
        let handle = udp_test_handle(
            config,
            UdpTestMode::CountDialAndSendNoReply {
                dials: Arc::clone(&dials),
                sends: Arc::clone(&sends),
            },
            8,
        );
        let relay = UdpRelay::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let peer: SocketAddr = WINDOW_TEST_PEER.parse().unwrap();
        let target: SocketAddr = WINDOW_TEST_TARGET.parse().unwrap();
        let harness = start_associate(&handle, &relay, peer).await;
        assert!(!association_has_live_flow(&handle, &HashSet::new()));
        harness
            .sender
            .send((
                peer,
                socks5_datagram(&InboundTarget::Ip(target.ip()), target.port(), b"live"),
            ))
            .unwrap();
        poll_until(Duration::from_secs(2), || {
            sends.load(Ordering::Relaxed) == 1
        })
        .await;
        let (token, generation) = handle
            .udp_pool
            .endpoint_identity(peer, target)
            .expect("flow must be live in the pool");
        assert!(relay.release_flow((peer, target), harness.session_id, token, generation));
        let peers = HashSet::from([peer]);
        let other_peer: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        assert!(
            association_has_live_flow(&handle, &peers),
            "pooled flow stays live after its window record is dropped"
        );
        assert!(
            !association_has_live_flow(&handle, &HashSet::from([other_peer])),
            "another association's peer must not keep this one alive"
        );
        handle.udp_pool.remove(peer, target);
        assert!(!association_has_live_flow(&handle, &peers));
        end_associate(harness).await;
        handle.udp_pool.remove(peer, target);
    }
}
