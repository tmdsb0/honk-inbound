//! MASQUE connect-ip carrier over HTTP/3 (Cloudflare WARP / Zero Trust).
//!
//! WARP does **not** implement RFC 9484 verbatim. The differences that matter
//! here are all dictated by the deployed endpoints and mirrored by `usque` and
//! mihomo:
//!
//! * the extended CONNECT uses `:protocol = cf-connect-ip`, not the standard
//!   `connect-ip` (the latter is answered with 400), and goes to
//!   `https://cloudflareaccess.com/` rather than a well-known MASQUE path;
//! * the TLS handshake skips PKI: the SNI is a decoy, the device authenticates
//!   with a self-signed client certificate, and the edge is authenticated by
//!   pinning its public key;
//! * the edge sends neither ADDRESS_ASSIGN nor ROUTE_ADVERTISEMENT — waiting
//!   for one stalls forever, so the tunnel addresses come from the node's
//!   `ip` / `ipv6` settings;
//! * IP packets ride in QUIC DATAGRAM frames as
//!   `varint(Quarter Stream ID) || varint(Context ID = 0) || IP packet`.
//!   There is no DATAGRAM capsule here; that framing is the HTTP/2 carrier's.
//!
//! A WARP QUIC DATAGRAM's leading `0x00` is the Context ID, while an HTTP/2
//! DATAGRAM capsule's leading `0x00` is the capsule type. They are unrelated.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use boring::pkey::PKey;
use bytes::{Bytes, BytesMut};
use h3::client::SendRequest;
use h3::ext::Protocol;
use h3_quinn::Connection as H3QuinnConnection;
use honk_config::node::Node;
use quinn::{ClientConfig, TransportConfig, VarInt};

use crate::quic::boring::{BoringQuicClientConfig, BoringQuicOptions};

use super::capsule::{put_varint, read_varint};
use super::device::{TunnelBackend, TunnelDevice};
use super::tunnel::{LivenessGuard, MasqueTunnel};
use super::warp::{self, DEFAULT_SNI};

/// Authority of the WARP CONNECT-IP request. The edge answers on its Access
/// host regardless of which anycast address handled the QUIC connection.
const CONNECT_AUTHORITY: &str = "cloudflareaccess.com";

/// WARP's private extended CONNECT protocol identifier.
const WARP_PROTOCOL: Protocol = Protocol::CF_CONNECT_IP;

/// ALPN wire format for a single `h3` protocol.
const ALPN_H3_WIRE: &[u8] = b"\x02h3";

/// UDP payload size advertised to the edge. WARP endpoints carry 1280-byte IP
/// packets plus QUIC/H3 overhead, so quinn's conservative 1252 default would
/// cap path MTU growth below the tunnel MTU and could not carry a whole TUN
/// packet. Real edges also answer handshakes with flights above the textbook
/// 1280 bytes (1425 observed from Cloudflare), so the cap is 1452, quinn's
/// path-MTU-discovery upper bound. A detour re-frames each datagram inside the front node's stream
/// transport, but that framing does not enlarge the UDP datagram itself (TCP
/// segments the stream), so the same cap applies on both paths.
/// Alias of the shared fronted cap, so every QUIC-over-detour path
/// (Hysteria2, TUIC, Juicity, MASQUE h3) is guaranteed to agree.
const MAX_UDP_PAYLOAD_SIZE: u16 = crate::quic::FRONTED_UDP_PAYLOAD_SIZE;

/// DATAGRAM receive buffer. quinn advertises this as
/// `max_datagram_frame_size`, capped at `u16::MAX`.
const DATAGRAM_BUFFER_SIZE: usize = 1024 * 1024;

/// QUIC DATAGRAM context ID reserved for IP payloads (RFC 9484 section 5).
const IP_CONTEXT_ID: u64 = 0;

/// The CONNECT stream is the connection's first client-initiated bidirectional
/// stream: HTTP/3 control and QPACK streams are unidirectional, so its stream
/// ID is 0 and the Quarter Stream ID (`stream_id / 4`) is also 0.
const CONNECT_FLOW_ID: u64 = 0;

/// One IP packet at a time, from the tunnel device toward the endpoint.
/// [`TunnelDevice`] is the production source; tests substitute a source
/// that never blocks, so the shuttle's consumption rate is observable.
trait PacketSource: Send {
    async fn recv_packet(&mut self, buffer: &mut [u8]) -> io::Result<usize>;
}

impl PacketSource for TunnelDevice {
    async fn recv_packet(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        TunnelDevice::recv_packet(self, buffer).await
    }
}

/// Shuttle IP packets from the tunnel device to the MASQUE endpoint, one
/// QUIC DATAGRAM each. Returns when the tunnel shuts down, the device
/// closes, or the datagram transport fails.
async fn shuttle_tun_to_h3(
    mut source: impl PacketSource,
    conn: quinn::Connection,
    mut shutdown_signal: tokio::sync::watch::Receiver<bool>,
    label: String,
    mtu: u32,
) {
    let mut packet = vec![0u8; mtu as usize];
    let mut packets = 0usize;
    loop {
        let outcome = {
            let read = source.recv_packet(&mut packet);
            tokio::pin!(read);
            tokio::select! {
                result = &mut read => result,
                _ = shutdown_signal.changed() => break,
            }
        };
        match outcome {
            Ok(0) => break,
            Ok(length) => {
                packets += 1;
                if packets == 1 {
                    tracing::debug!("masque: first packet to {label}: {length} bytes (h3)");
                }
                let packet = &packet[..length];
                match send_ip_packet(&conn, packet, &mut shutdown_signal).await {
                    IpPacketSend::Sent => {}
                    IpPacketSend::Shutdown => break,
                    IpPacketSend::TooLarge => {
                        // The packet fits no datagram the path currently
                        // allows, even split: the path MTU collapsed below
                        // a fragmentable size, or the peer stopped
                        // advertising datagrams. Say so once in a while
                        // and keep the tunnel up; the sender retransmits
                        // instead of losing the whole tunnel.
                        static SEND_DROPS: AtomicU64 = AtomicU64::new(0);
                        let drops = SEND_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                        if drops <= 3 || drops.is_multiple_of(1000) {
                            tracing::warn!(
                                drops,
                                "masque h3 dropped an IP packet that fits no QUIC datagram"
                            );
                        }
                        continue;
                    }
                    IpPacketSend::Failed(error) => {
                        // UnsupportedByPeer / Disabled / ConnectionLost
                        // mean no IP packet can ever be carried again.
                        tracing::warn!(
                            %error,
                            "masque h3 datagram transport failed; stopping tunnel"
                        );
                        break;
                    }
                }
            }
            Err(error) => {
                tracing::debug!("masque packet device read failed: {error}");
                break;
            }
        }
    }
}

/// What handing one IP packet to the QUIC datagram transport came to.
enum IpPacketSend {
    /// The whole packet, or all its fragments, was queued.
    Sent,
    /// The tunnel is shutting down; the shuttle should exit.
    Shutdown,
    /// The packet fits no datagram the path currently allows, even split.
    /// The shuttle drops it and moves on instead of killing the tunnel.
    TooLarge,
    /// The datagram transport itself failed; the shuttle should stop.
    Failed(quinn::SendDatagramError),
}

/// Queue one IP packet as QUIC DATAGRAMs, splitting it when it does not fit
/// the path's current datagram budget.
///
/// The TUN MTU is 1280 but a direct QUIC connection starts at a 1200-byte
/// MTU and only grows by path MTU discovery, so a full-size packet is
/// `TooLarge` until discovery converges — and forever when discovery is
/// black-holed. Dropping it there silently loses UDP payloads (DNS, a QUIC
/// handshake inside the tunnel) that TCP would only retransmit. Shrinking
/// the TUN MTU instead is not an option: the kernel refuses IPv6 addresses
/// on an interface below the 1280-byte minimum. IP fragmentation is the
/// mechanism the stack itself uses for an oversized packet, so the shuttle
/// does the same at the datagram boundary: the far end reassembles, and the
/// packet is delivered whole.
///
/// A send can shrink under a packet while its fragments go out — the path
/// MTU drops after the first fragment — so a `TooLarge` re-splits the piece
/// that failed against the fresh budget, twice at most. A third split means
/// the path is collapsing rather than converging, and the packet is dropped
/// instead of looping on it.
async fn send_ip_packet(
    conn: &quinn::Connection,
    packet: &[u8],
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> IpPacketSend {
    let mut pending: VecDeque<Bytes> = VecDeque::from([Bytes::copy_from_slice(packet)]);
    let mut splits = 0;
    while let Some(piece) = pending.pop_front() {
        let datagram = encode_ip_datagram(&piece);
        // `send_datagram_wait` stalls the TUN reader until the path drains
        // instead of dropping the oldest queued datagram; racing the wait
        // against shutdown keeps tunnel close from parking here.
        let send = conn.send_datagram_wait(datagram);
        tokio::pin!(send);
        let sent = tokio::select! {
            result = &mut send => Some(result),
            _ = shutdown.changed() => None,
        };
        let Some(sent) = sent else {
            return IpPacketSend::Shutdown;
        };
        match sent {
            Ok(()) => {}
            Err(quinn::SendDatagramError::TooLarge) => {
                if splits >= 2 {
                    return IpPacketSend::TooLarge;
                }
                splits += 1;
                let Some(budget) = conn.max_datagram_size() else {
                    return IpPacketSend::TooLarge;
                };
                let Some(pieces) = fragment_ip_packet(&piece, budget.saturating_sub(2)) else {
                    return IpPacketSend::TooLarge;
                };
                for piece in pieces.into_iter().rev() {
                    pending.push_front(piece);
                }
            }
            Err(error) => return IpPacketSend::Failed(error),
        }
    }
    IpPacketSend::Sent
}

/// Split an IP packet into pieces of at most `max_len` bytes each, so every
/// piece fits one QUIC DATAGRAM (minus the two varint IDs the caller adds).
/// A packet that already fits comes back whole; `None` means no split can
/// make it fit — the budget cannot hold a header plus one fragment unit —
/// or the packet is not IPv4/IPv6 at all.
fn fragment_ip_packet(packet: &[u8], max_len: usize) -> Option<Vec<Bytes>> {
    if packet.is_empty() {
        return None;
    }
    // Only IP packets can be split; anything else has no fragmentation
    // to apply, even when it would fit whole.
    let version = packet[0] >> 4;
    if version != 4 && version != 6 {
        return None;
    }
    if packet.len() <= max_len {
        return Some(vec![Bytes::copy_from_slice(packet)]);
    }
    match version {
        4 => fragment_ipv4(packet, max_len),
        6 => fragment_ipv6(packet, max_len),
        _ => None,
    }
}

/// Split an IPv4 packet. Every fragment carries a copy of the header with
/// its own length, offset and flags, and a recomputed checksum; a packet
/// the kernel already fragmented re-splits from its own offset, so a
/// fragment that still does not fit is not stuck.
fn fragment_ipv4(packet: &[u8], max_len: usize) -> Option<Vec<Bytes>> {
    if packet.len() < 20 {
        return None;
    }
    let header_len = ((packet[0] & 0x0f) as usize) * 4;
    if header_len < 20 || header_len > packet.len() {
        return None;
    }
    let total_len = (u16::from_be_bytes([packet[2], packet[3]]) as usize)
        .min(packet.len())
        .max(header_len);
    let packet = &packet[..total_len];
    let payload = &packet[header_len..];
    let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
    let base_offset = ((flags_offset & 0x1fff) as usize) * 8;
    // A fragment that is itself the tail of a larger packet keeps
    // more-fragments on its last piece: clearing it would tell the far
    // end the packet ends here.
    let orig_more = flags_offset & 0x2000 != 0;
    let max_payload = max_len.checked_sub(header_len)?;
    // All but the last fragment must carry a multiple of 8 payload bytes.
    let chunk = max_payload / 8 * 8;
    if chunk == 0 && payload.len() > max_payload {
        return None;
    }
    let mut pieces = Vec::new();
    let mut sent = 0;
    while sent < payload.len() {
        let remaining = payload.len() - sent;
        let mut take = remaining.min(max_payload);
        if remaining > take {
            take = take / 8 * 8;
        }
        if take == 0 {
            return None;
        }
        let more = sent + take < payload.len() || orig_more;
        let mut header = packet[..header_len].to_vec();
        let total = header_len + take;
        header[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        let offset_units = (base_offset + sent) / 8;
        let mut flags = flags_offset & 0x4000;
        if more {
            flags |= 0x2000;
        }
        flags |= (offset_units as u16) & 0x1fff;
        header[6..8].copy_from_slice(&flags.to_be_bytes());
        header[10..12].copy_from_slice(&[0, 0]);
        let checksum = ipv4_header_checksum(&header);
        header[10..12].copy_from_slice(&checksum.to_be_bytes());
        let mut fragment = header;
        fragment.extend_from_slice(&payload[sent..sent + take]);
        pieces.push(Bytes::from(fragment));
        sent += take;
    }
    Some(pieces)
}

/// Next identification for a freshly fragmented IPv6 packet. Uniqueness is
/// per (source, destination), so a process-wide counter is enough; zero is
/// skipped on wrap because it reads as "never fragmented".
static NEXT_IPV6_FRAGMENT_ID: AtomicU32 = AtomicU32::new(1);

/// Split an IPv6 packet. The unfragmentable part — the IPv6 header plus any
/// extension headers before the Fragment header — is copied into every
/// fragment, followed by a Fragment header carrying the offset and a
/// per-packet identification. A packet the kernel already fragmented keeps
/// its identification and re-splits from its own offset.
fn fragment_ipv6(packet: &[u8], max_len: usize) -> Option<Vec<Bytes>> {
    if packet.len() < 40 {
        return None;
    }
    let payload_len = (u16::from_be_bytes([packet[4], packet[5]]) as usize).min(packet.len() - 40);
    let packet = &packet[..40 + payload_len];
    // Walk the extension headers the Fragment header follows: everything
    // before it travels unfragmented in every piece.
    let mut next_header = packet[6];
    let mut offset = 40;
    while matches!(next_header, 0 | 43 | 60) {
        if offset + 2 > packet.len() {
            return None;
        }
        let header_len = (packet[offset + 1] as usize + 1) * 8;
        if offset + header_len > packet.len() {
            return None;
        }
        next_header = packet[offset];
        offset += header_len;
    }
    let (unfragmentable, payload, base_offset, identification, fragment_next_header, orig_more) =
        if next_header == 44 {
            if offset + 8 > packet.len() {
                return None;
            }
            let fragment_header = &packet[offset..offset + 8];
            let offset_flags = u16::from_be_bytes([fragment_header[2], fragment_header[3]]);
            (
                &packet[..offset],
                &packet[offset + 8..],
                ((offset_flags >> 3) as usize) * 8,
                u32::from_be_bytes([
                    fragment_header[4],
                    fragment_header[5],
                    fragment_header[6],
                    fragment_header[7],
                ]),
                fragment_header[0],
                // A fragment that is itself the tail of a larger packet
                // keeps more-fragments on its last piece.
                offset_flags & 0x1 != 0,
            )
        } else {
            (
                &packet[..offset],
                &packet[offset..],
                0,
                NEXT_IPV6_FRAGMENT_ID.fetch_add(1, Ordering::Relaxed).max(1),
                next_header,
                false,
            )
        };
    let max_payload = max_len.checked_sub(unfragmentable.len() + 8)?;
    let chunk = max_payload / 8 * 8;
    if chunk == 0 && payload.len() > max_payload {
        return None;
    }
    let mut pieces = Vec::new();
    let mut sent = 0;
    while sent < payload.len() {
        let remaining = payload.len() - sent;
        let mut take = remaining.min(max_payload);
        if remaining > take {
            take = take / 8 * 8;
        }
        if take == 0 {
            return None;
        }
        let more = sent + take < payload.len() || orig_more;
        let mut fragment = unfragmentable.to_vec();
        // Payload Length covers the extension headers in the
        // unfragmentable part, the Fragment header and this chunk.
        let length = (unfragmentable.len() - 40) + 8 + take;
        fragment[4..6].copy_from_slice(&(length as u16).to_be_bytes());
        let offset_units = (base_offset + sent) / 8;
        let offset_flags = ((offset_units as u16) << 3) | u16::from(more);
        fragment.extend_from_slice(&[
            fragment_next_header,
            0,
            (offset_flags >> 8) as u8,
            offset_flags as u8,
        ]);
        fragment.extend_from_slice(&identification.to_be_bytes());
        fragment.extend_from_slice(&payload[sent..sent + take]);
        pieces.push(Bytes::from(fragment));
        sent += take;
    }
    Some(pieces)
}

/// Internet checksum over an IPv4 header (checksum field zeroed by the
/// caller). Used to recompute the header checksum of every fragment.
fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in header.chunks(2) {
        let word = if pair.len() == 2 {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            (pair[0] as u16) << 8
        };
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Open a WARP connect-ip tunnel over HTTP/3.
///
/// `endpoints` are already resolved by the caller, in answer order; the QUIC
/// connection is raced across them. On a detour, QUIC rides the framed UDP
/// transport the front node hands back, adapted into a quinn endpoint;
/// without one it binds a socket of its own as before.
#[allow(clippy::too_many_arguments)]
pub async fn open_h3(
    node: &Node,
    endpoints: &[SocketAddr],
    connect_timeout: Duration,
    mtu: u32,
    tun_name: &str,
    preferred: &[IpAddr],
    slot: usize,
    backend: TunnelBackend,
    detour: Option<&crate::proxy::detour::DetourPath>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<MasqueTunnel> {
    let config = node
        .masque()
        .ok_or_else(|| anyhow::anyhow!("masque node {} has no masque config", node.name))?;

    // WARP never assigns addresses, so a node without `ip` / `ipv6` cannot
    // build a usable tunnel. Failing here is better than a tunnel that comes
    // up with no source address and drops every packet.
    if preferred.is_empty() {
        anyhow::bail!(
            "masque node {}: HTTP/3 WARP endpoints do not send ADDRESS_ASSIGN; \
             configure `ip` or `ipv6`",
            node.name
        );
    }

    let (alive, shutdown, shutdown_signal) = MasqueTunnel::liveness();
    let tun_label = tun_name.to_string();

    let sni = config
        .tls
        .sni
        .clone()
        .unwrap_or_else(|| DEFAULT_SNI.to_string());
    let (established, endpoint) =
        race_quic_connection(node, endpoints, &sni, connect_timeout, detour, ctx).await?;
    let connection = established.connection;
    let quinn_endpoint = established.endpoint;
    let packet_endpoint = established.packet;
    tracing::debug!("masque: QUIC to {endpoint} established (sni {sni}) on {tun_name}");

    // WARP's edge does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL, so the
    // client has to enable both settings itself and not gate on the peer's.
    let mut builder = h3::client::builder();
    builder.enable_extended_connect(true);
    builder.enable_datagram(true);
    let (mut driver, mut sender): (_, SendRequest<h3_quinn::OpenStreams, Bytes>) = builder
        .build(H3QuinnConnection::new(connection.clone()))
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "masque node {}: HTTP/3 handshake failed: {error}",
                node.name
            )
        })?;

    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{CONNECT_AUTHORITY}/"))
        .header("capsule-protocol", "?1")
        .header("user-agent", "")
        .body(())?;
    // h3 reads the `:protocol` pseudo-header from the request's extensions.
    request.extensions_mut().insert(WARP_PROTOCOL);
    let mut request_stream = sender.send_request(request).await.map_err(|error| {
        anyhow::anyhow!(
            "masque node {}: CONNECT-IP request failed: {error}",
            node.name
        )
    })?;
    let response = request_stream.recv_response().await.map_err(|error| {
        anyhow::anyhow!(
            "masque node {}: CONNECT-IP response failed: {error}",
            node.name
        )
    })?;
    let status = response.status();
    tracing::debug!("masque: connect-ip on {tun_name} answered {status} over h3");
    if !status.is_success() {
        anyhow::bail!(
            "masque node {}: endpoint rejected cf-connect-ip with status {status}",
            node.name
        );
    }

    let device = TunnelDevice::create(backend, tun_name, preferred, mtu, slot)?;

    // TUN -> endpoint. Each IP packet becomes one QUIC DATAGRAM.
    let upstream_tun = device.clone();
    let upstream_conn = connection.clone();
    let upstream_alive = LivenessGuard::new(Arc::clone(&alive));
    let upstream_shutdown = shutdown.clone();
    let upstream_signal = shutdown_signal.clone();
    let upstream_label = tun_label.clone();
    tokio::spawn(async move {
        let _alive = upstream_alive;
        shuttle_tun_to_h3(
            upstream_tun,
            upstream_conn,
            upstream_signal,
            upstream_label,
            mtu,
        )
        .await;
        let _ = upstream_shutdown.send(true);
    });

    // Endpoint -> TUN. QUIC DATAGRAMs arrive whole, so unlike the HTTP/2
    // carrier there is no stream buffer and no flow control to release.
    let downstream_tun = device.clone();
    let downstream_conn = connection.clone();
    let downstream_alive = LivenessGuard::new(Arc::clone(&alive));
    let downstream_shutdown = shutdown.clone();
    let mut downstream_signal = shutdown_signal.clone();
    let downstream_label = tun_label.clone();
    tokio::spawn(async move {
        let _alive = downstream_alive;
        let mut packets = 0usize;
        loop {
            let next = downstream_conn.read_datagram();
            tokio::pin!(next);
            let datagram = tokio::select! {
                result = &mut next => result,
                _ = downstream_signal.changed() => break,
            };
            let datagram = match datagram {
                Ok(datagram) => datagram,
                Err(error) => {
                    tracing::debug!("masque h3 datagram read failed: {error}");
                    break;
                }
            };
            let Some(packet) = decode_ip_datagram(datagram) else {
                continue;
            };
            packets += 1;
            if packets == 1 {
                tracing::debug!(
                    "masque: first packet from {downstream_label}: {} bytes (h3)",
                    packet.len()
                );
            }
            if let Err(error) = downstream_tun.send_packet(&packet).await {
                tracing::debug!("masque packet device write failed: {error}");
                let _ = downstream_shutdown.send(true);
                return;
            }
        }
        let _ = downstream_shutdown.send(true);
    });

    // The HTTP/3 driver, the QUIC endpoint, the request handle and the CONNECT
    // stream all have to outlive the tunnel: dropping the endpoint closes the
    // connection, and dropping the CONNECT stream resets the tunnel. Park them
    // in one task that also runs the driver to completion.
    let park_alive = Arc::clone(&alive);
    let park_shutdown = shutdown.clone();
    let mut park_signal = shutdown_signal.clone();
    tokio::spawn(async move {
        let _endpoint = quinn_endpoint;
        // Dropping the packet endpoint stops the adapter workers that move
        // QUIC datagrams through the detour; it has to outlive the tunnel.
        let _packet_endpoint = packet_endpoint;
        let _sender = sender;
        let _request_stream = request_stream;
        let driver_closed = async {
            let error = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            tracing::debug!("masque h3 connection closed: {error}");
        };
        tokio::select! {
            _ = driver_closed => {}
            _ = park_signal.changed() => {}
        }
        park_alive.store(false, Ordering::Relaxed);
        let _ = park_shutdown.send(true);
    });

    Ok(MasqueTunnel::new(
        device,
        preferred.to_vec(),
        alive,
        shutdown,
    ))
}

/// Assemble the QUIC TLS config WARP expects: ALPN `h3`, the device client
/// certificate, and a public-key pin instead of PKI verification.
/// A QUIC connection to one WARP endpoint, plus the endpoint owners that
/// must outlive the tunnel built on it: dropping the quinn endpoint closes
/// the connection, and dropping the packet endpoint stops the adapter
/// workers that move datagrams through the detour.
struct EstablishedQuic {
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
    packet: Option<Arc<crate::quic::PacketTransportEndpoint>>,
}

/// Establish the QUIC connection to the first of `endpoints` that answers,
/// racing them the way a direct dial races resolved addresses. The handshake
/// is the raced step: the TUN device and the h3 CONNECT are built once, on
/// the winner, so a losing attempt can never create a second device under
/// the same tunnel name.
async fn race_quic_connection(
    node: &Node,
    endpoints: &[SocketAddr],
    sni: &str,
    connect_timeout: Duration,
    detour: Option<&crate::proxy::detour::DetourPath>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<(EstablishedQuic, SocketAddr)> {
    // Resolve the front once for the whole race: a group front selected per
    // attempt would burn one round-robin turn per address tried, and the
    // attempts could ride different fronts.
    let carrier = match detour {
        Some(path) => {
            let first = endpoints.first().copied().ok_or_else(|| {
                anyhow::anyhow!("masque node {}: no resolved address to dial", node.name)
            })?;
            Some(
                path.resolve_udp_carrier(first)
                    .map_err(|error| path.wrap_setup_error(error, ctx.hop))?,
            )
        }
        None => None,
    };
    let ctx = *ctx;
    crate::address_race::race_resolved_addrs(endpoints, |endpoint| async move {
        let established =
            quic_connection_to(node, endpoint, sni, connect_timeout, detour, carrier, &ctx).await?;
        Ok((established, endpoint))
    })
    .await
    .ok_or_else(|| anyhow::anyhow!("masque node {}: no resolved address to dial", node.name))?
}

/// One QUIC handshake to one endpoint: the transport (a detour's framed UDP
/// transport, or a socket of our own), adapted into a quinn endpoint, then
/// the handshake itself with the same timeout a direct QUIC dial uses.
///
/// `carrier` is the front `race_quic_connection` resolved for this dial,
/// present exactly when `detour` is: the handshake reuses it instead of
/// selecting a group front again per attempted address.
async fn quic_connection_to(
    node: &Node,
    endpoint: SocketAddr,
    sni: &str,
    connect_timeout: Duration,
    detour: Option<&crate::proxy::detour::DetourPath>,
    carrier: Option<uuid::Uuid>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<EstablishedQuic> {
    let client = build_client_config(node, detour.is_some())?;
    // A detour cannot give us a real UDP socket, but it can give us a framed
    // UDP transport pinned to the WARP endpoint.
    // `packet_transport_endpoint_with_mtu` adapts that into a quinn
    // `AsyncUdpSocket`, so the QUIC handshake below is the same on both paths.
    let (quinn_endpoint, packet_endpoint) = match (detour, carrier) {
        (Some(path), Some(carrier)) => {
            let transport = path
                .connect_udp_via(carrier, endpoint, Some(node.host()), connect_timeout, ctx)
                .await
                .map_err(|error| {
                    let context = format!(
                        "masque node {}: {}: {error}",
                        node.name,
                        crate::proxy::detour::udp_carry_context(endpoint)
                    );
                    error.context(context)
                })?;
            let packet = Arc::new(
                crate::quic::packet_transport_endpoint_with_mtu(
                    transport,
                    endpoint,
                    MAX_UDP_PAYLOAD_SIZE,
                )
                .map_err(|error| {
                    anyhow::anyhow!(
                        "masque node {}: {}: {error}",
                        node.name,
                        crate::proxy::detour::quic_endpoint_context(endpoint)
                    )
                })?,
            );
            (packet.endpoint().clone(), Some(packet))
        }
        (None, None) => (
            crate::quic::client_endpoint_with_mtu(endpoint.is_ipv6(), MAX_UDP_PAYLOAD_SIZE)?,
            None,
        ),
        _ => unreachable!(
            "race_quic_connection resolves the carrier exactly when a detour is present"
        ),
    };
    let connecting = quinn_endpoint
        .connect_with(client, endpoint, sni)
        .map_err(|error| {
            anyhow::anyhow!("masque node {}: QUIC connect failed: {error}", node.name)
        })?;
    // quinn only ever reports a generic timeout / endpoint stopping here, but
    // the adapter workers know the datagram-level cause (send queue closed,
    // transport rejection, receive error). Surface it while the packet
    // endpoint is still alive, otherwise every fronted failure looks alike.
    match tokio::time::timeout(connect_timeout, connecting).await {
        Ok(Ok(connection)) => Ok(EstablishedQuic {
            connection,
            endpoint: quinn_endpoint,
            packet: packet_endpoint,
        }),
        Ok(Err(error)) => {
            let cause = packet_endpoint
                .as_ref()
                .and_then(|packet| packet.terminal_error())
                .map(|cause| format!("; transport error: {cause}"))
                .unwrap_or_default();
            anyhow::bail!(
                "masque node {}: QUIC handshake to {endpoint} failed: {error}{cause}",
                node.name
            );
        }
        Err(_) => {
            let cause = packet_endpoint
                .as_ref()
                .and_then(|packet| packet.terminal_error())
                .map(|cause| format!("; transport error: {cause}"))
                .unwrap_or_default();
            anyhow::bail!(
                "masque node {}: QUIC handshake to {endpoint} timed out after {connect_timeout:?}{cause}",
                node.name
            );
        }
    }
}

fn build_client_config(node: &Node, fronted: bool) -> anyhow::Result<ClientConfig> {
    let config = node
        .masque()
        .ok_or_else(|| anyhow::anyhow!("masque node {} has no masque config", node.name))?;
    let private_key = config.private_key.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "masque node {} has no private-key; WARP authenticates the device with a \
             client certificate",
            node.name
        )
    })?;
    let device = PKey::private_key_from_der(&warp::decode_base64(private_key, "private-key")?)?;
    let certificate = warp::self_signed(&device)?;
    let pinned = match config.endpoint_public_key.as_deref() {
        Some(key) => Some(PKey::public_key_from_der(&warp::decode_base64(
            key,
            "public-key",
        )?)?),
        None => {
            tracing::warn!(
                "masque node {}: no public-key, so the QUIC endpoint is not pinned",
                node.name
            );
            None
        }
    };

    let crypto = BoringQuicClientConfig::new(BoringQuicOptions {
        alpn_wire: ALPN_H3_WIRE.to_vec(),
        // With a pin, the custom verify callback replaces PKI. Without one the
        // SNI is still a decoy, so certificate verification has to be skipped.
        skip_cert_verify: pinned.is_none(),
        fingerprint: crate::tls::TlsFingerprint::Plain,
        ech_config_list: None,
        pin_sha256: None,
        client_certificate: Some(certificate),
        client_private_key: Some(device),
        endpoint_public_key: pinned,
        // A pinned endpoint must never resume: a PSK would skip the pin.
        ticket_key: None,
    })?;
    let mut client = ClientConfig::new(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    // Quinn defaults to Cubic; MASQUE rides lossy cellular paths where
    // Cubic's loss-driven backoff stalls the tunnel, so run BBR like
    // Hysteria2 does (same `congestion_factory`, same `HONK_QUIC_BBR`
    // variant switch).
    transport.congestion_controller_factory(crate::quic::congestion_factory(Some("bbr")));
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER_SIZE));
    transport.max_concurrent_uni_streams(VarInt::from_u32(3));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    if fronted {
        // A detour carries whole UDP datagrams inside the front node's stream
        // transport (TCP segments the stream, so 1452-byte datagrams arrive
        // intact), but quinn cannot run path MTU discovery through an
        // abstract socket: it stays at the 1200-byte initial MTU and rejects
        // every 1280-byte TUN IP packet as "datagram too large". That killed
        // the tunnel right after CONNECT-IP answered 200 OK. Pin the send MTU
        // to the same cap the endpoint advertises instead of probing for it.
        transport.initial_mtu(MAX_UDP_PAYLOAD_SIZE);
        transport.mtu_discovery_config(None);
    }
    client.transport_config(Arc::new(transport));
    Ok(client)
}

/// Wrap an IP packet in an HTTP/3 DATAGRAM payload:
/// `varint(Quarter Stream ID) || varint(Context ID = 0) || IP packet`.
fn encode_ip_datagram(packet: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(packet.len() + 4);
    put_varint(&mut buf, CONNECT_FLOW_ID);
    put_varint(&mut buf, IP_CONTEXT_ID);
    buf.extend_from_slice(packet);
    buf.freeze()
}

/// Unwrap one HTTP/3 DATAGRAM, checking both identifiers before handing the
/// remaining bytes to the TUN device. Datagrams for another flow or context
/// are dropped, not treated as IP packets.
fn decode_ip_datagram(datagram: Bytes) -> Option<Bytes> {
    let mut cursor: &[u8] = &datagram;
    let flow_id = read_varint(&mut cursor)?;
    if flow_id != CONNECT_FLOW_ID {
        tracing::trace!("masque h3: dropping datagram for flow {flow_id}");
        return None;
    }
    let context_id = read_varint(&mut cursor)?;
    if context_id != IP_CONTEXT_ID {
        tracing::trace!("masque h3: dropping datagram for context {context_id}");
        return None;
    }
    if cursor.is_empty() {
        return None;
    }
    // quinn already hands us a refcounted buffer. Slice the two IDs off the
    // front instead of copying the whole IP packet a second time on the
    // downstream path of every datagram.
    let header_len = datagram.len() - cursor.len();
    Some(datagram.slice(header_len..))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_datagram_round_trips_with_both_ids() {
        let packet: Vec<u8> = b"\x45\x00\x00\x14test-payload".to_vec();
        let encoded = encode_ip_datagram(&packet);
        // flow id 0, context id 0, then the packet verbatim.
        assert_eq!(&encoded[..2], b"\x00\x00");
        assert_eq!(
            decode_ip_datagram(encoded.clone()).unwrap().as_ref(),
            packet.as_slice()
        );
    }

    #[test]
    fn datagram_without_capsule_wrapper() {
        // The HTTP/2 carrier wraps packets in a DATAGRAM capsule. HTTP/3 must
        // not: there is no type/length header, only the two IDs.
        let packet = b"\x45\x00\x00\x14";
        let encoded = encode_ip_datagram(packet);
        assert_eq!(&encoded[..], b"\x00\x00\x45\x00\x00\x14");
    }

    #[test]
    fn foreign_flow_or_context_is_dropped() {
        let mut wrong_flow = BytesMut::new();
        put_varint(&mut wrong_flow, 1);
        put_varint(&mut wrong_flow, 0);
        wrong_flow.extend_from_slice(b"\x45\x00");
        assert!(decode_ip_datagram(wrong_flow.freeze()).is_none());

        let mut wrong_context = BytesMut::new();
        put_varint(&mut wrong_context, 0);
        put_varint(&mut wrong_context, 7);
        wrong_context.extend_from_slice(b"\x45\x00");
        assert!(decode_ip_datagram(wrong_context.freeze()).is_none());
    }

    #[test]
    fn truncated_datagrams_are_dropped() {
        assert!(decode_ip_datagram(Bytes::from_static(b"")).is_none());
        assert!(decode_ip_datagram(Bytes::from_static(b"\x00")).is_none());
        assert!(decode_ip_datagram(Bytes::from_static(b"\x00\x00")).is_none());
    }

    #[test]
    fn warps_protocol_value_is_cf_connect_ip() {
        assert_eq!(WARP_PROTOCOL.as_str(), "cf-connect-ip");
        assert_ne!(WARP_PROTOCOL.as_str(), "connect-ip");
    }

    /// Congestion controller that never grows its window: a two-MTU window,
    /// so at most one packet is in flight and the datagram send buffer drains
    /// one packet per round trip, parking `send_datagram_wait` once the buffer
    /// fills. Two MTUs is the floor: quinn blocks a packet when `in_flight +
    /// segment >= window`, so a one-MTU window cannot send even the first
    /// packet and the handshake deadlocks.
    struct FrozenWindow;

    impl quinn::congestion::Controller for FrozenWindow {
        fn on_congestion_event(
            &mut self,
            _now: std::time::Instant,
            _sent: std::time::Instant,
            _is_persistent_congestion: bool,
            _lost_bytes: u64,
        ) {
        }
        fn on_mtu_update(&mut self, _new_mtu: u16) {}
        fn window(&self) -> u64 {
            2400
        }
        fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
            Box::new(Self)
        }
        fn initial_window(&self) -> u64 {
            2400
        }
        fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
            self
        }
    }

    struct FrozenWindowFactory;

    impl quinn::congestion::ControllerFactory for FrozenWindowFactory {
        fn build(
            self: Arc<Self>,
            _now: std::time::Instant,
            _current_mtu: u16,
        ) -> Box<dyn quinn::congestion::Controller> {
            Box::new(FrozenWindow)
        }
    }

    /// Packet source that yields the same IP packet on every read and counts
    /// reads, so the test can observe how fast the shuttle consumes packets.
    struct CountingPacketSource {
        packets: Arc<std::sync::atomic::AtomicUsize>,
        packet: Vec<u8>,
    }

    impl PacketSource for CountingPacketSource {
        async fn recv_packet(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.packets.fetch_add(1, Ordering::Relaxed);
            let length = self.packet.len().min(buffer.len());
            buffer[..length].copy_from_slice(&self.packet[..length]);
            Ok(length)
        }
    }

    /// One in-memory UDP datagram: payload plus the sender's address, so the
    /// receiving endpoint can route its reply.
    struct MemDatagram {
        src: SocketAddr,
        payload: Vec<u8>,
    }

    /// A quinn `AsyncUdpSocket` backed by tokio channels instead of the
    /// kernel: the sandbox forbids UDP sockets outright, and the fixed
    /// delivery delay makes the round trip — and therefore the datagram
    /// drain rate — deterministic.
    #[derive(Debug)]
    struct MemUdpSocket {
        addr: SocketAddr,
        inbound: std::sync::Mutex<tokio::sync::mpsc::Receiver<MemDatagram>>,
        peer: tokio::sync::mpsc::Sender<MemDatagram>,
        delay: Duration,
        inflight: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// `try_send` never reports `WouldBlock` — delivery is deferred to a
    /// spawned task — so the writability poller can always answer ready.
    #[derive(Debug)]
    struct AlwaysWritable;

    impl quinn::UdpPoller for AlwaysWritable {
        fn poll_writable(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl quinn::AsyncUdpSocket for MemUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
            Box::pin(AlwaysWritable)
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
            // Bound the deferred deliveries: an unthrottled sender must not
            // turn the test into an unbounded queue of spawned tasks. UDP
            // may drop.
            if self
                .inflight
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                >= 8192
            {
                self.inflight
                    .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                return Ok(());
            }
            let datagram = MemDatagram {
                src: self.addr,
                payload: transmit.contents.to_vec(),
            };
            let peer = self.peer.clone();
            let delay = self.delay;
            let inflight = Arc::clone(&self.inflight);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = peer.try_send(datagram);
                inflight.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            });
            Ok(())
        }

        fn poll_recv(
            &self,
            cx: &mut std::task::Context<'_>,
            bufs: &mut [std::io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> std::task::Poll<io::Result<usize>> {
            let mut inbound = self.inbound.lock().unwrap();
            match inbound.poll_recv(cx) {
                std::task::Poll::Ready(Some(datagram)) => {
                    let len = datagram.payload.len().min(bufs[0].len());
                    bufs[0][..len].copy_from_slice(&datagram.payload[..len]);
                    meta[0] = quinn::udp::RecvMeta {
                        addr: datagram.src,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    std::task::Poll::Ready(Ok(1))
                }
                // The peer is gone; park instead of spinning on empty reads.
                std::task::Poll::Ready(None) => std::task::Poll::Pending,
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.addr)
        }
    }

    fn mem_socket_pair(delay: Duration) -> (Arc<MemUdpSocket>, Arc<MemUdpSocket>) {
        let (client_tx, client_rx) = tokio::sync::mpsc::channel::<MemDatagram>(1024);
        let (server_tx, server_rx) = tokio::sync::mpsc::channel::<MemDatagram>(1024);
        let client_addr: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:10002".parse().unwrap();
        let client = Arc::new(MemUdpSocket {
            addr: client_addr,
            inbound: std::sync::Mutex::new(client_rx),
            peer: server_tx,
            delay,
            inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        let server = Arc::new(MemUdpSocket {
            addr: server_addr,
            inbound: std::sync::Mutex::new(server_rx),
            peer: client_tx,
            delay,
            inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        (client, server)
    }

    /// A QUIC pair over in-memory sockets whose client can only keep one
    /// packet in flight: the server accepts and then never reads datagrams,
    /// and the 5ms one-way link delay makes the client's send buffer drain
    /// at one packet per ~10ms round trip.
    async fn throttled_quic_pair() -> (quinn::Endpoint, quinn::Endpoint, quinn::Connection) {
        let (client_socket, server_socket) = mem_socket_pair(Duration::from_millis(5));
        let (server_config, cert) =
            crate::quic::testutil::server_config_with_cert(&[b"h3"], true).unwrap();
        let server = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            server_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();
        let acceptor = server.clone();
        tokio::spawn(async move {
            // Accept one connection and hold it open without reading
            // datagrams; the endpoint is dropped when the test ends.
            if let Some(incoming) = acceptor.accept().await
                && let Ok(conn) = incoming.await
            {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                drop(conn);
            }
        });
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots
            .add(tokio_rustls::rustls::pki_types::CertificateDer::from(cert))
            .unwrap();
        let mut rustls_cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        rustls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap(),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(FrozenWindowFactory));
        client_config.transport_config(Arc::new(transport));
        let mut client = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            client_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        client.set_default_client_config(client_config);
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            client.connect(server_addr, "localhost").unwrap(),
        )
        .await
        .expect("in-memory QUIC handshake timed out")
        .unwrap();
        (server, client, conn)
    }

    // Multi-threaded: without the fix the shuttle never yields, so on a
    // current-thread runtime it would starve the test's own timers.
    #[tokio::test(flavor = "multi_thread")]
    async fn shuttle_stalls_when_datagram_buffer_fills() {
        let (_server, _client, conn) = throttled_quic_pair().await;
        let (shutdown, signal) = tokio::sync::watch::channel(false);
        let packets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let source = CountingPacketSource {
            packets: Arc::clone(&packets),
            packet: vec![0x45u8; 1000],
        };
        let shuttle = tokio::spawn(shuttle_tun_to_h3(
            source,
            conn,
            signal,
            "test".to_string(),
            1500,
        ));
        tokio::time::sleep(Duration::from_millis(500)).await;
        let consumed = packets.load(Ordering::Relaxed);
        let _ = shutdown.send(true);
        tokio::time::timeout(Duration::from_secs(5), shuttle)
            .await
            .expect("shuttle did not stop after shutdown")
            .unwrap();
        // Calibrated: with backpressure the shuttle consumes ~1,100 packets
        // in 500ms (one 1 MiB send buffer plus one packet per ~10ms round
        // trip); without it, ~180,000. 10,000 sits an order of magnitude
        // from both.
        assert!(
            consumed < 10_000,
            "shuttle consumed {consumed} packets in 500ms with a one-packet window; backpressure is not stalling it"
        );
    }

    // Multi-threaded: without the fix the shuttle never yields, so on a
    // current-thread runtime it would starve the test's own timers.
    #[tokio::test(flavor = "multi_thread")]
    async fn shuttle_send_wait_is_interrupted_by_shutdown() {
        let (_server, _client, conn) = throttled_quic_pair().await;
        let (shutdown, signal) = tokio::sync::watch::channel(false);
        let packets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let source = CountingPacketSource {
            packets: Arc::clone(&packets),
            packet: vec![0x45u8; 1000],
        };
        let shuttle = tokio::spawn(shuttle_tun_to_h3(
            source,
            conn,
            signal,
            "test".to_string(),
            1500,
        ));
        // Let the send buffer fill so the shuttle parks inside
        // `send_datagram_wait` before closing the tunnel.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = shutdown.send(true);
        tokio::time::timeout(Duration::from_secs(5), shuttle)
            .await
            .expect("shuttle did not stop after shutdown while blocked in send_datagram_wait")
            .unwrap();
    }

    /// A MASQUE node with a fresh P-256 device key, for tests that build a
    /// real client config. No endpoint public key, so the client skips
    /// certificate verification and any test server certificate is accepted.
    fn masque_node_with_new_key() -> Node {
        use base64::Engine;
        let group =
            boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let key = boring::ec::EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(key).unwrap();
        let private_key =
            base64::engine::general_purpose::STANDARD.encode(pkey.private_key_to_der().unwrap());
        Node {
            name: "masque-bbr".into(),
            outbound: honk_config::node::OutboundConfig::Masque(honk_config::node::MasqueConfig {
                private_key: Some(private_key),
                ..Default::default()
            }),
            address: "127.0.0.1".into(),
            port: 443,
            ..Default::default()
        }
    }

    /// The MASQUE client must run BBR, not quinn's Cubic default: the
    /// tunnel rides lossy cellular paths where Cubic's loss-driven backoff
    /// stalls it. BBR paces from a model, so it always reports a pacing
    /// rate; Cubic derives pacing from window/RTT and reports none.
    #[tokio::test(flavor = "multi_thread")]
    async fn client_config_runs_bbr() {
        let node = masque_node_with_new_key();
        let client_config = build_client_config(&node, false).unwrap();
        let (client_socket, server_socket) = mem_socket_pair(Duration::from_millis(1));
        let (server_config, _cert) =
            crate::quic::testutil::server_config_with_cert(&[b"h3"], true).unwrap();
        let server = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            server_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            if let Some(incoming) = server.accept().await
                && let Ok(conn) = incoming.await
            {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                drop(conn);
            }
        });
        let mut client = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            client_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        client.set_default_client_config(client_config);
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            client.connect(server_addr, "localhost").unwrap(),
        )
        .await
        .expect("in-memory QUIC handshake timed out")
        .unwrap();
        let metrics = conn.congestion_state().metrics();
        assert!(
            metrics.pacing_rate.is_some(),
            "MASQUE client must run BBR (pacing_rate set), not Cubic"
        );
        assert!(
            metrics.ssthresh.is_none(),
            "BBR has no slow-start threshold; Cubic does"
        );
    }

    /// One IPv4 packet with a valid header checksum and a recognisable
    /// payload, for the fragmentation tests.
    fn ipv4_packet(total_len: usize, id: u16) -> Vec<u8> {
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&id.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        for (index, byte) in packet[20..].iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        let checksum = ipv4_header_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    /// One IPv6 packet with no extension headers and a recognisable
    /// payload, for the fragmentation tests.
    fn ipv6_packet(total_len: usize) -> Vec<u8> {
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((total_len - 40) as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        for (index, byte) in packet[40..].iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        packet
    }

    #[test]
    fn ipv4_packet_fragments_reassemble_to_the_original() {
        let packet = ipv4_packet(1280, 0x1234);
        let pieces = fragment_ip_packet(&packet, 1150).unwrap();
        assert_eq!(pieces.len(), 2, "a 1280-byte packet must split in two");
        for piece in &pieces {
            assert!(
                piece.len() <= 1150,
                "fragment of {} bytes over budget",
                piece.len()
            );
        }
        let first_payload = pieces[0].len() - 20;
        assert_eq!(
            first_payload % 8,
            0,
            "a non-final fragment must be 8-aligned"
        );
        let first_flags = u16::from_be_bytes([pieces[0][6], pieces[0][7]]);
        assert_eq!(
            first_flags & 0x2000,
            0x2000,
            "first fragment keeps more-fragments"
        );
        assert_eq!(first_flags & 0x1fff, 0, "first fragment starts at offset 0");
        let second_flags = u16::from_be_bytes([pieces[1][6], pieces[1][7]]);
        assert_eq!(
            second_flags & 0x2000,
            0,
            "last fragment clears more-fragments"
        );
        assert_eq!(
            (second_flags & 0x1fff) as usize * 8,
            first_payload,
            "second fragment continues where the first stopped"
        );
        for piece in &pieces {
            assert_eq!(
                ipv4_header_checksum(&piece[..20]),
                0,
                "a fragment with a bad checksum is dropped by the far end"
            );
        }
        let mut payload = Vec::new();
        for piece in &pieces {
            payload.extend_from_slice(&piece[20..]);
        }
        assert_eq!(payload, &packet[20..]);
    }

    #[test]
    fn ipv6_packet_fragments_reassemble_to_the_original() {
        let packet = ipv6_packet(1280);
        let pieces = fragment_ip_packet(&packet, 1150).unwrap();
        assert_eq!(pieces.len(), 2, "a 1280-byte packet must split in two");
        for piece in &pieces {
            assert!(
                piece.len() <= 1150,
                "fragment of {} bytes over budget",
                piece.len()
            );
        }
        // Each piece is the 40-byte header, one 8-byte Fragment header
        // naming UDP as the next header, then its payload chunk.
        let mut payload = Vec::new();
        for piece in &pieces {
            assert_eq!(
                piece[40], 17,
                "fragment header must name the payload protocol"
            );
            assert_eq!(piece[41], 0, "fragment header reserved byte must be zero");
            payload.extend_from_slice(&piece[48..]);
        }
        let first_flags = u16::from_be_bytes([pieces[0][42], pieces[0][43]]);
        assert_eq!(first_flags & 0x1, 1, "first fragment keeps more-fragments");
        assert_eq!(first_flags >> 3, 0, "first fragment starts at offset 0");
        let second_flags = u16::from_be_bytes([pieces[1][42], pieces[1][43]]);
        assert_eq!(second_flags & 0x1, 0, "last fragment clears more-fragments");
        assert_eq!(
            (second_flags >> 3) as usize * 8,
            pieces[0].len() - 48,
            "second fragment continues where the first stopped"
        );
        assert_eq!(
            pieces[0][44..48],
            pieces[1][44..48],
            "both fragments share one identification"
        );
        assert_eq!(payload, &packet[40..]);
    }

    #[test]
    fn already_fragmented_ipv4_packet_re_splits_from_its_offset() {
        // A middle fragment: 400 payload bytes starting at byte 800, with
        // more-fragments set. Splitting it must keep the base offset, so
        // the far end still reassembles one packet.
        let mut packet = ipv4_packet(420, 0x1234);
        packet[6..8].copy_from_slice(&(0x2000 | 100u16).to_be_bytes());
        let checksum = ipv4_header_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        let pieces = fragment_ip_packet(&packet, 300).unwrap();
        assert_eq!(pieces.len(), 2);
        let first_flags = u16::from_be_bytes([pieces[0][6], pieces[0][7]]);
        assert_eq!(
            first_flags & 0x1fff,
            100,
            "re-split keeps the original offset"
        );
        assert_eq!(first_flags & 0x2000, 0x2000);
        let second_flags = u16::from_be_bytes([pieces[1][6], pieces[1][7]]);
        assert_eq!(
            (second_flags & 0x1fff) as usize * 8,
            800 + pieces[0].len() - 20,
            "second piece continues from the first piece's end"
        );
        assert_eq!(
            second_flags & 0x2000,
            0x2000,
            "a middle piece keeps more-fragments"
        );
    }

    #[test]
    fn packet_that_fits_comes_back_whole() {
        let packet = ipv4_packet(100, 1);
        let pieces = fragment_ip_packet(&packet, 1150).unwrap();
        assert_eq!(pieces.len(), 1);
        assert_eq!(&pieces[0][..], &packet[..]);
    }

    #[test]
    fn packet_that_cannot_be_split_returns_none() {
        let packet = ipv4_packet(1280, 1);
        assert!(
            fragment_ip_packet(&packet, 20).is_none(),
            "a 20-byte budget cannot hold a header plus one fragment unit"
        );
        assert!(
            fragment_ip_packet(&[0x70, 0, 0, 0], 100).is_none(),
            "a non-IP packet has no fragmentation to apply"
        );
        assert!(fragment_ip_packet(&[], 100).is_none());
    }

    /// Packet source that yields one packet and then ends, so the shuttle
    /// exits once it has been sent.
    struct OneShotPacketSource {
        packet: Option<Vec<u8>>,
    }

    impl PacketSource for OneShotPacketSource {
        async fn recv_packet(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self.packet.take() {
                Some(packet) => {
                    let length = packet.len().min(buffer.len());
                    buffer[..length].copy_from_slice(&packet[..length]);
                    Ok(length)
                }
                None => Ok(0),
            }
        }
    }

    /// A QUIC pair with default congestion whose server reads every
    /// datagram into a shared log, so the test can see what the shuttle
    /// actually delivered. Unlike [`throttled_quic_pair`], the client runs
    /// the default transport: its initial MTU is 1200, so a 1280-byte TUN
    /// packet does not fit one datagram. The returned channel fires once
    /// the server side has finished its handshake, so the test only sends
    /// after the server holds the 1-RTT keys.
    async fn quic_pair_with_datagram_sink() -> (
        quinn::Endpoint,
        quinn::Endpoint,
        quinn::Connection,
        Arc<std::sync::Mutex<Vec<Bytes>>>,
        tokio::task::JoinHandle<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (client_socket, server_socket) = mem_socket_pair(Duration::from_millis(5));
        let (server_config, cert) =
            crate::quic::testutil::server_config_with_cert(&[b"h3"], true).unwrap();
        let server = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            server_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();
        let received: Arc<std::sync::Mutex<Vec<Bytes>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&received);
        let acceptor = server.clone();
        // The reader fires this once the server side has finished its
        // handshake. A datagram sent as soon as the client side connects
        // can overtake the client's Finished through the mem socket's
        // reordering delivery, and quinn drops 1-RTT packets that arrive
        // while the server is still handshaking instead of buffering
        // them — the fragment would be lost before the test starts.
        let (established_tx, established_rx) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let Some(incoming) = acceptor.accept().await else {
                return;
            };
            let Ok(conn) = incoming.await else {
                return;
            };
            let _ = established_tx.send(());
            loop {
                match conn.read_datagram().await {
                    Ok(datagram) => sink.lock().unwrap().push(datagram),
                    Err(_) => return,
                }
            }
        });
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots
            .add(tokio_rustls::rustls::pki_types::CertificateDer::from(cert))
            .unwrap();
        let mut rustls_cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        rustls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap(),
        ));
        let mut client = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            client_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        client.set_default_client_config(client_config);
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            client.connect(server_addr, "localhost").unwrap(),
        )
        .await
        .expect("in-memory QUIC handshake timed out")
        .unwrap();
        (server, client, conn, received, reader, established_rx)
    }

    /// Reassemble the IPv4 fragments in `datagrams` (decoded from their
    /// DATAGRAM wrapping) into the payload they carry, once every byte is
    /// present. Returns `None` while fragments are still missing.
    fn reassemble_ipv4_fragments(datagrams: &[Bytes]) -> Option<Vec<u8>> {
        let mut fragments: Vec<(usize, bool, Vec<u8>)> = Vec::new();
        for datagram in datagrams {
            let packet = decode_ip_datagram(datagram.clone())?;
            if packet.len() < 20 || packet[0] >> 4 != 4 {
                return None;
            }
            let flags = u16::from_be_bytes([packet[6], packet[7]]);
            let header_len = ((packet[0] & 0x0f) as usize) * 4;
            fragments.push((
                (flags & 0x1fff) as usize * 8,
                flags & 0x2000 != 0,
                packet[header_len..].to_vec(),
            ));
        }
        if fragments.is_empty() || !fragments.iter().any(|(_, more, _)| !*more) {
            return None;
        }
        fragments.sort_by_key(|(offset, _, _)| *offset);
        let mut payload = Vec::new();
        for (offset, _, chunk) in &fragments {
            if *offset != payload.len() {
                return None;
            }
            payload.extend_from_slice(chunk);
        }
        Some(payload)
    }

    // Multi-threaded: the shuttle and the server reader run on other tasks.
    #[tokio::test(flavor = "multi_thread")]
    async fn shuttle_fragments_oversized_packet_instead_of_dropping_it() {
        let (_server, _client, conn, received, reader, established) =
            quic_pair_with_datagram_sink().await;
        // Dropping the last Connection handle stops queued datagrams from
        // being transmitted, so the shuttle gets a clone and this handle
        // stays alive until the fragments have arrived — the way the
        // production carrier keeps its own clones in its tasks.
        let shuttle_conn = conn.clone();
        // Guard against a vacuous pass: the budget at the 1200-byte
        // initial MTU must be smaller than the encoded packet, or the
        // shuttle never takes the fragmenting path at all.
        let budget = conn
            .max_datagram_size()
            .expect("the test peer must advertise datagrams");
        let packet = ipv4_packet(1280, 0x1234);
        assert!(
            budget < packet.len() + 2,
            "budget {budget} already fits the packet; the test proves nothing"
        );
        // Only send once the server side has the 1-RTT keys: a datagram
        // fired any earlier can overtake Finished and be dropped by the
        // server while it is still handshaking.
        tokio::time::timeout(Duration::from_secs(10), established)
            .await
            .expect("server never established the connection")
            .expect("server dropped the connection before establishing it");
        let (shutdown, signal) = tokio::sync::watch::channel(false);
        let source = OneShotPacketSource {
            packet: Some(packet.clone()),
        };
        let shuttle = tokio::spawn(shuttle_tun_to_h3(
            source,
            shuttle_conn,
            signal,
            "test".to_string(),
            1500,
        ));
        let payload = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let datagrams = received.lock().unwrap().clone();
                if datagrams.len() >= 2
                    && let Some(payload) = reassemble_ipv4_fragments(&datagrams)
                {
                    break payload;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("oversized packet never arrived whole; it was dropped as TooLarge");
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), shuttle)
            .await
            .expect("shuttle did not stop after shutdown");
        reader.abort();
        assert_eq!(payload, &packet[20..]);
    }
}
