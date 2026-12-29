//! Mixed-port dispatcher and connection lifecycle.
//!
//! One byte decides the protocol (mihomo `Peek(1)`), but the byte is left in
//! [`ReadBuffer`] so the chosen parser still sees a complete request.
//!
//! HTTP uses a per-request loop: every iteration re-parses the head, re-dials
//! through the router, and re-registers the connection. A keep-alive client
//! that switches `Host` therefore gets a fresh upstream instead of having its
//! second request silently delivered to the first request's server.
//! CONNECT is a tunnel: it returns after the relay ends.

use super::super::connection::ControlPlaneHandle;
use super::super::sockets::{arm_client_liveness, clear_client_keepalive};
use super::dial::{InboundDial, InboundDialError};
use super::http::{self, CONNECT_ESTABLISHED};
use super::param::{self, ClientParam, InboundTarget, ProtoError, ReadBuffer};
use super::socks::{self, SocksRequest};
use super::udp::{self, UdpRelay};
use crate::connection_tracker::{
    CloseAction, CloseCompletion, CloseSignal, ConnectionEntry, ConnectionOwner,
};
use honk_config::ListenerConfig;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

/// Owns exactly one observation row for the lifetime of one listener
/// connection. Retirement is RAII: the row is acked and removed when this
/// value is dropped, whichever way the connection ends — a normal relay
/// finish, an API close, an early `?` return after registration, or the whole
/// task being aborted by a reload. A row left behind by any of those paths
/// never reaches a terminal `CloseSignal`, so `sweep_terminal()` cannot reap
/// it either; that is the zombie-row source this guard closes.
struct Tracked {
    /// `None` for a `direct(must)` relay: the kernel path bypasses the control
    /// plane for those and therefore has no observation row either.
    id: Option<String>,
    /// Owning transport acknowledgement. Dropping it without an explicit
    /// `finish(true)` would make a close request report a failure.
    completion: Option<CloseCompletion>,
    handle: ControlPlaneHandle,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
}

impl Tracked {
    fn register(handle: &ControlPlaneHandle, param: &ClientParam, dial: &InboundDial) -> Self {
        let handle = handle.clone();
        let upload = Arc::new(AtomicU64::new(0));
        let download = Arc::new(AtomicU64::new(0));
        if dial.terminal_direct {
            // `must` + direct means terminal bypass. Keep the relay invisible
            // in the panel instead of registering every domestic direct
            // connection of a phone that proxies all of its traffic here.
            return Self {
                id: None,
                completion: None,
                handle,
                upload,
                download,
            };
        }
        let signal = CloseSignal::new();
        let owner = ConnectionOwner {
            signal: Arc::clone(&signal),
            // No kernel-side teardown: the relay below awaits `cancelled()`
            // directly, which `claim()` wakes by leaving `Active`.
            action: CloseAction::Tcp,
            // Inbound connections have no kernel flow, so group interrupts do
            // not target them. They are still closable by id and in bulk.
            groups: parking_lot::RwLock::new(Vec::new()),
        };
        let entry = ConnectionEntry {
            id: uuid::Uuid::new_v4().to_string(),
            source: param.client_addr.to_string(),
            src_mac: None,
            destination: dial.target.to_string(),
            proxy: dial.outbound.clone(),
            #[cfg(feature = "native-api")]
            routed_outbound: Some(dial.outbound.clone()),
            // Inbound connections do not create a flow-evidence record. The
            // connections API falls back to the tracker fields captured here,
            // so the rule column survives evidence-table resets / TTL anyway.
            #[cfg(feature = "native-api")]
            native_flow_id: None,
            rule: dial.rule.clone(),
            rule_payload: dial.rule_payload.clone(),
            chains: dial.chains.clone(),
            upload: Arc::clone(&upload),
            download: Arc::clone(&download),
            start_time: std::time::Instant::now(),
            domain: dial.domain.clone(),
            network: "tcp".to_owned(),
            process: None,
            process_path: None,
        };
        let id = handle.connection_tracker.register_owned(entry, owner);
        Self {
            id: Some(id),
            completion: Some(CloseCompletion(signal)),
            handle,
            upload,
            download,
        }
    }

    /// Resolves as soon as the API claims this row for closure. A bypassed
    /// relay has no row to claim, so it simply never resolves.
    async fn cancelled(&self) {
        match &self.completion {
            Some(completion) => completion.0.cancelled().await,
            None => std::future::pending().await,
        }
    }

    fn retire(&mut self) {
        // Acknowledge before removing the row: an in-flight close request is
        // waiting on this signal and must observe `Closed`, not `Failed`.
        // `take` makes this idempotent — `Drop` runs it a second time on the
        // normal path without touching the tracker again.
        if let Some(completion) = self.completion.take() {
            completion.0.finish(true);
        }
        if let Some(id) = self.id.take() {
            self.handle.connection_tracker.remove(&id);
        }
    }

    fn progress(&self) -> crate::relay::RelayProgress {
        crate::relay::RelayProgress {
            upload: Arc::clone(&self.upload),
            download: Arc::clone(&self.download),
            outbound_upload: None,
            outbound_download: None,
            first_response: None,
            on_transfer: None,
        }
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.retire();
    }
}

pub(super) async fn serve_mixed_connection(
    stream: TcpStream,
    client_addr: SocketAddr,
    config: &ListenerConfig,
    handle: &ControlPlaneHandle,
    relay: Option<&Arc<UdpRelay>>,
) -> anyhow::Result<()> {
    arm_client_liveness(&stream);
    let mut param = ClientParam {
        listener: config.name.clone(),
        user: None,
        client_addr,
        target: InboundTarget::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        target_port: 0,
    };
    let mut rb = ReadBuffer::new(stream, config.max_header_bytes);
    let handshake_deadline =
        Instant::now() + std::time::Duration::from_millis(config.handshake_timeout_ms);

    let first = match rb.peek_u8(handshake_deadline).await {
        Ok(byte) => byte,
        Err(ProtoError::Closed) => return Ok(()),
        Err(error) => {
            tracing::debug!(%error, %client_addr, "inbound first byte failed");
            return Ok(());
        }
    };

    if first == 0x05 {
        return serve_socks(
            &mut rb,
            &mut param,
            config,
            handle,
            relay,
            handshake_deadline,
        )
        .await;
    }
    serve_http(&mut rb, &mut param, config, handle, handshake_deadline).await
}

#[allow(clippy::too_many_arguments)]
async fn serve_socks(
    rb: &mut ReadBuffer<TcpStream>,
    param: &mut ClientParam,
    config: &ListenerConfig,
    handle: &ControlPlaneHandle,
    relay: Option<&Arc<UdpRelay>>,
    deadline: Instant,
) -> anyhow::Result<()> {
    let request = match socks::negotiate(rb, config.auth.as_ref(), deadline).await {
        Ok(value) => value,
        Err(ProtoError::Closed) => return Ok(()),
        Err(error) => {
            tracing::debug!(%error, "SOCKS5 negotiation failed");
            let code = match error {
                ProtoError::Auth | ProtoError::Unsupported(_) => 0x02,
                _ => 0x01,
            };
            let _ = socks::write_reply(rb, code).await;
            return Ok(());
        }
    };
    let (target, port, user) = match request {
        SocksRequest::Connect { target, port, user } => (target, port, user),
        SocksRequest::UdpAssociate { user, hint } => {
            param.user = user;
            let Some(relay) = relay else {
                tracing::debug!("listener has no UDP relay; rejecting UDP ASSOCIATE");
                let _ = socks::write_reply(rb, 0x07).await; // command not supported
                return Ok(());
            };
            // Advertise a bind address the client can actually reach. udp_host
            // is returned verbatim (IP or DDNS hostname); the client resolves
            // a hostname with its own DNS. Omit it on mihomo, which cannot
            // handle a domain BND.ADDR and falls back from 0.0.0.0 instead.
            let advertised = relay.associate_bind_for(config.udp_host.as_ref());
            if let Err(error) = socks::write_reply_addr(rb, 0x00, advertised).await {
                tracing::debug!(%error, "SOCKS5 UDP ASSOCIATE 回复失败");
                return Ok(());
            }
            // A UDP association's control connection carries no data, so the
            // socket keepalive armed at accept would reap a live client whose
            // traffic all runs over UDP. From here the association's UDP
            // activity is its liveness evidence (see clear_client_keepalive).
            clear_client_keepalive(rb.stream_mut());
            return udp::serve_udp_associate(
                rb.stream_mut(),
                param.client_addr,
                hint,
                handle,
                relay,
                deadline,
            )
            .await;
        }
    };
    socks::fill_param(param, target, port, user);

    let dial = match handle.dial_for_inbound(param).await {
        Ok(dial) => dial,
        Err(InboundDialError::Blocked(name)) => {
            tracing::debug!(%name, "SOCKS5 connection blocked by routing");
            let _ = socks::write_reply(rb, 0x02).await;
            return Ok(());
        }
        Err(InboundDialError::Ipv6Unavailable(name)) => {
            tracing::debug!(%name, "SOCKS5 literal IPv6 target rejected: outbound has no IPv6 exit");
            let _ = socks::write_reply(rb, 0x03).await; // network unreachable
            return Ok(());
        }
        Err(InboundDialError::Failed(error)) => {
            tracing::debug!(%error, "SOCKS5 dial failed");
            let _ = socks::write_reply(rb, 0x05).await;
            return Ok(());
        }
    };
    socks::write_reply(rb, 0x00).await?;

    let pending = rb.drain_buffered();
    let mut tracked = Tracked::register(handle, param, &dial);
    let mut stream = dial.stream;
    if !pending.is_empty() {
        stream.stream.write_all(&pending).await?;
    }
    let relay = crate::relay::relay_proxy(
        rb.stream_mut(),
        stream,
        param.client_addr,
        dial.target,
        tracked.progress(),
    );
    // Dropping the relay future drops both sockets, which is exactly what a
    // "close connection" request must do for a userspace listener.
    let result = tokio::select! {
        biased;
        _ = tracked.cancelled() => None,
        result = relay => Some(result),
    };
    tracked.retire();
    if let Some(result) = result {
        result?;
    }
    Ok(())
}

async fn serve_http(
    rb: &mut ReadBuffer<TcpStream>,
    param: &mut ClientParam,
    config: &ListenerConfig,
    handle: &ControlPlaneHandle,
    handshake_deadline: Instant,
) -> anyhow::Result<()> {
    let mut first = true;
    loop {
        // One total deadline per request head. A slow drip cannot renew it.
        let deadline = if first {
            first = false;
            handshake_deadline
        } else {
            Instant::now() + std::time::Duration::from_millis(config.request_timeout_ms)
        };
        let head = match rb.read_head(deadline).await {
            Ok(head) => head,
            Err(ProtoError::Closed) => return Ok(()),
            Err(error) => {
                tracing::debug!(%error, "HTTP request head failed");
                let status = match error {
                    ProtoError::TooLarge => 431,
                    ProtoError::Timeout => 408,
                    _ => 400,
                };
                param::http_error(rb, status, "Bad Request").await;
                return Ok(());
            }
        };
        let request = match http::parse_http_head(&head, config.auth.as_ref()) {
            Ok(request) => request,
            Err(error) => {
                let (status, reason) = match error {
                    ProtoError::Auth => (407, "Proxy Authentication Required"),
                    ProtoError::Unsupported(_) => (405, "Method Not Allowed"),
                    _ => (400, "Bad Request"),
                };
                tracing::debug!(%error, "HTTP request rejected");
                param::http_error(rb, status, reason).await;
                return Ok(());
            }
        };
        param.target = request.target.clone();
        param.target_port = request.port;
        param.user = request.user.clone();

        let dial = match handle.dial_for_inbound(param).await {
            Ok(dial) => dial,
            Err(InboundDialError::Blocked(name)) => {
                tracing::debug!(%name, "HTTP connection blocked by routing");
                param::http_error(rb, 403, "Forbidden").await;
                return Ok(());
            }
            Err(InboundDialError::Ipv6Unavailable(name)) => {
                tracing::debug!(%name, "HTTP literal IPv6 target rejected: outbound has no IPv6 exit");
                param::http_error(rb, 502, "Bad Gateway").await;
                return Ok(());
            }
            Err(InboundDialError::Failed(error)) => {
                tracing::debug!(%error, "HTTP dial failed");
                param::http_error(rb, 502, "Bad Gateway").await;
                return Ok(());
            }
        };

        let mut tracked = Tracked::register(handle, param, &dial);
        let mut stream = dial.stream;
        if request.connect {
            rb.write_all(CONNECT_ESTABLISHED).await?;
            let pending = rb.drain_buffered();
            if !pending.is_empty() {
                stream.stream.write_all(&pending).await?;
            }
            let relay = crate::relay::relay_proxy(
                rb.stream_mut(),
                stream,
                param.client_addr,
                dial.target,
                tracked.progress(),
            );
            let result = tokio::select! {
                biased;
                _ = tracked.cancelled() => None,
                result = relay => Some(result),
            };
            tracked.retire();
            if let Some(result) = result {
                result?;
            }
            // A CONNECT tunnel owns the rest of the client connection.
            return Ok(());
        }

        let forward = http::forward_plain(
            rb,
            &request,
            &mut *stream.stream,
            &tracked.upload,
            &tracked.download,
        );
        let result = tokio::select! {
            biased;
            _ = tracked.cancelled() => None,
            result = forward => Some(result),
        };
        tracked.retire();
        match result {
            Some(Err(error)) => {
                tracing::debug!(%error, "HTTP request forwarding ended");
                return Ok(());
            }
            // The API closed this connection, so stop serving this client socket.
            None => return Ok(()),
            Some(Ok(())) => {}
        }
        // Upstream closed (we forced `Connection: close`). Loop for the next
        // keep-alive request with a fresh dial and a fresh rule decision.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::tests::support::{udp_test_config, udp_test_forwarder};
    use crate::control::{ControlPlane, ControlPlaneHandle};
    use crate::dns::DnsResolver;
    use crate::ebpf::mock::MockEbpfBackend;
    use crate::proxy::{ProtocolEntry, ProxyRegistry};
    use crate::routing::Router;
    use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};
    use honk_config::types::NodeProtocol;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// A handle whose routing sends loopback targets to the real Direct
    /// handler, following `control::tests::udp_direct_handle`.
    fn tcp_direct_handle() -> ControlPlaneHandle {
        let mut config = udp_test_config("direct", vec![], vec![]);
        config.global.nfqueue_enable = false;
        config.global.dial_mode = "ip".into();
        config.ensure_builtin_nodes();
        config.routing.rules.push(RoutingRule {
            name: "direct-loopback".into(),
            condition: RoutingCondition {
                ip: vec!["127.0.0.1/32".into()],
                ..Default::default()
            },
            outbound: RoutingOutbound::Simple("direct".into()),
            priority: 0,
            must: false,
            mark: 0,
        });
        let router = Router::new(&config.routing.rules, &config.routing.default_outbound).unwrap();
        let mut registry = ProxyRegistry::new();
        let direct = Arc::new(crate::proxy::direct::DirectHandler::new());
        registry.register(
            ProtocolEntry::new(NodeProtocol::Direct, direct.clone())
                .with_packet(direct.clone())
                .with_probeable(direct),
        );
        let handle = ControlPlane::new(
            config,
            Box::new(MockEbpfBackend::new()),
            router,
            Arc::new(registry),
            DnsResolver::new(&honk_config::dns::DnsConfig::default()).unwrap(),
            udp_test_forwarder(),
        )
        .unwrap()
        .spawn_handle();
        handle.connection_tracker.enable();
        handle
    }

    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    async fn socks_connect(mixed_addr: SocketAddr, target: SocketAddr) -> TcpStream {
        let mut client = TcpStream::connect(mixed_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x00]);
        let IpAddr::V4(ip) = target.ip() else {
            unreachable!("test target is loopback IPv4")
        };
        let octets = ip.octets();
        client
            .write_all(&[
                0x05,
                0x01,
                0x00,
                0x01,
                octets[0],
                octets[1],
                octets[2],
                octets[3],
                (target.port() >> 8) as u8,
                target.port() as u8,
            ])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00, "SOCKS CONNECT failed: {reply:?}");
        client
    }

    /// An idle SOCKS TCP relay must survive past the old 120-second userspace
    /// watchdog: the connection is live (kernel keepalive owns dead-peer
    /// detection), so two minutes without application bytes must not end it.
    #[tokio::test]
    async fn idle_socks_relay_survives_past_old_watchdog() {
        let handle = tcp_direct_handle();
        let echo_addr = echo_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed_addr = listener.local_addr().unwrap();
        let config = ListenerConfig::default();
        let relay_task = tokio::spawn(async move {
            let (stream, client_addr) = listener.accept().await.unwrap();
            serve_mixed_connection(stream, client_addr, &config, &handle, None).await
        });

        let mut client = socks_connect(mixed_addr, echo_addr).await;
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        // No application bytes from here on. The removed watchdog ended the
        // relay after 120s of silence. Advance past it on paused time in
        // 10s steps: a single large advance does not drive the watchdog's
        // re-sleeping 10s loop tick by tick, and a step only fires a tick
        // once the clock moves past its deadline, so step well past 120s.
        tokio::time::pause();
        for _ in 0..40 {
            tokio::time::advance(Duration::from_secs(10)).await;
            tokio::task::yield_now().await;
        }
        tokio::time::resume();

        assert!(
            !relay_task.is_finished(),
            "idle SOCKS relay ended after 400s without application bytes"
        );
        client.write_all(b"pong").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .expect("echo reply timed out after the idle window")
            .unwrap();
        assert_eq!(&buf, b"pong");
        drop(client);
    }

    async fn socks_connect_ipv6(mixed_addr: SocketAddr, target: SocketAddr) -> [u8; 10] {
        let mut client = TcpStream::connect(mixed_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x00]);
        let IpAddr::V6(ip) = target.ip() else {
            unreachable!("test target is IPv6")
        };
        let mut request = vec![0x05, 0x01, 0x00, 0x04];
        request.extend_from_slice(&ip.octets());
        request.extend_from_slice(&target.port().to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        reply
    }

    /// A literal IPv6 destination is rejected immediately with the listener's
    /// protocol failure (SOCKS reply 0x03 / HTTP 502) when direct has no
    /// recorded IPv6 support, and succeeds once a healthy V6 record exists.
    #[tokio::test]
    async fn literal_ipv6_inbound_is_rejected_fast_until_exit_supports_ipv6() {
        use crate::outbound::{HealthMeasurement, HealthObservation, IpVersion, ProbeDomain};
        let handle = Arc::new(tcp_direct_handle());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed_addr = listener.local_addr().unwrap();
        let cfg = ListenerConfig::default();
        let accept = {
            let handle = Arc::clone(&handle);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, client_addr)) = listener.accept().await else {
                        return;
                    };
                    let handle = Arc::clone(&handle);
                    let cfg = cfg.clone();
                    tokio::spawn(async move {
                        let _ =
                            serve_mixed_connection(stream, client_addr, &cfg, &handle, None).await;
                    });
                }
            })
        };
        let v6_listener = TcpListener::bind("[::1]:0").await.unwrap();
        let v6_addr = v6_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = v6_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        // SOCKS5 literal IPv6 with direct unknown -> 0x03 network unreachable,
        // not a dial hang.
        let reply = tokio::time::timeout(
            Duration::from_millis(500),
            socks_connect_ipv6(mixed_addr, v6_addr),
        )
        .await
        .expect("SOCKS literal IPv6 rejection must not hang");
        assert_eq!(reply[1], 0x03, "reply was {reply:?}");

        // HTTP CONNECT literal IPv6 -> 502 Bad Gateway fast.
        let status = tokio::time::timeout(Duration::from_millis(500), async {
            let mut client = TcpStream::connect(mixed_addr).await.unwrap();
            let target = format!("[{}]:{}", v6_addr.ip(), v6_addr.port());
            let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(client.read_u8().await.unwrap());
            }
            String::from_utf8_lossy(&head).into_owned()
        })
        .await
        .expect("HTTP literal IPv6 rejection must not hang");
        assert!(status.contains("502"), "response head was {status}");

        // Record direct IPv6 healthy -> the same literal IPv6 destination now
        // succeeds and relays.
        handle.alive_set.enable_health_history();
        let ticket = handle
            .alive_set
            .probe_ticket(honk_config::config::DIRECT_NODE_ID);
        assert!(handle.alive_set.complete_probe(
            &ticket,
            None,
            HealthObservation::probe(
                ProbeDomain::Tcp,
                HealthMeasurement::HttpHeaders,
                IpVersion::V6,
                Some(Duration::from_millis(10)),
                std::time::SystemTime::now(),
            ),
        ));
        let reply = tokio::time::timeout(
            Duration::from_secs(1),
            socks_connect_ipv6(mixed_addr, v6_addr),
        )
        .await
        .expect("allowed literal IPv6 connect must not hang");
        assert_eq!(reply[1], 0x00, "reply was {reply:?}");
        accept.abort();
    }
}
