//! Shared stream-transport helpers for proxy handlers.
//!
//! Trojan, VMess and VLESS all wrap their connections in the same order:
//!
//! ```text
//! TCP -> (TLS/REALITY) -> (WebSocket | gRPC | XHTTP) -> protocol header
//! ```
//!
//! This module provides the reusable pieces so each handler only implements
//! its own protocol handshake:
//!
//! - [`wrap_transport`]: cold or supplied TCP/TLS wrapping, including one-shot XHTTP,
//! - [`wrap_transport_runtime`]: XHTTP physical reuse owned by the node generation,
//! - [`maybe_tls_wrap`]: just the TCP/TLS step, preserving the same setup budget.
//! - [`grpc`]: gRPC gun framing over a connection-owned HTTP/2 client.
//! - [`xhttp`]: raw XHTTP bodies over bounded node-owned HTTP/2 carriers.

use futures_util::{SinkExt, StreamExt};
use honk_config::node::Node;
use percent_encoding::{AsciiSet, CONTROLS, PercentEncode, utf8_percent_encode};
use tokio::net::TcpStream;

use crate::proxy::transport::grpc::wrap_grpc;

use super::AsyncReadWrite;
use crate::proxy::detour::DetourPath;
use crate::transport_quality::tcp::{Carrier, ObservedTcp};

/// The node's server as a `host:port` literal, bracketed when it is IPv6.
pub(crate) fn endpoint_address(node: &Node) -> String {
    let host = node.host();
    if host.contains(':') {
        format!("[{host}]:{}", node.port)
    } else {
        format!("{}:{}", host, node.port)
    }
}

pub(crate) struct TransportPreparation(Option<xhttp::XhttpPreparation>);

impl TransportPreparation {
    pub(crate) fn none() -> Self {
        Self(None)
    }

    pub(crate) fn commit(self) -> anyhow::Result<()> {
        self.0.map_or(Ok(()), xhttp::XhttpPreparation::commit)
    }
}

pub(crate) async fn write_request<W: tokio::io::AsyncWrite + Unpin + ?Sized>(
    stream: &mut W,
    request: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let write = async {
        stream.write_all(request).await?;
        stream.flush().await
    };
    crate::runtime::flow_observation::request_write(std::pin::pin!(write)).await
}

/// Connect if needed, then apply TLS and `node.transport` wrapping.
pub(crate) async fn wrap_transport(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
    detour: Option<&std::sync::Arc<DetourPath>>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    if node.is_xhttp() {
        let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(node)?;
        let runtime = owner.runtime();
        let stream = wrap_transport_runtime(&runtime, tcp, connect_timeout, detour, ctx).await?;
        return Ok(Box::new(crate::proxy::RuntimeOwnedIo {
            inner: stream,
            _owner: owner,
        }));
    }
    let stream =
        maybe_tls_wrap(node, tcp, connect_timeout, detour.map(|d| d.as_ref()), ctx).await?;
    wrap_after_tls(node, stream).await
}

/// Reuse the node-owned physical H2 pool, not a pool of logical protocol streams.
pub(crate) async fn wrap_transport_runtime(
    runtime: &std::sync::Arc<crate::runtime::NodeRuntime>,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
    detour: Option<&std::sync::Arc<DetourPath>>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let (stream, preparation) =
        prepare_transport_runtime(runtime, tcp, connect_timeout, detour, ctx).await?;
    preparation.commit()?;
    Ok(stream)
}

/// Caller-owned preparation: unpublished XHTTP carriers roll back unless the
/// selected UDP candidate commits them through its existing preparation fence.
pub(crate) async fn prepare_transport_runtime(
    runtime: &std::sync::Arc<crate::runtime::NodeRuntime>,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
    detour: Option<&std::sync::Arc<DetourPath>>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, TransportPreparation)> {
    if let Some(xhttp) = &runtime.xhttp {
        // A flow riding a detour other than the node's own must not use the
        // node's shared carriers: a session opened through one front would
        // serve a flow meant for another path. Give it a private runtime
        // with fresh pools, the same shape AnyTLS uses for its detoured
        // dials. A flow riding the node's own bound detour follows the same
        // fixed front the shared pool already uses, so it keeps pooling.
        // The private runtime's pools never get bind_dial_admission, so its
        // demand dials fall back to ambient admission; harmless here, the
        // same shape as the AnyTLS private pool.
        let bound = runtime.detour();
        let own_detour = detour.is_some_and(|d| {
            bound
                .as_ref()
                .is_some_and(|bound| std::sync::Arc::ptr_eq(d, bound))
        });
        let transport = match detour {
            Some(_) if !own_detour => xhttp::XhttpRuntime::new(&runtime.node)
                .expect("an XHTTP runtime implies an XHTTP node"),
            _ => std::sync::Arc::clone(xhttp),
        };
        let (stream, preparation) = transport
            .prepare(
                runtime,
                tcp,
                connect_timeout,
                detour.map(std::sync::Arc::clone),
                *ctx,
            )
            .await?;
        return Ok((stream, TransportPreparation(Some(preparation))));
    }
    let stream = maybe_tls_wrap(
        &runtime.node,
        tcp,
        connect_timeout,
        detour.map(|d| d.as_ref()),
        ctx,
    )
    .await?;
    Ok((
        wrap_after_tls(&runtime.node, stream).await?,
        TransportPreparation::none(),
    ))
}

pub(crate) async fn wrap_after_tls(
    node: &Node,
    stream: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    match node.transport().unwrap().transport.as_str() {
        "" | "tcp" => Ok(stream), // raw TCP/TLS
        "ws" => wrap_ws(node, stream).await,
        "grpc" => wrap_grpc(node, stream).await,
        // Unknown transport must not silently degrade to raw TCP — a
        // mistyped transport means a different protocol than intended.
        other => anyhow::bail!(
            "node '{}': unsupported transport '{}' (expected tcp/ws/grpc; xhttp requires its runtime)",
            node.name,
            other
        ),
    }
}

/// Connect if needed and apply TLS or authenticated REALITY. `None` identifies
/// a cold dial whose admission may be reused after dropping its failed socket;
/// a supplied socket always needs fresh admission for a replacement.
///
/// `detour` carries the connection through another node when the node names
/// one. It wins over a supplied socket: a node on a detour has no business
/// holding a socket of its own.
pub(crate) async fn maybe_tls_wrap(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
    detour: Option<&DetourPath>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    match maybe_tls_wrap_concrete(node, tcp, connect_timeout, detour, ctx).await? {
        MaybeTls::Tls(stream) => Ok(Box::new(crate::tls::BatchRead::new(stream))),
        MaybeTls::Plain(stream) => Ok(stream),
    }
}

/// [`maybe_tls_wrap`] without erasing the concrete stream type: the XTLS
/// Vision direct-copy switch must reach the raw TCP socket under the TLS
/// stream once the server abandons the outer TLS session.
pub(crate) enum MaybeTls {
    Tls(crate::tls::TlsStream<ObservedTcp>),
    Plain(Box<ObservedTcp>),
}

pub(crate) async fn maybe_tls_wrap_concrete(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
    detour: Option<&DetourPath>,
    ctx: &crate::proxy::detour::DetourDialCtx,
) -> anyhow::Result<MaybeTls> {
    let tls = node.tls().unwrap();
    if !tls.alpn.is_empty()
        || node
            .transport()
            .is_some_and(|transport| !transport.ws_headers.is_empty())
    {
        node.validate_protocol()?;
    }
    let cold = tcp.is_none();
    // A node that names a detour must ride it. Dialling the direct path
    // because the binding is missing would send its traffic out of the real
    // interface while looking like a normal connection.
    crate::proxy::detour::ensure_bound(node, detour)
        .map_err(|error| crate::proxy::detour::wrap_unbound_detour(error, node, ctx.hop))?;
    let address = endpoint_address(node);
    // The dialled peer rides along with the carrier: a detour hands back a
    // chained carrier (a byte stream), not a socket, so `peer_addr()` cannot
    // answer, and the REALITY re-dial below must reuse the endpoint the race
    // already won rather than resolving again.
    let initial_tcp = async {
        if let Some(path) = detour {
            let endpoints = crate::proxy::detour::resolve_endpoints(&address).await?;
            let (stream, endpoint) = path
                .connect_raced(&endpoints, connect_timeout, ctx)
                .await
                .map_err(|error| {
                    let context = format!(
                        "node {}: detour could not reach {address}: {error}",
                        node.name
                    );
                    error.context(context)
                })?;
            // The block's error type has to be pinned here: the detour dial
            // returns before the surrounding `?` conversions have anything to
            // unify against.
            return Ok::<_, anyhow::Error>((Carrier::Chained(stream), Some(endpoint)));
        }
        match tcp {
            Some(tcp) => {
                if let Some(observer) = crate::runtime::flow_observation::current() {
                    observer.publish(
                        crate::runtime::flow_observation::FlowEvent::TransportAttached {
                            server_addr: tcp.peer_addr().ok(),
                            resolution_location:
                                crate::runtime::flow_observation::ResolutionLocation::Unknown,
                        },
                    );
                }
                Ok((Carrier::Socket(tcp), None))
            }
            None => Ok((
                Carrier::Socket(crate::util::connect_outbound(&address, connect_timeout).await?),
                None,
            )),
        }
    };
    if let Some(reality) = crate::reality::parse_reality_config(node)? {
        let deadline = tokio::time::Instant::now() + connect_timeout * 3;
        let alpn = node.is_xhttp().then_some(b"\x02h2".as_slice());
        let setup = async {
            let (tcp, detour_peer) = initial_tcp.await?;
            // A detour hands back a chained carrier (a byte stream), not a
            // socket, so `peer_addr()` cannot answer. The re-dial target is
            // the endpoint the race already dialled; using it keeps the
            // replacement handshake on exactly the same fronted path instead
            // of leaking out of the real interface.
            let peer = if let Some(peer) = detour_peer {
                peer
            } else {
                tcp.peer_addr()?
            };
            let tcp = ObservedTcp::new_carrier(tcp);
            let fingerprint = crate::tls::fingerprint_for_node(node);
            // Chromium fingerprints lead with the MLKEM hybrid key share;
            // other fingerprints (iOS/Safari/Firefox) lead with X25519 only,
            // which servers that reject the hybrid group require. Without an
            // explicit per-node fingerprint the historical hybrid-first
            // default stands.
            let hybrid_first = crate::tls::reality_hybrid_first(node);
            let mut tls_stream = match crate::reality::reality_connect_with_key_shares(
                tcp,
                &reality,
                fingerprint,
                hybrid_first,
                alpn,
            )
            .await
            {
                Ok(stream) => stream,
                Err(error) if crate::reality::reality_mask_certificate(&error) => {
                    // The failed handshake has dropped its SSL/TCP before admission
                    // transfers. Supplied sockets cannot spend another dial's credit.
                    let replacement = async {
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "REALITY setup timeout",
                            )
                            .into());
                        }
                        let budget = connect_timeout.min(remaining);
                        // The re-dial is the same peer over the same path.
                        // With a detour that means through the detour: a
                        // direct socket here would be the leak the detour
                        // exists to prevent, and it would happen exactly when
                        // the handshake looks most suspicious.
                        let tcp = match detour {
                            Some(path) => ObservedTcp::new_carrier(
                                crate::transport_quality::tcp::Carrier::Chained(
                                    path.connect(peer, budget, ctx).await.map_err(|error| {
                                        let context = format!(
                                            "node {}: detour could not re-dial {peer}: {error}",
                                            node.name
                                        );
                                        error.context(context)
                                    })?,
                                ),
                            ),
                            None => ObservedTcp::new(
                                crate::util::connect_marked_addr(
                                    peer,
                                    Some(crate::util::bypass_mark()),
                                    budget,
                                )
                                .await?,
                            ),
                        };
                        crate::reality::reality_connect_with_key_shares(
                            tcp,
                            &reality,
                            fingerprint,
                            // The retry flips the first attempt's key shares.
                            // The flip runs in both directions: hybrid-first
                            // to classical, and X25519-only to hybrid for
                            // fingerprints that lead with X25519; keep the
                            // expression instead of a literal so it stays
                            // correct if the first attempt's default ever
                            // changes.
                            !hybrid_first,
                            alpn,
                        )
                        .await
                    };
                    crate::runtime::admit_replacement_dial(replacement, cold).await?
                }
                Err(error) => return Err(error),
            };
            // Xray REALITY omits server ALPN; XHTTP selects H2 after authentication.
            tls_stream.get_mut().activate();
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TransportReady,
            );
            Ok(MaybeTls::Tls(tls_stream))
        };
        return tokio::time::timeout_at(deadline, setup)
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "REALITY setup timeout")
            })?;
    }
    let (carrier, _) = initial_tcp.await?;
    let mut tcp = ObservedTcp::new_carrier(carrier);
    if tls.enabled {
        let connector = crate::tls::build_connector(node)?;
        let server_name = tls_server_name(node);
        let mut tls_stream = connector.connect(&server_name, tcp).await?;
        if node.is_xhttp() {
            anyhow::ensure!(
                tls_stream.ssl().selected_alpn_protocol() == Some(b"h2"),
                "XHTTP requires negotiated h2 ALPN"
            );
        }
        tls_stream.get_mut().activate();
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        return Ok(MaybeTls::Tls(tls_stream));
    }
    tcp.activate();
    crate::runtime::flow_observation::milestone(
        crate::runtime::flow_observation::Milestone::TransportReady,
    );
    Ok(MaybeTls::Plain(Box::new(tcp)))
}

/// TLS server name for a plain-TLS dial: an explicit SNI wins, then the
/// WebSocket `Host` authority or the XHTTP `host` option, then the endpoint
/// address.
///
/// CDN-fronted nodes carry the edge IP as their address and the distribution
/// name only in the transport `Host` header. An IP-literal server name sends
/// no SNI, so the edge answers with a default certificate that cannot match
/// the distribution and verification fails.
fn tls_server_name(node: &Node) -> String {
    if let Some(sni) = node.tls().and_then(|tls| tls.sni.as_deref()) {
        return sni.to_string();
    }
    node.transport()
        .and_then(|transport| match transport.transport.as_str() {
            "ws" => transport.ws_host.as_deref(),
            "xhttp" => transport
                .xhttp
                .as_ref()
                .and_then(|xhttp| xhttp.host.as_deref()),
            _ => None,
        })
        .and_then(authority_bare_host)
        .unwrap_or_else(|| node.host().to_string())
}

/// Bare host of an `Authority` value: a `:port` suffix is not SNI, and an
/// empty or unparsable one falls through to the endpoint address.
/// `Authority::host` keeps the brackets of an IPv6 literal; the connector
/// recognises (and sends no SNI for) only the bare address.
fn authority_bare_host(value: &str) -> Option<String> {
    value.parse::<http::uri::Authority>().ok().map(|authority| {
        authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string()
    })
}

fn encode_uri_path(path: &str) -> PercentEncode<'_> {
    // Paths may already contain escapes and query delimiters; preserve both.
    const ENCODE_SET: &AsciiSet = &CONTROLS
        .add(b' ')
        .add(b'"')
        .add(b'<')
        .add(b'>')
        .add(b'`')
        .add(b'{')
        .add(b'}')
        .add(b'|')
        .add(b'\\')
        .add(b'^');
    utf8_percent_encode(path, ENCODE_SET)
}

/// Upgrade an already-connected (optionally TLS-wrapped) stream to
/// WebSocket, then bridge through a duplex so the caller gets a
/// plain `AsyncRead + AsyncWrite` handle.
async fn wrap_ws(
    node: &Node,
    stream: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let transport = node.transport().unwrap();
    let ws_path = transport.ws_path.as_deref().unwrap_or("/");

    // Build the request from the URI so tungstenite generates the full
    // handshake header set (Sec-WebSocket-Key, Upgrade, ...); a bare
    // `http::Request` passed to `client_async` is sent as-is and real
    // servers reject the missing key. A bare IPv6 literal must be
    // bracketed in the authority, or the URI parses as an invalid host.
    // Strip any brackets first: share links parse through `url::Url`,
    // which already returns bare literals, but a hand-written config or
    // another provider may carry them.
    let host = node.host().trim_start_matches('[').trim_end_matches(']');
    let authority = if host.contains(':') {
        format!("[{host}]:{}", node.port)
    } else {
        format!("{host}:{}", node.port)
    };
    let uri = format!("ws://{authority}{}", encode_uri_path(ws_path));
    let mut request = uri
        .into_client_request()
        .map_err(|e| anyhow::anyhow!("WebSocket request build failed: {}", e))?;
    // The handshake Host is the endpoint host (no port) unless the operator
    // configured an explicit ws host; a bare IPv6 literal must be bracketed
    // here too, or the header value is an invalid authority.
    let ws_host = transport
        .ws_host
        .as_deref()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
        .unwrap_or_else(|| host.to_string());
    let ws_host = if ws_host.contains(':') {
        format!("[{ws_host}]")
    } else {
        ws_host
    };
    request.headers_mut().insert(
        tokio_tungstenite::tungstenite::http::header::HOST,
        ws_host
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid WebSocket host header: {}", e))?,
    );
    for (name, value) in &transport.ws_headers {
        request.headers_mut().insert(
            name.parse::<tokio_tungstenite::tungstenite::http::HeaderName>()
                .map_err(|e| anyhow::anyhow!("invalid WebSocket header name: {}", e))?,
            value
                .parse::<tokio_tungstenite::tungstenite::http::HeaderValue>()
                .map_err(|e| anyhow::anyhow!("invalid WebSocket header value: {}", e))?,
        );
    }

    let (ws_stream, _response) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|e| anyhow::anyhow!("WebSocket upgrade failed: {}", e))?;

    // The duplex half is a genuine in-flight buffer: the bridge writer drains
    // it while the relay keeps filling it, so `capacity / RTT` does bound a
    // single flow here. That is unlike the relay copy chunk, which is a serial
    // read/write loop and gains nothing from being larger than one frame.
    let capacity = honk_config::tuning::relay_buf_size();
    let (client_half, server_half) = tokio::io::duplex(capacity);
    let progress = crate::runtime::flow_observation::current()
        .map(|_| std::sync::Arc::new(parking_lot::Mutex::new(WsWriteProgress::default())));

    let _ = crate::runtime::spawn_owned(ws_bridge_relay(ws_stream, server_half, progress.clone()));

    if let Some(progress) = progress {
        return Ok(Box::new(ObservedWs {
            inner: client_half,
            progress,
        }));
    }
    Ok(Box::new(client_half))
}

#[derive(Debug, Default)]
struct WsWriteProgress {
    accepted: u64,
    flushed: u64,
    request: Option<(crate::runtime::flow_observation::RequestWrite, u64)>,
}

#[derive(Debug)]
struct ObservedWs {
    inner: tokio::io::DuplexStream,
    progress: std::sync::Arc<parking_lot::Mutex<WsWriteProgress>>,
}

impl tokio::io::AsyncRead for ObservedWs {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ObservedWs {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let mut progress = this.progress.lock();
        let result = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(size)) = result {
            progress.accepted += size as u64;
            if size != 0
                && let Some(request) = crate::runtime::flow_observation::RequestWrite::current()
            {
                request.defer(progress.accepted);
                progress.request = Some((request, progress.accepted));
            }
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Background task that bridges a WebSocket stream to a duplex half.
/// Reads binary/text messages from the WebSocket and writes them to
/// the duplex; reads from the duplex and sends as binary WebSocket
/// messages.
async fn ws_bridge_relay(
    ws: tokio_tungstenite::WebSocketStream<Box<dyn AsyncReadWrite>>,
    server: tokio::io::DuplexStream,
    progress: Option<std::sync::Arc<parking_lot::Mutex<WsWriteProgress>>>,
) {
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut server_read, mut server_write) = tokio::io::split(server);

    // server → ws
    let s2w = async {
        // One frame per read: this buffer is copied again into the outgoing
        // `Message`, so keeping it at one protocol frame bounds both the
        // per-flow allocation and the copy volume.
        let mut buf = vec![0u8; honk_config::tuning::relay_copy_chunk()];
        loop {
            use tokio::io::AsyncReadExt;
            let n = server_read
                .read(&mut buf)
                .await
                .map_err(|e| anyhow::anyhow!("ws bridge server read: {}", e))?;
            if n == 0 {
                break;
            }
            ws_sink
                .send(tokio_tungstenite::tungstenite::Message::Binary(
                    buf[..n].to_vec().into(),
                ))
                .await
                .map_err(|e| anyhow::anyhow!("ws bridge send: {}", e))?;
            if let Some(progress) = &progress {
                let delivered = {
                    let mut progress = progress.lock();
                    progress.flushed += n as u64;
                    progress
                        .request
                        .as_ref()
                        .filter(|(_, end)| *end <= progress.flushed)
                        .map(|(request, _)| (request.clone(), progress.flushed))
                };
                if let Some((request, position)) = delivered {
                    request.delivered(position);
                }
            }
        }
        let _ = ws_sink.close().await;
        Ok::<_, anyhow::Error>(())
    };

    // ws → server
    let w2s = async {
        loop {
            let msg = ws_stream.next().await;
            match msg {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(data))) => {
                    use tokio::io::AsyncWriteExt;
                    server_write.write_all(&data).await?;
                }
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(data))) => {
                    use tokio::io::AsyncWriteExt;
                    server_write.write_all(data.as_bytes()).await?;
                }
                Some(Ok(
                    tokio_tungstenite::tungstenite::Message::Close(_)
                    | tokio_tungstenite::tungstenite::Message::Ping(_)
                    | tokio_tungstenite::tungstenite::Message::Pong(_),
                )) => {}
                Some(Ok(tokio_tungstenite::tungstenite::Message::Frame(_))) => {}
                Some(Err(e)) => {
                    tracing::debug!("ws bridge recv error: {}", e);
                    break;
                }
                None => break,
            }
        }
        Ok::<_, anyhow::Error>(())
    };

    tokio::select! {
        r = s2w => { let _ = r; },
        r = w2s => { let _ = r; },
    }
}

mod grpc;
mod h2_io;
#[cfg(test)]
mod tests;
pub(crate) mod xhttp;
