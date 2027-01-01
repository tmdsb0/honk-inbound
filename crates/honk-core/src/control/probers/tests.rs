use super::http::ProxyHttpProber;
use super::*;
use crate::control::tests::support::{UdpTestHandler, UdpTestMode, udp_test_node};
use honk_outbound::alive::{
    HealthMeasurement, HealthState, HealthWarmth, HttpProbeResult, HttpProber, UdpProber,
};
use honk_outbound::proxy::{
    ProtocolEntry, ProxyStream, TcpOutbound, WarmRequirement, WarmableOutbound,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct LoopbackOutbound;

#[async_trait::async_trait]
impl TcpOutbound for LoopbackOutbound {
    async fn dial(
        &self,
        _node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Ok(ProxyStream {
            stream: Box::new(tokio::net::TcpStream::connect(target).await?),
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }
}

fn test_prober(method: &str) -> (ProxyHttpProber, uuid::Uuid) {
    let mut node = Node {
        name: "http-probe-test".into(),
        address: "127.0.0.1:1".into(),
        host: "127.0.0.1".into(),
        port: 1,
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        ..Node::default()
    };
    node.id = node.derive_id();
    let node_id = node.id;
    let config = Arc::new(RwLock::new(Arc::new(Config {
        nodes: vec![node.clone()],
        ..Config::default()
    })));
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(
        node.protocol(),
        Arc::new(LoopbackOutbound),
    ));
    let runtimes = Arc::new(parking_lot::RwLock::new(Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
            .unwrap(),
    )));
    let groups = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
        &[],
        std::slice::from_ref(&node),
    ))));
    (
        ProxyHttpProber::new(config, Arc::new(registry), runtimes, method.into(), groups),
        node_id,
    )
}

#[tokio::test]
async fn configured_http_measurements_update_score_quality_baseline() {
    async fn peer(delay: Duration) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..2 {
                read_request_head(&mut stream).await;
                tokio::time::sleep(delay).await;
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        (addr, task)
    }

    let nodes: Vec<_> = ["slow", "fast"]
        .into_iter()
        .map(|name| {
            let mut node = Node {
                name: name.into(),
                address: "127.0.0.1".into(),
                host: "127.0.0.1".into(),
                port: 1,
                outbound: honk_config::node::OutboundConfig::Socks5(
                    honk_config::node::Socks5Config {
                        username: Some(name.into()),
                        ..Default::default()
                    },
                ),
                ..Node::default()
            };
            node.id = node.derive_id();
            node
        })
        .collect();
    let url = "http://quality.example.test/";
    let mut config = Config {
        nodes: nodes.clone(),
        groups: vec![honk_config::group::Group {
            name: "score".into(),
            policy: honk_config::group::GroupPolicy::Score,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        }],
        ..Default::default()
    };
    config.global.tcp_check_url = vec![url.into()];
    let manager = Arc::new(GroupManager::new(&config.groups, &nodes));
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(
        NodeProtocol::Socks5,
        Arc::new(LoopbackOutbound),
    ));
    let generation =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&nodes).unwrap());
    let prober = ProxyHttpProber::new(
        Arc::new(RwLock::new(Arc::new(config))),
        Arc::new(registry),
        Arc::new(parking_lot::RwLock::new(generation)),
        "HEAD".into(),
        Arc::new(parking_lot::RwLock::new(Arc::clone(&manager))),
    );
    for (node, delay) in nodes
        .iter()
        .zip([Duration::from_millis(100), Duration::ZERO])
    {
        let (addr, task) = peer(delay).await;
        assert!(matches!(
            prober
                .probe_http(
                    node.id,
                    addr,
                    url,
                    Duration::from_secs(2),
                    Default::default()
                )
                .await
                .result,
            HttpProbeResult::WarmSuccess(_),
        ));
        finish_server(task).await;
    }
    assert_eq!(
        manager.get_score_selection_for_network("score", SelectionNetwork::Tcp),
        Some("fast".into()),
    );
}

async fn read_request_head(stream: &mut tokio::net::TcpStream) -> String {
    let mut request = Vec::new();
    loop {
        let mut byte = [0];
        stream.read_exact(&mut byte).await.unwrap();
        request.push(byte[0]);
        if request.ends_with(b"\r\n\r\n") {
            return String::from_utf8(request).unwrap();
        }
    }
}

async fn finish_server<T>(mut server: tokio::task::JoinHandle<T>) -> T {
    match tokio::time::timeout(Duration::from_secs(2), &mut server).await {
        Ok(result) => result.unwrap(),
        Err(_) => {
            server.abort();
            let _ = server.await;
            panic!("HTTP probe fixture did not finish");
        }
    }
}

#[tokio::test]
async fn rejected_first_response_cannot_become_fallback_success() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request_head(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let (prober, node_id) = test_prober("GET");

    let result = prober
        .probe_http(
            node_id,
            addr,
            &format!("http://probe.invalid:{}/health", addr.port()),
            Duration::from_secs(1),
            honk_outbound::alive::ProbeCancellation::default(),
        )
        .await;

    finish_server(server).await;
    assert!(
        matches!(&result.result, HttpProbeResult::ExchangeFailure(_)),
        "503 warm-up followed by close must fail, got {result:?}"
    );
}

#[tokio::test]
async fn c25_health_sends_authority_and_path_query_without_credentials() {
    for (url_host, suffix, path) in [
        ("localhost", "/check?q=1#fragment", "/check?q=1"),
        ("localhost", "?q=1", "/?q=1"),
        ("localhost", "/a/../health?q=1#fragment", "/a/../health?q=1"),
        (
            "localhost",
            "/a/%2e%2e/health?q=1#fragment",
            "/a/%2e%2e/health?q=1",
        ),
        ("[::1]", "/check?q=1#fragment", "/check?q=1"),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_authority = format!("{url_host}:{}", addr.port());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..2 {
                let request = read_request_head(&mut stream).await;
                assert_eq!(
                    request.split_once("\r\n").unwrap().0,
                    format!("HEAD {path} HTTP/1.1")
                );
                assert!(request.contains(&format!("\r\nHost: {expected_authority}\r\n")));
                assert!(!request.contains("PRIVATE") && !request.contains("Authorization:"));
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let url = format!("http://user:PRIVATE@{url_host}:{}{suffix}", addr.port());
        let (prober, node_id) = test_prober("HEAD");
        let result = prober
            .probe_http(
                node_id,
                addr,
                &url,
                Duration::from_secs(2),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        assert!(
            matches!(&result.result, HttpProbeResult::WarmSuccess(_)),
            "{result:?}"
        );
        finish_server(server).await;
    }
}

#[tokio::test]
async fn configured_target_and_method_reach_the_server() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let first = read_request_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let second = read_request_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        [first, second]
    });
    let (prober, node_id) = test_prober("POST");

    let result = prober
        .probe_http(
            node_id,
            addr,
            &format!(
                "probe.invalid:{}/ready/check?region=west,192.0.2.1,2001:db8::1",
                addr.port()
            ),
            Duration::from_secs(1),
            honk_outbound::alive::ProbeCancellation::default(),
        )
        .await;

    let [first, second] = finish_server(server).await;
    assert!(
        matches!(&result.result, HttpProbeResult::WarmSuccess(_)),
        "{result:?}"
    );
    assert_eq!(
        first.lines().next(),
        Some("HEAD /ready/check?region=west HTTP/1.1")
    );
    assert_eq!(
        second.lines().next(),
        Some("POST /ready/check?region=west HTTP/1.1")
    );
    let authority = format!("host: probe.invalid:{}", addr.port());
    for request in [&first, &second] {
        assert!(
            request
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&authority)),
            "configured authority did not reach the server: {request:?}"
        );
    }
}

#[tokio::test]
async fn https_probe_starts_with_tls() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut content_type = [0u8; 1];
        stream.read_exact(&mut content_type).await.unwrap();
        content_type[0]
    });
    let (prober, node_id) = test_prober("HEAD");

    let result = prober
        .probe_http(
            node_id,
            addr,
            &format!("https://localhost:{}/secure", addr.port()),
            Duration::from_secs(1),
            honk_outbound::alive::ProbeCancellation::default(),
        )
        .await;

    let content_type = finish_server(server).await;
    assert!(matches!(
        &result.result,
        HttpProbeResult::ExchangeFailure(_)
    ));
    assert_eq!(content_type, 22, "TLS handshake record expected");
}

fn invalid_probe_nodes() -> Vec<Node> {
    let node = udp_test_node();
    let mut nil = node.clone();
    nil.id = uuid::Uuid::nil();
    let mut stale = node.clone();
    stale.port += 1;
    let mut intrinsic = node;
    intrinsic.port = 0;
    vec![nil, stale, intrinsic]
}

#[tokio::test]
async fn c27_http_rejects_invalid_nodes_before_dial() {
    for node in invalid_probe_nodes() {
        let original = udp_test_node();
        let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&[original]).unwrap(),
        )));
        let captured = Arc::new(std::sync::Mutex::new(None));
        let mut registry = ProxyRegistry::new();
        registry.register(honk_outbound::proxy::ProtocolEntry::new(
            node.protocol(),
            Arc::new(UdpTestHandler {
                mode: UdpTestMode::TcpCaptureTarget(captured.clone()),
            }),
        ));
        let config = Config {
            nodes: vec![node.clone()],
            ..Config::default()
        };
        let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            &[],
        ))));
        let prober = ProxyHttpProber::new(
            Arc::new(RwLock::new(Arc::new(config))),
            Arc::new(registry),
            generation,
            "HEAD".into(),
            manager,
        );
        let result = prober
            .probe_http(
                node.id,
                "127.0.0.1:9".parse().unwrap(),
                "http://127.0.0.1:9/",
                Duration::from_millis(50),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        assert!(matches!(result.result, HttpProbeResult::SetupFailure(_)));
        assert!(
            captured.lock().unwrap().is_none(),
            "invalid node reached TCP dial"
        );
    }
}

#[tokio::test]
async fn invalid_node_runtime_failure_records_unavailable_observation() {
    for node in invalid_probe_nodes() {
        let original = udp_test_node();
        let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&[original]).unwrap(),
        )));
        let captured = Arc::new(std::sync::Mutex::new(None));
        let mut registry = ProxyRegistry::new();
        registry.register(honk_outbound::proxy::ProtocolEntry::new(
            node.protocol(),
            Arc::new(UdpTestHandler {
                mode: UdpTestMode::TcpCaptureTarget(captured.clone()),
            }),
        ));
        let config = Config {
            nodes: vec![node.clone()],
            ..Config::default()
        };
        let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            &[],
        ))));
        let prober = ProxyHttpProber::new(
            Arc::new(RwLock::new(Arc::new(config))),
            Arc::new(registry),
            generation,
            "HEAD".into(),
            manager,
        );
        let result = prober
            .probe_http(
                node.id,
                "127.0.0.1:9".parse().unwrap(),
                "http://127.0.0.1:9/",
                Duration::from_millis(50),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        assert!(matches!(result.result, HttpProbeResult::SetupFailure(_)));
        assert!(
            captured.lock().unwrap().is_none(),
            "invalid node reached TCP dial"
        );
        let observation = result
            .observation
            .expect("invalid node must carry an unavailable observation");
        assert_eq!(observation.state, HealthState::Unavailable);
        assert_eq!(observation.measurement, HealthMeasurement::HttpHeaders);
        assert_eq!(observation.warmth, HealthWarmth::Unknown);
        assert_eq!(observation.latency, None);
    }
}

#[tokio::test]
async fn c27_udp_rejects_invalid_nodes_without_data_path() {
    for node in invalid_probe_nodes() {
        let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&[udp_test_node()]).unwrap(),
        )));
        let captured = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(UdpTestHandler {
            mode: UdpTestMode::UdpCaptureTarget(captured.clone()),
        });
        let mut registry = ProxyRegistry::new();
        registry.register(
            honk_outbound::proxy::ProtocolEntry::new(node.protocol(), handler.clone())
                .with_packet(handler),
        );
        let config = Config {
            nodes: vec![node.clone()],
            ..Config::default()
        };
        let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            &[],
        ))));
        let target: SocketAddr = "127.0.0.1:5301".parse().unwrap();
        let prober = ProxyUdpProber::new(
            Arc::new(RwLock::new(Arc::new(config))),
            Arc::new(registry),
            generation,
            Arc::new(StatsManager::new()),
            UdpDnsProbeTarget::new(vec![target.to_string()], None),
            None,
            manager,
        );
        let result = prober
            .probe_udp(
                node.id,
                Duration::from_millis(50),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        assert!(matches!(result.dns, Some(Err(_))));
        assert!(result.data_path.is_none());
        assert!(
            captured.lock().unwrap().is_none(),
            "invalid node reached UDP dial"
        );
    }
}

#[tokio::test]
async fn udp_capability_and_policy_gates_skip_target_resolution_and_health_feedback() {
    for udp_disabled in [false, true] {
        let mut node = udp_test_node();
        node.name = "vision-vless".into();
        node.outbound = honk_config::node::OutboundConfig::Vless(honk_config::node::VlessConfig {
            uuid: Some("00000000-0000-4000-8000-000000000001".into()),
            network: udp_disabled.then(|| "tcp".into()),
            flow: Some("xtls-rprx-vision".into()),
            multiplex: honk_config::node::VlessMultiplex::xray(
                -1,
                -1,
                honk_config::node::Udp443Policy::Reject,
            ),
            tls: honk_config::node::TlsOptions {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        });
        node.id = node.derive_id();
        let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&[udp_test_node()]).unwrap(),
        )));
        let captured = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(UdpTestHandler {
            mode: UdpTestMode::UdpCaptureTarget(captured.clone()),
        });
        let mut registry = ProxyRegistry::new();
        registry.register(
            honk_outbound::proxy::ProtocolEntry::new(node.protocol(), handler.clone())
                .with_packet(handler),
        );
        let config = Config {
            nodes: vec![node.clone()],
            ..Config::default()
        };
        let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            std::slice::from_ref(&node),
        ))));
        let resolver: crate::outbound::ResolveHook = Arc::new(|_, _| {
            panic!("policy-denied DNS target must not be resolved");
        });
        let prober = ProxyUdpProber::new(
            Arc::new(RwLock::new(Arc::new(config))),
            Arc::new(registry),
            generation,
            Arc::new(StatsManager::new()),
            UdpDnsProbeTarget::new(vec!["denied.example:443".into()], Some(resolver.clone())),
            Some(Arc::new(QuicScoreProbeTarget::new(
                "https://denied.example/".into(),
                Some(resolver),
                Arc::default(),
            ))),
            manager,
        );

        let outcome = prober
            .probe_udp(
                node.id,
                Duration::from_millis(50),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;

        assert!(outcome.dns.is_none());
        assert!(outcome.data_path.is_none());
        assert!(captured.lock().unwrap().is_none());
    }
}

#[tokio::test]
async fn c27_urltest_propagates_admission_before_dial() {
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(&[udp_test_node()]).unwrap(),
    );
    let captured = Arc::new(std::sync::Mutex::new(None));
    let handler = UdpTestHandler {
        mode: UdpTestMode::TcpCaptureTarget(captured.clone()),
    };
    for node in invalid_probe_nodes() {
        let result = honk_outbound::urltest::urltest_node_in_generation_with_feedback(
            &generation,
            &node,
            &handler,
            None,
            "http://127.0.0.1:9/",
            Duration::from_millis(50),
            &GroupManager::new(&[], &[]),
            Default::default(),
            None,
        )
        .await;
        assert!(
            result
                .unwrap_err()
                .downcast_ref::<honk_outbound::runtime::RuntimeRegistryError>()
                .is_some()
        );
        assert!(captured.lock().unwrap().is_none());
    }
}

#[tokio::test]
async fn quic_target_refusal_is_retried_by_later_udp_probe() {
    use honk_outbound::proxy::PacketRejection;
    use std::sync::atomic::{AtomicUsize, Ordering};

    for rejection in [PacketRejection::Policy, PacketRejection::Capacity] {
        let node = udp_test_node();
        let group = Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: vec![node.id],
            ..Default::default()
        };
        let manager = Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            std::slice::from_ref(&group),
            std::slice::from_ref(&node),
        ))));
        let generation = Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
                .unwrap(),
        )));
        let dials = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(UdpTestHandler {
            mode: UdpTestMode::CountDialError {
                dials: dials.clone(),
            },
        });
        let mut registry = ProxyRegistry::new();
        registry
            .register(ProtocolEntry::new(node.protocol(), handler.clone()).with_packet(handler));
        let resolutions = Arc::new(AtomicUsize::new(0));
        let resolver: crate::outbound::ResolveHook = {
            let resolutions = resolutions.clone();
            Arc::new(move |_, port| {
                let attempt = resolutions.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if attempt < 2 {
                        Err(anyhow::Error::new(rejection).context("target resolution refused"))
                    } else {
                        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
                    }
                })
            })
        };
        let target = QuicScoreProbeTarget::new(
            "https://quic.example:9443/".into(),
            Some(resolver),
            Arc::default(),
        );
        let error = target.resolve().await.err().expect("initial refusal");
        assert!(honk_outbound::proxy::is_packet_rejection(&error));
        let prober = ProxyUdpProber::new(
            Arc::new(RwLock::new(Arc::new(Config {
                nodes: vec![node.clone()],
                groups: vec![group],
                ..Default::default()
            }))),
            Arc::new(registry),
            generation,
            Arc::new(StatsManager::new()),
            UdpDnsProbeTarget::new(vec!["127.0.0.1:53".into()], None),
            Some(Arc::new(target)),
            manager,
        );

        let first = prober
            .probe_udp(
                node.id,
                Duration::from_secs(1),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        let error = first
            .data_path
            .expect("refusal must propagate")
            .unwrap_err();
        assert!(honk_outbound::proxy::is_packet_rejection(&error));
        assert_eq!(dials.load(Ordering::SeqCst), 1, "only DNS was dialed");

        let second = prober
            .probe_udp(
                node.id,
                Duration::from_secs(1),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        let error = second.data_path.expect("QUIC must be retried").unwrap_err();
        assert!(!honk_outbound::proxy::is_packet_rejection(&error));
        assert_eq!(resolutions.load(Ordering::SeqCst), 3);
        assert_eq!(dials.load(Ordering::SeqCst), 3, "DNS and QUIC were dialed");
    }
}

#[tokio::test]
async fn native_health_distinguishes_connect_and_http_for_duplicate_names() {
    use honk_outbound::alive::{AliveDialerSet, HealthState, HealthWarmth};
    struct NodeEndpoint;
    #[async_trait::async_trait]
    impl TcpOutbound for NodeEndpoint {
        async fn dial(
            &self,
            node: &Node,
            target: SocketAddr,
            _: Option<&str>,
            _: Duration,
        ) -> anyhow::Result<ProxyStream> {
            Ok(ProxyStream {
                stream: Box::new(tokio::net::TcpStream::connect(&node.address).await?),
                target_addr: target,
                target_domain: None,
            })
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut prober, _) = test_prober("HEAD");
    let mut node = prober.config.read().await.nodes[0].clone();
    node.address = addr.to_string();
    node.port = addr.port();
    node.id = node.derive_id();
    let mut duplicate = node.clone();
    duplicate.port = other.local_addr().unwrap().port();
    duplicate.address = other.local_addr().unwrap().to_string();
    duplicate.id = duplicate.derive_id();
    let nodes = vec![duplicate, node.clone()];
    prober.runtime_registry = Arc::new(parking_lot::RwLock::new(Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(&nodes).unwrap(),
    )));
    prober.config = Arc::new(RwLock::new(Arc::new(Config {
        nodes,
        ..Config::default()
    })));
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(node.protocol(), Arc::new(NodeEndpoint)));
    prober.proxy_registry = Arc::new(registry);
    let alive = AliveDialerSet::new();
    alive.enable_health_history();
    alive.register_node(node.id, node.name.clone(), node.address.clone());
    let before = std::time::SystemTime::now();
    assert!(alive.probe_node(node.id, Duration::from_secs(1)).await);
    drop(listener.accept().await.unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            read_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
    });
    alive
        .set_http_probe(Arc::new(prober), format!("http://{addr}/"), "HEAD".into())
        .await;
    assert!(alive.probe_node(node.id, Duration::from_secs(1)).await);
    finish_server(server).await;
    let samples = alive.health_observations(node.id);
    assert_eq!(samples.len(), 2);
    for sample in &samples {
        assert_eq!(sample.ip_version, IpVersion::V4);
        assert_eq!(sample.state, HealthState::Healthy);
        assert!(sample.latency.is_some());
        assert!(sample.observed_at >= before);
    }
    assert!(
        samples
            .iter()
            .any(|sample| sample.measurement == HealthMeasurement::TcpConnect
                && sample.warmth == HealthWarmth::Cold)
    );
    assert!(samples.iter().any(
        |sample| sample.measurement == HealthMeasurement::HttpHeaders
            && sample.warmth == HealthWarmth::Unknown
    ));
    assert_eq!(alive.health_observations(node.id), samples);
    assert!(!alive.probe_node(node.id, Duration::from_millis(50)).await);
    let failed = alive
        .health_observations(node.id)
        .into_iter()
        .find(|sample| sample.measurement == HealthMeasurement::HttpHeaders)
        .unwrap();
    assert_eq!(failed.state, HealthState::Unavailable);
    assert_eq!(failed.latency, None);
    assert_eq!(failed.error, Some("probe_failed"));
}

#[tokio::test]
async fn native_udp_dns_records_only_the_actual_target_family() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let mut buf = [0; 512];
        let (len, source) = server.recv_from(&mut buf).await.unwrap();
        buf[2] |= 0x80;
        server.send_to(&buf[..len], source).await.unwrap();
    });
    let node = Config::builtin_direct_node();
    let handler = Arc::new(honk_outbound::proxy::direct::DirectHandler::new());
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(node.protocol(), handler.clone()).with_packet(handler));
    let prober = ProxyUdpProber::new(
        Arc::new(RwLock::new(Arc::new(Config {
            nodes: vec![node.clone()],
            ..Config::default()
        }))),
        Arc::new(registry),
        Arc::new(parking_lot::RwLock::new(Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
                .unwrap(),
        ))),
        Arc::new(StatsManager::new()),
        UdpDnsProbeTarget::new(vec![target.to_string()], None),
        None,
        Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            std::slice::from_ref(&node),
        )))),
    );
    let before = std::time::SystemTime::now();
    let result = prober
        .probe_udp(
            node.id,
            Duration::from_secs(1),
            honk_outbound::alive::ProbeCancellation::default(),
        )
        .await;
    finish_server(peer).await;
    let sample = result.observations[0].unwrap();
    assert_eq!(sample.measurement, HealthMeasurement::DnsRoundTrip);
    assert_eq!(sample.ip_version, IpVersion::V4);
    assert!(sample.observed_at >= before);
    assert!(sample.latency.unwrap() <= result.dns.unwrap().unwrap());
    assert!(result.observations[1].is_none());
}

#[tokio::test]
async fn health_shutdown_closes_real_http_probe_without_failure_evidence() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (prober, node) = test_prober("HEAD");
        let alive = Arc::new(AliveDialerSet::new());
        alive.enable_health_history();
        alive.register_node(node, "probe".into(), addr.to_string());
        alive
            .set_http_probe(Arc::new(prober), format!("http://{addr}/"), "HEAD".into())
            .await;
        let request = tokio::spawn({
            let alive = Arc::clone(&alive);
            async move { alive.probe_node(node, Duration::from_secs(30)).await }
        });
        let (mut peer, _) = listener.accept().await.unwrap();
        read_request_head(&mut peer).await;
        alive.shutdown_health_checks().await.unwrap();
        assert!(!request.await.unwrap());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(alive.health_observations(node).is_empty());
        assert!(
            alive
                .get_probe_history(node, ProbeDomain::Tcp, IpVersion::V4)
                .is_empty()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disabled_quic_probes_are_reported_while_a_score_group_needs_them() {
    use crate::degradations::{Component, Degradations};
    let degradations = Arc::new(Degradations::default());
    let reason = || {
        degradations
            .get(Component::QuicProbe)
            .map(|issue| issue.reason)
    };

    let plain = QuicScoreProbeTarget::new(
        "http://quic.example/".into(),
        None,
        Arc::clone(&degradations),
    );
    assert_eq!(reason(), Some("unsupported_url"));
    // A reload that drops the last Score group clears it; one that adds a
    // Score group back reports it again.
    plain.set_needed(false);
    assert_eq!(reason(), None);
    plain.set_needed(true);
    assert_eq!(reason(), Some("unsupported_url"));
    drop(plain);

    let unresolved: crate::outbound::ResolveHook =
        Arc::new(|_, _| Box::pin(async { Err(anyhow::anyhow!("no answer")) }));
    let target = QuicScoreProbeTarget::new(
        "https://quic.example/".into(),
        Some(unresolved),
        Arc::clone(&degradations),
    );
    assert!(target.resolve().await.unwrap().is_none());
    assert_eq!(reason(), Some("resolution_failed"));
    target.set_needed(false);
    assert_eq!(reason(), None);
    assert!(target.resolve().await.unwrap().is_none());
    assert_eq!(reason(), None, "an unneeded target stays unlisted");

    let literal = QuicScoreProbeTarget::new(
        "https://127.0.0.1:9443/".into(),
        None,
        Arc::clone(&degradations),
    );
    assert!(literal.resolve().await.unwrap().is_some());
    assert_eq!(reason(), None);
}

/// Loopback stand-in for a detour leg: the rider dials the target directly,
/// but rides its own detour when the caller names one; the front answers on
/// its own server address, the way dialing a real front reaches its listener.
struct DetourLoopbackOutbound {
    front_dials: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl TcpOutbound for DetourLoopbackOutbound {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        // Only the front node is dialed for its own server; every other node
        // dials the target it was asked for.
        let addr = if node.name == "front" {
            self.front_dials
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            node.address.parse()?
        } else {
            target
        };
        Ok(ProxyStream {
            stream: Box::new(tokio::net::TcpStream::connect(addr).await?),
            target_addr: addr,
            target_domain: target_domain.map(str::to_owned),
        })
    }

    async fn dial_runtime_detoured(
        &self,
        _runtime: Arc<honk_outbound::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        detour: &Arc<honk_outbound::proxy::detour::DetourPath>,
    ) -> anyhow::Result<ProxyStream> {
        let stream = detour
            .connect(
                target,
                connect_timeout,
                &honk_outbound::proxy::detour::DetourDialCtx::root(connect_timeout),
            )
            .await?;
        Ok(ProxyStream {
            stream,
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }
}

/// Loopback HTTP peer: accepts one connection and answers 204 to every
/// request head until the peer closes.
async fn detour_probe_peer() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        loop {
            let mut byte = [0];
            if stream.read_exact(&mut byte).await.is_err() {
                return;
            }
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                if stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                buf.clear();
            }
        }
    });
    (addr, task)
}

/// A port nothing listens on: bind, take the address, drop the listener.
async fn closed_loopback_port() -> SocketAddr {
    tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

fn detour_probe_nodes(front_addr: SocketAddr) -> (Node, Node) {
    let mut rider = Node {
        name: "rider".into(),
        address: "127.0.0.1:1".into(),
        host: "127.0.0.1".into(),
        port: 1,
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        ..Node::default()
    };
    rider.id = rider.derive_id();
    let mut front = Node {
        name: "front".into(),
        address: front_addr.to_string(),
        host: "127.0.0.1".into(),
        port: front_addr.port(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        ..Node::default()
    };
    front.id = front.derive_id();
    (rider, front)
}

async fn detour_probe_setup(
    front_up: bool,
    bind: bool,
) -> (
    ProxyHttpProber,
    uuid::Uuid,
    SocketAddr,
    tokio::task::JoinHandle<()>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let (peer_addr, peer) = detour_probe_peer().await;
    let front_addr = if front_up {
        peer_addr
    } else {
        closed_loopback_port().await
    };
    let (rider, front) = detour_probe_nodes(front_addr);
    let nodes = vec![rider.clone(), front.clone()];
    let front_dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(
        NodeProtocol::Socks5,
        Arc::new(DetourLoopbackOutbound {
            front_dials: Arc::clone(&front_dials),
        }),
    ));
    let registry = Arc::new(registry);
    let generation =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&nodes).unwrap());
    if bind {
        let path = honk_outbound::proxy::detour::DetourPath::new(
            Arc::clone(&registry),
            Arc::clone(&generation),
            front.id,
            NodeProtocol::Socks5,
        );
        assert!(generation.bind_detour(rider.id, Arc::new(path)));
    }
    let mut config = Config {
        nodes: nodes.clone(),
        ..Config::default()
    };
    config.global.tcp_check_url = vec![format!("http://{peer_addr}/")];
    let prober = ProxyHttpProber::new(
        Arc::new(RwLock::new(Arc::new(config))),
        Arc::clone(&registry),
        Arc::new(parking_lot::RwLock::new(Arc::clone(&generation))),
        "HEAD".into(),
        Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            &nodes,
        )))),
    );
    (prober, rider.id, peer_addr, peer, front_dials)
}

async fn probe_rider(
    prober: &ProxyHttpProber,
    rider_id: uuid::Uuid,
    peer_addr: SocketAddr,
) -> HttpProbeResult {
    prober
        .probe_http(
            rider_id,
            peer_addr,
            &format!("http://{peer_addr}/"),
            Duration::from_secs(2),
            Default::default(),
        )
        .await
        .result
}

#[tokio::test]
async fn http_probe_rides_own_detour_when_front_answers() {
    let (prober, rider_id, peer_addr, peer, front_dials) = detour_probe_setup(true, true).await;
    let result = probe_rider(&prober, rider_id, peer_addr).await;
    peer.abort();
    assert!(
        matches!(result, HttpProbeResult::WarmSuccess(_)),
        "probe through a live front must succeed, got {result:?}"
    );
    assert_eq!(
        front_dials.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "probe must reach the peer through the front, not directly"
    );
}

/// A probe that cannot get through the node's own front is reported as a
/// front failure with no observation: the front is what failed, and charging
/// it to the node is what marked healthy riders dead.
#[tokio::test]
async fn http_probe_reports_a_dead_own_detour_as_a_front_failure() {
    let (prober, rider_id, peer_addr, peer, _) = detour_probe_setup(false, true).await;
    let outcome = prober
        .probe_http(
            rider_id,
            peer_addr,
            &format!("http://{peer_addr}/"),
            Duration::from_secs(2),
            Default::default(),
        )
        .await;
    peer.abort();
    assert!(
        matches!(outcome.result, HttpProbeResult::FrontFailure(_)),
        "a dead front must be reported as a front failure, got {:?}",
        outcome.result
    );
    assert!(
        outcome.observation.is_none(),
        "a front failure is no observation about the node"
    );
}

#[tokio::test]
async fn http_probe_without_detour_ignores_down_front() {
    let (prober, rider_id, peer_addr, peer, _) = detour_probe_setup(false, false).await;
    let result = probe_rider(&prober, rider_id, peer_addr).await;
    peer.abort();
    assert!(
        matches!(result, HttpProbeResult::WarmSuccess(_)),
        "unbound probe must still dial direct, got {result:?}"
    );
}

/// A warmable handler that always fails the dial phase, standing in for an
/// unreachable node's AnyTLS session establishment.
struct RejectingWarmable;

#[async_trait::async_trait]
impl WarmableOutbound for RejectingWarmable {
    async fn warm(
        &self,
        _runtime: Arc<honk_outbound::runtime::NodeRuntime>,
        _connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("warm rejected"))
    }
}

#[tokio::test]
async fn warmup_failure_records_unavailable_observation() {
    // AnyTLS warms its session pool for every Session probe (pooled
    // supports_warm), so the stub warmable is actually invoked; a Socks5
    // node would skip warmup entirely and never reach this branch.
    let mut node = Node {
        name: "warmup-fail-anytls".into(),
        address: "127.0.0.1:1".into(),
        host: "127.0.0.1".into(),
        port: 1,
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::AnyTLS),
        ..Node::default()
    };
    node.id = node.derive_id();
    let config = Config {
        nodes: vec![node.clone()],
        ..Default::default()
    };
    let manager = Arc::new(GroupManager::new(&config.groups, &config.nodes));
    let mut registry = ProxyRegistry::new();
    registry.register(
        ProtocolEntry::new(NodeProtocol::AnyTLS, Arc::new(LoopbackOutbound))
            .with_warmable(Arc::new(RejectingWarmable)),
    );
    let generation =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap());
    let prober = ProxyHttpProber::new(
        Arc::new(RwLock::new(Arc::new(config))),
        Arc::new(registry),
        Arc::new(parking_lot::RwLock::new(generation)),
        "HEAD".into(),
        Arc::new(parking_lot::RwLock::new(Arc::clone(&manager))),
    );
    let outcome = prober
        .probe_http(
            node.id,
            "127.0.0.1:80".parse().unwrap(),
            "http://127.0.0.1/",
            Duration::from_secs(2),
            Default::default(),
        )
        .await;
    assert!(
        matches!(outcome.result, HttpProbeResult::SetupFailure(_)),
        "warmup failure must surface as SetupFailure, got {:?}",
        outcome.result
    );
    let observation = outcome
        .observation
        .expect("warmup failure must carry an unavailable observation");
    assert_eq!(observation.state, HealthState::Unavailable);
    assert_eq!(observation.warmth, HealthWarmth::Unknown);
    assert!(observation.latency.is_none());
}

/// One recorded dial: the target address and the domain override, if any.
type DialRecord = (SocketAddr, Option<String>);
/// Every dial a [`PinCapturingOutbound`] handled, in order.
type CapturedDials = Arc<std::sync::Mutex<Vec<DialRecord>>>;

/// Records every dial's target and domain override, refusing the V6 family
/// when asked (an IPv4-only node), then serves the probe from a local
/// listener standing in for the pinned address.
struct PinCapturingOutbound {
    dials: CapturedDials,
    serve: SocketAddr,
    refuse_v6: bool,
}

#[async_trait::async_trait]
impl TcpOutbound for PinCapturingOutbound {
    async fn dial(
        &self,
        _node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        self.dials
            .lock()
            .unwrap()
            .push((target, target_domain.map(str::to_owned)));
        if self.refuse_v6 && target.is_ipv6() {
            anyhow::bail!("network is unreachable");
        }
        Ok(ProxyStream {
            stream: Box::new(tokio::net::TcpStream::connect(self.serve).await?),
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }
}

fn pin_test_node() -> Node {
    let mut node = Node {
        name: "pin-probe-test".into(),
        address: "127.0.0.1:1".into(),
        host: "127.0.0.1".into(),
        port: 1,
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        ..Node::default()
    };
    node.id = node.derive_id();
    node
}

fn prober_with_tcp_outbound<T: TcpOutbound + 'static>(
    node: &Node,
    handler: Arc<T>,
    check_url: &str,
) -> ProxyHttpProber {
    let mut config = Config {
        nodes: vec![node.clone()],
        ..Config::default()
    };
    config.global.tcp_check_url = vec![check_url.into()];
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(node.protocol(), handler));
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(node)).unwrap(),
    );
    ProxyHttpProber::new(
        Arc::new(RwLock::new(Arc::new(config))),
        Arc::new(registry),
        Arc::new(parking_lot::RwLock::new(generation)),
        "HEAD".into(),
        Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
            &[],
            std::slice::from_ref(node),
        )))),
    )
}

#[tokio::test]
async fn health_http_probe_pins_non_direct_dials_to_requested_family_and_keeps_host() {
    let node = pin_test_node();
    let url = "http://www.gstatic.com/generate_204";
    for addr in [
        "198.51.100.10:80".parse::<SocketAddr>().unwrap(),
        "[2001:db8::10]:80".parse::<SocketAddr>().unwrap(),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serve = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..2 {
                let request = read_request_head(&mut stream).await;
                let host_line = request
                    .lines()
                    .find(|line| line.to_ascii_lowercase().starts_with("host:"))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                assert_eq!(
                    host_line.trim(),
                    "host: www.gstatic.com",
                    "check URL host must stay the HTTP Host header: {request:?}"
                );
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let dials = Arc::new(std::sync::Mutex::new(Vec::new()));
        let prober = prober_with_tcp_outbound(
            &node,
            Arc::new(PinCapturingOutbound {
                dials: Arc::clone(&dials),
                serve,
                refuse_v6: false,
            }),
            url,
        );
        let outcome = prober
            .probe_http(
                node.id,
                addr,
                url,
                Duration::from_secs(2),
                Default::default(),
            )
            .await;
        finish_server(server).await;
        assert!(
            matches!(outcome.result, HttpProbeResult::WarmSuccess(_)),
            "{addr}: {outcome:?}"
        );
        let dials = dials.lock().unwrap();
        assert_eq!(dials.len(), 1, "{addr}: {dials:?}");
        assert_eq!(
            dials[0].0, addr,
            "dial must use the exact address of the requested family"
        );
        assert_eq!(
            dials[0].1, None,
            "a domain override would let the node ignore the requested family"
        );
    }
}

#[tokio::test]
async fn ipv4_only_non_direct_node_records_v6_probe_as_unavailable() {
    let node = pin_test_node();
    let url = "http://www.gstatic.com/generate_204";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let serve = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            let _ = read_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
    });
    let dials = Arc::new(std::sync::Mutex::new(Vec::new()));
    let prober = prober_with_tcp_outbound(
        &node,
        Arc::new(PinCapturingOutbound {
            dials: Arc::clone(&dials),
            serve,
            refuse_v6: true,
        }),
        url,
    );
    let v4: SocketAddr = "198.51.100.10:80".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::10]:80".parse().unwrap();

    let healthy = prober
        .probe_http(node.id, v4, url, Duration::from_secs(2), Default::default())
        .await;
    finish_server(server).await;
    assert!(
        matches!(healthy.result, HttpProbeResult::WarmSuccess(_)),
        "{healthy:?}"
    );
    let healthy = healthy.observation.expect("V4 observation");
    assert_eq!(healthy.ip_version, IpVersion::V4);
    assert_eq!(healthy.state, HealthState::Healthy);

    let refused = prober
        .probe_http(node.id, v6, url, Duration::from_secs(2), Default::default())
        .await;
    assert!(
        matches!(refused.result, HttpProbeResult::ExchangeFailure(_)),
        "{refused:?}"
    );
    let refused = refused.observation.expect("V6 observation");
    assert_eq!(refused.ip_version, IpVersion::V6);
    assert_eq!(refused.state, HealthState::Unavailable);
    assert_eq!(refused.latency, None);

    let dials = dials.lock().unwrap();
    assert_eq!(dials.as_slice(), [(v4, None), (v6, None)]);
}

#[tokio::test]
async fn health_https_probe_pins_family_while_keeping_sni_domain() {
    let node = pin_test_node();
    let url = "https://www.gstatic.com/generate_204";
    for addr in [
        "198.51.100.10:443".parse::<SocketAddr>().unwrap(),
        "[2001:db8::10]:443".parse::<SocketAddr>().unwrap(),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serve = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 5];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 22, "TLS handshake record expected");
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut hello = vec![0u8; len];
            stream.read_exact(&mut hello).await.unwrap();
            hello
        });
        let dials = Arc::new(std::sync::Mutex::new(Vec::new()));
        let prober = prober_with_tcp_outbound(
            &node,
            Arc::new(PinCapturingOutbound {
                dials: Arc::clone(&dials),
                serve,
                refuse_v6: false,
            }),
            url,
        );
        let outcome = prober
            .probe_http(
                node.id,
                addr,
                url,
                Duration::from_secs(2),
                Default::default(),
            )
            .await;
        let hello = finish_server(server).await;
        assert!(
            hello
                .windows(b"www.gstatic.com".len())
                .any(|window| window == b"www.gstatic.com"),
            "the ClientHello SNI must stay the check URL host"
        );
        assert!(
            matches!(outcome.result, HttpProbeResult::ExchangeFailure(_)),
            "a peeked handshake that closes must fail: {outcome:?}"
        );
        let dials = dials.lock().unwrap();
        assert_eq!(dials.as_slice(), [(addr, None)]);
    }
}

#[tokio::test]
async fn score_quic_probe_pins_resolved_family_without_domain_override() {
    for pinned in [
        "203.0.113.7:9443".parse::<SocketAddr>().unwrap(),
        "[2001:db8::7]:9443".parse::<SocketAddr>().unwrap(),
    ] {
        let node = udp_test_node();
        let group = Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: vec![node.id],
            ..Default::default()
        };
        let captured = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(UdpTestHandler {
            mode: UdpTestMode::UdpCaptureTarget(captured.clone()),
        });
        let mut registry = ProxyRegistry::new();
        registry
            .register(ProtocolEntry::new(node.protocol(), handler.clone()).with_packet(handler));
        let resolver: crate::outbound::ResolveHook =
            Arc::new(move |_, _| Box::pin(async move { Ok(vec![pinned]) }));
        let target = Arc::new(QuicScoreProbeTarget::new(
            "https://www.gstatic.com:9443/generate_204".into(),
            Some(resolver),
            Arc::default(),
        ));
        let prober = ProxyUdpProber::new(
            Arc::new(RwLock::new(Arc::new(Config {
                nodes: vec![node.clone()],
                groups: vec![group.clone()],
                ..Default::default()
            }))),
            Arc::new(registry),
            Arc::new(parking_lot::RwLock::new(Arc::new(
                honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
                    .unwrap(),
            ))),
            Arc::new(StatsManager::new()),
            UdpDnsProbeTarget::new(vec!["127.0.0.1:53".into()], None),
            Some(target),
            Arc::new(parking_lot::RwLock::new(Arc::new(GroupManager::new(
                std::slice::from_ref(&group),
                std::slice::from_ref(&node),
            )))),
        );
        let outcome = prober
            .probe_udp(
                node.id,
                Duration::from_millis(200),
                honk_outbound::alive::ProbeCancellation::default(),
            )
            .await;
        assert!(
            outcome.data_path.is_some(),
            "the Score QUIC probe must run: {outcome:?}"
        );
        let captured = captured
            .lock()
            .unwrap()
            .clone()
            .expect("QUIC probe dial must be captured");
        assert_eq!(
            captured,
            (pinned, None),
            "QUIC probe must dial the pinned family address with no domain override"
        );
    }
}
