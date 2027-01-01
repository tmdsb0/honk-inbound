use super::*;

#[tokio::test]
async fn dns_wait_timeout_remains_retryable_with_free_admission() {
    // Bootstrap DNS is process-global; isolate it from parallel core tests.
    if crate::test_support::run_exact_in_child(
        "HONK_DIAL_DNS_TIMEOUT_CHILD",
        "control::connection::tcp::dial_permit_scope_tests::dns_wait_timeout_remains_retryable_with_free_admission",
    ) {
        return;
    }

    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let mut node = Node {
        name: "dns-wait".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: "pending.invalid".into(),
        port: 1080,
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[node.clone()], 1, None)
            .unwrap()
            .0,
    );
    let control = crate::control::tests::support::control_plane(Config {
        nodes: vec![node.clone()],
        ..Default::default()
    });
    let handle = control.spawn_handle();
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    honk_outbound::bootstrap::set_global(honk_outbound::bootstrap::BootstrapResolver::parse(
        &dns.local_addr().unwrap().to_string(),
    ));
    let candidates = [&node];
    #[cfg(feature = "native-api")]
    let selection_chains = HashMap::new();
    #[cfg(feature = "native-api")]
    let observation = ConnectionObservation::default();
    let score_group = honk_config::group::Group {
        name: "score".into(),
        policy: honk_config::group::GroupPolicy::Score,
        nodes: vec![node.id],
        ..Default::default()
    };
    let manager = crate::group::GroupManager::new(&[score_group], std::slice::from_ref(&node));
    let feedback = HashMap::from([(
        node.id,
        manager
            .feedback_for_group_node(
                "score",
                node.id,
                tcp_score_context(target, None, IpVersion::V4),
            )
            .unwrap()
            .business(),
    )]);
    let (result, ()) = tokio::join!(
        handle.race_candidates(
            &candidates,
            target,
            None,
            "score",
            crate::stats::OutboundKind::Group,
            None,
            Duration::from_millis(100),
            tokio::time::Instant::now() + Duration::from_secs(10),
            Arc::clone(&generation),
            IpVersion::V4,
            &feedback,
            false,
            None,
            #[cfg(feature = "native-api")]
            &selection_chains,
            #[cfg(feature = "native-api")]
            &observation,
        ),
        async {
            let mut packet = [0; 512];
            tokio::time::timeout(Duration::from_secs(1), dns.recv_from(&mut packet))
                .await
                .expect("the candidate must reach bootstrap DNS")
                .unwrap();
            assert_eq!(manager.score_state().root_business_starts(), 1);
            assert_eq!(
                manager
                    .score_budget_counters("score", SelectionNetwork::Tcp)
                    .business_starts,
                1
            );
            let permit =
                tokio::time::timeout(Duration::from_millis(100), generation.acquire_dial_permit())
                    .await
                    .expect("physical admission must remain available during DNS");
            drop(permit);
        }
    );
    assert!(
        matches!(result, Ok(None)),
        "DNS timeout must remain an ordinary failed attempt, not terminal Capacity"
    );
}

#[tokio::test]
async fn ready_pool_hit_does_not_wait_for_physical_dial_permit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });
    let tcp = tokio::net::TcpStream::connect(server_addr).await.unwrap();
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let mut node = Node {
        name: "ready-socks".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: server_addr.ip().to_string(),
        port: server_addr.port(),
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[node.clone()], 1, None)
            .unwrap()
            .0,
    );
    let _held = generation.acquire_dial_permit().await;
    let pool = ConnectionPool::new();
    let key = ConnectionPool::ready_key(generation.generation(), node.id, target, None);
    pool.deposit_ready(
        generation.generation(),
        &key,
        crate::proxy::ProxyStream {
            stream: Box::new(tcp),
            target_addr: target,
            target_domain: None,
        },
    )
    .await;
    let registry = ProxyRegistry::default_resolver().unwrap();
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started_on_dial = Arc::clone(&started);

    let (stream, fresh) = tokio::time::timeout(
        Duration::from_millis(100),
        ControlPlaneHandle::dial_pooled(
            &registry,
            &pool,
            &generation,
            &node,
            (target, None),
            Duration::from_secs(1),
            None,
            &generation.dial_scope(move || {
                started_on_dial.store(true, std::sync::atomic::Ordering::Release)
            }),
            None,
            &honk_outbound::proxy::detour::DetourDialCtx::root(Duration::from_secs(1)),
        ),
    )
    .await
    .expect("ready stream must bypass an exhausted physical-dial gate")
    .unwrap();
    assert!(started.load(std::sync::atomic::Ordering::Acquire));
    assert!(
        !fresh,
        "a ready-pool acquire performs no network round trip"
    );

    drop(stream);
    server.abort();
}

#[tokio::test]
async fn feedback_does_not_start_while_waiting_for_dial_admission() {
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let mut node = Node {
        name: "blocked-socks".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: "127.0.0.1".into(),
        port: 9,
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[node.clone()], 1, None)
            .unwrap()
            .0,
    );
    let _held = generation.acquire_dial_permit().await;
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started_on_dial = Arc::clone(&started);

    let result = tokio::time::timeout(
        Duration::from_millis(20),
        ControlPlaneHandle::dial_pooled(
            &ProxyRegistry::default_resolver().unwrap(),
            &ConnectionPool::new(),
            &generation,
            &node,
            (target, None),
            Duration::from_secs(1),
            None,
            &generation.dial_scope(move || {
                started_on_dial.store(true, std::sync::atomic::Ordering::Release)
            }),
            None,
            &honk_outbound::proxy::detour::DetourDialCtx::root(Duration::from_secs(1)),
        ),
    )
    .await;

    assert!(result.is_err());
    assert!(!started.load(std::sync::atomic::Ordering::Acquire));

    let mut alternate = node.clone();
    alternate.name = "alternate".into();
    alternate.port += 1;
    alternate.id = alternate.derive_id();
    let nodes = [node.clone(), alternate];
    let group = honk_config::group::Group {
        name: "score".into(),
        policy: honk_config::group::GroupPolicy::Score,
        nodes: nodes.iter().map(|node| node.id).collect(),
        ..Default::default()
    };
    let control = crate::control::tests::support::control_plane(Config {
        nodes: nodes.to_vec(),
        groups: vec![group],
        ..Default::default()
    });
    let handle = control.spawn_handle();
    let manager = handle.group_manager.read().clone();
    let context = tcp_score_context(target, None, IpVersion::V4);
    let feedback = manager.feedback_for_node(node.id, context.clone()).unwrap();
    for _ in 0..2 {
        let feedback = HashMap::from([(node.id, feedback.business())]);
        let result = handle
            .race_candidates(
                &[&node],
                target,
                None,
                "score",
                crate::stats::OutboundKind::Group,
                None,
                Duration::from_millis(5),
                tokio::time::Instant::now() + Duration::from_secs(1),
                Arc::clone(&generation),
                IpVersion::V4,
                &feedback,
                false,
                None,
                #[cfg(feature = "native-api")]
                &HashMap::new(),
                #[cfg(feature = "native-api")]
                &ConnectionObservation::default(),
            )
            .await;
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("unstarted admission expiry must be terminal, not retryable"),
        };
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Capacity)
        );
    }
    assert!(
        !handle
            .alive_set
            .is_failure_demoted(node.id, ProbeDomain::Tcp, IpVersion::V4)
    );
    assert_eq!(
        manager.selection_plan_for_target("score", &context).entries[0]
            .node
            .id,
        node.id,
        "unstarted waits must not train failure evidence or explore an alternate"
    );
}

#[test]
fn retired_runtime_errors_are_neutral() {
    let generation = honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
        .unwrap()
        .0;
    generation.begin_retirement();

    assert_eq!(
        score_runtime_outcome(&generation, &anyhow::anyhow!("retired")),
        crate::group::ScoreOutcome::Shutdown
    );
}

#[test]
fn retired_generation_dial_failures_do_not_poison_health() {
    let live_generation =
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
            .unwrap()
            .0;
    let retired_generation =
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
            .unwrap()
            .0;
    retired_generation.begin_retirement();
    let live = honk_outbound::alive::AliveDialerSet::new();
    let retired = honk_outbound::alive::AliveDialerSet::new();
    let node_id = uuid::Uuid::new_v4();

    for _ in 0..50 {
        report_dial_failure_if_current(
            &live_generation,
            &live,
            node_id,
            ProbeDomain::DataUdp,
            IpVersion::V4,
        );
        report_dial_failure_if_current(
            &retired_generation,
            &retired,
            node_id,
            ProbeDomain::DataUdp,
            IpVersion::V4,
        );
    }

    // The live generation records every traffic failure (and leaves liveness
    // to the emergency probe); the retired generation records nothing.
    assert_eq!(
        live.get_probe_history(node_id, ProbeDomain::DataUdp, IpVersion::V4)
            .len(),
        50
    );
    assert!(live.is_alive_for(node_id, ProbeDomain::DataUdp, IpVersion::V4));
    assert!(
        retired
            .get_probe_history(node_id, ProbeDomain::DataUdp, IpVersion::V4)
            .is_empty()
    );
    assert!(retired.is_alive_for(node_id, ProbeDomain::DataUdp, IpVersion::V4));
}

struct HeldMarkedDirect {
    marks: tokio::sync::mpsc::UnboundedSender<u32>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl honk_outbound::proxy::TcpOutbound for HeldMarkedDirect {
    async fn dial(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _domain: Option<&str>,
        _timeout: Duration,
    ) -> anyhow::Result<crate::proxy::ProxyStream> {
        anyhow::bail!("a routed direct flow must dial through its captured runtime")
    }

    async fn dial_runtime_marked(
        &self,
        _runtime: Arc<honk_outbound::runtime::NodeRuntime>,
        target: SocketAddr,
        _domain: Option<&str>,
        _timeout: Duration,
        mark: honk_outbound::proxy::DirectMark,
    ) -> anyhow::Result<crate::proxy::ProxyStream> {
        self.marks.send(mark.get()).unwrap();
        self.release.notified().await;
        Ok(crate::proxy::ProxyStream {
            stream: Box::new(tokio::io::duplex(1).0),
            target_addr: target,
            target_domain: None,
        })
    }
}

#[tokio::test]
async fn marked_direct_dial_skips_bare_pool_and_rejects_retired_completion() {
    let node = Config::builtin_direct_node();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(
            std::slice::from_ref(&node),
            1,
            None,
        )
        .unwrap()
        .0,
    );
    let (marks, mut dialed) = tokio::sync::mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let mut registry = ProxyRegistry::new();
    registry.register(honk_outbound::proxy::ProtocolEntry::new(
        NodeProtocol::Direct,
        Arc::new(HeldMarkedDirect {
            marks,
            release: Arc::clone(&release),
        }),
    ));
    let pool = ConnectionPool::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unmarked = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer, _) = listener.accept().await.unwrap();
    assert!(
        pool.deposit_tcp(&format!("{}:{}", node.host(), node.port), unmarked)
            .await
    );
    let scope = generation.dial_scope(|| {});
    // A join! arm borrows the context across the await, so the root needs a
    // named binding: a temporary would be dropped while still in use.
    let dial_ctx = honk_outbound::proxy::detour::DetourDialCtx::root(Duration::from_secs(1));

    let (result, ()) = tokio::join!(
        ControlPlaneHandle::dial_pooled(
            &registry,
            &pool,
            &generation,
            &node,
            ("192.0.2.1:443".parse().unwrap(), None),
            Duration::from_secs(1),
            honk_outbound::proxy::DirectMark::new(0x321),
            &scope,
            None,
            &dial_ctx,
        ),
        async {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), dialed.recv())
                    .await
                    .expect("a marked direct dial must reach the registered handler"),
                Some(0x321)
            );
            generation.begin_retirement();
            release.notify_one();
        }
    );
    assert!(
        result.is_err(),
        "a direct stream completed after retirement must not be published"
    );
}

fn detour_socks5_node(name: &str, address: &str, port: u16) -> Node {
    let mut node = Node {
        name: name.into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: address.into(),
        port,
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

// One race through the `ride-group` group, asserting every candidate failed
// without a terminal error: a setup failure must surface as `Ok(None)`.
async fn assert_ride_race_fails(
    handle: &ControlPlaneHandle,
    ride: &Node,
    generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    target: SocketAddr,
) {
    let result = handle
        .race_candidates(
            &[ride],
            target,
            None,
            "ride-group",
            crate::stats::OutboundKind::Group,
            None,
            Duration::from_millis(100),
            tokio::time::Instant::now() + Duration::from_secs(10),
            Arc::clone(generation),
            IpVersion::V4,
            &HashMap::new(),
            false,
            None,
            #[cfg(feature = "native-api")]
            &HashMap::new(),
            #[cfg(feature = "native-api")]
            &ConnectionObservation::default(),
        )
        .await;
    assert!(
        matches!(result, Ok(None)),
        "a rider on an empty detour group must fail every candidate, not error"
    );
}

/// A detour that never reached a front — here the group names no node at all —
/// is nobody's health evidence: not the front's (there is none) and above all
/// not the rider's, whose own path may be perfectly fine.
#[tokio::test]
async fn detour_setup_failure_never_charges_the_rider_on_tcp_dial() {
    let ride = detour_socks5_node("ride", "127.0.0.1", 1080);
    let ride_group = honk_config::group::Group {
        name: "ride-group".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![ride.id],
        detour: Some("empty".into()),
        ..Default::default()
    };
    let empty_group = honk_config::group::Group {
        name: "empty".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![],
        ..Default::default()
    };
    let control = crate::control::tests::support::control_plane(Config {
        nodes: vec![ride.clone()],
        groups: vec![ride_group, empty_group],
        ..Default::default()
    });
    let handle = control.spawn_handle();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(
            std::slice::from_ref(&ride),
            1,
            None,
        )
        .unwrap()
        .0,
    );
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    assert!(
        !handle
            .alive_set
            .is_failure_demoted(ride.id, ProbeDomain::Tcp, IpVersion::V4),
        "a fresh rider carries no strike"
    );
    // Well past the two-failure strike threshold and the traffic-failure
    // threshold: a front that cannot be set up must never cost the rider.
    for _ in 0..8 {
        assert_ride_race_fails(&handle, &ride, &generation, target).await;
    }
    assert!(
        !handle
            .alive_set
            .is_failure_demoted(ride.id, ProbeDomain::Tcp, IpVersion::V4),
        "a detour setup failure must never strike-demote the rider"
    );
    assert!(
        handle
            .alive_set
            .is_alive_for(ride.id, ProbeDomain::Tcp, IpVersion::V4),
        "a detour setup failure must never mark the rider dead"
    );
}

#[tokio::test]
async fn detour_hop_failure_still_demotes_front_not_rider_on_tcp_dial() {
    let ride = detour_socks5_node("ride", "127.0.0.1", 1080);
    let front = detour_socks5_node("front", "127.0.0.1", 9);
    let ride_group = honk_config::group::Group {
        name: "ride-group".into(),
        policy: honk_config::group::GroupPolicy::Selector,
        nodes: vec![ride.id],
        detour: Some("front".into()),
        ..Default::default()
    };
    let control = crate::control::tests::support::control_plane(Config {
        nodes: vec![ride.clone(), front.clone()],
        groups: vec![ride_group],
        ..Default::default()
    });
    let handle = control.spawn_handle();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(
            &[ride.clone(), front.clone()],
            1,
            None,
        )
        .unwrap()
        .0,
    );
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    assert_ride_race_fails(&handle, &ride, &generation, target).await;
    // Failures inside the 2s coalescing window count once, so the second
    // failure must cross the window to complete the strike streak.
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert_ride_race_fails(&handle, &ride, &generation, target).await;
    assert!(
        handle
            .alive_set
            .is_failure_demoted(front.id, ProbeDomain::Tcp, IpVersion::V4),
        "a hop-tagged front failure must strike-demote the front"
    );
    assert!(
        !handle
            .alive_set
            .is_failure_demoted(ride.id, ProbeDomain::Tcp, IpVersion::V4),
        "a hop-tagged front failure must not charge the rider"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires Linux CAP_NET_ADMIN or CAP_NET_RAW for real SO_MARK"]
async fn direct_race_preserves_per_flow_marks() {
    let mut config = Config::default();
    config.ensure_builtin_nodes();
    let node = config
        .nodes
        .iter()
        .find(|node| node.protocol() == NodeProtocol::Direct)
        .unwrap()
        .clone();
    let control = crate::control::tests::support::control_plane(config);
    let handle = control.spawn_handle();
    let generation = handle.runtime_registry.read().clone();
    for ip in ["127.0.0.1", "::1"] {
        let listener = tokio::net::TcpListener::bind(SocketAddr::new(ip.parse().unwrap(), 0))
            .await
            .unwrap();
        let target = listener.local_addr().unwrap();
        let mut live = Vec::new();
        for direct_mark in [
            honk_outbound::proxy::DirectMark::new(0x321),
            honk_outbound::proxy::DirectMark::new(0x456),
            None,
        ] {
            let winner = handle
                .race_candidates(
                    &[&node],
                    target,
                    None,
                    "direct",
                    crate::stats::OutboundKind::Builtin,
                    direct_mark,
                    Duration::from_secs(1),
                    tokio::time::Instant::now() + Duration::from_secs(2),
                    Arc::clone(&generation),
                    if target.is_ipv4() {
                        IpVersion::V4
                    } else {
                        IpVersion::V6
                    },
                    &HashMap::new(),
                    false,
                    None,
                    #[cfg(feature = "native-api")]
                    &HashMap::new(),
                    #[cfg(feature = "native-api")]
                    &ConnectionObservation::default(),
                )
                .await
                .unwrap()
                .unwrap();
            let stream = winner.stream;
            let socket = stream
                .stream
                .as_ref()
                .as_any()
                .downcast_ref::<tokio::net::TcpStream>()
                .unwrap();
            assert_eq!(
                socket2::SockRef::from(socket).mark().unwrap(),
                direct_mark.map_or_else(
                    honk_outbound::util::bypass_mark,
                    honk_outbound::proxy::DirectMark::socket_mark,
                )
            );
            let (peer, _) = listener.accept().await.unwrap();
            live.push((stream, peer));
        }
        let socket = live[0]
            .0
            .stream
            .as_ref()
            .as_any()
            .downcast_ref::<tokio::net::TcpStream>()
            .unwrap();
        assert_eq!(
            socket2::SockRef::from(socket).mark().unwrap(),
            honk_ebpf_common::CLASSIFIED_MARK | 0x321
        );
    }
}

#[tokio::test]
async fn close_requested_mid_dial_aborts_the_race() {
    // A SOCKS5 peer that accepts the TCP connect and then never answers
    // the handshake: without a close the race runs to the per-dial
    // timeout (connect_timeout x 3), so the test can tell an aborted dial
    // from a timed-out one by the clock.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                std::future::pending::<()>().await;
                drop(stream);
            });
        }
    });
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let mut node = Node {
        name: "slow-socks".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: server_addr.ip().to_string(),
        port: server_addr.port(),
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing(&[node.clone()], 1, None)
            .unwrap()
            .0,
    );
    let control = crate::control::tests::support::control_plane(Config {
        nodes: vec![node.clone()],
        ..Default::default()
    });
    let handle = control.spawn_handle();
    let group = honk_config::group::Group {
        name: "score".into(),
        policy: honk_config::group::GroupPolicy::Score,
        nodes: vec![node.id],
        ..Default::default()
    };
    let manager = crate::group::GroupManager::new(&[group], std::slice::from_ref(&node));
    let context = tcp_score_context(target, None, IpVersion::V4);
    let feedback = manager.feedback_for_node(node.id, context).unwrap();
    let feedback = HashMap::from([(node.id, feedback.business())]);
    let candidates = [&node];
    #[cfg(feature = "native-api")]
    let selection_chains = HashMap::new();
    #[cfg(feature = "native-api")]
    let observation = ConnectionObservation::default();
    let close = CloseCompletion(CloseSignal::new());
    let signal = Arc::clone(&close.0);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The tracker claims the signal when the panel closes the
        // connection; the race only observes the signal leaving Active,
        // so finishing it here drives the same branch.
        signal.finish(false);
    });
    let started = std::time::Instant::now();
    let result = handle
        .race_candidates(
            &candidates,
            target,
            None,
            "score",
            crate::stats::OutboundKind::Group,
            None,
            Duration::from_secs(1),
            tokio::time::Instant::now() + Duration::from_secs(30),
            Arc::clone(&generation),
            IpVersion::V4,
            &feedback,
            false,
            Some(&close),
            #[cfg(feature = "native-api")]
            &selection_chains,
            #[cfg(feature = "native-api")]
            &observation,
        )
        .await;
    let elapsed = started.elapsed();
    assert!(
        matches!(result, Ok(None)),
        "an interrupted dial reports no winner, not an error"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "close must abort the dial instead of waiting out its 3s timeout; took {elapsed:?}"
    );
    server.abort();
}
