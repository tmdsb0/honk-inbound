use super::*;
use axum::body::{Body, to_bytes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod lifecycle;
mod preparation;
mod refusals;
mod scheduling;

async fn state(mut config: Config) -> Arc<NativeState> {
    config.global.nfqueue_enable = false;
    config.experimental.native_api.enabled = true;
    config.experimental.native_api.allow_anonymous_loopback = true;

    config.ensure_builtin_nodes();
    // Mirror production bootstrap: capture the node and group set before the
    // config is moved into the control plane, so each node's named detour can
    // be bound. Without this a node that names a front (dialer-proxy) has no
    // bound path, and its manual probe dials directly instead of riding it.
    let nodes = config.nodes.clone();
    let groups = config.groups.clone();
    let resolver = crate::dns::DnsResolver::new(&config.dns).unwrap();
    let forwarder = resolver.forwarder();
    let mut control = crate::control::ControlPlane::new(
        config,
        Box::new(crate::ebpf::mock::MockEbpfBackend::new()),
        crate::routing::Router::new(&[], "direct").unwrap(),
        Arc::new(crate::proxy::ProxyRegistry::default_resolver().unwrap()),
        resolver,
        forwarder,
    )
    .unwrap();
    let outbound_runtime = control.runtime_registry().read().clone();
    let pinned_groups = control.group_manager().read().clone();
    crate::control::node_detour::bind_node_detours(
        &outbound_runtime,
        &nodes,
        &control.proxy_registry(),
        &groups,
        &pinned_groups,
    );
    #[cfg(test)]
    {
        let held = control.runtime_registry().read().clone();
        for n in &nodes {
            if let Some(detour_name) = n.detour_name() {
                let via_outbound = outbound_runtime.detour_for(n.id).is_some();
                let via_held = held.detour_for(n.id).is_some();
                eprintln!(
                    "HARNESS-DETACH node={:?} outbound_ptr={:?} held_ptr={:?} via_outbound={} via_held={}",
                    detour_name,
                    std::sync::Arc::as_ptr(&outbound_runtime),
                    std::sync::Arc::as_ptr(&held),
                    via_outbound,
                    via_held,
                );
            }
        }
    }
    let state = NativeState::new(
        &mut control,
        "127.0.0.1:9527".parse().unwrap(),
        SystemTime::now(),
        std::time::Instant::now(),
    )
    .await
    .unwrap();
    control.publish_phase(crate::control::EnginePhase::Running);
    Arc::new(state)
}
fn request(target: Value, kind: &str, transport: Value, family: &str) -> Value {
    json!({"target":target,"kind":kind,"transport":transport,"ip_version":family,"warmth":"cold"})
}
fn http_request(value: &Value, key: &str) -> Request {
    Request::builder()
        .method("POST")
        .uri("/api/v1/probes")
        .header("content-type", "application/json")
        .header("idempotency-key", key)
        .body(Body::from(value.to_string()))
        .unwrap()
}
async fn body(response: Response) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 262144).await.unwrap()).unwrap()
}
async fn terminal(state: &NativeState, operation: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let value = body(state.observation.operations.get(operation).unwrap()).await;
            if matches!(value["status"].as_str(), Some("succeeded" | "failed")) {
                break value;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap()
}
fn node(address: SocketAddr) -> Node {
    Node::from_share_link(&format!("socks5://{address}")).unwrap()
}
async fn receive_headers(socket: &mut tokio::net::TcpStream) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(socket.read_u8().await.unwrap());
    }
}

#[tokio::test]
async fn raw_probe_keeps_family_and_typed_health_out_of_http_ranking() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = node(listener.local_addr().unwrap());
    let id = node.id;
    let mut config = Config::default();
    config.nodes.push(node);
    let state = state(config).await;
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut byte = [0];
        assert_eq!(
            socket.read(&mut byte).await.unwrap(),
            0,
            "raw TCP must not send proxy or HTTP bytes"
        );
    });
    let input = request(
        json!({"type":"node","node_id":id.to_string()}),
        "tcp_connect",
        json!(["tcp"]),
        "any",
    );
    let accepted = body(
        create(
            &state,
            http_request(&input, "raw"),
            &RequestId("raw".into()),
        )
        .await
        .unwrap(),
    )
    .await;
    let result = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
    assert_eq!(result["status"], "succeeded");
    assert_eq!(result["result"]["results"][0]["state"], "healthy");
    assert_eq!(result["result"]["results"][0]["warmth"], "cold");
    assert_eq!(result["result"]["results"][1]["state"], "unknown");
    assert_eq!(result["result"]["results"][1]["health_updated"], false);
    let samples = state.alive_set.health_observations(id);
    assert!(
        samples
            .iter()
            .any(|sample| sample.measurement == HealthMeasurement::TcpConnect
                && sample.ip_version == IpVersion::V4)
    );
    assert!(!samples.iter().any(
        |sample| sample.measurement == HealthMeasurement::HttpHeaders
            || sample.ip_version == IpVersion::V6
    ));
    peer.await.unwrap();
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[tokio::test]
async fn manual_node_probe_records_latency_into_node_list_and_collections() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = node(listener.local_addr().unwrap());
    let id = node.id;
    let mut config = Config::default();
    config.nodes.push(node);
    let state = state(config).await;
    let peer = tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.unwrap();
    });
    let input = request(
        json!({"type":"node","node_id":id.to_string()}),
        "tcp_connect",
        json!(["tcp"]),
        "ipv4",
    );
    let plan = capture(&state, serde_json::from_value(input).unwrap())
        .await
        .unwrap();
    let mut plan = prepare(plan).await.unwrap();
    let (_stop, receiver) = watch::channel(false);
    execute(
        &state,
        &mut plan,
        Instant::now() + Duration::from_secs(2),
        receiver,
    )
    .await
    .unwrap();
    assert_eq!(plan.result.results.len(), 1);
    let row = &plan.result.results[0];
    assert!(row.health_updated);
    assert_eq!(row.state, "healthy");
    assert!(row.latency_ms.is_some());
    assert!(
        state
            .alive_set
            .health_samples(id)
            .iter()
            .any(
                |(sample, _)| sample.measurement == HealthMeasurement::TcpConnect
                    && sample.ip_version == IpVersion::V4
                    && sample.latency.is_some()
            ),
        "a manual node probe must land in the catalog-visible node list"
    );
    assert!(
        state
            .alive_set
            .get_moving_average(id, ProbeDomain::Tcp, IpVersion::V4)
            .is_some(),
        "a manual node probe must land in the latency collections"
    );
    peer.await.unwrap();
}

#[tokio::test]
async fn configured_nondefault_http_port_survives_request_drop_and_replay() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut config = Config::default();
    config.global.tcp_check_url = vec![format!("http://{address}/check")];

    let state = state(config).await;
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, wait_release) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut query = Vec::new();
        while !query.ends_with(b"\r\n\r\n") {
            query.push(socket.read_u8().await.unwrap());
        }
        entered.send(()).unwrap();
        wait_release.await.unwrap();
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
    });
    let input = request(
        json!({"type":"node","node_id":honk_config::config::DIRECT_NODE_ID.to_string()}),
        "http",
        json!(["tcp"]),
        "ipv4",
    );
    let accepted = body(
        create(
            &state,
            http_request(&input, "same"),
            &RequestId("first".into()),
        )
        .await
        .unwrap(),
    )
    .await;
    waiting.await.unwrap();
    // Removing today's catalog target cannot invalidate retained idempotent replay.
    let mut config = (**state.config.read().await).clone();
    config.nodes.clear();
    *state.config.write().await = Arc::new(config);
    let replay = body(
        create(
            &state,
            http_request(&input, "same"),
            &RequestId("replay".into()),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(accepted["operation_id"], replay["operation_id"]);
    release.send(()).unwrap();
    let result = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
    assert_eq!(result["result"]["results"][0]["state"], "healthy");
    assert!(result["result"]["results"][0]["latency_ms"].is_number());
    peer.await.unwrap();
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[tokio::test]
async fn duplicate_group_members_share_execution_but_keep_both_associations() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let leaf = node(listener.local_addr().unwrap());
    let mut config = Config::default();
    config.nodes.push(leaf.clone());
    for name in ["left", "right"] {
        config
            .groups
            .push(serde_json::from_value(json!({"name":name,"nodes":[leaf.id]})).unwrap());
    }
    config
        .groups
        .push(serde_json::from_value(json!({"name":"root","groups":["left","right"]})).unwrap());
    let state = state(config).await;
    let identity = state.observation.core.catalog.snapshot();
    let input = request(
        json!({"type":"group","group_id":identity.groups["root"]}),
        "tcp_connect",
        json!(["tcp"]),
        "ipv4",
    );
    let plan = capture(&state, serde_json::from_value(input).unwrap())
        .await
        .unwrap();
    let mut plan = prepare(plan).await.unwrap();
    let (_stop, receiver) = watch::channel(false);
    execute(
        &state,
        &mut plan,
        Instant::now() + Duration::from_secs(2),
        receiver,
    )
    .await
    .unwrap();
    assert_eq!(plan.result.results.len(), 2);
    assert_ne!(
        plan.result.results[0].member_id,
        plan.result.results[1].member_id
    );
    assert!(plan.result.results.iter().all(
        |row| row.state == "healthy" && row.resolved_leaf_node_id == Some(leaf.id.to_string())
    ));
    let _connection = listener.accept().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err(),
        "deduplicated leaf must execute only once"
    );
}

#[tokio::test]
async fn a_large_group_is_probed_by_member_subset_and_a_child_group_by_its_selected_leaf() {
    let nodes: Vec<Node> = (1..=300u16)
        .map(|port| node(SocketAddr::from(([127, 0, 0, 1], port))))
        .collect();
    let ids: Vec<_> = nodes.iter().map(|node| node.id.to_string()).collect();
    let mut config = Config::default();
    config.nodes.extend(nodes);
    for group in [
        json!({"name":"big","nodes":ids}),
        json!({"name":"wide","nodes":ids}),
        json!({"name":"parent2","groups":["wide"]}),
        json!({"name":"automatic","policy":"urltest","nodes":ids}),
        json!({"name":"parent3","groups":["automatic"]}),
        json!({"name":"c1","nodes":&ids[..100]}),
        json!({"name":"c2","nodes":&ids[100..200]}),
        json!({"name":"c3","nodes":&ids[200..]}),
        json!({"name":"parent","groups":["c1","c2","c3"]}),
    ] {
        config.groups.push(serde_json::from_value(group).unwrap());
    }
    let state = state(config).await;
    let plan = |group: &str, members: Value| {
        let group_id = state.observation.core.catalog.snapshot().groups[group].clone();
        let mut input = request(
            json!({"type":"group","group_id":group_id}),
            "tcp_connect",
            json!(["tcp"]),
            "ipv4",
        );
        input["members"] = members;
        capture(&state, serde_json::from_value(input).unwrap())
    };

    let subset = plan("big", json!(&ids[..3])).await.unwrap();
    assert_eq!(subset.result.results.len(), 3);
    let parent = plan("parent", json!("direct")).await.unwrap();
    let leaves: Vec<_> = parent
        .result
        .results
        .iter()
        .map(|row| row.resolved_leaf_node_id.as_deref())
        .collect();
    assert_eq!(
        leaves,
        [&ids[0], &ids[100], &ids[200]].map(|id| Some(id.as_str()))
    );
    let wide_child = plan("parent2", json!("direct")).await.unwrap();
    assert_eq!(wide_child.result.results.len(), 1);
    assert_eq!(
        wide_child.result.results[0]
            .resolved_leaf_node_id
            .as_deref(),
        Some(ids[0].as_str())
    );
    for (group, members) in [
        ("big", json!("direct")),
        ("big", json!("leaves")),
        ("big", json!(&ids[..65])),
        ("parent", json!("leaves")),
        ("parent2", json!("leaves")),
        ("parent3", json!("direct")),
    ] {
        let error = plan(group, members).await.err().unwrap();
        assert_eq!(error.status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}

#[tokio::test]
async fn group_probe_health_keeps_inherited_targets_and_expanded_leaf_scope() {
    let leaf = honk_config::config::DIRECT_NODE_ID;
    for custom_url in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("http://{address}/check");
        let mut config = Config::default();
        config.global.tcp_check_url = vec![url.clone()];

        for name in ["left", "right"] {
            config
                .groups
                .push(serde_json::from_value(json!({"name":name,"nodes":[leaf]})).unwrap());
        }
        config.groups.push(
            serde_json::from_value(json!({
                "name":"root", "groups":["left","right"],
                "check_url":custom_url.then_some(url)
            }))
            .unwrap(),
        );
        let state = state(config).await;
        let identity = state.observation.core.catalog.snapshot();
        let peer = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                receive_headers(&mut socket).await;
                socket
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let id = RequestId("group-health".into());
        let uri = "/api/v1/groups/root".parse().unwrap();
        let mut expected = Vec::new();
        for scope in ["direct", "leaves"] {
            let mut input = request(
                json!({"type":"group","group_id":identity.groups["root"]}),
                "http",
                json!(["tcp"]),
                "ipv4",
            );
            input["members"] = json!(scope);
            let plan = capture(&state, serde_json::from_value(input).unwrap())
                .await
                .unwrap();
            let mut plan = prepare(plan).await.unwrap();
            let (_stop, receiver) = watch::channel(false);
            execute(
                &state,
                &mut plan,
                Instant::now() + Duration::from_secs(2),
                receiver,
            )
            .await
            .unwrap();
            let members = if scope == "direct" {
                vec![
                    identity.groups["left"].clone(),
                    identity.groups["right"].clone(),
                ]
            } else {
                vec![leaf.to_string()]
            };
            assert_eq!(
                plan.result
                    .results
                    .iter()
                    .map(|row| row.member_id.clone())
                    .collect::<Vec<_>>(),
                members
            );
            for row in plan.result.results {
                assert!(row.health_updated);
                assert_eq!(row.state, "healthy");
                assert!(row.latency_ms.is_some());
                expected.push(json!({
                    "member_id":row.member_id, "resolved_leaf_node_id":leaf.to_string(),
                    "transport":"tcp", "purpose":"data", "measurement":"http_headers",
                    "ip_version":"ipv4", "warmth":"cold", "sample_source":"probe",
                    "state":"healthy", "latency_ms":row.latency_ms, "observed_at":row.observed_at,
                    "moving_avg_ms":null, "avg10_ms":null, "error":null,
                    "sorting_latency_ms":null, "ranking":null
                }));
            }
            let group = body(
                super::super::catalog::group(&state, &identity.groups["root"], &uri, &id)
                    .await
                    .unwrap(),
            )
            .await;
            for (actual, expected) in group["runtime"]["health"]
                .as_array()
                .unwrap()
                .iter()
                .zip(&mut expected)
            {
                assert!(
                    (actual["latency_ms"].as_f64().unwrap()
                        - expected["latency_ms"].as_f64().unwrap())
                    .abs()
                        < 0.000001
                );
                expected["latency_ms"] = actual["latency_ms"].clone();
            }
            assert_eq!(group["runtime"]["health"], json!(expected));
            // A front-free group probe also records the leaf in the member's
            // global observations, so a check_url-less subgroup falls back to
            // that sample for its member instead of showing nothing. The
            // subgroup's own group observations stay empty: the probe was
            // recorded against root, not against the subgroup.
            for name in ["left", "right"] {
                let unrelated = body(
                    super::super::catalog::group(&state, &identity.groups[name], &uri, &id)
                        .await
                        .unwrap(),
                )
                .await;
                let health = unrelated["runtime"]["health"].as_array().unwrap();
                assert_eq!(health.len(), 1);
                assert_eq!(health[0]["member_id"], leaf.to_string());
                assert_eq!(health[0]["measurement"], "http_headers");
                assert_eq!(health[0]["state"], "healthy");
                assert!(health[0]["moving_avg_ms"].is_number());
                assert!(health[0]["avg10_ms"].is_number());
                assert!(
                    state
                        .alive_set
                        .group_health_observations(Uuid::parse_str(&identity.groups[name]).unwrap())
                        .is_empty()
                );
            }
            let nodes = body(
                super::super::catalog::nodes(&state, &"/api/v1/nodes".parse().unwrap(), &id)
                    .await
                    .unwrap(),
            )
            .await;
            // The same global write is what the node list shows: the probed
            // leaf carries its sample, every other node stays empty.
            for node in nodes["nodes"].as_array().unwrap() {
                if node["id"] == leaf.to_string() {
                    let health = node["health"].as_array().unwrap();
                    assert_eq!(health.len(), 1);
                    assert_eq!(health[0]["measurement"], "http_headers");
                    assert_eq!(health[0]["state"], "healthy");
                } else {
                    assert_eq!(node["health"], json!([]));
                }
            }
        }
        peer.await.unwrap();
    }
}

/// Minimal loopback VLESS server: reads one request header, answers the
/// 2-byte response prefix, then relays to the requested target.
async fn serve_vless(stream: &mut tokio::net::TcpStream) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut version = [0u8; 1];
    stream.read_exact(&mut version).await?;
    anyhow::ensure!(version[0] == 0, "unexpected VLESS version");
    let mut uuid = [0u8; 16];
    stream.read_exact(&mut uuid).await?;
    let mut addon_len = [0u8; 1];
    stream.read_exact(&mut addon_len).await?;
    let mut addon = vec![0u8; addon_len[0] as usize];
    stream.read_exact(&mut addon).await?;
    let mut command = [0u8; 1];
    stream.read_exact(&mut command).await?;
    anyhow::ensure!(command[0] == 1, "only the TCP command is supported");
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    let target = match atyp[0] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            SocketAddr::new(IpAddr::V4(octets.into()), u16::from_be_bytes(port))
        }
        other => anyhow::bail!("unsupported VLESS address type {other}"),
    };
    stream.write_all(&[0, 0]).await?;
    let mut upstream = tokio::net::TcpStream::connect(target).await?;
    tokio::io::copy_bidirectional(stream, &mut upstream).await?;
    Ok(())
}

async fn spawn_vless_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = serve_vless(&mut stream).await;
            });
        }
    });
    address
}

/// Minimal loopback SOCKS5 CONNECT relay that records every target it is
/// asked to reach.
async fn spawn_socks5_front() -> (SocketAddr, Arc<std::sync::Mutex<Vec<SocketAddr>>>) {
    let requested = Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let sink = Arc::clone(&requested);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                let _ = serve_socks5(&mut stream, &sink).await;
            });
        }
    });
    (address, requested)
}

async fn serve_socks5(
    stream: &mut tokio::net::TcpStream,
    sink: &std::sync::Mutex<Vec<SocketAddr>>,
) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting).await?;
    let mut methods = vec![0_u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut head = [0_u8; 4];
    stream.read_exact(&mut head).await?;
    anyhow::ensure!(head[1] == 0x01, "only CONNECT is supported");
    let target = read_socks5_address(stream, head[3]).await?;
    sink.lock().unwrap().push(target);
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut upstream = tokio::net::TcpStream::connect(target).await?;
    tokio::io::copy_bidirectional(stream, &mut upstream).await?;
    Ok(())
}

async fn read_socks5_address(
    stream: &mut tokio::net::TcpStream,
    address_type: u8,
) -> anyhow::Result<SocketAddr> {
    use tokio::io::AsyncReadExt;
    match address_type {
        0x01 => {
            let mut rest = [0_u8; 6];
            stream.read_exact(&mut rest).await?;
            Ok(SocketAddr::new(
                IpAddr::V4([rest[0], rest[1], rest[2], rest[3]].into()),
                u16::from_be_bytes([rest[4], rest[5]]),
            ))
        }
        0x03 => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).await?;
            let mut host = vec![0_u8; length[0] as usize];
            stream.read_exact(&mut host).await?;
            let mut port = [0_u8; 2];
            stream.read_exact(&mut port).await?;
            let address = tokio::net::lookup_host((
                String::from_utf8_lossy(&host).as_ref(),
                u16::from_be_bytes(port),
            ))
            .await?
            .next();
            address.ok_or_else(|| anyhow::anyhow!("domain resolved to nothing"))
        }
        other => anyhow::bail!("unknown SOCKS5 address type {other}"),
    }
}

#[tokio::test]
async fn front_group_refresh_writes_group_observations_only_for_front_groups() {
    // The member must be a protocol that can ride a group front
    // (`dial_runtime_detoured`): plain VLESS through a SOCKS5 front.
    let vless_addr = spawn_vless_server().await;
    let (front_addr, front_targets) = spawn_socks5_front().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}/check");

    let mut front = node(front_addr);
    front.name = "front".into();
    front.id = front.derive_id();
    let mut member = Node::from_share_link(&format!(
        "vless://b5bc10a6-5c72-4fd0-9f62-15c2b9f8a7d3@{vless_addr}?security=none&type=tcp#member"
    ))
    .unwrap();
    member.name = "member".into();
    member.id = member.derive_id();

    let mut config = Config::default();
    config.global.tcp_check_url = vec![url];
    config.nodes.push(front);
    config.nodes.push(member.clone());
    config.groups.push(
        serde_json::from_value(json!({"name":"fronted","nodes":[member.id],"detour":"front"}))
            .unwrap(),
    );
    config
        .groups
        .push(serde_json::from_value(json!({"name":"plain","nodes":[member.id]})).unwrap());
    let state = state(config).await;
    let identity = state.observation.core.catalog.snapshot();
    let (_stop, receiver) = watch::channel(false);
    // Keep serving HTTP probes while the sweep runs: the fronted group is
    // probed once, and a predicate regression would probe the front-free
    // group too, so the server must stay alive for both. Count each
    // connection right after `accept` (before reading headers), so even a
    // probe that never completes its HTTP exchange is counted.
    let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let served_for_server = served.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            served_for_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            receive_headers(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        }
    });
    run_front_group_refresh(&state, receiver).await;
    server.abort();
    assert_eq!(
        served.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "only the fronted group must be probed"
    );

    // T11: the front group's group observations were refreshed by the sweep,
    // and the probe rode the front to reach the member's server.
    let fronted = Uuid::parse_str(&identity.groups["fronted"]).unwrap();
    let retained = state.alive_set.group_health_observations(fronted);
    assert_eq!(retained.len(), 1);
    assert!(retained[0].observation.latency.is_some());
    assert_eq!(retained[0].observation.warmth, HealthWarmth::Warm);
    assert_eq!(retained[0].member_id, member.id);
    assert_eq!(*front_targets.lock().unwrap(), vec![vless_addr]);
    // Catalog-visible: the panel reads group health from this projection,
    // which merges the retained group observations above.
    let id = RequestId("group-refresh".into());
    let uri = "/api/v1/groups/fronted".parse().unwrap();
    let fronted_group = body(
        super::super::catalog::group(&state, &identity.groups["fronted"], &uri, &id)
            .await
            .unwrap(),
    )
    .await;
    let health = fronted_group["runtime"]["health"]
        .as_array()
        .expect("catalog group health is an array");
    assert_eq!(health.len(), 1);
    assert_eq!(health[0]["state"], "healthy");
    assert_eq!(health[0]["measurement"], "http_headers");
    assert_eq!(health[0]["warmth"], "warm");
    assert!(health[0]["latency_ms"].is_number());
    assert_eq!(health[0]["member_id"], member.id.to_string());
    // The group probe must not leak into the node collections.
    assert!(
        state
            .alive_set
            .get_moving_average(member.id, ProbeDomain::Tcp, IpVersion::V4)
            .is_none(),
        "group observations must not feed node latency"
    );

    // T12: the front-free group ran no group probe, so it keeps no group
    // observations and the panel falls back to the global ones.
    let plain = Uuid::parse_str(&identity.groups["plain"]).unwrap();
    assert!(state.alive_set.group_health_observations(plain).is_empty());
    let uri = "/api/v1/groups/plain".parse().unwrap();
    let plain_group = body(
        super::super::catalog::group(&state, &identity.groups["plain"], &uri, &id)
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(plain_group["runtime"]["health"], json!([]));
}

#[tokio::test]
async fn dns_tcp_and_udp_through_runtime_publish_separate_dns_purpose_samples() {
    for (bind, host, family) in [
        ("127.0.0.1:0", "127.0.0.1", "ipv4"),
        ("[::1]:0", "[::1]", "ipv6"),
        ("127.0.0.1:0", "[::ffff:127.0.0.1]", "ipv4"),
    ] {
        measure_dns_exchange(bind, host, family).await;
    }
}

async fn measure_dns_exchange(bind: &str, host: &str, family: &str) {
    let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
    let address = listener.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
    let tcp_peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let length = socket.read_u16().await.unwrap();
        let mut query = vec![0; usize::from(length)];
        socket.read_exact(&mut query).await.unwrap();
        query[2] |= 0x80;
        socket.write_u16(length).await.unwrap();
        socket.write_all(&query).await.unwrap();
    });
    let udp_peer = tokio::spawn(async move {
        let mut query = [0; 512];
        let (length, peer) = udp.recv_from(&mut query).await.unwrap();
        query[2] |= 0x80;
        udp.send_to(&query[..length], peer).await.unwrap();
    });
    let mut config = Config::default();
    config.global.udp_check_dns = vec![format!("{host}:{}", address.port())];
    let state = state(config).await;
    let input = request(
        json!({"type":"node","node_id":honk_config::config::DIRECT_NODE_ID.to_string()}),
        "dns",
        json!(["tcp", "udp"]),
        family,
    );
    let plan = capture(&state, serde_json::from_value(input).unwrap())
        .await
        .unwrap();
    let mut plan = prepare(plan).await.unwrap();
    let (_stop, receiver) = watch::channel(false);
    execute(
        &state,
        &mut plan,
        Instant::now() + Duration::from_secs(2),
        receiver,
    )
    .await
    .unwrap();
    assert_eq!(plan.result.results.len(), 2);
    assert!(
        plan.result
            .results
            .iter()
            .all(|row| row.state == "healthy" && row.health_updated && row.latency_ms.is_some())
    );
    let samples = state
        .alive_set
        .health_observations(honk_config::config::DIRECT_NODE_ID);
    for transport in [HealthTransport::Tcp, HealthTransport::Udp] {
        assert!(samples.iter().any(|sample| sample.transport == transport
            && sample.purpose == HealthPurpose::Dns
            && sample.measurement == HealthMeasurement::DnsRoundTrip));
    }
    tcp_peer.await.unwrap();
    udp_peer.await.unwrap();
}

#[tokio::test]
async fn group_http_probe_measures_loopback_node_and_custom_check_port() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = Node::from_share_link(&format!(
        "socks5://relay.example:{}",
        listener.local_addr().unwrap().port()
    ))
    .unwrap();
    let id = node.id;
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        assert_eq!(socket.read_u8().await.unwrap(), 5);
        let methods = socket.read_u8().await.unwrap();
        let mut offered = vec![0; usize::from(methods)];
        socket.read_exact(&mut offered).await.unwrap();
        assert!(offered.contains(&0));
        socket.write_all(&[5, 0]).await.unwrap();
        let mut header = [0; 4];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(
            header,
            [5, 1, 0, 1],
            "the SOCKS peer must not resolve a hostname"
        );
        let mut destination = [0; 6];
        socket.read_exact(&mut destination).await.unwrap();
        assert_eq!(destination, [1, 1, 1, 1, 0x20, 0xfb]);
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        assert!(
            String::from_utf8(request)
                .unwrap()
                .to_ascii_lowercase()
                .contains("host: authority.example:8443\r\n")
        );
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
    });
    let mut config = Config::default();
    let hosts = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        hosts.path(),
        "relay.example 127.0.0.1\nauthority.example 1.1.1.1\n",
    )
    .unwrap();
    config.dns.hosts = vec![hosts.path().to_string_lossy().into_owned()];
    config.nodes.push(node);
    config
        .groups
        .push(serde_json::from_value(json!({"name":"lan-relay","nodes":[id]})).unwrap());
    config.global.tcp_check_url = vec!["http://authority.example:8443/check".into()];
    let state = state(config).await;
    let identity = state.observation.core.catalog.snapshot();
    let input = request(
        json!({"type":"group","group_id":identity.groups["lan-relay"]}),
        "http",
        json!(["tcp"]),
        "ipv4",
    );
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let accepted = body(
        create(
            &state,
            http_request(&input, "lan"),
            &RequestId("lan".into()),
        )
        .await
        .unwrap(),
    )
    .await;
    let result = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
    assert_eq!(result["status"], "succeeded", "{result}");
    assert_eq!(
        result["result"]["results"][0]["resolved_leaf_node_id"],
        id.to_string()
    );
    assert_eq!(result["result"]["results"][0]["state"], "healthy");
    assert!(
        result["result"]["results"][0]["latency_ms"]
            .as_f64()
            .is_some()
    );
    peer.await.unwrap();
    stop.send(true).unwrap();
    worker.await.unwrap();
}

/// Run one HTTP probe of a group to its terminal result.
async fn probe_group(state: &Arc<NativeState>, group_id: &str, key: &str) -> Value {
    let input = request(
        json!({"type":"group","group_id":group_id}),
        "http",
        json!(["tcp"]),
        "ipv4",
    );
    let accepted = body(
        create(state, http_request(&input, key), &RequestId(key.into()))
            .await
            .unwrap(),
    )
    .await;
    terminal(state, accepted["operation_id"].as_str().unwrap()).await
}

/// A port nothing listens on: bind, take the address, drop the listener.
async fn closed_loopback_port() -> SocketAddr {
    tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

/// The reported production shape: `Final` selects between a member group and
/// an unrelated group that names a front, and the front is down. A probe of a
/// member selected through the group that names no front must measure that
/// member's own path — before the fix the whole `Final` group's probes rode the
/// sibling's front, so every member of the healthy group failed together.
#[tokio::test]
async fn a_group_probe_rides_only_the_front_on_its_own_members_path() {
    let (member_addr, member_targets) = spawn_socks5_front().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let check_addr = listener.local_addr().unwrap();
    let url = format!("http://{check_addr}/check");
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            receive_headers(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        }
    });

    let mut member = node(member_addr);
    member.name = "hk".into();
    member.id = member.derive_id();
    let mut front = node(closed_loopback_port().await);
    front.name = "front".into();
    front.id = front.derive_id();

    let mut config = Config::default();
    config.global.tcp_check_url = vec![url];
    config.nodes.push(front.clone());
    config.nodes.push(member.clone());
    // The empty group naming a front, next to the group that actually holds
    // the member.
    config
        .groups
        .push(serde_json::from_value(json!({"name":"Lianshi","detour":"front"})).unwrap());
    config
        .groups
        .push(serde_json::from_value(json!({"name":"ISP-SUB","nodes":[member.id]})).unwrap());
    config.groups.push(
        serde_json::from_value(
            json!({"name":"Final","groups":["ISP-SUB","Lianshi"],"default":"ISP-SUB"}),
        )
        .unwrap(),
    );
    // The control: a group that really does name the front must still ride it.
    config.groups.push(
        serde_json::from_value(json!({"name":"fronted","nodes":[member.id],"detour":"front"}))
            .unwrap(),
    );
    let state = state(config).await;
    let identity = state.observation.core.catalog.snapshot();
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);

    let final_id = identity.groups["Final"].clone();
    let fronted_id = identity.groups["fronted"].clone();
    let result = probe_group(&state, &final_id, "final-sibling-front").await;
    assert_eq!(result["status"], "succeeded", "{result}");
    assert_eq!(
        result["result"]["results"][0]["state"], "healthy",
        "{result}"
    );
    assert!(
        result["result"]["results"][0]["latency_ms"].is_number(),
        "a member on its own path must be measured: {result}"
    );
    assert_eq!(
        *member_targets.lock().unwrap(),
        vec![check_addr],
        "the member relay must have been asked for the check address"
    );

    let result = probe_group(&state, &fronted_id, "fronted-own-front").await;
    assert_eq!(result["status"], "succeeded", "{result}");
    assert_eq!(
        result["result"]["results"][0]["state"], "unavailable",
        "a group that names a dead front must not report its member healthy: {result}"
    );
    assert_eq!(
        *member_targets.lock().unwrap(),
        vec![check_addr],
        "the dead front must not be bypassed by a direct dial"
    );

    server.abort();
    stop.send(true).unwrap();
    worker.await.unwrap();
}

/// A manual probe of a node that names its own front (dialer-proxy) must ride
/// that front exactly like real flows do. Before the fix the node probe ran
/// with no detour at all and failed with a generic `probe_failed`, while the
/// automatic health check -- which reads the node's own binding -- succeeded.
#[tokio::test]
async fn a_node_probe_rides_the_detour_the_node_names() {
    let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front_port = front.local_addr().unwrap().port();
    let check = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let check_port = check.local_addr().unwrap().port();

    let mut config = Config::default();
    config.global.tcp_check_url = vec![format!("http://127.0.0.1:{check_port}/check")];
    config
        .nodes
        .push(Node::from_share_link(&format!("socks5://127.0.0.1:{front_port}#front")).unwrap());
    // The back node's own server is named by a literal address: the dial
    // resolves it at this end (see `detour::resolve_endpoints`) and then asks
    // the front to carry it, so no DNS is involved in the test.
    let back = Node::from_share_link("socks5://127.0.0.1:9?dialer-proxy=front#back").unwrap();
    let back_id = back.id;
    config.nodes.push(back);
    let state = state(config).await;

    let peer = tokio::spawn(async move {
        let (mut socket, _) = front.accept().await.unwrap();
        // `connect_server` tunnels to the back node's own server through the
        // front and then `dial_with_stream` speaks the back protocol over that
        // tunnel, so one TCP connection to the front carries two SOCKS5
        // stages: the front is asked to reach the back server, and over that
        // link the back server is asked for the check address. Each greeting
        // is read as version + nmethods + nmethods bytes -- not a fixed two
        // bytes -- so the trailing method byte cannot poison the CONNECT
        // parse.
        // Stage one: the front is asked to reach the back node's own server.
        assert_eq!(
            socket.read_u8().await.unwrap(),
            5,
            "the front must speak SOCKS5"
        );
        let methods = socket.read_u8().await.unwrap();
        let mut offered = vec![0u8; usize::from(methods)];
        socket.read_exact(&mut offered).await.unwrap();
        assert!(offered.contains(&0), "the front must offer no-auth");
        socket.write_all(&[5, 0]).await.unwrap();
        let mut header = [0; 4];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(
            header,
            [5, 1, 0, 1],
            "the front must receive a CONNECT for an IPv4 target"
        );
        let mut destination = [0; 6];
        socket.read_exact(&mut destination).await.unwrap();
        assert_eq!(
            &destination,
            &[127, 0, 0, 1, 0, 9],
            "the front must be asked to reach the back server"
        );
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        // Stage two: over that link the back protocol speaks to the check
        // target, so the same peer now plays the back server's role.
        assert_eq!(
            socket.read_u8().await.unwrap(),
            5,
            "the back must speak SOCKS5 over the tunnel"
        );
        let methods = socket.read_u8().await.unwrap();
        let mut offered = vec![0u8; usize::from(methods)];
        socket.read_exact(&mut offered).await.unwrap();
        assert!(offered.contains(&0), "the back must be offered no-auth");
        socket.write_all(&[5, 0]).await.unwrap();
        let mut header = [0; 4];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(
            header,
            [5, 1, 0, 1],
            "the back must receive a CONNECT for an IPv4 target"
        );
        let mut destination = [0; 6];
        socket.read_exact(&mut destination).await.unwrap();
        assert_eq!(
            &destination,
            &[
                127,
                0,
                0,
                1,
                (check_port >> 8) as u8,
                (check_port & 0xff) as u8
            ],
            "the back must be asked for the check address"
        );
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        receive_headers(&mut socket).await;
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
    });

    let input = request(
        json!({"type":"node","node_id":back_id.to_string()}),
        "http",
        json!(["tcp"]),
        "ipv4",
    );
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let accepted = body(
        create(
            &state,
            http_request(&input, "node-detour"),
            &RequestId("node-detour".into()),
        )
        .await
        .unwrap(),
    )
    .await;
    let result = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
    assert_eq!(result["status"], "succeeded", "{result}");
    assert_eq!(
        result["result"]["results"][0]["state"], "healthy",
        "{result}"
    );
    assert!(
        result["result"]["results"][0]["latency_ms"]
            .as_f64()
            .is_some(),
        "{result}"
    );
    peer.await.unwrap();
    stop.send(true).unwrap();
    worker.await.unwrap();
}

#[tokio::test]
async fn ipv6_raw_probe_dials_the_requested_family_without_ipv4_fallback() {
    let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let node = node(listener.local_addr().unwrap());
    let id = node.id;
    let mut config = Config::default();
    config.nodes.push(node);
    let state = state(config).await;
    let input = request(
        json!({"type":"node","node_id":id.to_string()}),
        "tcp_connect",
        json!(["tcp"]),
        "ipv6",
    );
    let plan = capture(&state, serde_json::from_value(input).unwrap())
        .await
        .unwrap();
    let mut plan = prepare(plan).await.unwrap();
    let (_stop, receiver) = watch::channel(false);
    execute(
        &state,
        &mut plan,
        Instant::now() + Duration::from_secs(2),
        receiver,
    )
    .await
    .unwrap();
    let (_socket, peer) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(peer.is_ipv6());
    assert_eq!(plan.result.results[0].state, "healthy");
    assert_eq!(plan.result.results[0].ip_version, Family::Ipv6);
    assert!(
        state
            .alive_set
            .health_observations(id)
            .iter()
            .all(|sample| sample.ip_version == IpVersion::V6)
    );
}

#[tokio::test]
async fn manual_http_probe_uses_every_check_target_pinned_to_the_family() {
    async fn serve_status(
        listener: tokio::net::TcpListener,
        status: &'static str,
        hits: Arc<std::sync::atomic::AtomicUsize>,
    ) {
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                receive_headers(&mut socket).await;
                let response =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
    }
    let bad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();
    let good_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good_addr = good_listener.local_addr().unwrap();
    let v6_listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let v6_addr = v6_listener.local_addr().unwrap();
    let bad_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let good_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let v6_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    serve_status(
        bad_listener,
        "500 Internal Server Error",
        Arc::clone(&bad_hits),
    )
    .await;
    serve_status(good_listener, "204 No Content", Arc::clone(&good_hits)).await;
    serve_status(v6_listener, "204 No Content", Arc::clone(&v6_hits)).await;

    let mut config = Config::default();
    config.global.tcp_check_url = vec![
        format!("http://{bad_addr}/fail"),
        format!("http://{good_addr}/ok"),
        format!("http://{v6_addr}/ok"),
    ];
    let state = state(config).await;
    let direct_target = json!({
        "type": "node",
        "node_id": honk_config::config::DIRECT_NODE_ID.to_string()
    });

    // IPv4: both IPv4 targets are tried; the 500 fails while the 204 keeps
    // the family healthy. The IPv6-only target is skipped (no IPv4 address)
    // and is never dialed for an IPv4 probe.
    let input = request(direct_target.clone(), "http", json!(["tcp"]), "ipv4");
    let plan = capture(&state, serde_json::from_value(input).unwrap())
        .await
        .unwrap();
    let mut plan = prepare(plan).await.unwrap();
    let (_stop, receiver) = watch::channel(false);
    execute(
        &state,
        &mut plan,
        Instant::now() + Duration::from_secs(2),
        receiver,
    )
    .await
    .unwrap();
    assert_eq!(plan.result.results.len(), 1);
    assert_eq!(plan.result.results[0].state, "healthy");
    assert!(plan.result.results[0].latency_ms.is_some());
    assert_eq!(bad_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(good_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(v6_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(
        state.alive_set.direct_family_health(IpVersion::V4),
        Some(true)
    );

    // IPv6: only the IPv6 literal target has an address in this family and
    // is dialed pinned to ::1; the IPv4 targets are skipped, not failed.
    let input = request(direct_target, "http", json!(["tcp"]), "ipv6");
    let plan = capture(&state, serde_json::from_value(input).unwrap())
        .await
        .unwrap();
    let mut plan = prepare(plan).await.unwrap();
    let (_stop, receiver) = watch::channel(false);
    execute(
        &state,
        &mut plan,
        Instant::now() + Duration::from_secs(2),
        receiver,
    )
    .await
    .unwrap();
    assert_eq!(plan.result.results[0].state, "healthy");
    assert_eq!(good_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(bad_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(v6_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        state.alive_set.direct_family_health(IpVersion::V6),
        Some(true)
    );
}
