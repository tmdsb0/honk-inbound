use super::*;
use crate::native_api::pages::{MAX_SNAPSHOTS, SNAPSHOT_TTL};
use crate::observe::catalog::{Catalog, tests::fixture};
use honk_config::group::GroupPolicy;
use honk_outbound::alive::IpVersion;
use std::sync::Arc;
use std::time::{Duration, Instant};

async fn body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), MAX_SNAPSHOT_BYTES + 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn capture(config: &Config, catalog: &Catalog, filter: Option<&str>) -> NodeSnapshot {
    node_snapshot(
        config,
        &GroupManager::new(&config.groups, &config.nodes),
        &catalog.snapshot(),
        &AliveDialerSet::new(),
        filter,
        &RequestId("request".into()),
        &ListenerSecrets::from_config(config),
    )
    .unwrap()
}

fn resume(
    pages: &NodePages,
    cursor: &str,
    group_id: Option<&str>,
    limit: usize,
    request: &RequestId,
) -> Result<Response, ApiError> {
    pages.resume(
        cursor,
        limit,
        |snapshot| snapshot.group_id.as_deref() == group_id,
        request,
    )
}

#[tokio::test]
async fn pages_freeze_rows_and_bind_instance_and_direct_group_filter() {
    let mut config = fixture();
    config.nodes[1].name = config.nodes[0].name.clone();
    let catalog = Catalog::new(&config);
    let pages = NodePages::default();
    let identity = catalog.snapshot();
    let request = RequestId("request".into());
    let parent = &identity.groups["parent"];
    let parent_page = body(
        pages
            .first(capture(&config, &catalog, Some(parent)), 100, &request)
            .unwrap(),
    )
    .await;
    assert_eq!(
        parent_page["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec![config.nodes[0].id.to_string()]
    );

    let child = &identity.groups["child"];
    let first = body(
        pages
            .first(capture(&config, &catalog, Some(child)), 1, &request)
            .unwrap(),
    )
    .await;
    let cursor = first["next_cursor"].as_str().unwrap();
    assert!(resume(&NodePages::default(), cursor, Some(child), 1, &request).is_err());
    assert!(resume(&pages, cursor, Some(parent), 1, &request).is_err());
    assert!(resume(&pages, cursor, None, 1, &request).is_err());
    config.nodes[2].name = "new-name".into();
    config.groups.clear();
    catalog.install(&config);
    let status = |result: Result<Response, ApiError>| result.unwrap_err().into_response().status();
    assert_eq!(
        status(resume(&pages, cursor, Some(child), 100, &request)),
        StatusCode::BAD_REQUEST
    );
    let second = body(resume(&pages, cursor, Some(child), 1, &request).unwrap()).await;
    assert_eq!(second["observed_at"], first["observed_at"]);
    assert_eq!(second["nodes"][0]["name"], "node-3");
    assert_eq!(second["nodes"][0]["group_ids"], json!([child]));
    assert_eq!(second["next_cursor"], Value::Null);
    pages.0.lock()[0].created = Instant::now() - SNAPSHOT_TTL;
    let error = resume(&pages, cursor, Some(child), 1, &request)
        .unwrap_err()
        .into_response();
    assert_eq!(error.status(), StatusCode::GONE);
}

#[tokio::test]
async fn snapshot_count_and_byte_caps_evict_old_cursors_and_reject_oversized_rows() {
    let mut config = fixture();
    let catalog = Catalog::new(&config);
    let pages = NodePages::default();
    let request = RequestId("request".into());
    let first = body(
        pages
            .first(capture(&config, &catalog, None), 1, &request)
            .unwrap(),
    )
    .await;
    for _ in 0..MAX_SNAPSHOTS {
        pages
            .first(capture(&config, &catalog, None), 1, &request)
            .unwrap();
    }
    assert_eq!(pages.0.lock().len(), MAX_SNAPSHOTS);
    assert!(
        resume(
            &pages,
            first["next_cursor"].as_str().unwrap(),
            None,
            1,
            &request
        )
        .is_err()
    );

    config.nodes[0].name = "x".repeat(MAX_SNAPSHOT_BYTES / 2);
    let first_large = body(
        pages
            .first(capture(&config, &catalog, None), 1, &request)
            .unwrap(),
    )
    .await;
    pages
        .first(capture(&config, &catalog, None), 1, &request)
        .unwrap();
    assert!(
        pages
            .0
            .lock()
            .iter()
            .map(|snapshot| snapshot.bytes)
            .sum::<usize>()
            <= MAX_SNAPSHOT_BYTES
    );
    assert!(
        resume(
            &pages,
            first_large["next_cursor"].as_str().unwrap(),
            None,
            1,
            &request
        )
        .is_err()
    );

    config.nodes[0].name = "x".repeat(MAX_SNAPSHOT_BYTES);
    let response = node_snapshot(
        &config,
        &GroupManager::new(&config.groups, &config.nodes),
        &catalog.snapshot(),
        &AliveDialerSet::new(),
        None,
        &request,
        &ListenerSecrets::from_config(&config),
    )
    .err()
    .unwrap()
    .into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body(response).await["error"]["code"],
        "snapshot_unavailable"
    );
}

#[test]
fn projections_keep_duplicate_names_and_nested_member_identity_separate() {
    let mut config = fixture();
    config.nodes[0].name = "same".into();
    config.nodes[1].name = "same".into();
    config.groups[0].nodes.push(config.nodes[1].id);
    config.groups[0].default = Some("child".into());
    let manager = GroupManager::new(&config.groups, &config.nodes);
    let identity = Catalog::new(&config).snapshot();
    let value = group_value(
        &manager,
        manager.group("parent").unwrap(),
        &identity,
        &AliveDialerSet::new(),
        true,
    );
    assert_eq!(
        value["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| member["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec![
            config.nodes[0].id.to_string(),
            config.nodes[1].id.to_string(),
            identity.groups["child"].clone()
        ]
    );
    assert_eq!(
        value["runtime"]["selection"]["tcp"]["member_id"],
        identity.groups["child"]
    );
    assert_eq!(
        value["runtime"]["selection"]["tcp"]["resolved_leaf_node_id"],
        config.nodes[1].id.to_string()
    );
    assert_eq!(
        value["config"]["default_member_id"],
        identity.groups["child"]
    );

    config.groups[0].policy = GroupPolicy::Fallback;
    let manager = GroupManager::new(&config.groups, &config.nodes);
    assert_eq!(
        manager.select_node("parent").unwrap().id,
        config.nodes[0].id
    );
    assert!(
        manager
            .peek_selection("parent", SelectionNetwork::Tcp)
            .is_none()
    );
}

#[test]
fn native_reads_do_not_rotate_load_balance_wake_urltest_or_train_score() {
    let mut config = fixture();
    config.groups = [
        GroupPolicy::LoadBalance,
        GroupPolicy::URLTest,
        GroupPolicy::Score,
    ]
    .into_iter()
    .map(|policy_kind| Group {
        name: policy_kind.as_str().into(),
        policy: policy_kind,
        nodes: config.nodes.iter().map(|node| node.id).collect(),
        ..Default::default()
    })
    .collect();
    let alive = Arc::new(AliveDialerSet::new());
    alive.sync_idle_groups(&[honk_outbound::alive::IdleGroupRegistration {
        name: "urltest".into(),
        members: config.groups[1].nodes.clone(),
        idle_timeout: Some(Duration::from_secs(60)),
        kind: honk_outbound::alive::IdleGroupKind::Automatic,
        // Config nodes are never builtins, so recovery is the member list.
        tcp_recovery_members: config.groups[1].nodes.clone(),
        udp_recovery_members: config.groups[1].nodes.clone(),
    }]);
    let manager = GroupManager::with_alive_set(&config.groups, &config.nodes, Some(alive.clone()));
    let untouched = GroupManager::with_alive_set(
        &config.groups,
        &config.nodes,
        Some(Arc::new(AliveDialerSet::new())),
    );
    let identity = Catalog::new(&config).snapshot();
    let counters = manager.score_reason_snapshot();
    let cache = manager.score_cache_snapshot();
    for _ in 0..20 {
        for group in &config.groups {
            group_value(&manager, group, &identity, &alive, true);
        }
    }
    assert!(alive.is_group_idle("urltest"));
    assert!(
        manager
            .peek_selection("urltest", SelectionNetwork::Tcp)
            .is_none()
    );
    assert_eq!(manager.score_reason_snapshot(), counters);
    assert_eq!(manager.score_cache_snapshot(), cache);
    for _ in 0..8 {
        for group in ["loadbalance", "score"] {
            assert_eq!(
                manager.select_node(group).unwrap().id,
                untouched.select_node(group).unwrap().id
            );
        }
    }
}

#[test]
fn group_health_falls_back_by_member_and_measurement_key() {
    use honk_outbound::alive::{
        GroupProbeContext, HealthMeasurement, HealthPurpose, HealthState, HealthTransport,
        HealthWarmth, ProbeDomain,
    };

    let mut config = fixture();
    let node = &config.nodes[0];
    for (name, check_url) in [
        ("other", None),
        ("custom", Some("https://example.test/".into())),
        ("coldcase", None),
        ("warmcase", None),
        ("unavailcase", None),
    ] {
        config.groups.push(Group {
            name: name.into(),
            nodes: vec![node.id],
            check_url,
            ..Default::default()
        });
    }
    let manager = GroupManager::new(&config.groups, &config.nodes);
    let identity = Catalog::new(&config).snapshot();
    let alive = AliveDialerSet::new();
    alive.enable_health_history();
    alive.register_node(node.id, node.name.clone(), "127.0.0.1:1".into());
    let ticket = alive.probe_ticket(node.id);
    let at = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    // Node observations. The three http rows share one key
    // (HttpHeaders/Tcp/Data/IPv4) and differ only in warmth; the live node
    // row is the unknown one.
    let tcp = HealthObservation::probe(
        ProbeDomain::Tcp,
        HealthMeasurement::TcpConnect,
        IpVersion::V4,
        Some(Duration::from_millis(12)),
        at(1),
    );
    let http_unknown = HealthObservation::probe(
        ProbeDomain::Tcp,
        HealthMeasurement::HttpHeaders,
        IpVersion::V4,
        Some(Duration::from_millis(388)),
        at(2),
    );
    let http_warm = HealthObservation {
        warmth: HealthWarmth::Warm,
        latency: Some(Duration::from_millis(98)),
        observed_at: at(3),
        ..http_unknown
    };
    let http_cold = HealthObservation {
        warmth: HealthWarmth::Cold,
        latency: Some(Duration::from_millis(1200)),
        observed_at: at(4),
        ..http_unknown
    };
    let http_v6 = HealthObservation {
        ip_version: IpVersion::V6,
        latency: Some(Duration::from_millis(12)),
        observed_at: at(5),
        ..http_unknown
    };
    let dns = HealthObservation {
        measurement: HealthMeasurement::DnsRoundTrip,
        purpose: HealthPurpose::Dns,
        latency: Some(Duration::from_millis(12)),
        observed_at: at(6),
        ..tcp
    };
    let udp_dns = HealthObservation {
        transport: HealthTransport::Udp,
        latency: Some(Duration::from_millis(12)),
        observed_at: at(7),
        ..dns
    };
    let data_udp_dns = HealthObservation {
        purpose: HealthPurpose::Data,
        latency: Some(Duration::from_millis(12)),
        observed_at: at(8),
        ..udp_dns
    };
    let global = [
        tcp,
        http_unknown,
        http_warm,
        http_cold,
        http_v6,
        dns,
        udp_dns,
        data_udp_dns,
    ];
    for sample in global {
        assert!(alive.complete_probe(&ticket, None, sample));
    }

    // (b) control: with no group rows the node rows are merged.
    let other = group_health(&manager, manager.group("other").unwrap(), &identity, &alive);
    assert_eq!(other.len(), global.len());
    assert!(other.iter().all(|row| row["state"] == "healthy"));
    // A group with an explicit check_url never merges node rows.
    assert!(
        group_health(
            &manager,
            manager.group("custom").unwrap(),
            &identity,
            &alive
        )
        .is_empty()
    );

    // Per-key helper: rows for HttpHeaders/Tcp/Data/IPv4 of this member.
    fn key_rows<'a>(rows: &'a [Value], member_id: &str) -> Vec<&'a Value> {
        rows.iter()
            .filter(|row| {
                row["member_id"] == member_id
                    && row["transport"] == "tcp"
                    && row["purpose"] == "data"
                    && row["measurement"] == "http_headers"
                    && row["ip_version"] == "ipv4"
            })
            .collect()
    }
    let member = node.id.to_string();
    let group_context = |name: &str| GroupProbeContext {
        group_id: identity.groups[name].parse().unwrap(),
        member_id: node.id,
    };

    // (a) a healthy cold group row suppresses the node rows of any warmth
    // for the same key (this step ablates: cold != unknown/warm).
    assert!(alive.complete_probe(
        &ticket,
        Some(group_context("coldcase")),
        HealthObservation {
            warmth: HealthWarmth::Cold,
            latency: Some(Duration::from_millis(1400)),
            observed_at: at(10),
            ..http_unknown
        },
    ));
    let coldcase = group_health(
        &manager,
        manager.group("coldcase").unwrap(),
        &identity,
        &alive,
    );
    let key = key_rows(&coldcase, &member);
    assert_eq!(key.len(), 1);
    assert_eq!(key[0]["warmth"], "cold");
    assert_eq!(key[0]["state"], "healthy");
    assert_eq!(key[0]["latency_ms"], json!(1400.0));
    assert_eq!(coldcase.len(), 6);

    // (c) an unavailable group row (unknown warmth) suppresses the healthy
    // node rows for the same key; that key's output row is unavailable.
    // (Does not ablate: both rows are unknown warmth, so the old dedup
    // already suppressed the node row.)
    assert!(alive.complete_probe(
        &ticket,
        Some(group_context("unavailcase")),
        HealthObservation {
            state: HealthState::Unavailable,
            latency: None,
            error: Some("probe_failed"),
            observed_at: at(11),
            ..http_unknown
        },
    ));
    let unavailcase = group_health(
        &manager,
        manager.group("unavailcase").unwrap(),
        &identity,
        &alive,
    );
    let key = key_rows(&unavailcase, &member);
    assert_eq!(key.len(), 1);
    assert_eq!(key[0]["warmth"], "unknown");
    assert_eq!(key[0]["state"], "unavailable");
    assert_eq!(key[0]["latency_ms"], Value::Null);
    assert_eq!(unavailcase.len(), 6);

    // (c1) a healthy warm group row alone suppresses the unknown node row
    // for the same key (this step ablates: warm != unknown).
    assert!(alive.complete_probe(
        &ticket,
        Some(group_context("warmcase")),
        HealthObservation {
            warmth: HealthWarmth::Warm,
            latency: Some(Duration::from_millis(89)),
            observed_at: at(12),
            ..http_unknown
        },
    ));
    let warmcase = group_health(
        &manager,
        manager.group("warmcase").unwrap(),
        &identity,
        &alive,
    );
    let key = key_rows(&warmcase, &member);
    assert_eq!(key.len(), 1);
    assert_eq!(key[0]["warmth"], "warm");
    assert_eq!(key[0]["state"], "healthy");
    assert_eq!(key[0]["latency_ms"], json!(89.0));
    assert_eq!(warmcase.len(), 6);

    // (c2) a failed refresh then writes an unavailable group row (unknown
    // warmth) into a different slot; the warm healthy row stays, so the
    // panel keeps showing it (stale-healthy). This pins storage behaviour,
    // not the catalog fix, so it does not ablate.
    assert!(alive.complete_probe(
        &ticket,
        Some(group_context("warmcase")),
        HealthObservation {
            state: HealthState::Unavailable,
            latency: None,
            error: Some("probe_failed"),
            observed_at: at(13),
            ..http_unknown
        },
    ));
    let warmcase = group_health(
        &manager,
        manager.group("warmcase").unwrap(),
        &identity,
        &alive,
    );
    let key = key_rows(&warmcase, &member);
    assert_eq!(key.len(), 2);
    assert!(key.iter().any(|row| row["warmth"] == "warm"
        && row["state"] == "healthy"
        && row["latency_ms"] == json!(89.0)));
    assert!(key.iter().any(|row| row["warmth"] == "unknown"
        && row["state"] == "unavailable"
        && row["latency_ms"] == Value::Null));
    assert_eq!(warmcase.len(), 7);

    // Group observations must not leak into the node collections.
    assert_eq!(alive.health_observations(node.id), global);
}

#[test]
fn unknown_configured_stream_transport_is_null() {
    let mut config = fixture();
    let mut node =
        honk_config::node::Node::from_share_link("trojan://password@127.0.0.1:443?type=ws")
            .unwrap();
    node.transport_mut().unwrap().transport = "future-private-transport".into();
    config.nodes.push(node);
    let row = serde_json::to_value(node_row(
        config.nodes.last().unwrap(),
        &config,
        &AliveDialerSet::new(),
        vec![],
        &ListenerSecrets::from_config(&config),
    ))
    .unwrap();
    assert_eq!(row.get("stream_transport"), Some(&Value::Null));
    assert_eq!(row["protocol"], "trojan");
    assert!(!row.to_string().contains("future-private-transport"));
}
