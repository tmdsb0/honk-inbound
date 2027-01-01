use super::collection::DIAL_FAILURE_COALESCE_WINDOW;
use super::*;
use honk_config::config::{BLOCK_NODE_ID, DIRECT_NODE_ID};
use std::sync::atomic::Ordering;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn target_addrs(set: &AliveDialerSet) -> Vec<SocketAddr> {
    set.check_targets
        .read()
        .first()
        .map(|target| target.addrs.clone())
        .unwrap_or_default()
}

fn set_target_addrs(set: &AliveDialerSet, addrs: Vec<SocketAddr>) {
    let mut targets = set.check_targets.read().clone();
    if let Some(target) = targets.first_mut() {
        target.addrs = addrs;
    }
    *set.check_targets.write() = targets;
}

#[test]
fn test_parse_check_literals() {
    let lits = AliveDialerSet::parse_check_literals(
        "http://cp.cloudflare.com,1.1.1.1,2606:4700:4700::1111",
        80,
    );
    assert_eq!(
        lits,
        vec![
            "1.1.1.1:80".parse::<SocketAddr>().unwrap(),
            "[2606:4700:4700::1111]:80".parse::<SocketAddr>().unwrap(),
        ]
    );
    // The URL's explicit port applies to the literal fallbacks as well.
    let lits = AliveDialerSet::parse_check_literals("http://a.com:8443/,1.1.1.1", 8443);
    assert_eq!(lits, vec!["1.1.1.1:8443".parse::<SocketAddr>().unwrap()]);
    // No fallback segments → empty; garbage segments skipped.
    assert!(AliveDialerSet::parse_check_literals("http://cp.cloudflare.com", 80).is_empty());
    assert_eq!(
        AliveDialerSet::parse_check_literals("http://a.com,bogus,8.8.8.8", 80).len(),
        1
    );
}

#[test]
fn test_merge_check_addrs_dedup() {
    let resolved = vec!["1.1.1.1:80".parse::<SocketAddr>().unwrap()];
    let merged =
        AliveDialerSet::merge_check_addrs(resolved, "http://cp.cloudflare.com,1.1.1.1,8.8.8.8", 80);
    assert_eq!(merged.len(), 2); // 1.1.1.1 deduped against resolved
}

#[tokio::test]
async fn resolution_cancelled_by_shutdown_reports_stopped_checks() {
    let set = Arc::new(AliveDialerSet::new());
    let started = Arc::new(tokio::sync::Notify::new());
    let hook: ResolveHook = Arc::new({
        let started = Arc::clone(&started);
        move |_, _| {
            let started = Arc::clone(&started);
            Box::pin(async move {
                started.notify_one();
                std::future::pending().await
            })
        }
    });
    set.set_resolver(hook);
    let lookup = tokio::spawn({
        let set = Arc::clone(&set);
        async move { set.resolve_host("localhost", 80).await }
    });
    started.notified().await;
    set.shutdown_health_checks().await.unwrap();
    let error = lookup.await.unwrap().expect_err("cancelled lookup");
    assert_eq!(
        error.downcast_ref::<HealthCheckError>(),
        Some(&HealthCheckError::Stopped)
    );
}

#[tokio::test]
async fn resolver_hook_rejection_skips_system_fallback_and_health_penalty() {
    let set = AliveDialerSet::new();
    let rejection: ResolveHook = Arc::new(|_, _| {
        Box::pin(async { Err(anyhow::Error::new(crate::proxy::PacketRejection::Policy)) })
    });
    set.set_resolver(rejection);
    let error = set
        .resolve_host("localhost", 80)
        .await
        .expect_err("typed rejection");
    assert!(crate::proxy::is_packet_rejection(&error));

    let node = id(9);
    set.register_node(node, "denied".into(), "localhost:9".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    for _ in 0..3 {
        assert!(!set.probe_node(node, Duration::from_millis(10)).await);
    }
    assert!(set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4));
    assert!(set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V6));

    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(1)),
        }),
        "http://localhost,127.0.0.1".into(),
        "HEAD".into(),
    )
    .await;
    assert_eq!(
        target_addrs(&set).as_slice(),
        &["127.0.0.1:80".parse::<SocketAddr>().unwrap()]
    );
    set_target_addrs(&set, vec!["192.0.2.1:80".parse().unwrap()]);
    set.refresh_check_ips().await;
    // "Skips system fallback" above names the `resolve_host` layer (a
    // refused hook never falls back to bootstrap/system resolution); the
    // cache layer's rule is separate: literals are written, and with no
    // literals the last-known addresses are kept (see
    // `check_url_dns_failure_keeps_last_good_addresses`).
    assert_eq!(
        target_addrs(&set).as_slice(),
        &["127.0.0.1:80".parse::<SocketAddr>().unwrap()]
    );

    let empty: ResolveHook = Arc::new(|_, _| Box::pin(async { Ok(Vec::new()) }));
    set.set_resolver(empty);
    assert!(
        set.resolve_host("localhost", 80)
            .await
            .expect("ordinary empty hook system fallback")
            .into_iter()
            .any(|address| address.ip().is_loopback())
    );
}

#[tokio::test]
async fn check_url_dns_failure_keeps_last_good_addresses() {
    let set = AliveDialerSet::new();
    let good: ResolveHook =
        Arc::new(|_, _| Box::pin(async { Ok(vec!["1.2.3.4:443".parse::<SocketAddr>().unwrap()]) }));
    set.set_resolver(good);
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(1)),
        }),
        "http://localhost/".into(),
        "HEAD".into(),
    )
    .await;
    set.refresh_check_ips().await;
    assert_eq!(
        target_addrs(&set).as_slice(),
        &["1.2.3.4:443".parse::<SocketAddr>().unwrap()]
    );

    // A locally refused refresh must not drop the last-known addresses
    // when the URL carries no literal fallbacks.
    let rejection: ResolveHook = Arc::new(|_, _| {
        Box::pin(async { Err(anyhow::Error::new(crate::proxy::PacketRejection::Policy)) })
    });
    set.set_resolver(Arc::clone(&rejection));
    set.refresh_check_ips().await;
    assert_eq!(
        target_addrs(&set).as_slice(),
        &["1.2.3.4:443".parse::<SocketAddr>().unwrap()],
        "refused refresh must keep last-good addresses"
    );

    // With literal fallbacks the same refusal still writes the literals:
    // they are the trusted anchors, not resolved answers.
    let set = AliveDialerSet::new();
    set.set_resolver(rejection);
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(1)),
        }),
        "http://localhost,127.0.0.1".into(),
        "HEAD".into(),
    )
    .await;
    set_target_addrs(&set, vec!["192.0.2.1:80".parse().unwrap()]);
    set.refresh_check_ips().await;
    assert_eq!(
        target_addrs(&set).as_slice(),
        &["127.0.0.1:80".parse::<SocketAddr>().unwrap()]
    );
}

#[tokio::test(start_paused = true)]
async fn set_http_probe_returns_when_dns_never_resolves() {
    // Startup must not block on the check-URL DNS resolve: a resolver
    // that never answers (stalled upstream) must not hold
    // `configure_health_loop` forever. The resolve is bounded to 5s;
    // with paused time the bound fires immediately.
    let set = AliveDialerSet::new();
    let hanging: ResolveHook = Arc::new(|_, _| Box::pin(async { std::future::pending().await }));
    set.set_resolver(hanging);
    tokio::time::timeout(
        Duration::from_secs(10),
        set.set_http_probe(
            Arc::new(MockHttpProber {
                result: HttpProbeResult::WarmSuccess(Duration::from_millis(1)),
            }),
            "https://www.gstatic.com/generate_204".into(),
            "HEAD".into(),
        ),
    )
    .await
    .expect("set_http_probe must return despite a never-resolving DNS hook");
    // No addresses resolved and no literal fallbacks in the URL.
    assert!(target_addrs(&set).is_empty());
}

#[tokio::test]
async fn health_cycle_with_unresolvable_check_url_records_nothing_and_leaves_state() {
    // Guard test: a frozen cycle must not invent node evidence. It passes
    // with or without the cache-retention fix; the retention itself is
    // pinned by `check_url_dns_failure_keeps_last_good_addresses`.
    let set = Arc::new(AliveDialerSet::new());
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[id(1)]);
    set.enable_health_history();
    set.set_http_probe(
        Arc::new(ObservationHttpProber),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    assert!(set.probe_node(id(1), Duration::from_millis(200)).await);
    let observations = set.health_observations(id(1));
    assert!(
        !observations.is_empty(),
        "baseline observation expected before the freeze"
    );
    let history_len = set
        .get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
        .len();
    assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));

    // Switch to an unresolvable host under a refusing resolver so the
    // address cache drains to empty: this pins the cold-cache freeze path,
    // not the warm-cache path (where probes keep running on old addresses).
    let rejection: ResolveHook = Arc::new(|_, _| {
        Box::pin(async { Err(anyhow::Error::new(crate::proxy::PacketRejection::Policy)) })
    });
    set.set_resolver(rejection);
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(1)),
        }),
        "http://nonexistent.invalid/".into(),
        "HEAD".into(),
    )
    .await;
    assert!(
        target_addrs(&set).is_empty(),
        "cold cache expected before the frozen cycle"
    );

    set.run_health_check_cycle(Duration::from_millis(200), HEALTH_CYCLE_DEADLINE)
        .await;

    assert_eq!(
        set.health_observations(id(1)),
        observations,
        "a frozen cycle must not add or change observations"
    );
    assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(
        set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .len(),
        history_len,
        "a frozen cycle must not advance probe history"
    );
}

#[tokio::test]
async fn health_cycle_survives_panicking_probe_task() {
    let set = Arc::new(AliveDialerSet::new());
    set.register_node(id(1), "panic".into(), "127.0.0.1:1".into());
    set.register_node(id(2), "ok".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[id(1), id(2)]);
    set.set_http_probe(
        Arc::new(SelectiveHttpProber::new([
            (id(1), SelectiveBehavior::Panic),
            (id(2), SelectiveBehavior::Succeed(Duration::from_millis(7))),
        ])),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    set.run_health_check_cycle_concurrent(Duration::from_secs(1), 1, HEALTH_CYCLE_DEADLINE)
        .await;
    assert!(
        !set.get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty(),
        "the surviving node must still be probed after a sibling panics"
    );
    assert!(
        set.acquire_health_probe().is_ok(),
        "a panicking probe task must not stop the health loop"
    );
    // A second cycle proves the loop is still alive, not just unflagged.
    set.run_health_check_cycle_concurrent(Duration::from_secs(1), 1, HEALTH_CYCLE_DEADLINE)
        .await;
    assert!(
        set.get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
            .len()
            >= 2,
        "the surviving node must be probed again on the next cycle"
    );
}

#[tokio::test]
async fn external_probe_panic_does_not_stop_health_checks() {
    let set = Arc::new(AliveDialerSet::new());
    let first: Result<(), HealthCheckError> = set
        .run_external_probe(|_| async { panic!("external probe panicked") })
        .await;
    assert_eq!(first, Err(HealthCheckError::WorkerFailed));
    assert_eq!(set.run_external_probe(|_| async { 1 }).await, Ok(1));
}

#[tokio::test]
async fn health_cycle_deadline_truncates_hanging_probes() {
    let set = Arc::new(AliveDialerSet::new());
    set.register_node(id(1), "fast".into(), "127.0.0.1:1".into());
    set.register_node(id(2), "hang".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[id(1), id(2)]);
    set.set_http_probe(
        Arc::new(SelectiveHttpProber::new([
            (id(1), SelectiveBehavior::Succeed(Duration::from_millis(7))),
            (id(2), SelectiveBehavior::Hang),
        ])),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    // Concurrency 2, not 1: the node snapshot comes from a HashMap, so
    // with concurrency 1 the hanging task could take the only slot first
    // and the fast node would never run before the deadline.
    tokio::time::timeout(
        Duration::from_secs(5),
        set.run_health_check_cycle_concurrent(
            Duration::from_secs(5),
            2,
            Duration::from_millis(200),
        ),
    )
    .await
    .expect("a truncated cycle must still return");
    assert!(
        set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .iter()
            .any(|record| record.success),
        "the fast node's result must be kept after truncation"
    );
    assert!(
        set.get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty(),
        "the hanging node must have no record after truncation"
    );
    // Truncation must not poison the loop.
    assert!(
        set.acquire_health_probe().is_ok(),
        "a truncated cycle must not stop later cycles"
    );
}

#[tokio::test]
async fn sweep_deadline_truncates_hanging_probes() {
    let set = Arc::new(AliveDialerSet::new());
    set.register_node(id(1), "fast".into(), "127.0.0.1:1".into());
    set.register_node(id(2), "hang".into(), "127.0.0.1:1".into());
    set.set_http_probe(
        Arc::new(SelectiveHttpProber::new([
            (id(1), SelectiveBehavior::Succeed(Duration::from_millis(7))),
            (id(2), SelectiveBehavior::Hang),
        ])),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    tokio::time::timeout(
        Duration::from_secs(5),
        set.run_full_latency_sweep_concurrent(
            Duration::from_secs(5),
            2,
            Duration::from_millis(200),
        ),
    )
    .await
    .expect("a truncated sweep must still return");
    assert!(
        set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .iter()
            .any(|record| record.success),
        "the fast node's result must be kept after truncation"
    );
    assert!(
        set.get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty(),
        "the hanging node must have no record after truncation"
    );
    assert!(
        set.acquire_health_probe().is_ok(),
        "a truncated sweep must not stop later cycles"
    );
}

#[tokio::test]
async fn recovery_cycle_deadline_truncates_hanging_probes() {
    let set = Arc::new(AliveDialerSet::new());
    for (node_id, name) in [(id(1), "fast"), (id(2), "hang")] {
        set.register_node(node_id, name.into(), "127.0.0.1:1".into());
        set.report_unavailable_forced(node_id, ProbeDomain::Tcp, IpVersion::V4);
        let mut states = set.states.write();
        let state =
            &mut states.get_mut(&node_id).unwrap()[alive_index(ProbeDomain::Tcp, IpVersion::V4)];
        state.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
        state.cooldown_until = Instant::now();
    }
    set.sync_grouped_nodes(&[id(1), id(2)]);
    set.set_http_probe(
        Arc::new(SelectiveHttpProber::new([
            (id(1), SelectiveBehavior::Succeed(Duration::from_millis(7))),
            (id(2), SelectiveBehavior::Hang),
        ])),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    let history_before = set
        .get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
        .len();

    tokio::time::timeout(
        Duration::from_secs(5),
        set.run_recovery_check_cycle_concurrent(
            Duration::from_secs(5),
            2,
            Duration::from_millis(200),
        ),
    )
    .await
    .expect("a truncated recovery cycle must still return");
    assert!(
        set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .iter()
            .any(|record| record.success),
        "the fast node's result must be kept after truncation"
    );
    // `report_unavailable_forced` itself writes one failure record per
    // node while making them due, so the baseline is non-empty: assert the
    // hanging node gains nothing, not that it has nothing.
    assert_eq!(
        set.get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
            .len(),
        history_before,
        "the hanging node must gain no record after truncation"
    );
    assert!(
        !set.get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
            .iter()
            .any(|record| record.success),
        "the hanging node must have no success record"
    );
    assert!(
        set.acquire_health_probe().is_ok(),
        "a truncated recovery cycle must not stop later cycles"
    );
}

#[test]
fn test_alive_set_basic() {
    let set = AliveDialerSet::new();
    assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
    // TCP probe threshold = 3: one transient failure must not kill the
    // node; three consecutive failures do.
    set.mark_dead_for(id(1), ProbeDomain::Tcp, IpVersion::V4);
    assert!(
        set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4),
        "TCP survives one probe failure"
    );
    set.mark_dead_for(id(1), ProbeDomain::Tcp, IpVersion::V4);
    set.mark_dead_for(id(1), ProbeDomain::Tcp, IpVersion::V4);
    assert!(
        !set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4),
        "TCP dies after 3 probe failures"
    );
    // DNS UDP probe threshold = 3 — verify per-protocol thresholds
    assert!(set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
    set.mark_dead_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4);
    assert!(set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
    set.mark_dead_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4);
    assert!(set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
    set.mark_dead_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4);
    assert!(!set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
    set.mark_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4);
    assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
}

#[test]
fn test_alive_set_per_protocol() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
    assert!(set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
    // Use forced death to bypass grace period for registered nodes.
    set.report_unavailable_forced(id(1), ProbeDomain::Tcp, IpVersion::V4);
    assert!(!set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
    assert!(set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
}

#[test]
fn tcp_alive_any_measured_reports_only_measured_tcp_families() {
    let set = AliveDialerSet::new();
    let node = id(2);
    // Never probed: optimistic, matching mihomo's default.
    assert!(set.tcp_alive_any_measured(node));

    // An IPv4-only node never gets a V6 result, so V4 alone decides.
    set.report_unavailable_forced(node, ProbeDomain::Tcp, IpVersion::V4);
    assert!(!set.tcp_alive_any_measured(node));
    set.report_available_traffic(node, ProbeDomain::Tcp, IpVersion::V4);
    assert!(set.tcp_alive_any_measured(node));

    // Dual-stack: one dead family does not hide the live one.
    let dual = id(3);
    set.report_available_traffic(dual, ProbeDomain::Tcp, IpVersion::V4);
    set.report_unavailable_forced(dual, ProbeDomain::Tcp, IpVersion::V6);
    assert!(set.tcp_alive_any_measured(dual));

    // Both families dead reads dead.
    set.report_unavailable_forced(dual, ProbeDomain::Tcp, IpVersion::V4);
    assert!(!set.tcp_alive_any_measured(dual));
}

#[test]
fn available_traffic_fast_path_preserves_clean_state_and_resets_dirty_state() {
    let set = AliveDialerSet::new();
    let node = id(9);
    let idx = alive_index(ProbeDomain::DataUdp, IpVersion::V4);
    set.report_available_traffic(node, ProbeDomain::DataUdp, IpVersion::V4);
    let clean = set.states.read()[&node][idx].clone();

    set.report_available_traffic(node, ProbeDomain::DataUdp, IpVersion::V4);
    let unchanged = set.states.read()[&node][idx].clone();
    assert_eq!(unchanged.cooldown_until, clean.cooldown_until);

    {
        let mut states = set.states.write();
        let state = &mut states.get_mut(&node).expect("state")[idx];
        state.consecutive_failures = 1;
        state.stopped = true;
    }
    set.report_available_traffic(node, ProbeDomain::DataUdp, IpVersion::V4);
    let reset = set.states.read()[&node][idx].clone();
    assert!(reset.is_clean_alive());
}

fn idle_reg(
    name: &str,
    members: Vec<Uuid>,
    idle_timeout: Option<Duration>,
    kind: IdleGroupKind,
) -> IdleGroupRegistration {
    let recovery = if kind == IdleGroupKind::Automatic {
        members.clone()
    } else {
        Vec::new()
    };
    IdleGroupRegistration {
        name: name.to_owned(),
        members,
        idle_timeout,
        kind,
        tcp_recovery_members: recovery.clone(),
        udp_recovery_members: recovery,
    }
}

#[test]
fn group_activity_ignores_untracked_groups_and_reuses_registered_key() {
    let set = AliveDialerSet::new();
    let _ = set.mark_group_active_slot("untracked");
    assert!(set.idle_groups.read().groups.is_empty());

    set.sync_idle_groups(&[idle_reg(
        "tracked",
        Vec::new(),
        Some(Duration::from_secs(60)),
        IdleGroupKind::Automatic,
    )]);
    let _ = set.mark_group_active_slot("tracked");
    let first = set.idle_groups.read().groups["tracked"]
        .activity
        .last_active_ns
        .load(Ordering::Acquire);
    assert!(first > 0);
    let _ = set.mark_group_active_slot("tracked");
    let idle = set.idle_groups.read();
    assert_eq!(idle.groups.len(), 1);
    assert!(
        idle.groups["tracked"]
            .activity
            .last_active_ns
            .load(Ordering::Acquire)
            >= first
    );
}

/// Traffic failures during the grace period must not mark a fresh node
/// dead or queue an emergency probe (restart warm-up regression: mass
/// traffic failures used to kill every node seconds after startup).
#[test]
fn test_traffic_failures_ignored_during_grace() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    let mut trigger_rx = set.take_trigger_rx().expect("trigger receiver");
    let threshold = 50;
    for _ in 0..threshold {
        set.report_unavailable_traffic(id(1), ProbeDomain::Tcp, IpVersion::V4);
    }
    assert!(
        set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4),
        "traffic failures during grace must not kill the node"
    );
    assert!(trigger_rx.try_recv().is_err());
}

/// Real traffic failures never decide liveness: a sustained burst (and
/// failures spread across many coalescing windows) leaves the node alive and
/// only queues the domain's emergency health probe. Repeated failures obey
/// the emergency cooldown and the node-deduplicated trigger queue.
#[test]
fn traffic_failures_trigger_emergency_probe_without_marking_dead() {
    for domain in [ProbeDomain::Tcp, ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        let set = AliveDialerSet::new();
        let node = id(1);
        let mut trigger_rx = set.take_trigger_rx().expect("trigger receiver");
        for _ in 0..20 {
            set.report_unavailable_traffic(node, domain, IpVersion::V4);
            assert!(
                set.is_alive_for(node, domain, IpVersion::V4),
                "{domain:?} traffic failures must never mark the node dead"
            );
        }
        assert_eq!(trigger_rx.try_recv(), Ok(node));
        assert!(
            trigger_rx.try_recv().is_err(),
            "a failure burst queues one node-deduplicated trigger"
        );
        assert_eq!(
            set.get_probe_history(node, domain, IpVersion::V4).len(),
            20,
            "every traffic failure is still recorded as an observation"
        );
        set.finish_trigger_probe(node);

        // Within EMERGENCY_PROBE_COOLDOWN a new failure does not re-queue.
        set.report_unavailable_traffic(node, domain, IpVersion::V4);
        assert!(trigger_rx.try_recv().is_err());

        // Past the cooldown the next failure triggers the domain's probe.
        let expired = Instant::now() - EMERGENCY_PROBE_COOLDOWN - Duration::from_millis(1);
        match domain {
            ProbeDomain::Tcp => {
                set.last_emergency_tcp.lock().insert(node, expired);
            }
            ProbeDomain::DnsUdp | ProbeDomain::DataUdp => {
                set.last_emergency_udp.lock().insert(node, expired);
            }
        }
        set.report_unavailable_traffic(node, domain, IpVersion::V4);
        assert_eq!(trigger_rx.try_recv(), Ok(node));
        let request = set.take_trigger_request(node);
        match domain {
            ProbeDomain::Tcp => {
                assert!(request.tcp && request.custom_urls && !request.udp);
            }
            ProbeDomain::DnsUdp | ProbeDomain::DataUdp => {
                assert!(!request.tcp && !request.custom_urls && request.udp);
            }
        }
        assert!(set.is_alive_for(node, domain, IpVersion::V4));
        set.finish_trigger_probe(node);
    }
}

/// Emergency probe failures are the verdict that owns liveness: two probe
/// failures keep the node alive and the third (`probe_failure_threshold`)
/// marks it dead and fires the death callback once.
#[tokio::test]
async fn emergency_probe_failures_decide_liveness_at_probe_threshold() {
    let set = AliveDialerSet::new();
    let node = id(1);
    set.register_node(node, "n1".into(), "127.0.0.1:1".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::ExchangeFailure("blocked target".into()),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    let deaths = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls = Arc::clone(&deaths);
    set.set_death_callback(Some(Box::new(move |_, _, _, _| {
        calls.fetch_add(1, Ordering::Relaxed);
    })));
    for attempt in 1..=3 {
        assert!(!set.probe_node(node, Duration::from_millis(50)).await);
        assert_eq!(
            set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4),
            attempt < 3,
            "after {attempt} probe failures"
        );
        assert_eq!(
            deaths.load(Ordering::Relaxed),
            usize::from(attempt == 3),
            "death callback fires once on probe failure 3"
        );
    }
    set.record_probe_latency(
        node,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(5),
    );
    assert!(set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4));
}

/// A single blocked target must not kill a healthy node: traffic failures
/// queue the emergency probe, whose success (204/200 through the node) keeps
/// the node alive.
#[tokio::test]
async fn traffic_failure_emergency_probe_success_keeps_node_alive() {
    let set = Arc::new(AliveDialerSet::new());
    let node = id(1);
    set.register_node(node, "n1".into(), "127.0.0.1:1".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(7)),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    let owner = set.spawn_health_check_loop_concurrent(
        Duration::from_secs(3600),
        Duration::from_secs(3600),
        Duration::from_secs(1),
        1,
        HEALTH_CYCLE_DEADLINE,
    );
    for _ in 0..10 {
        set.report_unavailable_traffic(node, ProbeDomain::Tcp, IpVersion::V4);
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while set.trigger_pending.lock().contains_key(&node) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("emergency probe finishes");
    set.shutdown_health_checks().await.unwrap();
    owner.await.unwrap();
    assert!(set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4));
    let history = set.get_probe_history(node, ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(
        history.iter().filter(|record| !record.success).count(),
        10,
        "all ten traffic failures are recorded"
    );
    assert!(
        history.last().is_some_and(|record| record.success),
        "the emergency probe success is the newest observation"
    );
}

/// A failing UDP emergency probe (queued by a DataUdp traffic failure) runs
/// the real probe threshold: traffic failures alone never kill, and the
/// third probe failure marks DataUdp/DnsUdp dead.
#[tokio::test]
async fn udp_traffic_failure_emergency_probe_decides_data_udp_death() {
    let set = Arc::new(AliveDialerSet::new());
    let node = id(1);
    set.register_node(node, "n1".into(), "127.0.0.1:1".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    set.set_udp_probe(Arc::new(MockUdpProber::err("udp down")));
    let owner = set.spawn_health_check_loop_concurrent(
        Duration::from_secs(3600),
        Duration::from_secs(3600),
        Duration::from_secs(1),
        1,
        HEALTH_CYCLE_DEADLINE,
    );
    for attempt in 1..=3 {
        set.report_unavailable_traffic(node, ProbeDomain::DataUdp, IpVersion::V4);
        assert!(
            set.is_alive_for(node, ProbeDomain::DataUdp, IpVersion::V4),
            "traffic failure {attempt} itself never marks the node dead"
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while set.trigger_pending.lock().contains_key(&node) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("emergency UDP probe finishes");
        assert_eq!(
            set.is_alive_for(node, ProbeDomain::DataUdp, IpVersion::V4),
            attempt < 3,
            "after {attempt} emergency UDP probe failures"
        );
        assert_eq!(
            set.is_alive_for(node, ProbeDomain::DnsUdp, IpVersion::V4),
            attempt < 3,
            "after {attempt} emergency UDP probe failures"
        );
        set.last_emergency_udp.lock().insert(
            node,
            Instant::now() - EMERGENCY_PROBE_COOLDOWN - Duration::from_millis(1),
        );
    }
    set.shutdown_health_checks().await.unwrap();
    owner.await.unwrap();
}

/// Forced death is caller-owned and immediate: it bypasses the probe
/// threshold and the coalescing window entirely.
#[test]
fn forced_death_is_immediate() {
    let set = AliveDialerSet::new();
    let node = id(1);
    for domain in [ProbeDomain::Tcp, ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        set.report_unavailable_forced(node, domain, IpVersion::V4);
        assert!(!set.is_alive_for(node, domain, IpVersion::V4));
    }
    // A probe success still revives from a forced death.
    set.record_probe_latency(
        node,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(5),
    );
    assert!(set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4));
}

#[test]
fn test_probe_cooldown_backoff() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    assert!(set.should_probe(id(1), ProbeDomain::Tcp, IpVersion::V4));
    // Use forced death to bypass grace period and trigger backoff.
    set.report_unavailable_forced(id(1), ProbeDomain::Tcp, IpVersion::V4);
    assert!(!set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
}

#[test]
fn test_network_change_bypasses_backoff_but_requires_fresh_success() {
    let set = AliveDialerSet::new();
    let node_id = id(1);
    set.register_node(node_id, "n1".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[node_id]);
    set.report_unavailable_forced(node_id, ProbeDomain::Tcp, IpVersion::V4);
    {
        let mut states = set.states.write();
        let state =
            &mut states.get_mut(&node_id).unwrap()[alive_index(ProbeDomain::Tcp, IpVersion::V4)];
        state.cooldown_until = Instant::now() + Duration::from_secs(300);
    }
    assert!(!set.is_alive_for(node_id, ProbeDomain::Tcp, IpVersion::V4));
    assert!(!set.should_probe(node_id, ProbeDomain::Tcp, IpVersion::V4));
    let mut trigger_rx = set.take_trigger_rx().expect("trigger receiver");

    set.notify_network_change();

    assert!(set.should_probe(node_id, ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(trigger_rx.try_recv(), Ok(node_id));
    assert!(!set.is_alive_for(node_id, ProbeDomain::Tcp, IpVersion::V4));
    set.record_probe_latency(
        node_id,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    );
    assert!(set.is_alive_for(node_id, ProbeDomain::Tcp, IpVersion::V4));
}

#[tokio::test]
async fn test_recovery_cycle_probes_due_dead_nodes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let set = Arc::new(AliveDialerSet::new());
    let node_id = id(2);
    set.register_node(
        node_id,
        "n2".into(),
        listener.local_addr().unwrap().to_string(),
    );
    set.sync_grouped_nodes(&[node_id]);
    set.report_unavailable_forced(node_id, ProbeDomain::Tcp, IpVersion::V4);
    {
        let mut states = set.states.write();
        let state =
            &mut states.get_mut(&node_id).unwrap()[alive_index(ProbeDomain::Tcp, IpVersion::V4)];
        state.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
        state.cooldown_until = Instant::now();
    }

    set.run_recovery_check_cycle_concurrent(Duration::from_secs(1), 1, HEALTH_CYCLE_DEADLINE)
        .await;

    assert!(set.is_alive_for(node_id, ProbeDomain::Tcp, IpVersion::V4));
}

#[tokio::test]
async fn recovery_cycle_skips_ungrouped_nodes() {
    let set = Arc::new(AliveDialerSet::new());
    let calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&calls),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.register_node(id(2), "n2".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[id(1)]);
    for node in [id(1), id(2)] {
        set.report_unavailable_forced(node, ProbeDomain::Tcp, IpVersion::V4);
        let mut states = set.states.write();
        let state =
            &mut states.get_mut(&node).unwrap()[alive_index(ProbeDomain::Tcp, IpVersion::V4)];
        state.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
        state.cooldown_until = Instant::now();
    }

    set.run_recovery_check_cycle_concurrent(Duration::from_secs(1), 4, HEALTH_CYCLE_DEADLINE)
        .await;

    // Probe history cannot tell here: marking a node dead writes a history
    // entry of its own, so only the prober's calls prove who was re-probed.
    assert_eq!(
        calls.lock().iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec![id(1)],
        "only the grouped dead node must be re-probed"
    );
    assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
    assert!(!set.is_alive_for(id(2), ProbeDomain::Tcp, IpVersion::V4));
}

#[tokio::test]
async fn test_recovery_cycle_probes_due_dead_udp_nodes() {
    let set = Arc::new(AliveDialerSet::new());
    let node_id = id(3);
    set.register_node(node_id, "n3".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[node_id]);
    set.set_udp_probe(Arc::new(MockUdpProber::ok(Duration::from_millis(5))));
    set.report_unavailable_forced(node_id, ProbeDomain::DataUdp, IpVersion::V4);
    assert!(!set.is_alive_for(node_id, ProbeDomain::DataUdp, IpVersion::V4));

    set.run_recovery_check_cycle_concurrent(Duration::from_secs(1), 1, HEALTH_CYCLE_DEADLINE)
        .await;

    assert!(set.is_alive_for(node_id, ProbeDomain::DataUdp, IpVersion::V4));
    assert!(set.is_alive_for(node_id, ProbeDomain::DnsUdp, IpVersion::V6));
}

#[tokio::test]
async fn test_periodic_cycle_tcp_cooldown_keeps_due_udp_probe() {
    for (tcp_cooling, udp_cooling) in [(true, false), (false, true), (true, true)] {
        let set = Arc::new(AliveDialerSet::new());
        let node_id = id(4);
        set.register_node(node_id, "n4".into(), "127.0.0.1:1".into());
        set.sync_grouped_nodes(&[node_id]);
        set.set_http_probe(
            Arc::new(MockHttpProber {
                result: HttpProbeResult::WarmSuccess(Duration::from_millis(7)),
            }),
            "http://127.0.0.1/".into(),
            "HEAD".into(),
        )
        .await;
        set.set_udp_probe(Arc::new(MockUdpProber::ok(Duration::from_millis(5))));
        for (domain, cooling) in [
            (ProbeDomain::Tcp, tcp_cooling),
            (ProbeDomain::DataUdp, udp_cooling),
        ] {
            if cooling {
                set.states.write().get_mut(&node_id).unwrap()[alive_index(domain, IpVersion::V4)]
                    .cooldown_until = Instant::now() + Duration::from_secs(300);
            }
        }

        set.run_health_check_cycle_concurrent(Duration::from_secs(1), 1, HEALTH_CYCLE_DEADLINE)
            .await;

        for (domain, cooling, latency) in [
            (ProbeDomain::Tcp, tcp_cooling, Duration::from_millis(7)),
            (ProbeDomain::DataUdp, udp_cooling, Duration::from_millis(5)),
        ] {
            let history = set.get_probe_history(node_id, domain, IpVersion::V4);
            if cooling {
                assert!(
                    history.is_empty(),
                    "{domain:?} cooldown must suppress its probe"
                );
            } else {
                assert!(
                    matches!(history.as_slice(), [record] if record.success && record.latency == Some(latency)),
                    "{domain:?} probe must publish its successful measurement"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_emergency_probe_keeps_udp_cooldown() {
    let set = Arc::new(AliveDialerSet::new());
    let node_id = id(5);
    set.register_node(node_id, "n5".into(), "127.0.0.1:1".into());
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(7)),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    set.sync_idle_groups(&[idle_reg(
        "idle",
        vec![node_id],
        Some(Duration::from_secs(3600)),
        IdleGroupKind::Automatic,
    )]);
    for ipver in [IpVersion::V4, IpVersion::V6] {
        set.states.write().get_mut(&node_id).unwrap()[alive_index(ProbeDomain::Tcp, ipver)]
            .cooldown_until = Instant::now() + Duration::from_secs(300);
    }
    let udp_cooldown = Instant::now() + Duration::from_secs(300);
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        for ipver in [IpVersion::V4, IpVersion::V6] {
            set.states.write().get_mut(&node_id).unwrap()[alive_index(domain, ipver)]
                .cooldown_until = udp_cooldown;
        }
    }
    let owner = set.spawn_health_check_loop_concurrent(
        Duration::from_secs(3600),
        Duration::from_secs(3600),
        Duration::from_secs(1),
        1,
        HEALTH_CYCLE_DEADLINE,
    );

    set.trigger_probe(node_id);
    assert!(set.trigger_pending.lock().contains_key(&node_id));
    tokio::time::timeout(Duration::from_secs(10), async {
        while set.trigger_pending.lock().contains_key(&node_id) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("emergency probe finishes");
    set.shutdown_health_checks().await.unwrap();
    owner.await.unwrap();

    assert_eq!(
        set.get_last_latency(node_id, ProbeDomain::Tcp, IpVersion::V4),
        Some(Duration::from_millis(7))
    );
    for ipver in [IpVersion::V4, IpVersion::V6] {
        assert!(set.should_probe(node_id, ProbeDomain::Tcp, ipver));
    }

    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        for ipver in [IpVersion::V4, IpVersion::V6] {
            assert_eq!(
                set.read_state(node_id, alive_index(domain, ipver))
                    .cooldown_until,
                udp_cooldown
            );
        }
    }
}

#[test]
fn test_idle_suspension_and_sync_remain_deadlock_free_under_contention() {
    let set = std::sync::Arc::new(AliveDialerSet::new());
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.sync_idle_groups(&[idle_reg(
        "g",
        vec![id(1)],
        Some(Duration::from_millis(50)),
        IdleGroupKind::Automatic,
    )]);

    let sync_set = std::sync::Arc::clone(&set);
    let syncer = std::thread::spawn(move || {
        for _ in 0..200 {
            sync_set.sync_idle_groups(&[idle_reg(
                "g",
                vec![id(1)],
                Some(Duration::from_secs(60)),
                IdleGroupKind::Automatic,
            )]);
        }
    });
    let active_set = std::sync::Arc::clone(&set);
    let activator = std::thread::spawn(move || {
        for _ in 0..200 {
            let _ = active_set.mark_group_active_slot("g");
        }
    });
    for _ in 0..200 {
        let _ = set.is_probe_suspended(id(1));
    }
    syncer.join().unwrap();
    activator.join().unwrap();
    assert!(!set.is_probe_suspended(id(1)));
}

#[tokio::test]
async fn test_urltest_idle_suspension() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.sync_idle_groups(&[idle_reg(
        "g",
        vec![id(1)],
        Some(Duration::from_millis(50)),
        IdleGroupKind::Automatic,
    )]);

    // Lazy start: a never-active group is idle → probing suspended.
    assert!(set.is_group_idle("g"));
    assert!(set.is_probe_suspended(id(1)));

    let _ = set.mark_group_active_slot("g");
    assert!(!set.is_group_idle("g"));
    assert!(!set.is_probe_suspended(id(1)));

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(set.is_group_idle("g"));
    assert!(set.is_probe_suspended(id(1)));

    // Unregistered groups are never idle; ungrouped nodes never suspended.
    assert!(!set.is_group_idle("nope"));
    assert!(!set.is_probe_suspended(id(99)));
}

#[tokio::test]
async fn test_health_cycle_skips_idle_urltest_nodes() {
    let set = std::sync::Arc::new(AliveDialerSet::new());
    // 127.0.0.1:1 refuses connections → a probe records a failure.
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.register_node(id(2), "n2".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[id(1), id(2)]);
    set.sync_idle_groups(&[idle_reg(
        "g",
        vec![id(1)],
        Some(Duration::from_secs(3600)),
        IdleGroupKind::Automatic,
    )]);

    // n1's group was never active → suspended → cycle never probes it.
    set.run_health_check_cycle(Duration::from_millis(200), HEALTH_CYCLE_DEADLINE)
        .await;
    assert!(
        set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty(),
        "idle node must not be probed"
    );
    assert!(
        !set.get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty(),
        "non-idle grouped node must be probed"
    );

    let _ = set.mark_group_active_slot("g");
    set.run_health_check_cycle(Duration::from_millis(200), HEALTH_CYCLE_DEADLINE)
        .await;
    assert!(
        !set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty(),
        "active node must be probed"
    );
}

#[tokio::test]
async fn health_cycle_skips_ungrouped_nodes() {
    let set = std::sync::Arc::new(AliveDialerSet::new());
    // 127.0.0.1:1 refuses connections → a probe records a failure.
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.register_node(id(2), "n2".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[id(1)]);

    set.run_health_check_cycle_concurrent(Duration::from_secs(1), 1, HEALTH_CYCLE_DEADLINE)
        .await;
    assert!(
        !set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty(),
        "grouped node must be probed"
    );
    assert!(
        set.get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty(),
        "ungrouped node must not be probed"
    );

    // Joining a group makes the same node probed: it was never unprobable.
    set.sync_grouped_nodes(&[id(1), id(2)]);
    set.run_health_check_cycle_concurrent(Duration::from_secs(1), 1, HEALTH_CYCLE_DEADLINE)
        .await;
    assert!(
        !set.get_probe_history(id(2), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty(),
        "newly grouped node must be probed"
    );
}

#[test]
fn test_push_ebpf_uses_outbound_resolver() {
    let set = AliveDialerSet::new();
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    set.set_ebpf_callback(Box::new(move |_node_id, o, d, ip, alive| {
        calls2.lock().unwrap().push((o, d, ip, alive));
    }));

    // No resolver installed → legacy outbound 0. TCP dies at 3 failures.
    for _ in 0..3 {
        set.mark_dead(id(1)); // Tcp×V4+V6
    }
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &[(0u8, 0u32, 0u32, false), (0u8, 0u32, 1u32, false)]
    );

    // Resolver maps n2 → outbound 5; unknown nodes are skipped.
    set.set_outbound_resolver(Some(Arc::new(
        |node: Uuid| {
            if node == id(2) { Some(5u8) } else { None }
        },
    )));
    for _ in 0..3 {
        set.mark_dead(id(2));
        set.mark_dead(id(3));
    }
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &[
            (0u8, 0u32, 0u32, false),
            (0u8, 0u32, 1u32, false),
            (5u8, 0u32, 0u32, false),
            (5u8, 0u32, 1u32, false),
        ]
    );
}

#[test]
fn test_sync_idle_groups_full_refresh() {
    let set = AliveDialerSet::new();
    for (i, n) in ["n1", "n2", "n3"].into_iter().enumerate() {
        set.register_node(id(i as u128 + 1), n.into(), "127.0.0.1:1".into());
    }
    // Re-registering the same group is idempotent, and full refresh
    // rebuilds the node→groups index cleanly.
    set.sync_idle_groups(&[idle_reg(
        "g1",
        vec![id(1)],
        Some(Duration::from_secs(10)),
        IdleGroupKind::Automatic,
    )]);
    set.sync_idle_groups(&[
        idle_reg(
            "g1",
            vec![id(1)],
            Some(Duration::from_secs(10)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g2",
            vec![id(2)],
            Some(Duration::from_secs(20)),
            IdleGroupKind::Automatic,
        ),
    ]);
    let _ = set.mark_group_active_slot("g1");

    // Reload: g1 survives with new members/timeout, g2 removed, g3 new.
    set.sync_idle_groups(&[
        idle_reg(
            "g1",
            vec![id(2), id(3)],
            Some(Duration::from_secs(30)),
            IdleGroupKind::Automatic,
        ),
        idle_reg("g3", vec![id(1)], None, IdleGroupKind::Automatic),
    ]);

    // g1 keeps its activity timestamp (not idle despite the new 30s
    // timeout because it was just active).
    assert!(!set.is_group_idle("g1"));
    // g2 is gone → treated as unregistered (never idle).
    assert!(!set.is_group_idle("g2"));
    // g3 registered with the default timeout, never active → idle.
    assert!(set.is_group_idle("g3"));

    // Node → groups index rebuilt: n1 now belongs only to g3, n2/n3 to g1.
    assert!(set.is_probe_suspended(id(1))); // g3 idle
    assert!(!set.is_probe_suspended(id(2))); // g1 active
    assert!(!set.is_probe_suspended(id(3))); // g1 active

    // Wake-up membership follows the new table.
    set.sync_idle_groups(&[idle_reg("g3", vec![id(1)], None, IdleGroupKind::Automatic)]);
    assert!(!set.is_group_idle("g1")); // removed → never idle
    assert!(!set.is_probe_suspended(id(2))); // no groups → not suspended
}
struct MockHttpProber {
    result: HttpProbeResult,
}

impl HttpProber for MockHttpProber {
    fn probe_http(
        &self,
        _node_id: Uuid,
        _addr: std::net::SocketAddr,
        _url: &str,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        let result = self.result.clone();
        Box::pin(async move { result.into() })
    }
}

/// A node whose own front cannot carry the probe must not lose its liveness:
/// the front is what failed, and the panel's `alive` flag for the node is
/// exactly what a front outage used to destroy. The registration is aged past
/// the grace period so a failure here really would count.
#[tokio::test]
async fn a_front_failure_never_marks_the_node_dead() {
    let set = AliveDialerSet::new();
    set.enable_health_history();
    let node = id(41);
    set.register_node(node, "fronted".into(), "127.0.0.1:9".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::FrontFailure("front down".into()),
        }),
        "http://127.0.0.1".into(),
        "HEAD".into(),
    )
    .await;
    for _ in 0..6 {
        assert!(
            !set.probe_node(node, Duration::from_millis(50)).await,
            "a front failure is not a healthy probe"
        );
    }
    assert!(
        set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4),
        "a front failure must never mark the rider dead"
    );
    assert!(
        set.health_observations(node).is_empty(),
        "a front failure is no observation about the node"
    );
}

/// Control for the test above: a probe that does carry node evidence still
/// marks the node dead, so the previous assertion is not vacuous.
#[tokio::test]
async fn a_node_evidence_failure_still_marks_the_node_dead() {
    let set = AliveDialerSet::new();
    set.enable_health_history();
    let node = id(42);
    set.register_node(node, "rider".into(), "127.0.0.1:9".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    let (prober, _calls) =
        TargetHttpProber::new(|_, _| HttpProbeResult::SetupFailure("down".into()));
    set.set_http_probe(Arc::new(prober), "http://127.0.0.1".into(), "HEAD".into())
        .await;
    for _ in 0..3 {
        set.probe_node(node, Duration::from_millis(50)).await;
    }
    assert!(
        !set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4),
        "a node's own repeated failure must still mark it dead"
    );
    assert!(
        set.health_observations(node)
            .iter()
            .any(|observation| observation.state == HealthState::Unavailable),
        "the node's own failure is recorded as its observation"
    );
}

struct DelayedHttpProber {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    result: HttpProbeResult,
}

impl HttpProber for DelayedHttpProber {
    fn probe_http(
        &self,
        _node_id: Uuid,
        addr: std::net::SocketAddr,
        _url: &str,
        _timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        let result = self.result.clone();
        Box::pin(async move {
            started.notify_one();
            if cancel.run(release.notified()).await.is_none() {
                return HttpProbeResult::Cancelled.into();
            }
            let observation = match &result {
                HttpProbeResult::WarmSuccess(latency) => Some(HealthObservation::probe(
                    ProbeDomain::Tcp,
                    HealthMeasurement::HttpHeaders,
                    if addr.is_ipv4() {
                        IpVersion::V4
                    } else {
                        IpVersion::V6
                    },
                    Some(*latency),
                    std::time::SystemTime::now(),
                )),
                _ => None,
            };
            HttpProbeOutcome {
                result,
                observation,
            }
        })
    }
}

/// Dispatches per-node probe behaviour by node id, for tests that need one
/// node to panic (or hang) while another succeeds in the same cycle.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectiveBehavior {
    Panic,
    Succeed(Duration),
    Hang,
}

struct SelectiveHttpProber {
    behaviors: std::sync::Mutex<std::collections::HashMap<Uuid, SelectiveBehavior>>,
}

impl SelectiveHttpProber {
    fn new(behaviors: [(Uuid, SelectiveBehavior); 2]) -> Self {
        Self {
            behaviors: std::sync::Mutex::new(behaviors.into_iter().collect()),
        }
    }
}

impl HttpProber for SelectiveHttpProber {
    fn probe_http(
        &self,
        node_id: Uuid,
        addr: std::net::SocketAddr,
        _url: &str,
        _timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        let behavior = self
            .behaviors
            .lock()
            .unwrap()
            .get(&node_id)
            .copied()
            .unwrap_or(SelectiveBehavior::Succeed(Duration::from_millis(7)));
        match behavior {
            SelectiveBehavior::Panic => {
                Box::pin(async move { panic!("selective probe task panicked") })
            }
            SelectiveBehavior::Succeed(latency) => Box::pin(async move {
                HttpProbeOutcome {
                    result: HttpProbeResult::WarmSuccess(latency),
                    observation: Some(HealthObservation::probe(
                        ProbeDomain::Tcp,
                        HealthMeasurement::HttpHeaders,
                        if addr.is_ipv4() {
                            IpVersion::V4
                        } else {
                            IpVersion::V6
                        },
                        Some(latency),
                        std::time::SystemTime::now(),
                    )),
                }
            }),
            SelectiveBehavior::Hang => Box::pin(async move {
                cancel.run(std::future::pending::<()>()).await;
                HttpProbeResult::Cancelled.into()
            }),
        }
    }
}

/// Always succeeds and always carries the observation, unlike
/// [`MockHttpProber`] (whose `From` conversion drops it): the shape the real
/// `ProxyHttpProber` returns, for tests that assert on recorded observations.
struct ObservationHttpProber;

impl HttpProber for ObservationHttpProber {
    fn probe_http(
        &self,
        _node_id: Uuid,
        addr: std::net::SocketAddr,
        _url: &str,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        Box::pin(async move {
            HttpProbeOutcome {
                result: HttpProbeResult::WarmSuccess(Duration::from_millis(7)),
                observation: Some(HealthObservation::probe(
                    ProbeDomain::Tcp,
                    HealthMeasurement::HttpHeaders,
                    if addr.is_ipv4() {
                        IpVersion::V4
                    } else {
                        IpVersion::V6
                    },
                    Some(Duration::from_millis(7)),
                    std::time::SystemTime::now(),
                )),
            }
        })
    }
}

/// Returns a setup failure that still carries an unavailable observation,
/// the shape the real `ProxyHttpProber` returns for a node that fails
/// admission (see `invalid_node_runtime_failure_records_unavailable_observation`).
struct SetupFailureObservationProber;

impl HttpProber for SetupFailureObservationProber {
    fn probe_http(
        &self,
        _node_id: Uuid,
        addr: std::net::SocketAddr,
        _url: &str,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        Box::pin(async move {
            HttpProbeOutcome {
                result: HttpProbeResult::SetupFailure("invalid node for health probe".into()),
                observation: Some(HealthObservation::probe(
                    ProbeDomain::Tcp,
                    HealthMeasurement::HttpHeaders,
                    if addr.is_ipv4() {
                        IpVersion::V4
                    } else {
                        IpVersion::V6
                    },
                    None,
                    std::time::SystemTime::now(),
                )),
            }
        })
    }
}

#[tokio::test]
async fn invalid_http_check_url_falls_back_before_probe_cycles() {
    let set = AliveDialerSet::new();
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(1)),
        }),
        "http://".into(),
        "HEAD".into(),
    )
    .await;

    assert!(set.check_targets.read().is_empty());
    assert!(target_addrs(&set).is_empty());
}

#[tokio::test]
async fn warm_http_probe_is_the_only_result_recorded_as_latency() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(42)),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    assert!(set.probe_node(id(1), Duration::from_millis(200)).await);
    assert_eq!(
        set.get_last_latency(id(1), ProbeDomain::Tcp, IpVersion::V4),
        Some(Duration::from_millis(42))
    );

    for result in [
        HttpProbeResult::SetupFailure("connect refused".into()),
        HttpProbeResult::ExchangeFailure("HTTP read failed".into()),
    ] {
        let set = AliveDialerSet::new();
        set.record_probe_latency(
            id(1),
            ProbeDomain::Tcp,
            IpVersion::V4,
            Duration::from_millis(42),
        );
        set.set_http_probe(
            Arc::new(MockHttpProber { result }),
            "http://127.0.0.1/".into(),
            "HEAD".into(),
        )
        .await;
        assert!(!set.probe_node(id(1), Duration::from_millis(200)).await);
        assert_eq!(
            set.get_last_real_sample(id(1), ProbeDomain::Tcp, IpVersion::V4)
                .map(|sample| sample.0),
            Some(Duration::from_millis(42)),
            "a failed health signal must not become a ranking latency"
        );
        assert!(
            !set.is_failure_demoted(id(1), ProbeDomain::Tcp, IpVersion::V4),
            "periodic probe failure must not become a dial-failure strike"
        );
    }
}

#[tokio::test]
async fn setup_failure_with_observation_is_recorded() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.enable_health_history();
    // Age the node out of the registration grace period so failures count.
    set.node_registered_at
        .write()
        .insert(id(1), Instant::now() - GRACE_PERIOD);
    set.set_http_probe(
        Arc::new(SetupFailureObservationProber),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    assert!(!set.probe_node(id(1), Duration::from_millis(200)).await);
    assert!(
        set.health_observations(id(1))
            .iter()
            .any(|observation| observation.state == HealthState::Unavailable),
        "a setup failure carrying an observation must be recorded"
    );
    assert!(
        set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .iter()
            .any(|record| !record.success),
        "a setup failure must still advance the legacy failure count"
    );
}

#[tokio::test]
async fn v4_only_check_url_leaves_v6_family_untouched() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    // Age the node out of the registration grace period so failures count.
    set.node_registered_at
        .write()
        .insert(id(1), Instant::now() - GRACE_PERIOD);
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(10)),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    for _ in 0..4 {
        assert!(set.probe_node(id(1), Duration::from_millis(200)).await);
    }
    assert!(
        set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V6),
        "a v4-only check URL carries no v6 evidence; the family must stay alive (#46)"
    );
}

#[tokio::test]
async fn raw_tcp_probe_with_v4_only_node_address_leaves_v6_untouched() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "n1".into(), "127.0.0.1:9".into());
    set.node_registered_at
        .write()
        .insert(id(1), Instant::now() - GRACE_PERIOD);

    for _ in 0..4 {
        assert!(!set.probe_node(id(1), Duration::from_millis(100)).await);
    }
    assert!(
        !set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4),
        "real v4 connect failures must still kill the v4 family"
    );
    assert!(
        set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V6),
        "a v4-only node address carries no v6 evidence (#46)"
    );
}

struct MockUdpProber {
    result: Option<Result<Duration, String>>,
    data_path: Option<Result<Duration, String>>,
    dns_family: Option<IpVersion>,
    data_family: Option<IpVersion>,
}

impl MockUdpProber {
    /// DNS success over the V4 path (the common literal/default check
    /// target): marks only V4 alive, never V6.
    fn ok(latency: Duration) -> Self {
        Self {
            result: Some(Ok(latency)),
            data_path: None,
            dns_family: Some(IpVersion::V4),
            data_family: None,
        }
    }
    /// DNS success over the V6 path: marks only V6 alive, never V4.
    fn ok_v6(latency: Duration) -> Self {
        Self {
            result: Some(Ok(latency)),
            data_path: None,
            dns_family: Some(IpVersion::V6),
            data_family: None,
        }
    }
    fn err(msg: &str) -> Self {
        Self {
            result: Some(Err(msg.to_string())),
            data_path: None,
            dns_family: Some(IpVersion::V4),
            data_family: None,
        }
    }
    /// DNS check target blocked, but the independent data-path handshake
    /// succeeded (the relay blocks UDP/53 yet carries UDP fine).
    fn dns_blocked_data_ok(latency: Duration) -> Self {
        Self {
            result: Some(Err("dns probe refused".to_string())),
            data_path: Some(Ok(latency)),
            dns_family: Some(IpVersion::V4),
            data_family: Some(IpVersion::V4),
        }
    }
    fn dns_skipped_data_ok(latency: Duration) -> Self {
        Self {
            result: None,
            data_path: Some(Ok(latency)),
            dns_family: None,
            data_family: Some(IpVersion::V4),
        }
    }
    fn skipped() -> Self {
        Self {
            result: None,
            data_path: None,
            dns_family: None,
            data_family: None,
        }
    }
    /// Override the address family each signal reports (the real prober
    /// derives these from the resolved check targets).
    fn with_families(
        mut self,
        dns_family: Option<IpVersion>,
        data_family: Option<IpVersion>,
    ) -> Self {
        self.dns_family = dns_family;
        self.data_family = data_family;
        self
    }
}

impl UdpProber for MockUdpProber {
    fn probe_udp(
        &self,
        _node_id: Uuid,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send + 'static>> {
        let r = self
            .result
            .clone()
            .map(|result| result.map_err(anyhow::Error::msg));
        let data_path = self
            .data_path
            .clone()
            .map(|result| result.map_err(anyhow::Error::msg));
        let dns_family = self.dns_family;
        let data_family = self.data_family;
        Box::pin(async move {
            UdpProbeOutcome {
                dns: r,
                data_path,
                observations: [None, None],
                dns_family,
                data_family,
            }
        })
    }
}

struct PendingUdpProber;

impl UdpProber for PendingUdpProber {
    fn probe_udp(
        &self,
        _node_id: Uuid,
        timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send + 'static>> {
        Box::pin(async move {
            let completed = cancel.run(tokio::time::sleep(timeout)).await;
            UdpProbeOutcome {
                dns: completed.map(|()| Err(anyhow::anyhow!("UDP probe timeout"))),
                data_path: None,
                observations: [None, None],
                dns_family: Some(IpVersion::V4),
                data_family: None,
            }
        })
    }
}

struct CapacityUdpProber;

impl UdpProber for CapacityUdpProber {
    fn probe_udp(
        &self,
        _node_id: Uuid,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send + 'static>> {
        Box::pin(async {
            UdpProbeOutcome {
                dns: Some(Err(crate::proxy::PacketRejection::Capacity.into())),
                data_path: Some(Err(crate::proxy::PacketRejection::Capacity.into())),
                observations: [None, None],
                dns_family: None,
                data_family: None,
            }
        })
    }
}

struct DelayedUdpProber {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl UdpProber for DelayedUdpProber {
    fn probe_udp(
        &self,
        _node_id: Uuid,
        _timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send + 'static>> {
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            started.notify_one();
            if cancel.run(release.notified()).await.is_none() {
                return UdpProbeOutcome {
                    dns: None,
                    data_path: None,
                    observations: [None, None],
                    dns_family: None,
                    data_family: None,
                };
            }
            UdpProbeOutcome {
                dns: Some(Ok(Duration::from_millis(11))),
                data_path: None,
                observations: [
                    Some(HealthObservation::probe(
                        ProbeDomain::DnsUdp,
                        HealthMeasurement::DnsRoundTrip,
                        IpVersion::V4,
                        Some(Duration::from_millis(11)),
                        std::time::SystemTime::now(),
                    )),
                    None,
                ],
                dns_family: Some(IpVersion::V4),
                data_family: None,
            }
        })
    }
}

#[tokio::test]
async fn local_carrier_capacity_does_not_demote_or_revive_probe_health() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "capacity".into(), "127.0.0.1:1".into());
    set.node_registered_at
        .write()
        .insert(id(1), Instant::now() - GRACE_PERIOD);
    set.set_http_probe(
        Arc::new(MockHttpProber {
            result: HttpProbeResult::LocalRefusal(crate::proxy::PacketRejection::Capacity),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    set.set_udp_probe(Arc::new(CapacityUdpProber));
    for domain in [ProbeDomain::Tcp, ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
        set.mark_alive_for_latency(id(1), domain, IpVersion::V4, Duration::from_millis(7));
        for _ in 0..3 {
            set.mark_dead_for(id(1), domain, IpVersion::V6);
        }
    }
    for _ in 0..4 {
        assert!(!set.probe_node(id(1), Duration::from_millis(20)).await);
        assert!(!set.probe_node_udp(id(1), Duration::from_millis(20)).await);
    }
    for domain in [ProbeDomain::Tcp, ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
        assert!(set.is_alive_for(id(1), domain, IpVersion::V4));
        assert!(!set.is_alive_for(id(1), domain, IpVersion::V6));
        assert_eq!(
            set.get_last_latency(id(1), domain, IpVersion::V4),
            Some(Duration::from_millis(7))
        );
    }
}

#[tokio::test]
async fn removed_node_discards_collections_and_late_probe_results() {
    for re_register in [false, true] {
        let set = Arc::new(AliveDialerSet::new());
        let node = id(1);
        set.register_node(node, "same".into(), "127.0.0.1:1".into());
        set.enable_health_history();
        set.record_probe_latency(
            node,
            ProbeDomain::DataUdp,
            IpVersion::V4,
            Duration::from_millis(7),
        );
        let retired_collection = Arc::downgrade(
            &set.get_or_create_collection(node, alive_index(ProbeDomain::DataUdp, IpVersion::V4)),
        );
        set.notify_check_tcp(node);
        set.notify_check_dns_udp(node);
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        set.set_udp_probe(Arc::new(DelayedUdpProber {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        }));
        let probe = tokio::spawn({
            let set = Arc::clone(&set);
            async move { set.probe_node_udp(node, Duration::from_secs(1)).await }
        });
        started.notified().await;
        set.remove_node(node);
        assert!(retired_collection.upgrade().is_none());
        assert!(!set.states.read().contains_key(&node));
        assert!(!set.collections.read().contains_key(&node));
        assert!(!set.node_registered_at.read().contains_key(&node));
        assert!(!set.last_emergency_tcp.lock().contains_key(&node));
        assert!(!set.last_emergency_udp.lock().contains_key(&node));
        assert!(!set.trigger_pending.lock().contains_key(&node));

        if re_register {
            // Identical metadata is a different registration, not the old owner.
            set.register_node(node, "same".into(), "127.0.0.1:1".into());
        }
        set.record_probe_latency(
            node,
            ProbeDomain::DataUdp,
            IpVersion::V4,
            Duration::from_millis(13),
        );
        set.report_unavailable_forced(node, ProbeDomain::DataUdp, IpVersion::V4);
        let callbacks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = Arc::clone(&callbacks);
        set.set_ebpf_callback(Box::new(move |_, _, _, _, _| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }));
        let calls = Arc::clone(&callbacks);
        set.set_death_callback(Some(Box::new(move |_, _, _, _| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })));

        release.notify_one();
        assert!(probe.await.unwrap());
        assert!(set.health_observations(node).is_empty());
        assert_eq!(set.registered_nodes().contains_key(&node), re_register);
        assert!(!set.is_alive_for(node, ProbeDomain::DataUdp, IpVersion::V4));
        assert!(set.has_udp_state(node));
        assert_eq!(
            set.get_last_latency(node, ProbeDomain::DataUdp, IpVersion::V4),
            Some(Duration::from_millis(13))
        );
        let history: Vec<_> = set
            .get_probe_history(node, ProbeDomain::DataUdp, IpVersion::V4)
            .into_iter()
            .map(|record| (record.success, record.latency))
            .collect();
        assert_eq!(
            history,
            vec![(true, Some(Duration::from_millis(13))), (false, None)]
        );
        assert!(
            set.get_probe_history(node, ProbeDomain::DnsUdp, IpVersion::V4)
                .is_empty()
        );
        assert_eq!(callbacks.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn late_http_probe_preserves_unregistered_traffic_health() {
    for result in [
        HttpProbeResult::WarmSuccess(Duration::from_millis(11)),
        HttpProbeResult::ExchangeFailure("old check failed".into()),
    ] {
        let set = Arc::new(AliveDialerSet::new());
        let node = id(1);
        set.register_node(node, "old".into(), "127.0.0.1:1".into());
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        set.set_http_probe(
            Arc::new(DelayedHttpProber {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
                result,
            }),
            "http://127.0.0.1/".into(),
            "HEAD".into(),
        )
        .await;
        let probe = tokio::spawn({
            let set = Arc::clone(&set);
            async move { set.probe_node(node, Duration::from_secs(1)).await }
        });
        started.notified().await;
        set.remove_node(node);
        set.record_probe_latency(
            node,
            ProbeDomain::DataUdp,
            IpVersion::V4,
            Duration::from_millis(13),
        );
        set.report_unavailable_forced(node, ProbeDomain::DataUdp, IpVersion::V4);
        for _ in 0..2 {
            set.mark_dead_for(node, ProbeDomain::Tcp, IpVersion::V4);
        }
        let deaths = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = Arc::clone(&deaths);
        set.set_death_callback(Some(Box::new(move |_, _, _, _| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })));
        release.notify_one();
        probe.await.unwrap();
        assert!(!set.is_alive_for(node, ProbeDomain::DataUdp, IpVersion::V4));
        assert!(set.has_udp_state(node));
        assert_eq!(
            set.get_last_latency(node, ProbeDomain::DataUdp, IpVersion::V4),
            Some(Duration::from_millis(13))
        );
        assert_eq!(
            set.get_probe_history(node, ProbeDomain::Tcp, IpVersion::V4)
                .len(),
            2
        );
        assert!(set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4));
        assert_eq!(deaths.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn late_raw_tcp_probe_preserves_replacement_health() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let set = Arc::new(AliveDialerSet::new());
    let node = id(1);
    set.register_node(node, "same".into(), addr.to_string());
    set.enable_health_history();
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    set.set_resolver(Arc::new({
        let started = Arc::clone(&started);
        let release = Arc::clone(&release);
        move |_, _| {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            Box::pin(async move {
                started.notify_one();
                release.notified().await;
                Ok(vec![addr])
            })
        }
    }));
    let probe = tokio::spawn({
        let set = Arc::clone(&set);
        async move { set.probe_node(node, Duration::from_secs(1)).await }
    });
    started.notified().await;
    set.remove_node(node);
    set.register_node(node, "same".into(), addr.to_string());
    set.record_probe_latency(
        node,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(13),
    );
    set.report_unavailable_forced(node, ProbeDomain::DataUdp, IpVersion::V4);
    release.notify_one();
    assert!(probe.await.unwrap());
    assert!(set.health_observations(node).is_empty());
    assert!(!set.is_alive_for(node, ProbeDomain::DataUdp, IpVersion::V4));
    assert_eq!(
        set.get_last_latency(node, ProbeDomain::Tcp, IpVersion::V4),
        Some(Duration::from_millis(13))
    );
    assert_eq!(
        set.get_probe_history(node, ProbeDomain::Tcp, IpVersion::V4)
            .len(),
        1
    );
}

#[tokio::test]
async fn scheduled_udp_probe_does_not_become_an_unregistered_probe() {
    let set = Arc::new(AliveDialerSet::new());
    let node = id(1);
    set.register_node(node, "old".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[node]);
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    set.set_http_probe(
        Arc::new(DelayedHttpProber {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
            result: HttpProbeResult::WarmSuccess(Duration::from_millis(11)),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    set.set_udp_probe(Arc::new(MockUdpProber::ok(Duration::from_millis(11))));
    let cycle = tokio::spawn({
        let set = Arc::clone(&set);
        async move {
            set.run_health_check_cycle(Duration::from_secs(1), HEALTH_CYCLE_DEADLINE)
                .await
        }
    });
    started.notified().await;
    set.remove_node(node);
    set.record_probe_latency(
        node,
        ProbeDomain::DataUdp,
        IpVersion::V4,
        Duration::from_millis(13),
    );
    set.report_unavailable_forced(node, ProbeDomain::DataUdp, IpVersion::V4);
    release.notify_one();
    cycle.await.unwrap();
    assert!(!set.is_alive_for(node, ProbeDomain::DataUdp, IpVersion::V4));
    assert_eq!(
        set.get_last_latency(node, ProbeDomain::DataUdp, IpVersion::V4),
        Some(Duration::from_millis(13))
    );
    assert_eq!(
        set.get_probe_history(node, ProbeDomain::DataUdp, IpVersion::V4)
            .len(),
        2
    );
    assert!(
        set.get_probe_history(node, ProbeDomain::DnsUdp, IpVersion::V4)
            .is_empty()
    );
}

#[test]
fn recovered_traffic_suppresses_a_pending_probe_death_notification() {
    let set = Arc::new(AliveDialerSet::new());
    let node = id(1);
    for _ in 0..2 {
        set.mark_dead_for(node, ProbeDomain::Tcp, IpVersion::V4);
    }
    let pushes = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let calls = Arc::clone(&pushes);
    set.set_ebpf_callback(Box::new(move |_, _, _, _, alive| {
        calls.lock().push(alive);
    }));
    let deaths = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls = Arc::clone(&deaths);
    set.set_death_callback(Some(Box::new(move |_, _, _, _| {
        calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    })));
    let history = set.probe_history.write();
    let failure = std::thread::spawn({
        let set = Arc::clone(&set);
        move || set.mark_dead_for(node, ProbeDomain::Tcp, IpVersion::V4)
    });
    let deadline = Instant::now() + Duration::from_secs(1);
    while set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4) {
        assert!(
            Instant::now() < deadline,
            "probe failure did not reach the history commit"
        );
        std::thread::yield_now();
    }
    set.report_available_traffic(node, ProbeDomain::Tcp, IpVersion::V4);
    drop(history);
    failure.join().unwrap();
    assert!(set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(*pushes.lock(), vec![true]);
    assert_eq!(deaths.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test]
async fn reentrant_probe_callbacks_cannot_update_replacement_registration() {
    for retire_in_resolver in [false, true] {
        let set = Arc::new(AliveDialerSet::new());
        let node = id(1);
        set.register_node(node, "same".into(), "127.0.0.1:1".into());
        set.node_registered_at
            .write()
            .insert(node, Instant::now() - GRACE_PERIOD);
        for _ in 0..2 {
            set.mark_dead_for(node, ProbeDomain::DataUdp, IpVersion::V4);
        }
        let retire = {
            let set = Arc::downgrade(&set);
            move || {
                let set = set.upgrade().unwrap();
                set.remove_node(node);
                set.register_node(node, "same".into(), "127.0.0.1:1".into());
                set.set_ebpf_callback(Box::new(|_, _, _, _, _| {}));
                set.set_outbound_resolver(None);
                set.record_probe_latency(
                    node,
                    ProbeDomain::DataUdp,
                    IpVersion::V4,
                    Duration::from_millis(13),
                );
                set.report_unavailable_forced(node, ProbeDomain::DataUdp, IpVersion::V4);
            }
        };
        let deaths = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = Arc::clone(&deaths);
        set.set_death_callback(Some(Box::new(move |_, _, _, _| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })));
        let pushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = Arc::clone(&pushes);
        if retire_in_resolver {
            set.set_outbound_resolver(Some(Arc::new(move |_| {
                retire();
                Some(0)
            })));
            set.set_ebpf_callback(Box::new(move |_, _, _, _, _| {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }));
        } else {
            set.set_ebpf_callback(Box::new(move |_, _, _, _, _| {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                retire();
            }));
        }
        set.set_udp_probe(Arc::new(MockUdpProber::err("old failure")));
        assert!(!set.probe_node_udp(node, Duration::from_secs(1)).await);
        assert!(!set.is_alive_for(node, ProbeDomain::DataUdp, IpVersion::V4));
        assert_eq!(
            set.get_last_latency(node, ProbeDomain::DataUdp, IpVersion::V4),
            Some(Duration::from_millis(13))
        );
        assert_eq!(
            set.get_probe_history(node, ProbeDomain::DataUdp, IpVersion::V4)
                .len(),
            2
        );
        assert!(
            set.get_probe_history(node, ProbeDomain::DataUdp, IpVersion::V6)
                .is_empty()
        );
        assert!(
            set.get_probe_history(node, ProbeDomain::DnsUdp, IpVersion::V4)
                .is_empty()
        );
        assert_eq!(deaths.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(
            pushes.load(std::sync::atomic::Ordering::Relaxed),
            usize::from(!retire_in_resolver)
        );
    }
}

#[tokio::test]
async fn test_probe_node_udp_dns_blocked_but_data_path_ok_keeps_data_udp_alive() {
    let set = AliveDialerSet::new();
    // No register_node → outside the grace period, failures count
    // immediately. Probe failure threshold for the UDP domains is 3.
    set.set_udp_probe(Arc::new(MockUdpProber::dns_blocked_data_ok(
        Duration::from_millis(12),
    )));

    for _ in 0..3 {
        assert!(set.probe_node_udp(id(1), Duration::from_millis(200)).await);
    }
    // The DNS check target is unreachable through the node over V4: DnsUdp
    // V4 dies. The data path provably works over V4: DataUdp V4 stays
    // alive, so the node remains UDP-selectable and real traffic can flow.
    assert!(!set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
    assert!(set.is_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4));
    assert_eq!(
        set.get_last_latency(id(1), ProbeDomain::DataUdp, IpVersion::V4),
        Some(Duration::from_millis(12))
    );
    // The V4-only probe carries no V6 evidence.
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        assert_eq!(
            set.get_last_latency(id(1), domain, IpVersion::V6),
            None,
            "{domain:?}/V6 must not gain a latency from a V4 probe"
        );
        assert!(
            set.get_probe_history(id(1), domain, IpVersion::V6)
                .is_empty(),
            "{domain:?}/V6 must not gain probe history from a V4 probe"
        );
    }
}

#[tokio::test]
async fn test_probe_node_udp_dns_skip_updates_only_measured_data_path() {
    let set = AliveDialerSet::new();
    set.set_udp_probe(Arc::new(MockUdpProber::dns_skipped_data_ok(
        Duration::from_millis(7),
    )));

    assert!(set.probe_node_udp(id(1), Duration::from_millis(20)).await);
    // Only the probed V4 data family is updated.
    assert_eq!(
        set.get_last_latency(id(1), ProbeDomain::DataUdp, IpVersion::V4),
        Some(Duration::from_millis(7))
    );
    for ipver in [IpVersion::V4, IpVersion::V6] {
        assert!(
            set.get_probe_history(id(1), ProbeDomain::DnsUdp, ipver)
                .is_empty()
        );
    }
    assert_eq!(
        set.get_last_latency(id(1), ProbeDomain::DataUdp, IpVersion::V6),
        None
    );
    assert!(
        set.get_probe_history(id(1), ProbeDomain::DataUdp, IpVersion::V6)
            .is_empty()
    );
}

#[tokio::test]
async fn test_probe_node_udp_success_marks_udp_domains_alive() {
    let set = AliveDialerSet::new();
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.set_udp_probe(Arc::new(MockUdpProber::ok(Duration::from_millis(42))));

    assert!(!set.has_udp_state(id(1)));
    assert!(set.probe_node_udp(id(1), Duration::from_millis(200)).await);

    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        assert!(
            set.is_alive_for(id(1), domain, IpVersion::V4),
            "{domain:?}/V4 must be alive after a successful UDP probe"
        );
        assert_eq!(
            set.get_last_latency(id(1), domain, IpVersion::V4),
            Some(Duration::from_millis(42))
        );
        // The V4-only probe carries no V6 evidence.
        assert_eq!(
            set.get_last_latency(id(1), domain, IpVersion::V6),
            None,
            "{domain:?}/V6 must not gain a latency from a V4 probe"
        );
        assert!(
            set.get_probe_history(id(1), domain, IpVersion::V6)
                .is_empty(),
            "{domain:?}/V6 must gain no probe history from a V4 probe"
        );
    }
    assert!(set.has_udp_state(id(1)));
    // TCP state is untouched by the UDP probe.
    assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(
        set.get_last_latency(id(1), ProbeDomain::Tcp, IpVersion::V4),
        None
    );
}

#[tokio::test]
async fn test_probe_node_udp_failures_kill_udp_domains_only() {
    let set = AliveDialerSet::new();
    // No register_node → outside the grace period, failures count
    // immediately. Probe failure threshold for the UDP domains is 3.
    set.set_udp_probe(Arc::new(MockUdpProber::err("uot refused")));

    for i in 1..=2 {
        assert!(!set.probe_node_udp(id(1), Duration::from_millis(200)).await);
        assert!(
            set.is_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4),
            "failure {i} must not kill DataUdp yet"
        );
        assert!(set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
    }
    assert!(!set.probe_node_udp(id(1), Duration::from_millis(200)).await);
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        assert!(!set.is_alive_for(id(1), domain, IpVersion::V4));
        // The V4-only probe failures carry no V6 evidence: V6 stays in its
        // untouched state instead of being condemned by V4 results.
        assert!(set.is_alive_for(id(1), domain, IpVersion::V6));
        assert!(
            set.get_probe_history(id(1), domain, IpVersion::V6)
                .is_empty()
        );
    }
    // TCP domains are never touched by UDP probe failures.
    assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
    assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V6));
    assert!(set.has_udp_state(id(1)));

    // A later success revives both UDP domains immediately.
    set.set_udp_probe(Arc::new(MockUdpProber::ok(Duration::from_millis(10))));
    assert!(set.probe_node_udp(id(1), Duration::from_millis(200)).await);
    assert!(set.is_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4));
    assert!(set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
}

#[tokio::test]
async fn test_probe_node_udp_timeout_counts_as_failure() {
    let set = AliveDialerSet::new();
    set.set_udp_probe(Arc::new(PendingUdpProber));
    assert!(!set.probe_node_udp(id(1), Duration::from_millis(20)).await);
    assert!(set.has_udp_state(id(1)));
    // One failure is below the threshold of 3 — still alive.
    assert!(set.is_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4));
    assert!(
        !set.get_probe_history(id(1), ProbeDomain::DataUdp, IpVersion::V4)
            .is_empty()
    );
    // The timeout was measured on the V4 path only.
    assert!(
        set.get_probe_history(id(1), ProbeDomain::DataUdp, IpVersion::V6)
            .is_empty()
    );
}

/// The regression behind the V4/V6 death loop: a V4 UDP probe must never
/// mark a dead V6 UDP domain alive again. A node without IPv6 used to be
/// flipped V6-alive every few seconds by its V4 probe, and the next V6
/// packet marked it dead again (killing the node's live V4 flows too).
#[tokio::test]
async fn udp_v4_probe_success_does_not_mark_v6_alive() {
    let set = AliveDialerSet::new();
    // Unregistered → outside the grace period, so the V6 probe failures
    // below count immediately.
    let mut v6_failures = [0usize; 2];
    for (slot, domain) in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp]
        .into_iter()
        .enumerate()
    {
        for _ in 0..3 {
            set.mark_dead_for(id(1), domain, IpVersion::V6);
        }
        assert!(!set.is_alive_for(id(1), domain, IpVersion::V6));
        v6_failures[slot] = set.get_probe_history(id(1), domain, IpVersion::V6).len();
    }
    set.set_udp_probe(Arc::new(MockUdpProber::ok(Duration::from_millis(42))));

    assert!(set.probe_node_udp(id(1), Duration::from_millis(200)).await);
    for (slot, domain) in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp]
        .into_iter()
        .enumerate()
    {
        assert!(
            set.is_alive_for(id(1), domain, IpVersion::V4),
            "{domain:?}/V4 must be marked alive by the V4 probe"
        );
        assert!(
            !set.is_alive_for(id(1), domain, IpVersion::V6),
            "a V4-only UDP probe must not revive {domain:?}/V6"
        );
        let history = set.get_probe_history(id(1), domain, IpVersion::V6);
        assert_eq!(
            history.len(),
            v6_failures[slot],
            "the V4 probe must add no V6 probe record"
        );
        assert!(history.iter().all(|record| !record.success));
        assert_eq!(set.get_last_latency(id(1), domain, IpVersion::V6), None);
    }
}

/// DNS and data-path probes can run over different families; each outcome
/// only touches the family it probed.
#[tokio::test]
async fn udp_probe_families_are_reported_per_signal() {
    let set = AliveDialerSet::new();
    // Mark V4 DataUdp dead so we can see that the V6 data success does not
    // revive it.
    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::DataUdp, IpVersion::V4);
    }
    set.set_udp_probe(Arc::new(
        MockUdpProber::dns_blocked_data_ok(Duration::from_millis(9))
            .with_families(Some(IpVersion::V4), Some(IpVersion::V6)),
    ));

    for _ in 0..3 {
        assert!(set.probe_node_udp(id(1), Duration::from_millis(200)).await);
    }
    // DNS failed over V4: DnsUdp V4 dies. DataUdp V4 was not probed by the
    // V6 data handshake and stays dead.
    assert!(!set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
    assert!(!set.is_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4));
    // The data handshake succeeded over V6: DataUdp V6 is alive with its
    // latency; DnsUdp V6 was never probed.
    assert!(set.is_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V6));
    assert_eq!(
        set.get_last_latency(id(1), ProbeDomain::DataUdp, IpVersion::V6),
        Some(Duration::from_millis(9))
    );
    assert_eq!(
        set.get_last_latency(id(1), ProbeDomain::DnsUdp, IpVersion::V6),
        None
    );
}

/// The mirror image: a V6 UDP probe marks only V6 alive and leaves a dead
/// V4 UDP domain dead.
#[tokio::test]
async fn udp_v6_probe_success_marks_only_v6_alive() {
    let set = AliveDialerSet::new();
    // Unregistered → outside the grace period, so the V4 probe failures
    // below count immediately.
    let mut v4_failures = [0usize; 2];
    for (slot, domain) in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp]
        .into_iter()
        .enumerate()
    {
        for _ in 0..3 {
            set.mark_dead_for(id(1), domain, IpVersion::V4);
        }
        assert!(!set.is_alive_for(id(1), domain, IpVersion::V4));
        v4_failures[slot] = set.get_probe_history(id(1), domain, IpVersion::V4).len();
    }
    set.set_udp_probe(Arc::new(MockUdpProber::ok_v6(Duration::from_millis(42))));

    assert!(set.probe_node_udp(id(1), Duration::from_millis(200)).await);
    for (slot, domain) in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp]
        .into_iter()
        .enumerate()
    {
        assert!(set.is_alive_for(id(1), domain, IpVersion::V6));
        assert!(!set.is_alive_for(id(1), domain, IpVersion::V4));
        let history = set.get_probe_history(id(1), domain, IpVersion::V4);
        assert_eq!(
            history.len(),
            v4_failures[slot],
            "the V6 probe must add no V4 probe record"
        );
        assert!(history.iter().all(|record| !record.success));
        assert_eq!(set.get_last_latency(id(1), domain, IpVersion::V4), None);
    }
}

#[tokio::test]
async fn test_probe_node_udp_no_prober_is_noop() {
    let set = AliveDialerSet::new();
    assert!(!set.probe_node_udp(id(1), Duration::from_millis(20)).await);
    // Without an installed prober nothing is recorded, so the node
    // keeps the legacy TCP-fallback selection semantics.
    assert!(!set.has_udp_state(id(1)));
    assert!(set.is_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4));
}

#[tokio::test]
async fn test_probe_node_udp_skipped_targets_are_neutral() {
    let set = AliveDialerSet::new();
    set.set_udp_probe(Arc::new(MockUdpProber::skipped()));

    assert!(!set.probe_node_udp(id(1), Duration::from_millis(20)).await);
    assert!(!set.has_udp_state(id(1)));
}

#[tokio::test]
async fn test_tcp_probe_failure_does_not_touch_udp() {
    let set = AliveDialerSet::new();
    // 127.0.0.1:1 refuses connections → the TCP probe fails.
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    assert!(!set.probe_node(id(1), Duration::from_millis(100)).await);
    // The failure was recorded for TCP (history is written even inside
    // the registration grace period)…
    assert!(
        !set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty()
    );
    // …but no UDP domain was touched.
    assert!(!set.has_udp_state(id(1)));
    assert!(set.is_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4));
    assert!(set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
}

#[tokio::test]
async fn test_health_cycle_runs_udp_probe_after_tcp() {
    let set = std::sync::Arc::new(AliveDialerSet::new());
    set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
    set.sync_grouped_nodes(&[id(1)]);
    set.set_udp_probe(Arc::new(MockUdpProber::ok(Duration::from_millis(5))));

    set.run_health_check_cycle(Duration::from_millis(200), HEALTH_CYCLE_DEADLINE)
        .await;

    // The cycle ran both probes: TCP failed (connection refused) and
    // the UDP probe succeeded through the mock.
    assert!(
        !set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4)
            .is_empty()
    );
    assert_eq!(
        set.get_last_latency(id(1), ProbeDomain::DataUdp, IpVersion::V4),
        Some(Duration::from_millis(5))
    );
    assert!(set.has_udp_state(id(1)));
}

#[test]
fn test_has_udp_state_from_traffic_reports() {
    let set = AliveDialerSet::new();
    assert!(!set.has_udp_state(id(1)));
    set.report_unavailable_traffic(id(1), ProbeDomain::DataUdp, IpVersion::V4);
    assert!(set.has_udp_state(id(1)));
    // TCP-domain reports do not count as UDP state.
    let set2 = AliveDialerSet::new();
    set2.report_unavailable_traffic(id(1), ProbeDomain::Tcp, IpVersion::V4);
    assert!(!set2.has_udp_state(id(1)));
}

/// Stopped nodes (MAX_PROBE_BACKOFF_FAILURES consecutive failures) must
/// still probe once their (max_cooldown) backoff expires — permanent
/// starvation would make the recovery path unreachable and kill
/// single-member Selector groups forever.
#[test]
fn test_stopped_node_probes_on_slow_cadence_and_recovers() {
    let set = AliveDialerSet::new();
    // Unregistered → outside the grace period, failures count immediately.
    for _ in 0..10 {
        set.mark_dead(id(1));
    }
    let idx_domain = ProbeDomain::Tcp;
    assert!(set.is_probe_stopped(id(1), idx_domain, IpVersion::V4));
    // Deep backoff cooldown (300s) has not expired → no probe yet.
    assert!(!set.should_probe(id(1), idx_domain, IpVersion::V4));

    // Backdate the cooldown: a stopped node probes again on the slow
    // cadence (previously it never would).
    {
        let mut states = set.states.write();
        let entry = states.get_mut(&id(1)).unwrap();
        let idx = alive_index(idx_domain, IpVersion::V4);
        entry[idx].cooldown_until = Instant::now() - Duration::from_secs(1);
    }
    assert!(set.should_probe(id(1), idx_domain, IpVersion::V4));

    // One successful probe revives the node and clears the stopped flag.
    set.record_probe_latency(id(1), idx_domain, IpVersion::V4, Duration::from_millis(50));
    assert!(set.is_alive_for(id(1), idx_domain, IpVersion::V4));
    assert!(!set.is_probe_stopped(id(1), idx_domain, IpVersion::V4));
}

/// The death callback fires on the probe-path alive→dead flip (per
/// domain/ip-version), not on repeated failures of an already-dead node.
#[test]
fn test_death_callback_fires_on_flip_only() {
    let set = AliveDialerSet::new();
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    set.set_death_callback(Some(Box::new(
        move |node: Uuid, _name: &str, _domain: ProbeDomain, _ipver: IpVersion| {
            calls2.lock().unwrap().push(node);
        },
    )));

    // Unregistered → outside grace; TCP probe threshold is 3. mark_dead
    // covers both IP versions → one call per flipped (domain, ipver).
    set.mark_dead(id(1));
    assert!(
        calls.lock().unwrap().is_empty(),
        "no flip before the threshold"
    );
    set.mark_dead(id(1));
    set.mark_dead(id(1));
    assert_eq!(calls.lock().unwrap().len(), 2);

    // Already dead → no more calls for the same domains.
    set.mark_dead(id(1));
    assert_eq!(calls.lock().unwrap().len(), 2);

    // A different domain flips (UDP probe threshold is 3) → one more call.
    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::DataUdp, IpVersion::V4);
    }
    assert_eq!(calls.lock().unwrap().len(), 3);
}

/// A split UDP death must not fire the death callback while the sibling
/// UDP domain carries explicitly-alive state: purging would kill healthy
/// data-path flows. Once the sibling is dead too, the callback fires.
#[test]
fn test_death_callback_skipped_while_udp_sibling_alive() {
    let set = AliveDialerSet::new();
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    set.set_death_callback(Some(Box::new(
        move |node: Uuid, _name: &str, _domain: ProbeDomain, _ipver: IpVersion| {
            calls2.lock().unwrap().push(node);
        },
    )));

    set.mark_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4);
    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4);
    }
    assert!(!set.is_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4));
    assert!(
        calls.lock().unwrap().is_empty(),
        "DnsUdp death with an explicitly-alive DataUdp must not purge"
    );

    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::DataUdp, IpVersion::V4);
    }
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "the purge fires once both UDP domains are dead"
    );
}

/// TCP liveness is independent from UDP liveness: a TCP-domain death is
/// reported with `ProbeDomain::Tcp` even while the node's UDP domains are
/// explicitly alive, and UDP-domain deaths keep their own reported domain.
#[test]
fn test_death_callback_reports_the_dead_domain() {
    let set = AliveDialerSet::new();
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    set.set_death_callback(Some(Box::new(
        move |node: Uuid, _name: &str, domain: ProbeDomain, _ipver: IpVersion| {
            calls2.lock().unwrap().push((node, domain));
        },
    )));

    set.mark_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4);
    set.mark_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4);
    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::Tcp, IpVersion::V4);
    }
    assert_eq!(
        *calls.lock().unwrap(),
        vec![(id(1), ProbeDomain::Tcp)],
        "a TCP-domain death is reported as Tcp while UDP is still alive"
    );

    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::DataUdp, IpVersion::V4);
    }
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "the DataUdp death is held back while its alive sibling carries UDP"
    );
    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4);
    }
    assert_eq!(
        *calls.lock().unwrap(),
        vec![(id(1), ProbeDomain::Tcp), (id(1), ProbeDomain::DnsUdp)],
        "the UDP-domain death reports its own domain"
    );
}

/// The death callback names the address family that died, and an alive
/// sibling in the other family never shields this family from its own death:
/// a V6 UDP death must still reach cleanup while V4 UDP is healthy.
#[test]
fn test_death_callback_reports_the_dead_family() {
    let set = AliveDialerSet::new();
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    set.set_death_callback(Some(Box::new(
        move |node: Uuid, _name: &str, domain: ProbeDomain, ipver: IpVersion| {
            calls2.lock().unwrap().push((node, domain, ipver));
        },
    )));

    // V4 UDP is explicitly alive in both domains.
    set.mark_alive_for(id(1), ProbeDomain::DataUdp, IpVersion::V4);
    set.mark_alive_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4);

    // A V6 DnsUdp death is reported as V6 even though V4 is alive in both
    // domains: the other family carries no evidence for V6.
    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::DnsUdp, IpVersion::V6);
    }
    assert_eq!(
        *calls.lock().unwrap(),
        vec![(id(1), ProbeDomain::DnsUdp, IpVersion::V6)]
    );

    // A V4 DataUdp death stays suppressed while its V4 sibling is alive.
    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::DataUdp, IpVersion::V4);
    }
    assert_eq!(calls.lock().unwrap().len(), 1);

    // Once the V4 sibling dies too, the V4 death fires with its own family.
    for _ in 0..3 {
        set.mark_dead_for(id(1), ProbeDomain::DnsUdp, IpVersion::V4);
    }
    assert_eq!(
        *calls.lock().unwrap(),
        vec![
            (id(1), ProbeDomain::DnsUdp, IpVersion::V6),
            (id(1), ProbeDomain::DnsUdp, IpVersion::V4),
        ]
    );
}

const HEALTH_LOG_CHILD: &str = "HONK_ALIVE_HEALTH_LOG_CHILD";

struct HealthFlipLogs {
    deaths: Arc<std::sync::atomic::AtomicUsize>,
    revivals: Arc<std::sync::atomic::AtomicUsize>,
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for HealthFlipLogs {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let metadata = event.metadata();
        if metadata.target() != "honk_outbound::alive::health" {
            return;
        }
        let counter = match *metadata.level() {
            tracing::Level::WARN => &self.deaths,
            tracing::Level::INFO => &self.revivals,
            _ => return,
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A death and a revival each log once, not once per failed or successful
/// report.
#[test]
fn test_health_flips_log_once() {
    if std::env::var_os(HEALTH_LOG_CHILD).is_some() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tracing_subscriber::prelude::*;
        let deaths = Arc::new(AtomicUsize::new(0));
        let revivals = Arc::new(AtomicUsize::new(0));
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(
            HealthFlipLogs {
                deaths: Arc::clone(&deaths),
                revivals: Arc::clone(&revivals),
            },
        ))
        .unwrap();
        let set = AliveDialerSet::new();
        // Unregistered → outside grace; the TCP probe threshold is 3.
        for _ in 0..5 {
            set.mark_dead_for(id(1), ProbeDomain::Tcp, IpVersion::V4);
        }
        assert!(!set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
        for _ in 0..2 {
            set.report_available_traffic(id(1), ProbeDomain::Tcp, IpVersion::V4);
        }
        assert!(set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4));
        assert_eq!(
            (
                deaths.load(Ordering::SeqCst),
                revivals.load(Ordering::SeqCst)
            ),
            (1, 1)
        );
        return;
    }

    // The child owns the global subscriber, so parallel tests cannot share
    // its callsite interest.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "alive::tests::test_health_flips_log_once",
            "--nocapture",
        ])
        .env(HEALTH_LOG_CHILD, "1")
        .output()
        .expect("isolated health log test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(" 1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Restored (persisted) delay samples seed ranking data without touching
/// liveness: an unknown node stays in its default alive state, and a
/// previously dead node stays dead.
#[test]
fn test_restore_latency_seeds_ranking_not_liveness() {
    let set = AliveDialerSet::new();
    let at = std::time::SystemTime::now();
    set.restore_latency(id(1), Duration::from_millis(88), at);

    // Ranking data present…
    assert_eq!(
        set.get_moving_average(id(1), ProbeDomain::Tcp, IpVersion::V4),
        Some(Duration::from_millis(88))
    );
    // …and visible as a real (non-synthetic) display sample.
    let (d, _t) = set
        .get_last_real_sample(id(1), ProbeDomain::Tcp, IpVersion::V4)
        .expect("restored sample");
    assert_eq!(d, Duration::from_millis(88));

    // A dead node is not revived by restoration.
    set.report_unavailable_forced(id(2), ProbeDomain::Tcp, IpVersion::V4);
    set.restore_latency(id(2), Duration::from_millis(50), at);
    assert!(!set.is_alive_for(id(2), ProbeDomain::Tcp, IpVersion::V4));
}

/// Per-(node, url) state is fully independent of the global six domains:
/// a node dead for one check URL stays alive globally and for other URLs.
#[test]
fn test_url_probe_state_independence() {
    let set = AliveDialerSet::new();
    let url_a = "http://a.example";
    let url_b = "http://b.example";

    set.record_url_probe_success("n1", url_a, Duration::from_millis(40));
    assert!(set.is_alive_for_url("n1", url_a));
    assert_eq!(
        set.get_avg_latency_for_url("n1", url_a),
        Some(Duration::from_millis(40))
    );

    // Three consecutive failures kill (TCP-probe parity) — for url_a only.
    set.record_url_probe_failure("n1", url_a);
    assert!(
        set.is_alive_for_url("n1", url_a),
        "one failure is not death"
    );
    set.record_url_probe_failure("n1", url_a);
    set.record_url_probe_failure("n1", url_a);
    assert!(!set.is_alive_for_url("n1", url_a));
    assert!(set.is_alive_for_url("n1", url_b), "other URL unaffected");
    assert!(
        set.is_alive_for(id(1), ProbeDomain::Tcp, IpVersion::V4),
        "global TCP state unaffected"
    );

    // Recovery hysteresis: two consecutive successes.
    set.record_url_probe_success("n1", url_a, Duration::from_millis(50));
    assert!(!set.is_alive_for_url("n1", url_a));
    set.record_url_probe_success("n1", url_a, Duration::from_millis(50));
    assert!(set.is_alive_for_url("n1", url_a));
}

/// sync_group_check_urls drops registrations and prunes state for URLs
/// no longer used by any group.
#[test]
fn test_sync_group_check_urls_prunes_unused_urls() {
    let set = AliveDialerSet::new();
    let url_a = "http://a.example";
    set.sync_group_check_urls(&[("g1".into(), url_a.into())]);
    set.record_url_probe_failure("n1", url_a);
    assert!(set.has_url_state("n1", url_a));

    set.sync_group_check_urls(&[]);
    assert!(set.group_check_urls().is_empty());
    assert!(!set.has_url_state("n1", url_a), "unused URL state pruned");
}

/// block is exempt from probes — there is no liveness to measure. The
/// exemption must not touch any alive state (unknown defaults to alive).
#[tokio::test]
async fn test_block_probe_exempt() {
    let set = AliveDialerSet::new();
    set.register_node(BLOCK_NODE_ID, "block".into(), String::new());
    assert!(
        set.probe_node(BLOCK_NODE_ID, Duration::from_millis(1))
            .await
    );
    assert!(
        set.probe_node_udp(BLOCK_NODE_ID, Duration::from_millis(1))
            .await
    );
    assert!(
        set.probe_node_with_url(
            "block",
            BLOCK_NODE_ID,
            "http://x.example",
            Duration::from_millis(1),
            None,
        )
        .await
    );
    assert!(set.is_alive_for(BLOCK_NODE_ID, ProbeDomain::Tcp, IpVersion::V4));
}

/// block refuses flows by policy; those refusals must never mark it dead,
/// or a Selector choice of `block` would silently fall through to another
/// member once the strike threshold is reached.
#[test]
fn test_block_ignores_traffic_failures() {
    let set = AliveDialerSet::new();
    set.register_node(BLOCK_NODE_ID, "block".into(), String::new());
    for _ in 0..20 {
        set.report_unavailable_traffic(BLOCK_NODE_ID, ProbeDomain::Tcp, IpVersion::V4);
        set.report_unavailable_forced(BLOCK_NODE_ID, ProbeDomain::Tcp, IpVersion::V4);
        set.record_dial_failure(BLOCK_NODE_ID, ProbeDomain::Tcp, IpVersion::V4);
        set.mark_dead(BLOCK_NODE_ID);
    }
    assert!(set.is_alive_for(BLOCK_NODE_ID, ProbeDomain::Tcp, IpVersion::V4));
    assert!(set.is_alive_for(BLOCK_NODE_ID, ProbeDomain::Tcp, IpVersion::V6));
}

/// Builtins are the base layer: traffic failures (e.g. a LAN client
/// hammering unreachable P2P peers), probe deaths, forced marks, and dial
/// strikes must never change the direct liveness verdict — its death only
/// fail-closes native traffic at TC and ejects it from groups.
#[test]
fn test_direct_ignores_failure_marks() {
    let set = AliveDialerSet::new();
    set.register_node(DIRECT_NODE_ID, "direct".into(), String::new());
    // Age out of the registration grace period so non-forced failures count
    // (the incident vector was the traffic-failure threshold).
    set.node_registered_at
        .write()
        .insert(DIRECT_NODE_ID, Instant::now() - GRACE_PERIOD);
    for domain in [ProbeDomain::Tcp, ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        for ipver in [IpVersion::V4, IpVersion::V6] {
            for _ in 0..20 {
                set.report_unavailable_traffic(DIRECT_NODE_ID, domain, ipver);
                set.report_unavailable_forced(DIRECT_NODE_ID, domain, ipver);
                set.record_dial_failure(DIRECT_NODE_ID, domain, ipver);
                set.mark_dead_for(DIRECT_NODE_ID, domain, ipver);
            }
            set.mark_dead(DIRECT_NODE_ID);
            assert!(set.is_alive_for(DIRECT_NODE_ID, domain, ipver));
            assert!(!set.is_failure_demoted(DIRECT_NODE_ID, domain, ipver));
        }
    }
}

/// A custom-URL member whose tag died under a failing leaf recovers once
/// the member resolves to a builtin: the vacuous builtin "probe" advances
/// the (tag, url) state machine instead of leaving it dead forever.
#[tokio::test]
async fn test_builtin_leaf_probe_recovers_url_state() {
    let set = AliveDialerSet::new();
    let url = "http://check.example/";
    for _ in 0..3 {
        set.record_url_probe_failure("sub", url);
    }
    assert!(!set.is_alive_for_url("sub", url));

    assert!(
        set.probe_node_with_url("sub", DIRECT_NODE_ID, url, Duration::from_millis(1), None)
            .await
    );
    assert!(
        !set.is_alive_for_url("sub", url),
        "recovery keeps the two-success hysteresis"
    );
    assert!(
        set.probe_node_with_url("sub", DIRECT_NODE_ID, url, Duration::from_millis(1), None)
            .await
    );
    assert!(set.is_alive_for_url("sub", url));
    // No fake latency sample was recorded for the builtin.
    assert_eq!(set.get_avg_latency_for_url("sub", url), None);
}

/// direct is probed against the dedicated direct check target (bootstrap
/// resolver; default 223.5.5.5:53) instead of the proxy check URL, so the
/// clash API gets a real direct latency. Uses a loopback listener as the
/// target; per-group custom-URL and UDP probes stay exempt.
#[tokio::test]
async fn test_direct_probe_uses_direct_check_addr() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let set = AliveDialerSet::new();
    set.register_node(DIRECT_NODE_ID, "direct".into(), String::new());
    set.set_direct_check_addr(format!("127.0.0.1:{port}"));
    assert!(set.probe_node(DIRECT_NODE_ID, Duration::from_secs(2)).await);
    assert!(set.is_alive_for(DIRECT_NODE_ID, ProbeDomain::Tcp, IpVersion::V4));
    // UDP and per-group custom-URL probes remain exempt.
    assert!(
        set.probe_node_udp(DIRECT_NODE_ID, Duration::from_millis(1))
            .await
    );
    assert!(
        set.probe_node_with_url(
            "direct",
            DIRECT_NODE_ID,
            "http://x.example",
            Duration::from_millis(1),
            None,
        )
        .await
    );
}

/// Failure demotion is sticky: two consecutive dial failures add a strike
/// that only max(strikes, 2) consecutive real probe successes clear — one
/// lucky success never re-ranks a flaky node. A lone transient failure
/// leaves no strike at all.
#[test]
fn test_failure_demotion_needs_consecutive_successes() {
    let set = AliveDialerSet::new();
    let node = id(1);
    let probe_ok = |ms: u64| {
        set.record_probe_latency(
            node,
            ProbeDomain::Tcp,
            IpVersion::V4,
            Duration::from_millis(ms),
        );
    };
    let demoted = || set.is_failure_demoted(node, ProbeDomain::Tcp, IpVersion::V4);

    let t0 = Instant::now();
    let fail_at = |secs: u64| {
        set.record_dial_failure_at(
            node,
            ProbeDomain::Tcp,
            IpVersion::V4,
            t0 + Duration::from_secs(secs),
        );
    };

    probe_ok(10);
    assert!(!demoted());

    fail_at(0);
    assert!(!demoted(), "a lone dial failure must not demote");
    fail_at(2);
    assert!(demoted(), "two consecutive dial failures demote");
    probe_ok(10);
    assert!(demoted(), "one success must not clear the strike");
    probe_ok(10);
    assert!(!demoted(), "two consecutive successes clear it");

    // Once the failure streak is hot (no dial success intervened), further
    // failures keep striking; a fresh strike resets the clear progress, so
    // the success between the two strikes no longer counts toward the
    // clear.
    fail_at(4);
    probe_ok(10);
    fail_at(6);
    probe_ok(10);
    assert!(demoted(), "progress was reset by the second strike");
    probe_ok(10);
    assert!(!demoted());

    // Repeated failures cap at three strikes, so exactly three consecutive
    // probe successes clear even after many more failures.
    for step in 0..8u64 {
        fail_at(8 + step * 2);
    }
    probe_ok(10);
    probe_ok(10);
    assert!(demoted(), "the strike cap still requires three successes");
    probe_ok(10);
    assert!(!demoted());
}

/// A real dial success breaks the consecutive dial-failure streak and its
/// coalescing window: two failures separated by a success never strike, even
/// inside what would have been the window.
#[test]
fn test_dial_success_resets_failure_streak() {
    let set = AliveDialerSet::new();
    let node = id(1);
    let t0 = Instant::now();
    let demoted = || set.is_failure_demoted(node, ProbeDomain::Tcp, IpVersion::V4);

    set.record_dial_failure_at(node, ProbeDomain::Tcp, IpVersion::V4, t0);
    set.report_available_traffic(node, ProbeDomain::Tcp, IpVersion::V4);
    set.record_dial_failure_at(
        node,
        ProbeDomain::Tcp,
        IpVersion::V4,
        t0 + Duration::from_millis(10),
    );
    assert!(
        !demoted(),
        "failures separated by a dial success never strike"
    );
    set.record_dial_failure_at(
        node,
        ProbeDomain::Tcp,
        IpVersion::V4,
        t0 + Duration::from_secs(3),
    );
    assert!(demoted());
}

/// The 2-second coalescing window counts one failure per window: a burst of
/// 10 failures within 10ms never strikes, and the first failure past the
/// window advances the streak normally. Probe successes do not reset the
/// window (only a real dial success does).
#[test]
fn dial_failure_coalescing_window_counts_one_per_window() {
    let set = AliveDialerSet::new();
    let node = id(1);
    let t0 = Instant::now();
    let demoted = || set.is_failure_demoted(node, ProbeDomain::Tcp, IpVersion::V4);

    for ms in 0..10u64 {
        set.record_dial_failure_at(
            node,
            ProbeDomain::Tcp,
            IpVersion::V4,
            t0 + Duration::from_millis(ms),
        );
    }
    assert!(
        !demoted(),
        "10 failures in 10ms count once and never strike"
    );
    set.record_dial_failure_at(
        node,
        ProbeDomain::Tcp,
        IpVersion::V4,
        t0 + DIAL_FAILURE_COALESCE_WINDOW - Duration::from_millis(1),
    );
    assert!(
        !demoted(),
        "inside the window failures collapse into the first"
    );
    set.record_dial_failure_at(
        node,
        ProbeDomain::Tcp,
        IpVersion::V4,
        t0 + DIAL_FAILURE_COALESCE_WINDOW,
    );
    assert!(
        demoted(),
        "the first failure past the window advances the streak and strikes"
    );
}

/// Same-instant failures from concurrent threads collapse under the window
/// lock without racing the streak/strike state.
#[test]
fn test_concurrent_dial_failures_coalesce_within_window() {
    for _ in 0..64 {
        let collection = Arc::new(collection::DialerCollection::new());
        let start = Arc::new(std::sync::Barrier::new(3));
        let now = Instant::now();
        std::thread::scope(|scope| {
            for _ in 0..2 {
                let collection = Arc::clone(&collection);
                let start = Arc::clone(&start);
                scope.spawn(move || {
                    start.wait();
                    collection.record_dial_failure_at(now);
                });
            }
            start.wait();
        });
        assert!(
            !collection.is_failure_demoted(),
            "same-instant concurrent failures count once and never strike"
        );
    }
}

/// Real-traffic fast path: three consecutive dials far above the node's own
/// EMA demote it (synthetic strike + emergency-probe signal); mixed
/// fast/slow sequences never do.
#[test]
fn test_report_dial_latency_demotes_after_three_slow_dials() {
    let set = AliveDialerSet::new();
    let node = id(1);
    let report = |ms: u64| {
        set.report_dial_latency(
            node,
            ProbeDomain::Tcp,
            IpVersion::V4,
            Duration::from_millis(ms),
        )
    };

    // Warmup: the EMA learns ~100ms without judging.
    assert!(!report(100));
    assert!(!report(100));
    assert!(!report(100));

    // 400ms > max(min(2×100, 100+500), 250) = 250ms → slow; two in a row are
    // not enough, the third consecutive one demotes.
    assert!(!report(400));
    assert!(!report(400));
    assert!(report(400), "third consecutive slow dial demotes");
    assert!(set.is_failure_demoted(node, ProbeDomain::Tcp, IpVersion::V4));

    // Streak resets on any fast dial: slow,slow,fast,slow,slow never
    // reaches three consecutive.
    let node2 = id(2);
    let report2 = |ms: u64| {
        set.report_dial_latency(
            node2,
            ProbeDomain::Tcp,
            IpVersion::V4,
            Duration::from_millis(ms),
        )
    };
    report2(100);
    report2(100);
    report2(100);
    assert!(!report2(400));
    assert!(!report2(400));
    assert!(!report2(100), "fast dial resets the streak");
    assert!(!report2(400));
    assert!(!report2(400));
    assert!(!set.is_failure_demoted(node2, ProbeDomain::Tcp, IpVersion::V4));
}

/// Fast-node floor: a ~60ms-EMA incumbent roughly doubling under load
/// (~120ms dials) is normal, not degradation — the 250ms floor keeps the
/// threshold from collapsing to 2×EMA and flapping URLTest.
#[test]
fn test_report_dial_latency_floor_covers_fast_node_load_jitter() {
    let set = AliveDialerSet::new();
    let node = id(3);
    let report = |ms: u64| {
        set.report_dial_latency(
            node,
            ProbeDomain::Tcp,
            IpVersion::V4,
            Duration::from_millis(ms),
        )
    };

    report(60);
    report(60);
    report(60);
    for _ in 0..10 {
        assert!(!report(120), "2×EMA below the 250ms floor is never slow");
    }
    assert!(!set.is_failure_demoted(node, ProbeDomain::Tcp, IpVersion::V4));

    // Real degradation past the floor still demotes in three dials.
    assert!(!report(400));
    assert!(!report(400));
    assert!(report(400));
}

/// Built-in direct/block nodes are exempt: local-egress latency is not
/// node quality.
#[test]
fn test_report_dial_latency_ignores_builtin_nodes() {
    let set = AliveDialerSet::new();
    for _ in 0..6 {
        assert!(!set.report_dial_latency(
            DIRECT_NODE_ID,
            ProbeDomain::Tcp,
            IpVersion::V4,
            Duration::from_secs(9),
        ));
        assert!(!set.report_dial_latency(
            BLOCK_NODE_ID,
            ProbeDomain::Tcp,
            IpVersion::V4,
            Duration::from_secs(9),
        ));
    }
}

#[test]
fn native_observations_exclude_legacy_and_preserve_zero_and_failures() {
    let set = AliveDialerSet::new();
    let node = id(1);
    set.register_node(node, "node".into(), "127.0.0.1:1".into());
    let registration = set.registered.read().get(&node).cloned().unwrap();
    // In the past, so a later failure is not mistaken for a pre-step sample.
    let at = std::time::SystemTime::now() - Duration::from_secs(60);
    let zero = HealthObservation::probe(
        ProbeDomain::Tcp,
        HealthMeasurement::HttpHeaders,
        IpVersion::V4,
        Some(Duration::ZERO),
        at,
    );
    set.record_health_observation(node, Some(&registration), zero);
    assert!(set.health_observations(node).is_empty());
    set.enable_health_history();
    assert!(set.health_observations(node).is_empty());
    set.restore_latency(node, Duration::from_millis(8), at);
    set.record_probe_latency(
        node,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(9),
    );
    set.report_unavailable_forced(node, ProbeDomain::Tcp, IpVersion::V4);
    assert!(set.health_observations(node).is_empty());
    for _ in 0..1000 {
        set.record_health_observation(node, Some(&registration), zero);
    }
    assert_eq!(set.health_observations(node), vec![zero]);
    assert_eq!(zero.state, HealthState::Healthy);
    assert_eq!(zero.latency, Some(Duration::ZERO));
    let failed = HealthObservation::probe(
        ProbeDomain::Tcp,
        HealthMeasurement::HttpHeaders,
        IpVersion::V4,
        None,
        at + Duration::from_secs(1),
    );
    set.record_health_observation(node, Some(&registration), failed);
    set.record_health_observation(node, Some(&registration), zero);
    assert_eq!(set.health_observations(node), vec![failed]);
    assert_eq!(failed.state, HealthState::Unavailable);
    assert_eq!(failed.latency, None);
    assert_eq!(failed.error, Some("probe_failed"));
    set.remove_node(node);
    assert!(set.health_observations(node).is_empty());
}

#[tokio::test]
async fn native_udp_observations_precede_family_attributed_health() {
    struct QualifiedUdp;
    impl UdpProber for QualifiedUdp {
        fn probe_udp(
            &self,
            _: Uuid,
            _: Duration,
            _cancel: ProbeCancellation,
        ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send + 'static>> {
            Box::pin(async {
                let at = std::time::SystemTime::now();
                UdpProbeOutcome {
                    dns: Some(Ok(Duration::from_millis(30))),
                    data_path: Some(Ok(Duration::from_millis(40))),
                    observations: [
                        Some(HealthObservation::probe(
                            ProbeDomain::DnsUdp,
                            HealthMeasurement::DnsRoundTrip,
                            IpVersion::V4,
                            Some(Duration::from_millis(3)),
                            at,
                        )),
                        Some(HealthObservation::probe(
                            ProbeDomain::DataUdp,
                            HealthMeasurement::QuicHandshake,
                            IpVersion::V6,
                            Some(Duration::from_millis(4)),
                            at,
                        )),
                    ],
                    dns_family: Some(IpVersion::V4),
                    data_family: Some(IpVersion::V6),
                }
            })
        }
    }
    let set = AliveDialerSet::new();
    let node = id(1);
    set.register_node(node, "node".into(), "127.0.0.1:1".into());
    set.enable_health_history();
    set.set_udp_probe(Arc::new(QualifiedUdp));
    assert!(set.probe_node_udp(node, Duration::from_secs(1)).await);
    let observations = set.health_observations(node);
    assert_eq!(observations.len(), 2);
    assert!(
        observations
            .iter()
            .any(|sample| sample.purpose == HealthPurpose::Dns
                && sample.ip_version == IpVersion::V4
                && sample.latency == Some(Duration::from_millis(3)))
    );
    assert!(
        observations
            .iter()
            .any(|sample| sample.purpose == HealthPurpose::Data
                && sample.ip_version == IpVersion::V6
                && sample.latency == Some(Duration::from_millis(4)))
    );
    // Each signal marks only the family it actually probed: the DNS exchange
    // ran over V4, so both UDP domains are updated on V4. The data-path
    // handshake ran over V6 but only contributes when the DNS signal did
    // not succeed, so V6 receives nothing here.
    for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
        assert_eq!(
            set.get_last_latency(node, domain, IpVersion::V4),
            Some(Duration::from_millis(30))
        );
        assert_eq!(set.get_last_latency(node, domain, IpVersion::V6), None);
    }
    assert_eq!(set.health_observations(node), observations);
}

#[tokio::test]
async fn native_custom_probe_retains_sampled_leaf_and_rejects_old_config() {
    for reload in [false, true] {
        let set = Arc::new(AliveDialerSet::new());
        set.enable_health_history();
        set.register_node(id(1), "old".into(), "127.0.0.1:1".into());
        set.register_node(id(2), "new".into(), "127.0.0.1:2".into());
        let url = "http://127.0.0.1/";
        set.sync_group_check_urls(&[("group".into(), url.into())]);
        let epoch = set.health_epoch().unwrap();
        let context = GroupProbeContext {
            group_id: id(3),
            member_id: id(4),
        };
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        set.set_http_probe(
            Arc::new(DelayedHttpProber {
                started: started.clone(),
                release: release.clone(),
                result: HttpProbeResult::WarmSuccess(Duration::from_millis(7)),
            }),
            url.into(),
            "HEAD".into(),
        )
        .await;
        let probe = tokio::spawn({
            let set = set.clone();
            async move {
                set.probe_node_with_url(
                    "sub",
                    id(1),
                    url,
                    Duration::from_secs(1),
                    Some((context, epoch)),
                )
                .await
            }
        });
        started.notified().await;
        set.set_url_member_resolver(Some(Arc::new(move |_| {
            vec![UrlProbeMember {
                tag: "sub".into(),
                leaf: id(2),
                native: Some(context),
            }]
        })));
        if reload {
            set.invalidate_group_health_observations();
        }
        release.notify_one();
        assert!(probe.await.unwrap());
        assert!(set.health_observations(id(1)).is_empty());
        assert!(set.health_observations(id(2)).is_empty());
        let samples = set.group_health_observations(id(3));
        if reload {
            assert!(samples.is_empty());
        } else {
            assert_eq!(samples.len(), 1);
            assert_eq!(samples[0].member_id, id(4));
            assert_eq!(samples[0].node_id, id(1));
            assert_eq!(
                samples[0].observation.latency,
                Some(Duration::from_millis(7))
            );
            set.remove_node(id(1));
            assert!(set.group_health_observations(id(3)).is_empty());
        }
    }
}

/// A fronted group's health-cycle custom-URL probe must not write its direct
/// measurement into the group's observations — the fronted-group refresh owns
/// those. The probe itself still runs: its URL liveness is recorded either
/// way. A front-free group keeps the old behaviour (observation recorded).
#[tokio::test]
async fn fronted_group_custom_url_probe_writes_no_group_observation() {
    for fronted in [false, true] {
        let set = Arc::new(AliveDialerSet::new());
        set.enable_health_history();
        set.register_node(id(1), "n1".into(), "127.0.0.1:1".into());
        let url = "http://127.0.0.1/";
        set.sync_group_check_urls(&[("group".into(), url.into())]);
        let context = GroupProbeContext {
            group_id: id(3),
            member_id: id(4),
        };
        set.set_http_probe(Arc::new(ObservationHttpProber), url.into(), "HEAD".into())
            .await;
        set.set_url_member_resolver(Some(Arc::new(move |_| {
            vec![UrlProbeMember {
                tag: "sub".into(),
                leaf: id(1),
                native: Some(context),
            }]
        })));
        if fronted {
            set.sync_fronted_groups(&["group".to_string()]);
        }
        set.run_health_check_cycle_concurrent(Duration::from_secs(1), 4, HEALTH_CYCLE_DEADLINE)
            .await;
        assert!(
            set.is_alive_for_url("sub", url),
            "fronted={fronted}: the custom-URL probe must still run"
        );
        let samples = set.group_health_observations(id(3));
        if fronted {
            assert!(
                samples.is_empty(),
                "fronted group must keep no group observation from the health cycle"
            );
        } else {
            assert_eq!(samples.len(), 1);
            assert_eq!(samples[0].member_id, id(4));
            assert_eq!(samples[0].node_id, id(1));
            assert_eq!(
                samples[0].observation.latency,
                Some(Duration::from_millis(7))
            );
        }
    }
}

/// `sync_fronted_groups` replaces the whole set on reload.
#[test]
fn test_sync_fronted_groups_replaces() {
    let set = AliveDialerSet::new();
    set.sync_fronted_groups(&["a".to_string(), "b".to_string()]);
    assert!(set.is_group_fronted("a"));
    assert!(set.is_group_fronted("b"));
    set.sync_fronted_groups(&["b".to_string()]);
    assert!(!set.is_group_fronted("a"));
    assert!(set.is_group_fronted("b"));
    set.sync_fronted_groups(&[]);
    assert!(!set.is_group_fronted("b"));
}

#[test]
fn native_group_retention_has_a_fixed_slot_bound() {
    let set = AliveDialerSet::new();
    set.enable_health_history();
    let node = id(1);
    let group = id(2);
    set.register_node(node, "node".into(), "127.0.0.1:1".into());
    let registration = set.registered.read().get(&node).cloned().unwrap();
    let epoch = set.health_epoch().unwrap();
    let observation = HealthObservation::probe(
        ProbeDomain::Tcp,
        HealthMeasurement::HttpHeaders,
        IpVersion::V4,
        Some(Duration::ZERO),
        std::time::SystemTime::now(),
    );
    for member in (0..4096).chain([0, 4096]) {
        set.record_group_health_observation(
            node,
            Some(&registration),
            GroupProbeContext {
                group_id: group,
                member_id: id(member),
            },
            epoch,
            observation,
        );
    }
    let retained = set.group_health_observations(group);
    assert_eq!(retained.len(), 4096);
    assert!(retained.iter().any(|sample| sample.member_id == id(0)));
    assert!(!retained.iter().any(|sample| sample.member_id == id(1)));
    assert!(retained.iter().any(|sample| sample.member_id == id(4096)));
}

#[test]
fn native_group_publication_invalidates_evidence_before_target_sync() {
    let set = AliveDialerSet::new();
    set.enable_health_history();
    set.register_node(id(1), "node".into(), "127.0.0.1:1".into());
    set.sync_group_check_urls(&[("group".into(), "http://old.example/".into())]);
    let registration = set.registered.read().get(&id(1)).cloned().unwrap();
    let context = GroupProbeContext {
        group_id: id(2),
        member_id: id(1),
    };
    let observation = HealthObservation::probe(
        ProbeDomain::Tcp,
        HealthMeasurement::HttpHeaders,
        IpVersion::V4,
        Some(Duration::ZERO),
        std::time::SystemTime::now(),
    );
    let old_epoch = set.health_epoch().unwrap();
    set.record_group_health_observation(
        id(1),
        Some(&registration),
        context,
        old_epoch,
        observation,
    );
    assert_eq!(set.group_health_observations(id(2)).len(), 1);
    set.record_health_observation(id(1), Some(&registration), observation);

    set.invalidate_group_health_observations();
    assert!(set.group_health_observations(id(2)).is_empty());
    set.record_group_health_observation(
        id(1),
        Some(&registration),
        context,
        old_epoch,
        observation,
    );
    assert!(set.group_health_observations(id(2)).is_empty());
    if let Some(epoch) = set.health_epoch() {
        set.record_group_health_observation(
            id(1),
            Some(&registration),
            context,
            epoch,
            observation,
        );
    }
    assert!(
        set.group_health_observations(id(2)).is_empty(),
        "old targets cannot acquire new observation authority"
    );
    assert_eq!(set.health_observations(id(1)), vec![observation]);
    assert_eq!(
        set.group_check_urls(),
        vec![("group".into(), "http://old.example/".into())]
    );

    set.sync_group_check_urls(&[("group".into(), "http://new.example/".into())]);
    let new_epoch = set.health_epoch().unwrap();
    set.record_group_health_observation(
        id(1),
        Some(&registration),
        context,
        new_epoch,
        observation,
    );
    assert_eq!(set.group_health_observations(id(2)).len(), 1);
}

struct JoinedSocketProbe {
    cleanup_started: Arc<tokio::sync::Notify>,
    cleanup_release: Arc<tokio::sync::Semaphore>,
    completed: tokio::sync::mpsc::UnboundedSender<Uuid>,
}

impl HttpProber for JoinedSocketProbe {
    fn probe_http(
        &self,
        node: Uuid,
        addr: SocketAddr,
        _: &str,
        _: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        let cleanup_started = Arc::clone(&self.cleanup_started);
        let cleanup_release = Arc::clone(&self.cleanup_release);
        let completed = self.completed.clone();
        Box::pin(async move {
            let mut children = tokio::task::JoinSet::new();
            children.spawn(async move {
                use tokio::io::AsyncReadExt;
                cancel
                    .run(async {
                        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
                        socket.read_u8().await.unwrap();
                    })
                    .await
            });
            let result = children.join_next().await.unwrap().unwrap();
            assert!(children.join_next().await.is_none());
            let result = if result.is_some() {
                HttpProbeResult::WarmSuccess(Duration::from_millis(1))
            } else {
                cleanup_started.notify_one();
                cleanup_release.acquire().await.unwrap().forget();
                HttpProbeResult::Cancelled
            };
            completed.send(node).unwrap();
            result.into()
        })
    }
}

#[tokio::test]
async fn health_shutdown_drains_nested_probe_and_stops_loop() {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let set = Arc::new(AliveDialerSet::new());
        set.register_node(id(1), "first".into(), addr.to_string());
        set.enable_health_history();
        let ticket = set.probe_ticket(id(1));
        let sample = HealthObservation::probe(
            ProbeDomain::Tcp,
            HealthMeasurement::HttpHeaders,
            IpVersion::V4,
            Some(Duration::from_millis(7)),
            std::time::SystemTime::now(),
        );
        assert!(set.complete_probe(&ticket, None, sample));
        let context = GroupProbeContext {
            group_id: id(3),
            member_id: id(4),
        };
        assert!(set.complete_probe(&ticket, Some(context), sample));
        let cleanup_started = Arc::new(tokio::sync::Notify::new());
        let cleanup_release = Arc::new(tokio::sync::Semaphore::new(0));
        let (completed, mut completions) = tokio::sync::mpsc::unbounded_channel();
        set.set_http_probe(
            Arc::new(JoinedSocketProbe {
                cleanup_started: Arc::clone(&cleanup_started),
                cleanup_release: Arc::clone(&cleanup_release),
                completed,
            }),
            format!("http://{addr}/"),
            "HEAD".into(),
        )
        .await;
        let callbacks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        set.set_ebpf_callback(Box::new({
            let callbacks = Arc::clone(&callbacks);
            move |_, _, _, _, _| {
                callbacks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }));
        let owner = set.spawn_health_check_loop_concurrent(
            Duration::from_secs(3600),
            Duration::from_secs(3600),
            Duration::from_secs(30),
            1,
            HEALTH_CYCLE_DEADLINE,
        );
        let (mut peer, _) = listener.accept().await.unwrap();
        set.register_node(id(2), "queued".into(), addr.to_string());
        set.trigger_probe(id(2));
        let shutdown = tokio::spawn({
            let set = Arc::clone(&set);
            async move { set.shutdown_health_checks().await }
        });
        cleanup_started.notified().await;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(
            !shutdown.is_finished(),
            "cleanup completion is part of the ack"
        );
        assert!(!set.probe_node(id(2), Duration::from_secs(1)).await);
        cleanup_release.add_permits(1);
        shutdown.await.unwrap().unwrap();
        owner.await.unwrap();
        assert_eq!(completions.recv().await, Some(id(1)));
        assert!(
            completions.try_recv().is_err(),
            "queued triggers must not run after shutdown"
        );
        for node in [id(1), id(2)] {
            assert!(
                set.get_probe_history(node, ProbeDomain::Tcp, IpVersion::V4)
                    .is_empty()
            );
        }
        assert_eq!(callbacks.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(set.health_observations(id(1)), vec![sample]);
        assert_eq!(set.group_health_observations(id(3)).len(), 1);
        assert!(!set.complete_probe(&ticket, None, sample));
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn health_shutdown_timeout_keeps_admission_closed() {
    use futures_util::FutureExt as _;

    let set = AliveDialerSet::new();
    let permit = set.acquire_health_probe().unwrap();
    let old_cancel = permit.cancellation();
    let shutdown = set.shutdown_health_checks();
    tokio::pin!(shutdown);
    assert!(shutdown.as_mut().now_or_never().is_none());
    assert!(old_cancel.is_cancelled());
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(shutdown.as_mut().now_or_never().is_none());
    assert!(matches!(
        set.acquire_health_probe(),
        Err(HealthCheckError::Stopped)
    ));
    drop(permit);
    assert_eq!(shutdown.await, Err(HealthCheckError::DrainTimeout));
    set.shutdown_health_checks().await.unwrap();
    assert!(matches!(
        set.acquire_health_probe(),
        Err(HealthCheckError::Stopped)
    ));
}

#[tokio::test]
async fn health_external_jobs_survive_response_disconnect_and_join_on_shutdown() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let set = Arc::new(AliveDialerSet::new());
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut requests = Vec::new();
        for _ in 0..10 {
            let set = Arc::clone(&set);
            let started = started.clone();
            let completed = Arc::clone(&completed);
            requests.push(tokio::spawn(async move {
                set.run_external_probe(move |cancel| async move {
                    started.send(()).unwrap();
                    cancel.cancelled().await;
                    completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })
                .await
            }));
            starts.recv().await.unwrap();
        }
        assert_eq!(
            set.run_external_probe(|_| async { 1 }).await,
            Err(HealthCheckError::Busy)
        );
        for request in requests {
            request.abort();
            let _ = request.await;
        }
        set.shutdown_health_checks().await.unwrap();
        assert_eq!(completed.load(std::sync::atomic::Ordering::SeqCst), 10);
        assert_eq!(
            set.run_external_probe(|_| async { 1 }).await,
            Err(HealthCheckError::Stopped)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn health_shutdown_preserves_completed_failure_before_cancelled_retry() {
    struct RetryProbe(Arc<tokio::sync::Notify>, std::sync::atomic::AtomicUsize);
    impl HttpProber for RetryProbe {
        fn probe_http(
            &self,
            _: Uuid,
            _: SocketAddr,
            _: &str,
            _: Duration,
            cancel: ProbeCancellation,
        ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
            let first = self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            let started = Arc::clone(&self.0);
            Box::pin(async move {
                if first {
                    HttpProbeResult::ExchangeFailure("peer closed".into()).into()
                } else {
                    started.notify_one();
                    cancel.cancelled().await;
                    HttpProbeResult::Cancelled.into()
                }
            })
        }
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        let set = Arc::new(AliveDialerSet::new());
        let started = Arc::new(tokio::sync::Notify::new());
        set.register_node(id(1), "retry".into(), "127.0.0.1:1".into());
        set.set_http_probe(
            Arc::new(RetryProbe(Arc::clone(&started), Default::default())),
            "http://127.0.0.1,127.0.0.2".into(),
            "HEAD".into(),
        )
        .await;
        let probe = tokio::spawn({
            let set = Arc::clone(&set);
            async move { set.probe_node(id(1), Duration::from_secs(1)).await }
        });
        started.notified().await;
        set.shutdown_health_checks().await.unwrap();
        assert!(!probe.await.unwrap());
        let history = set.get_probe_history(id(1), ProbeDomain::Tcp, IpVersion::V4);
        assert_eq!(history.len(), 1);
        assert!(!history[0].success);
    })
    .await
    .unwrap();
}

#[cfg(feature = "owned-tasks")]
#[tokio::test]
async fn health_shutdown_rejects_panicked_resolver_child() {
    let set = AliveDialerSet::new();
    set.enable_health_history();
    let permit = set.acquire_health_probe().unwrap();
    let cancel = permit.cancellation();
    let (started, receive) = tokio::sync::oneshot::channel();
    cancel
        .scope_resolution(async {
            crate::runtime::spawn_owned(async move {
                started.send(()).unwrap();
                panic!("resolver child failed");
            })
            .unwrap();
            Ok(())
        })
        .await
        .unwrap();
    receive.await.unwrap();
    drop(permit);
    assert_eq!(
        set.shutdown_health_checks().await,
        Err(HealthCheckError::WorkerFailed)
    );
    assert!(matches!(
        set.acquire_health_probe(),
        Err(HealthCheckError::WorkerFailed)
    ));
}

#[cfg(feature = "owned-tasks")]
#[tokio::test(start_paused = true)]
async fn health_shutdown_deadline_joins_blocking_resolver_before_returning_error() {
    use futures_util::FutureExt as _;
    use std::sync::atomic::{AtomicBool, Ordering};

    for panics in [false, true] {
        let set = AliveDialerSet::new();
        set.enable_health_history();
        let permit = set.acquire_health_probe().unwrap();
        let owner = set.health_resolver_tasks.lock().clone().unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let completed = Arc::new(AtomicBool::new(false));
        let child_completed = Arc::clone(&completed);
        let child = owner
            .spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = released.recv();
                child_completed.store(true, Ordering::Release);
                assert!(!panics, "health resolver failed during late cleanup");
            })
            .unwrap();
        ready.await.unwrap();
        drop(permit);

        let shutdown = set.shutdown_health_checks();
        tokio::pin!(shutdown);
        assert!(shutdown.as_mut().now_or_never().is_none());
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(
            shutdown.as_mut().now_or_never().is_none(),
            "a missed deadline cannot finish before the blocking resolver joins"
        );
        assert!(!completed.load(Ordering::Acquire));
        assert!(matches!(
            set.acquire_health_probe(),
            Err(HealthCheckError::Stopped)
        ));

        release.send(()).unwrap();
        assert_eq!(
            shutdown.await,
            Err(if panics {
                HealthCheckError::WorkerFailed
            } else {
                HealthCheckError::DrainTimeout
            })
        );
        assert!(completed.load(Ordering::Acquire));
        assert!(child.is_finished());
        let expected = if panics {
            HealthCheckError::WorkerFailed
        } else {
            HealthCheckError::Stopped
        };
        assert!(matches!(set.acquire_health_probe(), Err(error) if error == expected));
    }
}
#[test]
fn test_idle_timeout_zero_suppresses_per_selection_probe_storm() {
    let set = AliveDialerSet::new();
    let zero_node = id(101);
    let timed_node = id(102);
    set.register_node(zero_node, "zero".into(), "127.0.0.1:1".into());
    set.register_node(timed_node, "timed".into(), "127.0.0.1:1".into());
    set.sync_idle_groups(&[
        idle_reg(
            "zero",
            vec![zero_node],
            Some(Duration::ZERO),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "timed",
            vec![timed_node],
            Some(Duration::from_secs(60)),
            IdleGroupKind::Automatic,
        ),
    ]);
    let mut trigger_rx = set.take_trigger_rx().expect("trigger receiver");

    for _ in 0..10 {
        let _ = set.mark_group_active_slot("zero");
    }
    assert!(set.is_group_idle("zero"));
    assert!(set.is_probe_suspended(zero_node));
    assert!(trigger_rx.try_recv().is_err());

    let _ = set.mark_group_active_slot("timed");
    assert!(!set.is_group_idle("timed"));
    assert_eq!(trigger_rx.try_recv(), Ok(timed_node));
    set.finish_trigger_probe(timed_node);
    for _ in 0..10 {
        let _ = set.mark_group_active_slot("timed");
    }
    assert!(trigger_rx.try_recv().is_err());
}

#[test]
fn test_replace_selected_nodes_returns_newly_added_idle_nodes_and_remove_cleans_up() {
    let set = Arc::new(AliveDialerSet::new());
    let (idle_a, idle_b, active_n, ungrouped) = (id(111), id(112), id(113), id(114));
    for (node, name) in [
        (idle_a, "idle_a"),
        (idle_b, "idle_b"),
        (active_n, "active_n"),
        (ungrouped, "ungrouped"),
    ] {
        set.register_node(node, name.into(), "127.0.0.1:1".into());
    }
    set.sync_idle_groups(&[
        idle_reg(
            "g_idle",
            vec![idle_a, idle_b],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_active",
            vec![active_n],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);
    let _ = set.mark_group_active_slot("g_active");

    // `set_selected_nodes` is gone: its return was replace + the idle filter.
    let added = set.replace_selected_nodes(HashSet::from([idle_a, active_n, ungrouped]));
    let woken: Vec<Uuid> = added
        .into_iter()
        .filter(|id| set.is_groups_idle_for_node(*id))
        .collect();
    assert_eq!(woken, vec![idle_a]);
    assert!(!set.is_probe_suspended(idle_a));
    assert!(set.is_probe_suspended(idle_b));

    let added = set.replace_selected_nodes(HashSet::from([idle_a, idle_b]));
    let woken: Vec<Uuid> = added
        .into_iter()
        .filter(|id| set.is_groups_idle_for_node(*id))
        .collect();
    assert_eq!(woken, vec![idle_b]);
    assert!(!set.is_probe_suspended(idle_a));
    assert!(!set.is_probe_suspended(idle_b));

    let added = set.replace_selected_nodes(HashSet::from([idle_b]));
    let woken: Vec<Uuid> = added
        .into_iter()
        .filter(|id| set.is_groups_idle_for_node(*id))
        .collect();
    assert!(woken.is_empty());
    assert!(set.is_probe_suspended(idle_a));
    assert!(!set.is_probe_suspended(idle_b));

    // Removing a selected node must drop its selected_nodes and idle_groups state.
    set.remove_node(idle_b);
    set.register_node(idle_b, "idle_b".into(), "127.0.0.1:1".into());
    // Full refresh: list every surviving group (`remove_node` already pruned
    // idle_b from g_idle's members).
    set.sync_idle_groups(&[
        idle_reg(
            "g_idle",
            vec![idle_a],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_active",
            vec![active_n],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_re",
            vec![idle_b],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);
    assert!(set.is_probe_suspended(idle_b));

    // Concurrent updates must stay consistent without lost writes or panics.
    let threads: Vec<_> = (0..4)
        .map(|worker| {
            let set = Arc::clone(&set);
            std::thread::spawn(move || {
                for step in 0..100 {
                    let target = if (worker + step) % 2 == 0 {
                        idle_a
                    } else {
                        idle_b
                    };
                    let _ = set.replace_selected_nodes(HashSet::from([target]));
                }
            })
        })
        .collect();
    for handle in threads {
        handle.join().unwrap();
    }
    let selected_count =
        usize::from(!set.is_probe_suspended(idle_a)) + usize::from(!set.is_probe_suspended(idle_b));
    assert_eq!(selected_count, 1);
}

struct RecordingHttpProber {
    calls: Arc<Mutex<Vec<(Uuid, String)>>>,
}

impl HttpProber for RecordingHttpProber {
    fn probe_http(
        &self,
        node_id: Uuid,
        _addr: std::net::SocketAddr,
        url: &str,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        self.calls.lock().push((node_id, url.to_owned()));
        Box::pin(async { HttpProbeResult::WarmSuccess(Duration::from_millis(5)).into() })
    }
}

struct RecordingUdpProber {
    calls: Arc<Mutex<Vec<Uuid>>>,
}

impl UdpProber for RecordingUdpProber {
    fn probe_udp(
        &self,
        node_id: Uuid,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send + 'static>> {
        self.calls.lock().push(node_id);
        Box::pin(async {
            UdpProbeOutcome {
                dns: Some(Ok(Duration::from_millis(5))),
                data_path: None,
                observations: [None, None],
                dns_family: Some(IpVersion::V4),
                data_family: None,
            }
        })
    }
}

#[tokio::test]
async fn test_idle_recovery_targets_only_unreachable_automatic_groups() {
    let set = Arc::new(AliveDialerSet::new());
    let tcp_calls = Arc::new(Mutex::new(Vec::new()));
    let udp_calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&tcp_calls),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    set.set_udp_probe(Arc::new(RecordingUdpProber {
        calls: Arc::clone(&udp_calls),
    }));

    let (v4_only, dns_blocked, dead_sib, alive_sib, sel_dead, all_dead) =
        (id(201), id(202), id(203), id(204), id(205), id(206));
    for (node, name) in [
        (v4_only, "v4_only"),
        (dns_blocked, "dns_blocked"),
        (dead_sib, "dead_sib"),
        (alive_sib, "alive_sib"),
        (sel_dead, "sel_dead"),
        (all_dead, "all_dead"),
    ] {
        set.register_node(node, name.into(), "127.0.0.1:1".into());
    }
    set.sync_grouped_nodes(&[
        v4_only,
        dns_blocked,
        dead_sib,
        alive_sib,
        sel_dead,
        all_dead,
    ]);
    set.sync_idle_groups(&[
        idle_reg(
            "g_v4",
            vec![v4_only],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_dns",
            vec![dns_blocked],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_partial",
            vec![dead_sib, alive_sib],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_sel",
            vec![sel_dead],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Selector,
        ),
        idle_reg(
            "g_dead",
            vec![all_dead],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);

    let kill_ready = |node: Uuid, domain: ProbeDomain, ipver: IpVersion| {
        set.report_unavailable_forced(node, domain, ipver);
        let mut states = set.states.write();
        let entry = &mut states.get_mut(&node).unwrap()[alive_index(domain, ipver)];
        entry.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
        entry.cooldown_until = Instant::now();
    };

    // IPv4-only: V6 dead, V4 alive.
    kill_ready(v4_only, ProbeDomain::Tcp, IpVersion::V6);
    // DNS-UDP blocked: DnsUdp dead, DataUdp alive.
    kill_ready(dns_blocked, ProbeDomain::DnsUdp, IpVersion::V4);
    kill_ready(dns_blocked, ProbeDomain::DnsUdp, IpVersion::V6);
    // Partial-dead group and unselected Selector: both families dead on TCP and DataUdp.
    for node in [dead_sib, sel_dead, all_dead] {
        for domain in [ProbeDomain::Tcp, ProbeDomain::DataUdp] {
            for ipver in [IpVersion::V4, IpVersion::V6] {
                kill_ready(node, domain, ipver);
            }
        }
    }

    set.run_recovery_check_cycle_concurrent(Duration::from_secs(1), 4, HEALTH_CYCLE_DEADLINE)
        .await;

    let probed_tcp: Vec<Uuid> = tcp_calls.lock().iter().map(|(id, _)| *id).collect();
    let probed_udp: Vec<Uuid> = udp_calls.lock().clone();
    assert_eq!(probed_tcp, vec![all_dead]);
    assert_eq!(probed_udp, vec![all_dead]);
    assert!(set.is_alive_for(all_dead, ProbeDomain::Tcp, IpVersion::V4));
    assert!(set.is_alive_for(all_dead, ProbeDomain::DataUdp, IpVersion::V4));
}

#[tokio::test]
async fn full_latency_sweep_probes_suspended_nodes() {
    let set = Arc::new(AliveDialerSet::new());
    let calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&calls),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    let node = id(301);
    set.register_node(node, "suspended".into(), "127.0.0.1:1".into());
    set.sync_idle_groups(&[idle_reg(
        "g_idle",
        vec![node],
        Some(Duration::from_secs(3600)),
        IdleGroupKind::Automatic,
    )]);
    assert!(set.is_probe_suspended(node));

    set.run_full_latency_sweep_concurrent(Duration::from_secs(1), 4, HEALTH_CYCLE_DEADLINE)
        .await;
    assert_eq!(
        calls.lock().iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec![node]
    );
    assert!(
        set.get_moving_average(node, ProbeDomain::Tcp, IpVersion::V4)
            .is_some(),
        "sweep must record latency for the suspended node"
    );
}

#[tokio::test(start_paused = true)]
async fn startup_latency_sweep_probes_suspended_node_before_first_interval() {
    // The slow sweep must run once at startup: a node suspended from the
    // regular cycle (URLTest-only) gains a latency record within seconds of
    // the health loop starting, not after one full latency_check_interval.
    let set = Arc::new(AliveDialerSet::new());
    let calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&calls),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    let node = id(303);
    set.register_node(node, "suspended".into(), "127.0.0.1:1".into());
    set.sync_idle_groups(&[idle_reg(
        "g_idle",
        vec![node],
        Some(Duration::from_secs(3600)),
        IdleGroupKind::Automatic,
    )]);
    assert!(set.is_probe_suspended(node));

    // Both intervals are one hour: without a startup sweep nothing would
    // probe this node for 3600s of simulated time, so the 5s poll budget
    // below is far inside the discriminating window.
    let owner = set.spawn_health_check_loop_concurrent(
        Duration::from_secs(3600),
        Duration::from_secs(3600),
        Duration::from_secs(1),
        1,
        HEALTH_CYCLE_DEADLINE,
    );
    let mut recorded = false;
    for _ in 0..50 {
        if set
            .get_moving_average(node, ProbeDomain::Tcp, IpVersion::V4)
            .is_some()
        {
            recorded = true;
            break;
        }
        tokio::time::advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
    }
    set.shutdown_health_checks().await.unwrap();
    owner.await.unwrap();
    assert!(
        recorded,
        "startup sweep must record latency for the suspended node \
         well before one latency_check_interval"
    );
    assert_eq!(
        calls.lock().iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec![node]
    );
}

#[tokio::test(start_paused = true)]
async fn triggered_latency_sweep_probes_node_before_next_interval() {
    // A subscription publication swaps in fresh node identities. The
    // out-of-band trigger must sweep them immediately, well before the next
    // (one hour) latency tick, without waiting out the periodic cadence.
    let set = Arc::new(AliveDialerSet::new());
    let calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&calls),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    // One-hour intervals: after the startup tick is consumed, nothing would
    // probe the newly published node for 3600s without an explicit trigger.
    let owner = set.spawn_health_check_loop_concurrent(
        Duration::from_secs(3600),
        Duration::from_secs(3600),
        Duration::from_secs(1),
        1,
        HEALTH_CYCLE_DEADLINE,
    );
    // Let the startup latency tick fire and settle on an empty node set.
    for _ in 0..20 {
        tokio::time::advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
    }
    calls.lock().clear();

    let published = id(305);
    set.register_node(published, "published".into(), "127.0.0.1:1".into());
    set.trigger_latency_sweep();

    let mut recorded = false;
    for _ in 0..50 {
        if set
            .get_moving_average(published, ProbeDomain::Tcp, IpVersion::V4)
            .is_some()
        {
            recorded = true;
            break;
        }
        tokio::time::advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
    }
    set.shutdown_health_checks().await.unwrap();
    owner.await.unwrap();
    assert!(
        recorded,
        "triggered sweep must record latency for the newly published node \
         well before one latency_check_interval"
    );
    assert!(calls.lock().iter().any(|(id, _)| *id == published));
}

#[tokio::test]
async fn full_health_cycle_skips_suspended_nodes() {
    let set = Arc::new(AliveDialerSet::new());
    let calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&calls),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;

    let node = id(302);
    set.register_node(node, "suspended".into(), "127.0.0.1:1".into());
    set.sync_idle_groups(&[idle_reg(
        "g_idle",
        vec![node],
        Some(Duration::from_secs(3600)),
        IdleGroupKind::Automatic,
    )]);
    assert!(set.is_probe_suspended(node));

    set.run_health_check_cycle_concurrent(Duration::from_secs(1), 4, HEALTH_CYCLE_DEADLINE)
        .await;
    assert!(
        calls.lock().is_empty(),
        "non-sweep cycles must not probe suspended nodes"
    );
    assert!(
        set.get_moving_average(node, ProbeDomain::Tcp, IpVersion::V4)
            .is_none(),
        "non-sweep cycles must not record latency for suspended nodes"
    );
}

#[tokio::test]
async fn test_custom_check_url_idle_recovery_and_pinned_exemption() {
    let set = Arc::new(AliveDialerSet::new());
    let calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&calls),
        }),
        "http://127.0.0.1/global".into(),
        "HEAD".into(),
    )
    .await;

    let (dead_a, dead_b, part_dead, part_alive, pin_node, pin_other) =
        (id(211), id(212), id(213), id(214), id(215), id(216));
    for (node, name) in [
        (dead_a, "dead_a"),
        (dead_b, "dead_b"),
        (part_dead, "part_dead"),
        (part_alive, "part_alive"),
        (pin_node, "pin_node"),
        (pin_other, "pin_other"),
    ] {
        set.register_node(node, name.into(), "127.0.0.1:1".into());
    }
    set.sync_idle_groups(&[
        idle_reg(
            "g_dead",
            vec![dead_a, dead_b],
            Some(Duration::ZERO),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_partial",
            vec![part_dead, part_alive],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_pinned",
            vec![pin_node, pin_other],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_shared_unpinned",
            vec![pin_node],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);
    let (url_dead, url_partial, url_pinned, url_other) = (
        "http://127.0.0.1/dead",
        "http://127.0.0.1/partial",
        "http://127.0.0.1/pinned",
        "http://127.0.0.1/other",
    );
    set.sync_group_check_urls(&[
        ("g_dead".into(), url_dead.into()),
        ("g_partial".into(), url_partial.into()),
        ("g_pinned".into(), url_pinned.into()),
        ("g_shared_unpinned".into(), url_other.into()),
    ]);
    let member = |tag: &str, leaf: Uuid| UrlProbeMember {
        tag: tag.to_owned(),
        leaf,
        native: None,
    };
    set.set_url_member_resolver(Some(Arc::new(move |group| match group {
        "g_dead" => vec![member("dead_a", dead_a), member("dead_b", dead_b)],
        "g_partial" => vec![
            member("part_dead", part_dead),
            member("part_alive", part_alive),
        ],
        "g_pinned" => vec![member("pin_node", pin_node), member("pin_other", pin_other)],
        "g_shared_unpinned" => vec![member("pin_node", pin_node)],
        _ => Vec::new(),
    })));
    set.replace_pinned_url_members(HashMap::from([(
        "g_pinned".into(),
        HashSet::from(["pin_node".into()]),
    )]));

    // Periodic cycle probes only the pinned member in its own custom-URL group.
    set.run_health_check_cycle_concurrent(Duration::from_secs(1), 4, HEALTH_CYCLE_DEADLINE)
        .await;
    assert_eq!(
        calls.lock().as_slice(),
        &[(pin_node, url_pinned.to_owned())]
    );
    calls.lock().clear();

    let kill_url_ready = |tag: &str, url: &str| {
        for _ in 0..probe_failure_threshold(ProbeDomain::Tcp) {
            set.record_url_probe_failure(tag, url);
        }
        let mut states = set.url_states.write();
        let entry = states.get_mut(&(tag.to_owned(), url.to_owned())).unwrap();
        entry.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
        entry.cooldown_until = Instant::now();
    };
    kill_url_ready("dead_a", url_dead);
    kill_url_ready("dead_b", url_dead);
    kill_url_ready("part_dead", url_partial);
    kill_url_ready("pin_node", url_pinned);

    // Recovery revives the all-dead (idle_timeout=0) group and the dead pinned
    // member, while skipping the partial-dead idle group and unrelated group.
    set.run_recovery_check_cycle_concurrent(Duration::from_secs(1), 4, HEALTH_CYCLE_DEADLINE)
        .await;
    let mut probed: Vec<_> = calls.lock().clone();
    probed.sort();
    let mut expected = vec![
        (dead_a, url_dead.to_owned()),
        (dead_b, url_dead.to_owned()),
        (pin_node, url_pinned.to_owned()),
    ];
    expected.sort();
    assert_eq!(probed, expected);
    assert!(set.is_alive_for_url("dead_a", url_dead));
    assert!(set.is_alive_for_url("dead_b", url_dead));
    assert!(set.is_alive_for_url("pin_node", url_pinned));
    assert!(!set.is_alive_for_url("part_dead", url_partial));
}

#[test]
fn test_notify_network_change_skips_healthy_idle_nodes_and_resets_url_backoff() {
    let set = AliveDialerSet::new();
    let mut idle_members = Vec::new();
    for index in 0..300u128 {
        let node = id(1000 + index);
        set.register_node(node, format!("idle-{index}"), "127.0.0.1:1".into());
        idle_members.push(node);
    }
    let active_node = id(2001);
    let selected_node = id(2002);
    let all_dead_node = id(2003);
    for (node, name) in [
        (active_node, "active"),
        (selected_node, "selected"),
        (all_dead_node, "all_dead"),
    ] {
        set.register_node(node, name.into(), "127.0.0.1:1".into());
    }
    let mut grouped = idle_members.clone();
    grouped.extend([active_node, selected_node, all_dead_node]);
    set.sync_grouped_nodes(&grouped);
    set.sync_idle_groups(&[
        idle_reg(
            "g_idle",
            idle_members.clone(),
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_active",
            vec![active_node],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_sel",
            vec![selected_node],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Selector,
        ),
        idle_reg(
            "g_dead",
            vec![all_dead_node],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);
    let _ = set.mark_group_active_slot("g_active");
    let _ = set.replace_selected_nodes(HashSet::from([selected_node]));
    for ipver in [IpVersion::V4, IpVersion::V6] {
        set.report_unavailable_forced(all_dead_node, ProbeDomain::Tcp, ipver);
    }
    // Give both a suspended node and a custom check_url state a future backoff.
    let future = Instant::now() + Duration::from_secs(300);
    set.states.write().get_mut(&idle_members[0]).unwrap()
        [alive_index(ProbeDomain::Tcp, IpVersion::V4)]
    .cooldown_until = future;
    set.record_url_probe_failure("tag", "http://127.0.0.1/custom");
    set.url_states
        .write()
        .get_mut(&("tag".into(), "http://127.0.0.1/custom".into()))
        .unwrap()
        .cooldown_until = future;
    assert!(!set.should_probe(idle_members[0], ProbeDomain::Tcp, IpVersion::V4));
    assert!(!set.should_probe_url("tag", "http://127.0.0.1/custom"));

    let mut trigger_rx = set.take_trigger_rx().expect("trigger receiver");
    // Drain the earlier mark_group_active_slot wake for active_node.
    while trigger_rx.try_recv().is_ok() {}
    set.finish_trigger_probe(active_node);

    set.notify_network_change();

    assert!(set.should_probe(idle_members[0], ProbeDomain::Tcp, IpVersion::V4));
    assert!(set.should_probe_url("tag", "http://127.0.0.1/custom"));
    let mut queued = HashSet::new();
    while let Ok(node) = trigger_rx.try_recv() {
        queued.insert(node);
    }
    assert_eq!(
        queued,
        HashSet::from([active_node, selected_node, all_dead_node])
    );
}

#[tokio::test(start_paused = true)]
async fn test_mark_group_active_wakes_custom_url_async_and_respects_zero_timeout_and_builtins() {
    use honk_config::config::{BLOCK_NODE_ID, DIRECT_NODE_ID};
    use std::sync::atomic::AtomicBool;

    let set = Arc::new(AliveDialerSet::new());
    let calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&calls),
        }),
        "http://127.0.0.1/global".into(),
        "HEAD".into(),
    )
    .await;

    let (direct_member, sub_leaf) = (id(221), id(222));

    // Direct trigger-queue check: mark_group_active_slot must queue only non-builtin
    // members and never enqueue DIRECT_NODE_ID or BLOCK_NODE_ID.
    {
        let queue_set = AliveDialerSet::new();
        queue_set.sync_idle_groups(&[IdleGroupRegistration {
            name: "custom_auto".into(),
            members: vec![direct_member, DIRECT_NODE_ID, BLOCK_NODE_ID],
            idle_timeout: Some(Duration::from_secs(3600)),
            kind: IdleGroupKind::Automatic,
            tcp_recovery_members: vec![direct_member],
            udp_recovery_members: vec![direct_member],
        }]);
        let mut trigger_rx = queue_set.take_trigger_rx().expect("trigger receiver");
        let _ = queue_set.mark_group_active_slot("custom_auto");
        let mut queued = Vec::new();
        while let Ok(node) = trigger_rx.try_recv() {
            queued.push(node);
        }
        assert_eq!(
            queued,
            vec![direct_member],
            "mark_group_active_slot must queue only direct proxy members, never builtins"
        );
    }

    set.register_node(direct_member, "direct_m".into(), "127.0.0.1:1".into());
    set.register_node(sub_leaf, "sub_leaf".into(), "127.0.0.1:1".into());
    set.register_node(DIRECT_NODE_ID, "direct".into(), String::new());
    set.register_node(BLOCK_NODE_ID, "block".into(), String::new());
    set.sync_grouped_nodes(&[direct_member, sub_leaf]);

    let url = "http://127.0.0.1/custom-wake";
    set.sync_idle_groups(&[IdleGroupRegistration {
        name: "custom_auto".into(),
        members: vec![direct_member, DIRECT_NODE_ID, BLOCK_NODE_ID],
        idle_timeout: Some(Duration::from_secs(3600)),
        kind: IdleGroupKind::Automatic,
        tcp_recovery_members: vec![direct_member, sub_leaf],
        udp_recovery_members: vec![direct_member, sub_leaf],
    }]);
    set.sync_group_check_urls(&[("custom_auto".into(), url.into())]);

    let forbid_sync_resolver = Arc::new(AtomicBool::new(false));
    let resolver_flag = Arc::clone(&forbid_sync_resolver);
    set.set_url_member_resolver(Some(Arc::new(move |group| {
        assert!(
            !resolver_flag.load(Ordering::Acquire),
            "mark_group_active_slot must never call url_member_resolver synchronously"
        );
        if group == "custom_auto" {
            vec![
                UrlProbeMember {
                    tag: "direct_m".into(),
                    leaf: direct_member,
                    native: None,
                },
                UrlProbeMember {
                    tag: "sub".into(),
                    leaf: sub_leaf,
                    native: None,
                },
            ]
        } else {
            Vec::new()
        }
    })));

    // Give subgroup custom-URL state a future cooldown before wake.
    set.record_url_probe_failure("sub", url);
    set.url_states
        .write()
        .get_mut(&("sub".into(), url.into()))
        .unwrap()
        .cooldown_until = Instant::now() + Duration::from_secs(300);
    assert!(!set.should_probe_url("sub", url));

    let loop_task = set.spawn_health_check_loop_concurrent(
        Duration::from_secs(3600),
        Duration::from_secs(3600),
        Duration::from_secs(1),
        2,
        HEALTH_CYCLE_DEADLINE,
    );
    // Let the loop start so the startup sweep runs; its calls are drained
    // below. The regular ticker's first tick (stagger jitter 0..5s after
    // loop start) lands in the next window.
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    // The startup sweep has probed by now; drain its calls so the assertions
    // below measure only the wake behavior, not the sweep.
    calls.lock().clear();
    // Advance again: the regular cycle's first tick fires inside this window
    // and re-probes the one non-suspended node once — a success leaves it
    // due again (reset_on_success sets cooldown_until to now) — while the
    // suspended direct_member stays untouched. Pin that single first-tick
    // probe explicitly.
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        calls.lock().clone(),
        vec![(sub_leaf, "http://127.0.0.1/global".to_string())],
        "only the regular cycle's first tick may probe while the group stays idle"
    );
    calls.lock().clear();
    // Past every first tick (regular, recovery, latency), nothing more may
    // probe while the group stays idle.
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert!(calls.lock().is_empty());

    // Activating the group resets custom-URL cooldown and queues async wake without
    // invoking url_member_resolver synchronously or waking builtins.
    forbid_sync_resolver.store(true, Ordering::Release);
    let _ = set.mark_group_active_slot("custom_auto");
    forbid_sync_resolver.store(false, Ordering::Release);
    assert!(set.should_probe_url("sub", url));

    let mut woke = false;
    for _ in 0..20 {
        {
            let recorded = calls.lock();
            if recorded
                .iter()
                .any(|(id, u)| *id == direct_member && u == "http://127.0.0.1/global")
                && recorded
                    .iter()
                    .any(|(id, u)| *id == direct_member && u == url)
                && recorded.iter().any(|(id, u)| *id == sub_leaf && u == url)
            {
                woke = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        woke,
        "async custom-URL wake must probe both direct and subgroup members before periodic tick"
    );

    set.shutdown_health_checks().await.unwrap();
    loop_task.await.unwrap();

    // After draining all emergency workers: each member must be probed against
    // the custom check_url exactly once (no duplicate probe bypassing hysteresis).
    {
        let recorded = calls.lock();
        assert_eq!(
            recorded
                .iter()
                .filter(|(id, u)| *id == direct_member && u == url)
                .count(),
            1,
            "direct member must be probed exactly once against custom check_url on wake"
        );
        assert_eq!(
            recorded
                .iter()
                .filter(|(id, u)| *id == sub_leaf && u == url)
                .count(),
            1,
            "subgroup member must be probed exactly once against custom check_url on wake"
        );
    }

    // Hot-reloading an active group to idle_timeout=0 clears its activity timestamp,
    // so reloading back to a positive timeout stays idle rather than resurrecting it.
    assert!(!set.is_group_idle("custom_auto"));
    set.sync_idle_groups(&[idle_reg(
        "custom_auto",
        vec![direct_member],
        Some(Duration::ZERO),
        IdleGroupKind::Automatic,
    )]);
    assert!(set.is_group_idle("custom_auto"));
    set.sync_idle_groups(&[idle_reg(
        "custom_auto",
        vec![direct_member],
        Some(Duration::from_secs(1800)),
        IdleGroupKind::Automatic,
    )]);
    assert!(set.is_group_idle("custom_auto"));
}

#[tokio::test]
async fn test_idle_recovery_matches_datapath_reachability() {
    use honk_config::config::{BLOCK_NODE_ID, DIRECT_NODE_ID};

    let set = Arc::new(AliveDialerSet::new());
    let tcp_calls = Arc::new(Mutex::new(Vec::new()));
    let udp_calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&tcp_calls),
        }),
        "http://127.0.0.1/".into(),
        "HEAD".into(),
    )
    .await;
    set.set_udp_probe(Arc::new(RecordingUdpProber {
        calls: Arc::clone(&udp_calls),
    }));

    let (tcp_only, udp_dead, v4_dead_v6_alive, v4_alive_v6_dead, zero_proxy, dead_direct, sub_leaf) = (
        id(231),
        id(232),
        id(233),
        id(234),
        id(235),
        id(236),
        id(237),
    );
    for (node, name) in [
        (tcp_only, "tcp_only"),
        (udp_dead, "udp_dead"),
        (v4_dead_v6_alive, "v4_dead_v6_alive"),
        (v4_alive_v6_dead, "v4_alive_v6_dead"),
        (zero_proxy, "zero_proxy"),
        (dead_direct, "dead_direct"),
        (sub_leaf, "sub_leaf"),
    ] {
        set.register_node(node, name.into(), "127.0.0.1:1".into());
    }
    set.register_node(DIRECT_NODE_ID, "direct".into(), String::new());
    set.register_node(BLOCK_NODE_ID, "block".into(), String::new());
    set.sync_grouped_nodes(&[
        tcp_only,
        udp_dead,
        v4_dead_v6_alive,
        v4_alive_v6_dead,
        zero_proxy,
        dead_direct,
        sub_leaf,
    ]);

    set.sync_idle_groups(&[
        // Mixed TCP-only + UDP-capable group: UDP recovery must ignore TCP-only node.
        IdleGroupRegistration {
            name: "g_mixed".into(),
            members: vec![tcp_only, udp_dead],
            idle_timeout: Some(Duration::from_secs(3600)),
            kind: IdleGroupKind::Automatic,
            tcp_recovery_members: vec![tcp_only, udp_dead],
            udp_recovery_members: vec![udp_dead],
        },
        // IPv4-dead / IPv6-alive: TC closes (domain, V4), so V4 must recover.
        idle_reg(
            "g_v4_dead",
            vec![v4_dead_v6_alive],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        // IPv4-alive / IPv6-dead: TC allows V6→V4 fallback, so stays silent.
        idle_reg(
            "g_v6_dead",
            vec![v4_alive_v6_dead],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        // idle_timeout=0 with final: direct/block: builtins excluded from recovery liveness.
        IdleGroupRegistration {
            name: "g_zero_final".into(),
            members: vec![zero_proxy, DIRECT_NODE_ID, BLOCK_NODE_ID],
            idle_timeout: Some(Duration::ZERO),
            kind: IdleGroupKind::Automatic,
            tcp_recovery_members: vec![zero_proxy, DIRECT_NODE_ID],
            udp_recovery_members: vec![zero_proxy, BLOCK_NODE_ID],
        },
        // Dead direct member + alive subgroup leaf: stays silent until subgroup also dies.
        IdleGroupRegistration {
            name: "g_parent".into(),
            members: vec![dead_direct],
            idle_timeout: Some(Duration::from_secs(3600)),
            kind: IdleGroupKind::Automatic,
            tcp_recovery_members: vec![dead_direct, sub_leaf],
            udp_recovery_members: vec![dead_direct, sub_leaf],
        },
        idle_reg(
            "g_sub",
            vec![sub_leaf],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);

    let kill_ready = |node: Uuid, domain: ProbeDomain, ipver: IpVersion| {
        set.report_unavailable_forced(node, domain, ipver);
        let mut states = set.states.write();
        let entry = &mut states.get_mut(&node).unwrap()[alive_index(domain, ipver)];
        entry.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
        entry.cooldown_until = Instant::now();
    };

    kill_ready(udp_dead, ProbeDomain::DataUdp, IpVersion::V4);
    kill_ready(v4_dead_v6_alive, ProbeDomain::Tcp, IpVersion::V4);
    kill_ready(v4_dead_v6_alive, ProbeDomain::DataUdp, IpVersion::V4);
    kill_ready(v4_alive_v6_dead, ProbeDomain::Tcp, IpVersion::V6);
    kill_ready(v4_alive_v6_dead, ProbeDomain::DataUdp, IpVersion::V6);
    kill_ready(zero_proxy, ProbeDomain::Tcp, IpVersion::V4);
    kill_ready(zero_proxy, ProbeDomain::DataUdp, IpVersion::V4);
    kill_ready(dead_direct, ProbeDomain::Tcp, IpVersion::V4);
    kill_ready(dead_direct, ProbeDomain::DataUdp, IpVersion::V4);

    set.run_recovery_check_cycle_concurrent(Duration::from_secs(1), 4, HEALTH_CYCLE_DEADLINE)
        .await;

    let probed_tcp: HashSet<Uuid> = tcp_calls.lock().iter().map(|(id, _)| *id).collect();
    let probed_udp: HashSet<Uuid> = udp_calls.lock().iter().copied().collect();
    assert_eq!(probed_tcp, HashSet::from([v4_dead_v6_alive, zero_proxy]));
    assert_eq!(
        probed_udp,
        HashSet::from([udp_dead, v4_dead_v6_alive, zero_proxy])
    );
    assert!(set.is_alive_for(udp_dead, ProbeDomain::DataUdp, IpVersion::V4));
    assert!(set.is_alive_for(v4_dead_v6_alive, ProbeDomain::Tcp, IpVersion::V4));
    assert!(set.is_alive_for(zero_proxy, ProbeDomain::Tcp, IpVersion::V4));
    assert!(!set.is_alive_for(dead_direct, ProbeDomain::Tcp, IpVersion::V4));

    // Once the subgroup leaf also dies on V4, both parent's direct member and subgroup recover.
    tcp_calls.lock().clear();
    udp_calls.lock().clear();
    kill_ready(sub_leaf, ProbeDomain::Tcp, IpVersion::V4);
    kill_ready(sub_leaf, ProbeDomain::DataUdp, IpVersion::V4);
    set.run_recovery_check_cycle_concurrent(Duration::from_secs(1), 4, HEALTH_CYCLE_DEADLINE)
        .await;
    let probed_tcp: HashSet<Uuid> = tcp_calls.lock().iter().map(|(id, _)| *id).collect();
    let probed_udp: HashSet<Uuid> = udp_calls.lock().iter().copied().collect();
    assert_eq!(probed_tcp, HashSet::from([dead_direct, sub_leaf]));
    assert_eq!(probed_udp, HashSet::from([dead_direct, sub_leaf]));
}

#[tokio::test(start_paused = true)]
async fn test_emergency_trigger_and_network_change_recover_all_dead_custom_check_url_group() {
    let set = Arc::new(AliveDialerSet::new());
    let calls = Arc::new(Mutex::new(Vec::new()));
    set.set_http_probe(
        Arc::new(RecordingHttpProber {
            calls: Arc::clone(&calls),
        }),
        "http://127.0.0.1/global".into(),
        "HEAD".into(),
    )
    .await;

    let (dead_a, dead_b, part_dead, part_alive) = (id(241), id(242), id(243), id(244));
    for (node, name) in [
        (dead_a, "dead_a"),
        (dead_b, "dead_b"),
        (part_dead, "part_dead"),
        (part_alive, "part_alive"),
    ] {
        set.register_node(node, name.into(), "127.0.0.1:1".into());
    }
    set.sync_grouped_nodes(&[dead_a, dead_b, part_dead, part_alive]);
    let url_dead = "http://127.0.0.1/zero-all-dead";
    let url_partial = "http://127.0.0.1/partial-idle";
    set.sync_idle_groups(&[
        idle_reg(
            "g_zero_dead",
            vec![dead_a, dead_b],
            Some(Duration::ZERO),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "g_partial",
            vec![part_dead, part_alive],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
    ]);
    set.sync_group_check_urls(&[
        ("g_zero_dead".into(), url_dead.into()),
        ("g_partial".into(), url_partial.into()),
    ]);
    let member = |tag: &str, leaf: Uuid| UrlProbeMember {
        tag: tag.to_owned(),
        leaf,
        native: None,
    };
    set.set_url_member_resolver(Some(Arc::new(move |group| match group {
        "g_zero_dead" => vec![member("dead_a", dead_a), member("dead_b", dead_b)],
        "g_partial" => vec![
            member("part_dead", part_dead),
            member("part_alive", part_alive),
        ],
        _ => Vec::new(),
    })));

    let loop_task = set.spawn_health_check_loop_concurrent(
        Duration::from_secs(3600),
        Duration::from_secs(3600),
        Duration::from_secs(1),
        2,
        HEALTH_CYCLE_DEADLINE,
    );
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    // The startup sweep has probed by now; drain its calls so the assertions
    // below measure only the wake/recovery behavior, not the sweep.
    calls.lock().clear();
    // Advance again: nothing more may probe while the groups stay idle.
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert!(calls.lock().is_empty());

    let kill_url = |tag: &str, url: &str| {
        for _ in 0..probe_failure_threshold(ProbeDomain::Tcp) {
            set.record_url_probe_failure(tag, url);
        }
        let mut states = set.url_states.write();
        let entry = states.get_mut(&(tag.to_owned(), url.to_owned())).unwrap();
        entry.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
        entry.cooldown_until = Instant::now() + Duration::from_secs(300);
    };

    // Part A: emergency trigger_probe (probe_unavailable_group path) recovers an all-dead
    // unpinned idle_timeout=0 custom-URL group, while skipping a partially-dead idle group.
    kill_url("dead_a", url_dead);
    kill_url("dead_b", url_dead);
    kill_url("part_dead", url_partial);

    set.trigger_probe(dead_a);
    set.trigger_probe(part_dead);
    let mut recovered = false;
    for _ in 0..20 {
        if set.is_alive_for_url("dead_a", url_dead) {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        recovered,
        "emergency trigger must probe all-dead unpinned idle_timeout=0 custom-URL group"
    );
    assert!(
        !calls.lock().iter().any(|(_, url)| url == url_partial),
        "emergency trigger must not probe partially-dead unpinned idle custom-URL group"
    );

    // Part B: notify_network_change immediately wakes an all-dead custom-URL group even
    // when global TCP state is alive, without waking partially-dead idle custom-URL groups.
    calls.lock().clear();
    kill_url("dead_a", url_dead);
    kill_url("dead_b", url_dead);
    set.notify_network_change();
    let mut both_recovered = false;
    for _ in 0..20 {
        if set.is_alive_for_url("dead_a", url_dead) && set.is_alive_for_url("dead_b", url_dead) {
            both_recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        both_recovered,
        "notify_network_change must immediately wake all-dead idle custom-URL groups"
    );
    assert!(
        !calls.lock().iter().any(|(_, url)| url == url_partial),
        "notify_network_change must keep partially-dead unpinned idle custom-URL groups silent"
    );

    // Part C: when both global TCP and custom check_url are dead, notify_network_change
    // wakes global TCP and custom check_url once each (no duplicate custom-URL probes).
    calls.lock().clear();
    for node in [dead_a, dead_b] {
        set.report_unavailable_forced(node, ProbeDomain::Tcp, IpVersion::V4);
    }
    kill_url("dead_a", url_dead);
    kill_url("dead_b", url_dead);
    set.notify_network_change();
    let mut both_probed = false;
    for _ in 0..20 {
        {
            let recorded = calls.lock();
            if recorded
                .iter()
                .any(|(id, u)| *id == dead_a && u == "http://127.0.0.1/global")
                && recorded
                    .iter()
                    .any(|(id, u)| *id == dead_b && u == "http://127.0.0.1/global")
                && set.is_alive_for_url("dead_a", url_dead)
                && set.is_alive_for_url("dead_b", url_dead)
            {
                both_probed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        both_probed,
        "notify_network_change must probe both global TCP and custom check_url when both are dead"
    );

    set.shutdown_health_checks().await.unwrap();
    loop_task.await.unwrap();

    let recorded = calls.lock();
    assert_eq!(
        recorded
            .iter()
            .filter(|(id, u)| *id == dead_a && u == url_dead)
            .count(),
        1,
        "notify_network_change must probe dead_a against custom check_url exactly once"
    );
    assert_eq!(
        recorded
            .iter()
            .filter(|(id, u)| *id == dead_b && u == url_dead)
            .count(),
        1,
        "notify_network_change must probe dead_b against custom check_url exactly once"
    );
}

#[tokio::test]
async fn test_idle_activity_slot_fast_path_coarse_clock_and_generation_invalidation() {
    let set = AliveDialerSet::new();
    let n1 = id(251);
    set.register_node(n1, "n1".into(), "127.0.0.1:1".into());

    // 1. Sub-second exact clock: fast path refreshes active slot without waking,
    //    then returns false once expired so slow path wakes the group.
    set.sync_idle_groups(&[idle_reg(
        "g",
        vec![n1],
        Some(Duration::from_millis(80)),
        IdleGroupKind::Automatic,
    )]);
    let mut trigger_rx = set.take_trigger_rx().expect("trigger receiver");
    let slot_exact = set.mark_group_active_slot("g").expect("registered slot");
    assert_eq!(trigger_rx.try_recv(), Ok(n1));
    set.finish_trigger_probe(n1);
    assert!(!set.is_group_idle("g"));
    assert!(set.try_touch_activity_slot(&slot_exact));
    assert!(trigger_rx.try_recv().is_err());

    // Sleep past refresh_quantum_ns (20ms) while still < timeout (80ms) to exercise CAS refresh.
    let before = slot_exact.last_active_ns.load(Ordering::Acquire);
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert!(set.try_touch_activity_slot(&slot_exact));
    assert!(
        slot_exact.last_active_ns.load(Ordering::Acquire) > before,
        "CAS refresh past refresh_quantum_ns must advance last_active_ns"
    );
    assert!(!set.is_group_idle("g"));
    assert!(trigger_rx.try_recv().is_err());

    // Sleep past timeout (80ms): slot expires, fast path returns false, slow path wakes.
    tokio::time::sleep(Duration::from_millis(95)).await;
    assert!(set.is_group_idle("g"));
    assert!(!set.try_touch_activity_slot(&slot_exact));
    let _ = set.mark_group_active_slot("g");
    assert!(!set.is_group_idle("g"));
    assert_eq!(trigger_rx.try_recv(), Ok(n1));
    set.finish_trigger_probe(n1);

    // 2. Clock-domain translation across sync_idle_groups: exact (80ms) -> coarse (1800s)
    //    preserves active state and invalidates old generation handle.
    set.sync_idle_groups(&[idle_reg(
        "g",
        vec![n1],
        Some(Duration::from_secs(1800)),
        IdleGroupKind::Automatic,
    )]);
    assert!(!set.is_group_idle("g"));
    assert!(
        !set.try_touch_activity_slot(&slot_exact),
        "old generation slot must be invalidated after sync_idle_groups"
    );
    let slot_coarse = set.mark_group_active_slot("g").expect("coarse slot");
    assert!(set.try_touch_activity_slot(&slot_coarse));
    assert!(trigger_rx.try_recv().is_err());

    // 3. Coarse (1800s) -> exact (60ms) preserves fresh activity and then expires on exact clock.
    set.sync_idle_groups(&[idle_reg(
        "g",
        vec![n1],
        Some(Duration::from_millis(60)),
        IdleGroupKind::Automatic,
    )]);
    assert!(!set.is_group_idle("g"));
    assert!(!set.try_touch_activity_slot(&slot_coarse));
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert!(set.is_group_idle("g"));

    // 4. Coarse clock (timeout == 1s) active -> idle transition on Linux CLOCK_MONOTONIC_COARSE.
    set.sync_idle_groups(&[idle_reg(
        "g",
        vec![n1],
        Some(Duration::from_secs(1)),
        IdleGroupKind::Automatic,
    )]);
    let slot_1s = set.mark_group_active_slot("g").expect("1s coarse slot");
    assert!(!set.is_group_idle("g"));
    assert_eq!(trigger_rx.try_recv(), Ok(n1));
    set.finish_trigger_probe(n1);
    assert!(set.try_touch_activity_slot(&slot_1s));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(set.is_group_idle("g"));
    assert!(!set.try_touch_activity_slot(&slot_1s));

    // 5. Hot-reloading to idle_timeout=0 invalidates previous slot and keeps group idle.
    let _ = set.mark_group_active_slot("g");
    assert!(!set.is_group_idle("g"));
    set.sync_idle_groups(&[idle_reg(
        "g",
        vec![n1],
        Some(Duration::ZERO),
        IdleGroupKind::Automatic,
    )]);
    assert!(set.is_group_idle("g"));
    assert!(!set.try_touch_activity_slot(&slot_1s));
    let slot_zero = set.mark_group_active_slot("g").expect("zero slot");
    assert!(set.try_touch_activity_slot(&slot_zero));
    assert!(set.is_group_idle("g"));
}

#[test]
fn wake_marks_only_members_whose_probes_were_suspended() {
    let set = AliveDialerSet::new();
    let a = id(1);
    let b = id(2);
    let c = id(3);
    set.register_node(a, "a".into(), "127.0.0.1:1".into());
    set.register_node(b, "b".into(), "127.0.0.1:2".into());
    set.register_node(c, "c".into(), "127.0.0.1:3".into());
    // a belongs to g only; b belongs to g and h; c is held fixed.
    set.sync_idle_groups(&[
        idle_reg(
            "g",
            vec![a, b],
            // A 10ms timeout lets the test age the group past idle with a
            // short sleep; the 3600s groups below use the coarse clock.
            Some(Duration::from_millis(10)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "h",
            vec![b],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "sel",
            vec![c],
            Some(Duration::from_secs(3600)),
            IdleGroupKind::Selector,
        ),
    ]);
    set.replace_selected_nodes(HashSet::from([c]));
    // h is active, so b's probes were never suspended: stamp its slot
    // active without going through a wake (which would mark b itself).
    // The 3600s timeout uses the coarse clock (see use_coarse_clock_for).
    {
        let idle = set.idle_groups.read();
        let slot = &idle.groups["h"].activity;
        slot.last_active_ns
            .store(set.activity_now_ns(true), Ordering::Relaxed);
    }

    // The first wake only activates the group: it was never active, so
    // its members carry no aged data and nothing is marked.
    let _ = set.mark_group_active_slot("g");
    assert!(!set.is_stale(a));
    // Age the group past its timeout, then wake it again: now the probes
    // really were suspended, so the members are marked stale.
    std::thread::sleep(Duration::from_millis(20));
    let _ = set.mark_group_active_slot("g");

    // a's only group woke: its probes were suspended, so it is stale.
    assert!(set.is_stale(a));
    // b's other group h is still active: b never stopped probing.
    assert!(!set.is_stale(b));
    // c is held fixed: it keeps periodic probing while idle.
    assert!(!set.is_stale(c));
}

#[test]
fn wake_staleness_clears_only_when_a_probe_refreshes_the_data() {
    let set = AliveDialerSet::new();
    let a = id(1);
    let b = id(2);
    let c = id(3);
    for (node, name) in [(a, "a"), (b, "b"), (c, "c")] {
        set.register_node(node, name.into(), format!("127.0.0.1:{node}"));
        // Failures count only outside the grace period.
        set.node_registered_at
            .write()
            .insert(node, Instant::now() - GRACE_PERIOD);
    }
    set.sync_idle_groups(&[
        idle_reg(
            "g",
            vec![a],
            // 10ms timeouts let the test age each group past idle with
            // one short sleep; see the wake sequence below.
            Some(Duration::from_millis(10)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "h",
            vec![b],
            Some(Duration::from_millis(10)),
            IdleGroupKind::Automatic,
        ),
        idle_reg(
            "i",
            vec![c],
            Some(Duration::from_millis(10)),
            IdleGroupKind::Automatic,
        ),
    ]);

    // A single probe failure does NOT clear: the node is still alive and
    // the old latency is what selection trusts.
    //
    // Activate every group first (a never-active group is not marked),
    // age them past the 10ms timeout, then wake g for real: now a's
    // probes really were suspended, so a is marked stale.
    let _ = set.mark_group_active_slot("g");
    let _ = set.mark_group_active_slot("h");
    let _ = set.mark_group_active_slot("i");
    std::thread::sleep(Duration::from_millis(20));
    let _ = set.mark_group_active_slot("g");
    assert!(set.is_stale(a));
    assert!(!set.mark_unavailable_state(a, ProbeDomain::Tcp, IpVersion::V4, false));
    assert!(set.is_stale(a));
    assert!(set.is_alive_for(a, ProbeDomain::Tcp, IpVersion::V4));
    // Two more probe failures flip the node dead (threshold 3) — and the
    // flip clears the marker, because selection no longer trusts the data.
    assert!(!set.mark_unavailable_state(a, ProbeDomain::Tcp, IpVersion::V4, false));
    assert!(set.is_stale(a));
    assert!(set.mark_unavailable_state(a, ProbeDomain::Tcp, IpVersion::V4, false));
    assert!(!set.is_stale(a));
    assert!(!set.is_alive_for(a, ProbeDomain::Tcp, IpVersion::V4));

    // Traffic failures never clear and never decide liveness: traffic is not
    // probe evidence.
    let _ = set.mark_group_active_slot("h");
    assert!(set.is_stale(b));
    for _ in 0..10 {
        set.report_unavailable_traffic(b, ProbeDomain::Tcp, IpVersion::V4);
    }
    assert!(set.is_alive_for(b, ProbeDomain::Tcp, IpVersion::V4));
    assert!(set.is_stale(b));

    // A probe success clears: the fresh latency is what selection trusts.
    // (The return value is whether the node revived from dead; c was
    // never dead, so it is false here — only the marker matters.)
    let _ = set.mark_group_active_slot("i");
    assert!(set.is_stale(c));
    set.record_probe_latency_state(
        c,
        ProbeDomain::Tcp,
        IpVersion::V4,
        Duration::from_millis(10),
    );
    assert!(!set.is_stale(c));
}

#[test]
fn remove_node_cleans_pinned_url_members_and_stale_markers() {
    let set = AliveDialerSet::new();
    let a = id(1);
    set.register_node(a, "a".into(), "127.0.0.1:1".into());
    set.sync_idle_groups(&[idle_reg(
        "g",
        vec![a],
        Some(Duration::from_secs(3600)),
        IdleGroupKind::Automatic,
    )]);
    set.replace_pinned_url_members(HashMap::from([(
        "g".to_string(),
        HashSet::from(["a".to_string()]),
    )]));
    let url = "http://127.0.0.1/".to_string();
    set.mark_url_stale(&[("a".to_string(), url.clone())]);
    // Mark directly: this test covers `remove_node` cleanup, not the
    // wake path (a never-active group's first wake marks nothing).
    set.mark_stale(&[a]);

    assert!(set.is_stale(a));
    assert!(set.is_url_stale("a", &url));
    assert!(!set.pinned_url_members_for("g").is_empty());

    set.remove_node(a);

    assert!(!set.is_stale(a));
    assert!(!set.is_url_stale("a", &url));
    assert!(set.pinned_url_members_for("g").is_empty());
    assert!(set.pinned_url_members.read().is_empty());
}

/// Refuses IPv4 targets locally and succeeds for IPv6 ones, so a probe run
/// proves the other family still runs after a local refusal.
struct RefusingHttpProber;

impl HttpProber for RefusingHttpProber {
    fn probe_http(
        &self,
        _node_id: Uuid,
        addr: std::net::SocketAddr,
        _url: &str,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        Box::pin(async move {
            if addr.is_ipv4() {
                HttpProbeOutcome {
                    result: HttpProbeResult::LocalRefusal(crate::proxy::PacketRejection::Policy),
                    observation: None,
                }
            } else {
                let latency = Duration::from_millis(7);
                HttpProbeOutcome {
                    result: HttpProbeResult::WarmSuccess(latency),
                    observation: Some(HealthObservation::probe(
                        ProbeDomain::Tcp,
                        HealthMeasurement::HttpHeaders,
                        IpVersion::V6,
                        Some(latency),
                        std::time::SystemTime::now(),
                    )),
                }
            }
        })
    }
}

/// A local refusal on V4 must not skip the V6 family, and the refused family
/// must not be charged a failure: a single mis-recorded failure is below the
/// 3-strike `is_alive_for` threshold, so the test asserts on history and on
/// three rounds instead.
#[tokio::test]
async fn local_refusal_on_v4_does_not_skip_v6() {
    let set = AliveDialerSet::new();
    let node = id(1);
    set.register_node(node, "n1".into(), "127.0.0.1:9".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    set.set_http_probe(
        Arc::new(RefusingHttpProber),
        "http://check.example/".into(),
        "HEAD".into(),
    )
    .await;
    // Both families in one check URL, so one probe round covers both.
    set_target_addrs(
        &set,
        vec!["127.0.0.1:80".parse().unwrap(), "[::1]:80".parse().unwrap()],
    );
    for _ in 0..3 {
        assert!(set.probe_node(node, Duration::from_secs(1)).await);
    }
    assert!(
        set.get_probe_history(node, ProbeDomain::Tcp, IpVersion::V6)
            .iter()
            .any(|record| record.success),
        "V6 must still be probed after a V4 local refusal"
    );
    assert!(
        !set.get_probe_history(node, ProbeDomain::Tcp, IpVersion::V4)
            .iter()
            .any(|record| !record.success),
        "a locally refused family must not be charged a failure"
    );
    assert!(set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4));
}

/// Custom-URL path, same rule: a refused V4 address must not skip the
/// remaining V6 address, and repeated refusals must not flip the URL state.
#[tokio::test]
async fn local_refusal_on_v4_does_not_skip_v6_custom_url() {
    let set = AliveDialerSet::new();
    let node = id(2);
    set.register_node(node, "n2".into(), "127.0.0.1:9".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    set.set_http_probe(
        Arc::new(RefusingHttpProber),
        "http://check.example/".into(),
        "HEAD".into(),
    )
    .await;
    let url = "http://127.0.0.1/custom";
    // The custom URL resolves its own addresses; write both families
    // directly so one round covers both.
    set.url_check_ips.write().insert(
        url.to_string(),
        vec!["127.0.0.1:80".parse().unwrap(), "[::1]:80".parse().unwrap()],
    );
    for _ in 0..3 {
        assert!(
            set.probe_node_with_url("n2", node, url, Duration::from_secs(1), None)
                .await,
            "custom-URL probe must succeed via V6 after a V4 refusal"
        );
    }
    assert!(set.is_alive_for_url("n2", url));
    assert!(set.get_avg_latency_for_url("n2", url).is_some());
}

/// Refuses every target locally. Pins the URL-path `refused_only` marker:
/// when no address succeeds, the marker is the only thing standing between
/// a local refusal and a recorded failure (the V6-success case in
/// `local_refusal_on_v4_does_not_skip_v6_custom_url` never reaches it,
/// because `any_ok` guards the failure record on its own).
struct AllRefusingHttpProber;

impl HttpProber for AllRefusingHttpProber {
    fn probe_http(
        &self,
        _node_id: Uuid,
        _addr: std::net::SocketAddr,
        _url: &str,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        Box::pin(async move {
            HttpProbeOutcome {
                result: HttpProbeResult::LocalRefusal(crate::proxy::PacketRejection::Policy),
                observation: None,
            }
        })
    }
}

#[tokio::test]
async fn all_refused_custom_url_records_no_failure() {
    let set = AliveDialerSet::new();
    let node = id(3);
    set.register_node(node, "n3".into(), "127.0.0.1:9".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    set.set_http_probe(
        Arc::new(AllRefusingHttpProber),
        "http://check.example/".into(),
        "HEAD".into(),
    )
    .await;
    let url = "http://127.0.0.1/custom";
    set.url_check_ips.write().insert(
        url.to_string(),
        vec!["127.0.0.1:80".parse().unwrap(), "[::1]:80".parse().unwrap()],
    );
    for _ in 0..3 {
        assert!(
            !set.probe_node_with_url("n3", node, url, Duration::from_secs(1), None)
                .await,
            "an all-refused probe still reports failure to its caller"
        );
    }
    // Three rounds of pure local refusal must not flip the URL state: no
    // failure was ever recorded for the member.
    assert!(set.is_alive_for_url("n3", url));
    assert!(!set.has_url_state("n3", url));
}

type ProbeBehavior = Box<dyn Fn(&str, SocketAddr) -> HttpProbeResult + Send + Sync>;
type ProbeCalls = Arc<std::sync::Mutex<Vec<(Uuid, SocketAddr, String)>>>;

struct TargetHttpProber {
    calls: ProbeCalls,
    behavior: ProbeBehavior,
}

impl TargetHttpProber {
    fn new(
        behavior: impl Fn(&str, SocketAddr) -> HttpProbeResult + Send + Sync + 'static,
    ) -> (Self, ProbeCalls) {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        (
            Self {
                calls: Arc::clone(&calls),
                behavior: Box::new(behavior),
            },
            calls,
        )
    }
}

impl HttpProber for TargetHttpProber {
    fn probe_http(
        &self,
        node_id: Uuid,
        addr: SocketAddr,
        url: &str,
        _timeout: Duration,
        _cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>> {
        self.calls
            .lock()
            .unwrap()
            .push((node_id, addr, url.to_string()));
        let result = (self.behavior)(url, addr);
        let observation = match &result {
            HttpProbeResult::WarmSuccess(latency) => Some(HealthObservation::probe(
                ProbeDomain::Tcp,
                HealthMeasurement::HttpHeaders,
                if addr.is_ipv4() {
                    IpVersion::V4
                } else {
                    IpVersion::V6
                },
                Some(*latency),
                SystemTime::now(),
            )),
            HttpProbeResult::SetupFailure(_) | HttpProbeResult::ExchangeFailure(_) => {
                Some(HealthObservation::probe(
                    ProbeDomain::Tcp,
                    HealthMeasurement::HttpHeaders,
                    if addr.is_ipv4() {
                        IpVersion::V4
                    } else {
                        IpVersion::V6
                    },
                    None,
                    SystemTime::now(),
                ))
            }
            HttpProbeResult::LocalRefusal(_)
            | HttpProbeResult::FrontFailure(_)
            | HttpProbeResult::Cancelled => None,
        };
        Box::pin(async move {
            HttpProbeOutcome {
                result,
                observation,
            }
        })
    }
}

fn host_addrs(entries: &[(&str, &[&str])]) -> ResolveHook {
    let map: std::collections::HashMap<String, Vec<SocketAddr>> = entries
        .iter()
        .map(|(host, addrs)| {
            (
                host.to_string(),
                addrs
                    .iter()
                    .map(|addr| SocketAddr::new(addr.parse().unwrap(), 0))
                    .collect(),
            )
        })
        .collect();
    Arc::new(move |host, port| {
        let addrs = map
            .get(&host)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|mut addr| {
                addr.set_port(port);
                addr
            })
            .collect();
        Box::pin(async move { Ok(addrs) })
    })
}

/// Every configured check target is probed per address family with its own
/// resolved address pinned; any successful target makes the family alive and
/// the recorded latency is the lowest successful one. A target without an
/// address in a family is skipped rather than counted as that family's failure.
#[tokio::test]
async fn dual_target_probe_pins_each_family_and_takes_lowest_latency() {
    let set = AliveDialerSet::new();
    let node = id(10);
    set.register_node(node, "n10".into(), "127.0.0.1:1".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    set.enable_health_history();
    set.set_resolver(host_addrs(&[
        ("foreign.example", &["192.0.2.20", "2001:db8::20"]),
        ("domestic.example", &["192.0.2.10", "2001:db8::10"]),
    ]));
    let (prober, calls) = TargetHttpProber::new(|url, addr| match (url, addr) {
        ("https://foreign.example/generate_204", addr) if addr.is_ipv4() => {
            HttpProbeResult::SetupFailure("blocked".into())
        }
        ("https://foreign.example/generate_204", _) => {
            HttpProbeResult::WarmSuccess(Duration::from_millis(40))
        }
        ("https://domestic.example/", addr) if addr.is_ipv4() => {
            HttpProbeResult::WarmSuccess(Duration::from_millis(80))
        }
        ("https://domestic.example/", _) => HttpProbeResult::WarmSuccess(Duration::from_millis(90)),
        _ => HttpProbeResult::SetupFailure("unexpected target".into()),
    });
    set.set_http_probes(
        Arc::new(prober),
        vec![
            "https://foreign.example/generate_204".into(),
            "https://domestic.example/".into(),
        ],
        "HEAD".into(),
    )
    .await;
    assert!(
        set.probe_node(node, Duration::from_millis(200)).await,
        "a success on any target keeps the family alive"
    );
    assert_eq!(
        set.get_last_latency(node, ProbeDomain::Tcp, IpVersion::V4),
        Some(Duration::from_millis(80)),
        "IPv4 latency is the successful domestic target's 80ms"
    );
    assert_eq!(
        set.get_last_latency(node, ProbeDomain::Tcp, IpVersion::V6),
        Some(Duration::from_millis(40)),
        "IPv6 latency is the minimum of 40ms and 90ms"
    );
    let calls = calls.lock().unwrap().clone();
    let has = |url: &str, addr: &str| {
        calls
            .iter()
            .any(|(_, seen, seen_url)| seen_url == url && *seen == addr.parse().unwrap())
    };
    assert!(has(
        "https://foreign.example/generate_204",
        "192.0.2.20:443"
    ));
    assert!(has(
        "https://foreign.example/generate_204",
        "[2001:db8::20]:443"
    ));
    assert!(has("https://domestic.example/", "192.0.2.10:443"));
    assert!(has("https://domestic.example/", "[2001:db8::10]:443"));
    // Each URL only ever saw its own host's addresses, and each family only
    // ever received addresses of that family.
    for (_, addr, url) in &calls {
        let expected_host = if url.contains("foreign") {
            "192.0.2.20"
        } else {
            "192.0.2.10"
        };
        if addr.is_ipv4() {
            assert_eq!(addr.ip().to_string(), expected_host);
        } else {
            let expected_v6 = if url.contains("foreign") {
                "2001:db8::20"
            } else {
                "2001:db8::10"
            };
            assert_eq!(addr.ip().to_string(), expected_v6);
        }
    }
}

#[tokio::test]
async fn target_without_family_address_is_skipped_not_failed() {
    let set = AliveDialerSet::new();
    let node = id(11);
    set.register_node(node, "n11".into(), "127.0.0.1:1".into());
    set.node_registered_at
        .write()
        .insert(node, Instant::now() - GRACE_PERIOD);
    set.set_resolver(host_addrs(&[
        ("foreign.example", &["192.0.2.20"]),
        ("domestic.example", &["192.0.2.10"]),
    ]));
    // Neither target has an IPv6 address; both IPv4 targets fail. IPv4 dies,
    // IPv6 receives no evidence at all (remains untouched/alive, no history).
    let (prober, _calls) =
        TargetHttpProber::new(|_, _| HttpProbeResult::SetupFailure("blocked".into()));
    set.set_http_probes(
        Arc::new(prober),
        vec![
            "https://foreign.example/generate_204".into(),
            "https://domestic.example/".into(),
        ],
        "HEAD".into(),
    )
    .await;
    for _ in 0..3 {
        assert!(!set.probe_node(node, Duration::from_millis(200)).await);
    }
    assert!(!set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V4));
    assert!(
        set.is_alive_for(node, ProbeDomain::Tcp, IpVersion::V6),
        "a family no target can resolve is not a failure"
    );
    assert!(
        set.get_probe_history(node, ProbeDomain::Tcp, IpVersion::V6)
            .is_empty()
    );
}

/// Direct's IPv4/IPv6 support comes from real pinned probes against every
/// check target: foreign IPv4 fails on this network while domestic IPv4 and
/// both IPv6 targets work.
#[tokio::test]
async fn direct_probe_records_both_families_from_dual_targets_without_death() {
    let set = AliveDialerSet::new();
    set.register_node(DIRECT_NODE_ID, "direct".into(), String::new());
    set.enable_health_history();
    set.set_resolver(host_addrs(&[
        ("foreign.example", &["192.0.2.20", "2001:db8::20"]),
        ("domestic.example", &["192.0.2.10", "2001:db8::10"]),
    ]));
    let (prober, _calls) = TargetHttpProber::new(|url, addr| match (url, addr.is_ipv4()) {
        ("https://foreign.example/generate_204", true) => {
            HttpProbeResult::SetupFailure("timeout".into())
        }
        ("https://foreign.example/generate_204", false) => {
            HttpProbeResult::WarmSuccess(Duration::from_millis(30))
        }
        ("https://domestic.example/", true) => {
            HttpProbeResult::WarmSuccess(Duration::from_millis(25))
        }
        ("https://domestic.example/", false) => {
            HttpProbeResult::WarmSuccess(Duration::from_millis(35))
        }
        _ => HttpProbeResult::SetupFailure("unexpected".into()),
    });
    set.set_http_probes(
        Arc::new(prober),
        vec![
            "https://foreign.example/generate_204".into(),
            "https://domestic.example/".into(),
        ],
        "HEAD".into(),
    )
    .await;
    assert!(
        set.probe_node(DIRECT_NODE_ID, Duration::from_millis(200))
            .await
    );
    assert_eq!(set.direct_family_health(IpVersion::V4), Some(true));
    assert_eq!(set.direct_family_health(IpVersion::V6), Some(true));
    assert_eq!(
        set.get_last_latency(DIRECT_NODE_ID, ProbeDomain::Tcp, IpVersion::V4),
        Some(Duration::from_millis(25))
    );
    assert_eq!(
        set.get_last_latency(DIRECT_NODE_ID, ProbeDomain::Tcp, IpVersion::V6),
        Some(Duration::from_millis(30))
    );
    // Never dead even when one family fails.
    let (failing, _) = TargetHttpProber::new(|_, addr| {
        if addr.is_ipv6() {
            HttpProbeResult::SetupFailure("no v6".into())
        } else {
            HttpProbeResult::WarmSuccess(Duration::from_millis(10))
        }
    });
    set.set_http_probes(
        Arc::new(failing),
        vec![
            "https://foreign.example/generate_204".into(),
            "https://domestic.example/".into(),
        ],
        "HEAD".into(),
    )
    .await;
    for _ in 0..5 {
        let _ = set
            .probe_node(DIRECT_NODE_ID, Duration::from_millis(200))
            .await;
    }
    assert_eq!(
        set.direct_family_health(IpVersion::V6),
        Some(false),
        "latest completed V6 observation records direct IPv6 unavailable"
    );
    assert_eq!(set.direct_family_health(IpVersion::V4), Some(true));
    assert!(set.is_alive_for(DIRECT_NODE_ID, ProbeDomain::Tcp, IpVersion::V6));
    assert!(set.is_alive_for(DIRECT_NODE_ID, ProbeDomain::Tcp, IpVersion::V4));
}
