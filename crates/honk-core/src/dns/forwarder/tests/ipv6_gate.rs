use super::*;
use crate::dns::outcome::{OutcomeStatus, ResponseClass};
use crate::outbound::{
    AliveDialerSet, HealthMeasurement, HealthObservation, IpVersion, ProbeDomain,
};
use crate::routing::Router;
use honk_config::dns::DnsStrategy;
use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};
use honk_config::types::NodeProtocol;
use honk_outbound::group::GroupManager;
use std::sync::atomic::{AtomicUsize, Ordering};

struct QtypeMock {
    a: Vec<u8>,
    aaaa: Vec<u8>,
    call_count: AtomicUsize,
}

#[async_trait]
impl DnsUpstreamPool for QtypeMock {
    async fn query(&self, _upstream_name: &str, raw_query: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let (_, qtype) = parse_dns_question(raw_query).expect("question");
        Ok(match qtype {
            1 => self.a.clone(),
            28 => self.aaaa.clone(),
            _ => {
                let context = crate::dns::query::QueryContext::parse(raw_query).expect("query");
                make_empty_response(raw_query, &context)
            }
        })
    }
}

fn gate_forwarder(
    strategy: DnsStrategy,
    router: Arc<Router>,
    manager: Arc<GroupManager>,
    exempt: &[&str],
) -> (DnsForwarder, Arc<QtypeMock>) {
    let mock = Arc::new(QtypeMock {
        a: make_a_response([10, 0, 0, 1], 300),
        aaaa: make_aaaa_response(TEST_V6, 300),
        call_count: AtomicUsize::new(0),
    });
    let forwarder = DnsForwarder::new(
        mock.clone() as Arc<dyn DnsUpstreamPool>,
        test_cache(),
        test_router(),
    )
    .with_strategy(strategy)
    .with_ipv6_route_gate(
        router,
        manager,
        exempt.iter().map(|host| host.to_string()).collect(),
    );
    (forwarder, mock)
}

fn v6_group_manager(alive: &Arc<AliveDialerSet>) -> (GroupManager, uuid::Uuid) {
    let node = honk_config::node::Node::from_share_link("socks5://127.0.0.1:9").unwrap();
    let node_id = node.id;
    let group = honk_config::group::Group {
        name: "v6group".into(),
        nodes: vec![node_id],
        ..Default::default()
    };
    let manager = GroupManager::with_alive_set(&[group], &[node], Some(Arc::clone(alive)));
    (manager, node_id)
}

fn domain_router() -> Arc<Router> {
    Arc::new(
        Router::new(
            &[RoutingRule {
                name: "v6-domain".into(),
                condition: RoutingCondition {
                    domain_suffix: vec!["example.com".into()],
                    ..Default::default()
                },
                outbound: RoutingOutbound::Simple("v6group".into()),
                priority: 0,
                must: false,
                mark: 0,
            }],
            "direct",
        )
        .unwrap(),
    )
}

/// AAAA is suppressed only when the configured behavior would return it and
/// the routed group has no alive IPv6 exit; a later health revival takes
/// effect immediately even though the raw AAAA answer is cached.
#[tokio::test]
async fn aaaa_gate_follows_group_ipv6_health_and_cache_hits_recompute() {
    let alive = Arc::new(AliveDialerSet::new());
    let (manager, node_id) = v6_group_manager(&alive);
    alive.report_unavailable_forced(node_id, ProbeDomain::Tcp, IpVersion::V6);
    let (forwarder, mock) =
        gate_forwarder(DnsStrategy::Both, domain_router(), Arc::new(manager), &[]);
    let aaaa_query = build_dns_query("example.com", 28);
    let response = forwarder.resolve(&aaaa_query).await.unwrap();
    assert_eq!(answer_count(&response), 0, "no alive V6 exit -> NODATA");
    assert_eq!(&response[3..4], &[0x80], "NOERROR NODATA");
    let class = crate::dns::forwarder::extract_answer_ips(&response);
    assert!(class.is_empty());

    // A answer is unaffected.
    let a_response = forwarder.resolve(&make_a_query()).await.unwrap();
    assert_eq!(answer_count(&a_response), 1);

    // Raw AAAA was cached (cache stores the unfiltered upstream answer).
    let calls_before = mock.call_count.load(Ordering::SeqCst);
    let response = forwarder.resolve(&aaaa_query).await.unwrap();
    assert_eq!(answer_count(&response), 0);
    assert_eq!(
        mock.call_count.load(Ordering::SeqCst),
        calls_before,
        "gate is re-applied on the cached AAAA response"
    );

    // Reviving a V6 exit must make the next AAAA query return the cached
    // AAAA immediately (no stale NODATA held in the cache).
    alive.record_probe_latency(
        node_id,
        ProbeDomain::Tcp,
        IpVersion::V6,
        Duration::from_millis(10),
    );
    let response = forwarder.resolve(&aaaa_query).await.unwrap();
    assert_eq!(answer_count(&response), 1);
    assert_eq!(
        mock.call_count.load(Ordering::SeqCst),
        calls_before,
        "revived health is judged before/after the cache lookup"
    );
}

/// Config-level IPv6 suppression is never overridden by a healthy IPv6 exit.
#[tokio::test]
async fn configured_ipv6_disable_wins_over_healthy_ipv6_exit() {
    // Ipv4Only: AAAA is rejected at request time even with a V6-alive exit.
    let alive = Arc::new(AliveDialerSet::new());
    let (manager, node_id) = v6_group_manager(&alive);
    alive.record_probe_latency(
        node_id,
        ProbeDomain::Tcp,
        IpVersion::V6,
        Duration::from_millis(5),
    );
    let (forwarder, mock) = gate_forwarder(
        DnsStrategy::Ipv4Only,
        domain_router(),
        Arc::new(manager),
        &[],
    );
    let response = forwarder
        .resolve(&build_dns_query("example.com", 28))
        .await
        .unwrap();
    assert_eq!(answer_count(&response), 0);
    assert_eq!(mock.call_count.load(Ordering::SeqCst), 0);

    // PreferIpv4 with an A answer suppresses AAAA at the prefer stage; the
    // exit gate cannot re-enable it.
    let alive = Arc::new(AliveDialerSet::new());
    let (manager, node_id) = v6_group_manager(&alive);
    alive.record_probe_latency(
        node_id,
        ProbeDomain::Tcp,
        IpVersion::V6,
        Duration::from_millis(5),
    );
    let (forwarder, _) = gate_forwarder(
        DnsStrategy::PreferIpv4,
        domain_router(),
        Arc::new(manager),
        &[],
    );
    let _ = forwarder.resolve(&make_a_query()).await.unwrap();
    let response = forwarder
        .resolve(&build_dns_query("example.com", 28))
        .await
        .unwrap();
    assert_eq!(
        answer_count(&response),
        0,
        "PreferIpv4 still suppresses AAAA when A exists"
    );
}

/// Domains routed to direct consult direct's recorded IPv6 support; probe
/// check-target hostnames are exempt so capability probing never starves.
#[tokio::test]
async fn direct_route_uses_direct_record_and_exempts_probe_targets() {
    let alive = Arc::new(AliveDialerSet::new());
    alive.enable_health_history();
    let manager = Arc::new(GroupManager::with_alive_set(
        &[],
        &[],
        Some(Arc::clone(&alive)),
    ));
    let router = Arc::new(Router::new(&[], "direct").unwrap());
    let (forwarder, _) = gate_forwarder(
        DnsStrategy::Both,
        router,
        Arc::clone(&manager),
        &["www.gstatic.com"],
    );
    let query = build_dns_query("example.com", 28);
    // Unknown direct record -> no AAAA.
    let response = forwarder.resolve(&query).await.unwrap();
    assert_eq!(answer_count(&response), 0);
    // Exempt probe target keeps AAAA even while direct V6 is unavailable.
    let response = forwarder
        .resolve(&build_dns_query("www.gstatic.com", 28))
        .await
        .unwrap();
    assert_eq!(answer_count(&response), 1);

    // Healthy direct V6 observation allows AAAA for direct-routed domains.
    let direct = honk_config::config::DIRECT_NODE_ID;
    let at = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(10);
    let ticket = alive.probe_ticket(direct);
    let _ = alive.complete_probe(
        &ticket,
        None,
        HealthObservation::probe(
            ProbeDomain::Tcp,
            HealthMeasurement::HttpHeaders,
            IpVersion::V6,
            Some(Duration::from_millis(8)),
            at,
        ),
    );
    let response = forwarder.resolve(&query).await.unwrap();
    assert_eq!(answer_count(&response), 1);

    // Newer unavailable observation suppresses it again.
    let ticket = alive.probe_ticket(direct);
    let _ = alive.complete_probe(
        &ticket,
        None,
        HealthObservation::probe(
            ProbeDomain::Tcp,
            HealthMeasurement::HttpHeaders,
            IpVersion::V6,
            None,
            at + Duration::from_secs(1),
        ),
    );
    let response = forwarder.resolve(&query).await.unwrap();
    assert_eq!(answer_count(&response), 0);
    let _ = (
        OutcomeStatus::Accepted,
        ResponseClass::Nodata,
        NodeProtocol::Direct,
    );
}
