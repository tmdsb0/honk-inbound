use super::*;
use crate::dns::fake_ip::{FakeIpSettings, SyntheticIpTable};
use crate::dns::outcome::{OutcomeStatus, ResponseClass};
use crate::dns::query::{DnsRequestMeta, IngressProfile};
use crate::dns::wire::extract_ips_with_ttl;
use crate::outbound::{AliveDialerSet, IpVersion, ProbeDomain};
use crate::routing::Router;
use honk_config::dns::{DnsConfig, DnsStrategy, FakeIpMode};
use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};
use honk_outbound::group::GroupManager;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const FAKE_NET_BASE: [u8; 2] = [198, 18];

fn transparent_meta() -> DnsRequestMeta {
    DnsRequestMeta::new(
        Some("192.168.1.10".parse().unwrap()),
        Some(SocketAddr::from(([8, 8, 8, 8], 53))),
    )
}

fn udp_ingress() -> IngressProfile {
    IngressProfile::Udp {
        advertised_size: 1232,
    }
}

struct FakeQtypeMock {
    a: Option<Vec<u8>>,
    aaaa: Option<Vec<u8>>,
    nxdomain: bool,
    a_calls: AtomicUsize,
    aaaa_calls: AtomicUsize,
}

#[async_trait]
impl DnsUpstreamPool for FakeQtypeMock {
    async fn query(&self, _upstream_name: &str, raw_query: &[u8]) -> anyhow::Result<Vec<u8>> {
        let (_, qtype) = parse_dns_question(raw_query).expect("question");
        if self.nxdomain {
            let context = crate::dns::query::QueryContext::parse(raw_query).expect("query");
            let mut resp = make_empty_response(raw_query, &context);
            resp[3] = 0x83; // NXDOMAIN
            return Ok(resp);
        }
        match qtype {
            1 => {
                self.a_calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.a.clone().unwrap_or_else(|| {
                    let context = crate::dns::query::QueryContext::parse(raw_query).expect("query");
                    make_empty_response(raw_query, &context)
                }))
            }
            28 => {
                self.aaaa_calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.aaaa.clone().unwrap_or_else(|| {
                    let context = crate::dns::query::QueryContext::parse(raw_query).expect("query");
                    make_empty_response(raw_query, &context)
                }))
            }
            _ => {
                let context = crate::dns::query::QueryContext::parse(raw_query).expect("query");
                Ok(make_empty_response(raw_query, &context))
            }
        }
    }
}

fn table(mode: FakeIpMode) -> Arc<SyntheticIpTable> {
    Arc::new(SyntheticIpTable::new(FakeIpSettings {
        mode,
        range: "198.18.0.0/16".parse().unwrap(),
        ttl: 45,
    }))
}

fn fake_forwarder(
    mock: Arc<FakeQtypeMock>,
    strategy: DnsStrategy,
    table: Arc<SyntheticIpTable>,
) -> DnsForwarder {
    DnsForwarder::new(
        mock as Arc<dyn DnsUpstreamPool>,
        test_cache(),
        test_router(),
    )
    .with_strategy(strategy)
    .with_fake_ip_table(table)
}

fn is_198_18(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == FAKE_NET_BASE[0] && v4.octets()[1] == FAKE_NET_BASE[1])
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

fn a_upstream() -> Arc<FakeQtypeMock> {
    Arc::new(FakeQtypeMock {
        a: Some(make_a_response([10, 0, 0, 1], 300)),
        aaaa: Some(make_aaaa_response(TEST_V6, 300)),
        nxdomain: false,
        a_calls: AtomicUsize::new(0),
        aaaa_calls: AtomicUsize::new(0),
    })
}

fn aaaa_only_upstream() -> Arc<FakeQtypeMock> {
    Arc::new(FakeQtypeMock {
        a: None,
        aaaa: Some(make_aaaa_response(TEST_V6, 300)),
        nxdomain: false,
        a_calls: AtomicUsize::new(0),
        aaaa_calls: AtomicUsize::new(0),
    })
}

/// `all` mode: a transparent A query gets a Fake-IP for a dual-stack name,
/// while the cache keeps the real upstream answer and non-transparent clients
/// (standalone listener/API) still see the real address.
#[tokio::test]
async fn all_mode_rewrites_transparent_a_and_keeps_real_cache() {
    let mock = a_upstream();
    let table = table(FakeIpMode::All);
    let forwarder = fake_forwarder(mock.clone(), DnsStrategy::Both, table.clone());
    let query = build_dns_query("example.com", 1);

    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(&query, transparent_meta(), udp_ingress())
        .await
        .expect("resolve");
    assert_eq!(outcome.response_class(), ResponseClass::Positive);
    let answer_ips = outcome.answer_ips();
    assert_eq!(answer_ips.len(), 1);
    assert!(is_198_18(answer_ips[0]), "{:?}", answer_ips);
    let mapped = table.lookup_ip(answer_ips[0]).expect("mapping restored");
    assert_eq!(mapped.domain, "example.com");
    assert_eq!(
        mapped.real_ip,
        Some(IpAddr::from([10, 0, 0, 1])),
        "the mapping records the real upstream A address"
    );
    let recorded = extract_ips_with_ttl(outcome.rendered());
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].1, 45, "advertised TTL is dns.fake_ip_ttl");

    // Second transparent query hits the cache: still the same Fake-IP, and
    // the cached rewrite path keeps the real address recorded.
    let again = forwarder
        .resolve_outcome_with_context_and_profile(&query, transparent_meta(), udp_ingress())
        .await
        .expect("resolve cached");
    assert_eq!(again.answer_ips(), answer_ips);
    assert_eq!(mock.a_calls.load(Ordering::SeqCst), 1, "cache hit for A");
    assert_eq!(
        table
            .lookup_ip(answer_ips[0])
            .and_then(|found| found.real_ip),
        Some(IpAddr::from([10, 0, 0, 1])),
        "the cached rewrite path keeps the real address"
    );

    // Turning Fake-IP off (which flushes the table) exposes the cached real
    // answer: the cache stored the upstream address, not the synthetic one.
    let off = DnsConfig {
        fake_ip: FakeIpMode::Off,
        ..Default::default()
    };
    assert!(table.reconfigure(&off));
    let real = forwarder
        .resolve_outcome_with_context_and_profile(&query, transparent_meta(), udp_ingress())
        .await
        .expect("resolve real");
    assert_eq!(real.answer_ips(), &[IpAddr::from([10, 0, 0, 1])]);
    assert_eq!(mock.a_calls.load(Ordering::SeqCst), 1, "same cache key");
}

/// `all` mode: an AAAA-only name (NODATA for A) gets a synthetic A; a real
/// AAAA record for the same name is untouched.
#[tokio::test]
async fn all_mode_synthesizes_a_for_aaaa_only_name() {
    let mock = aaaa_only_upstream();
    let table = table(FakeIpMode::All);
    let forwarder = fake_forwarder(mock.clone(), DnsStrategy::Both, table.clone());

    let a_query = build_dns_query("example.com", 1);
    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(&a_query, transparent_meta(), udp_ingress())
        .await
        .expect("resolve");
    assert_eq!(outcome.response_class(), ResponseClass::Positive);
    let fake = outcome.answer_ips()[0];
    assert!(is_198_18(fake));
    let mapped = table.lookup_ip(fake).expect("mapping synthesized");
    assert_eq!(mapped.domain, "example.com");
    assert_eq!(
        mapped.real_ip,
        Some(IpAddr::from(TEST_V6)),
        "an AAAA-only name records its real IPv6 target"
    );
    assert_eq!(
        extract_ips_with_ttl(outcome.rendered())[0].1,
        45,
        "synthetic A carries dns.fake_ip_ttl"
    );

    // The AAAA query itself is untouched and returns the real AAAA.
    let aaaa_query = build_dns_query("example.com", 28);
    let v6 = forwarder
        .resolve_outcome_with_context_and_profile(&aaaa_query, transparent_meta(), udp_ingress())
        .await
        .expect("resolve aaaa");
    assert_eq!(v6.answer_ips(), &[IpAddr::from(TEST_V6)]);

    // Non-transparent A query stays NODATA (no synthesis outside transparent DNS).
    let api = forwarder
        .resolve_outcome_with_context_and_profile(
            &a_query,
            DnsRequestMeta::EMPTY,
            IngressProfile::Api,
        )
        .await
        .expect("resolve api");
    assert!(api.answer_ips().is_empty());
}

/// `all` mode leaves NXDOMAIN and rejected answers alone.
#[tokio::test]
async fn all_mode_preserves_nxdomain_and_ipv4_only_semantics() {
    let nx = Arc::new(FakeQtypeMock {
        a: None,
        aaaa: Some(make_aaaa_response(TEST_V6, 300)),
        nxdomain: true,
        a_calls: AtomicUsize::new(0),
        aaaa_calls: AtomicUsize::new(0),
    });
    let forwarder = fake_forwarder(nx, DnsStrategy::Both, table(FakeIpMode::All));
    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(
            &build_dns_query("missing.example", 1),
            transparent_meta(),
            udp_ingress(),
        )
        .await
        .expect("resolve");
    assert_eq!(outcome.response_class(), ResponseClass::Nxdomain);
    assert!(outcome.answer_ips().is_empty());

    // `ipv4_only` filters AAAA at request time, so an AAAA-only name has no
    // usable AAAA and never gets a synthetic A.
    let mock = aaaa_only_upstream();
    let table = table(FakeIpMode::All);
    let forwarder = fake_forwarder(mock, DnsStrategy::Ipv4Only, table);
    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(
            &build_dns_query("example.com", 1),
            transparent_meta(),
            udp_ingress(),
        )
        .await
        .expect("resolve");
    assert!(outcome.answer_ips().is_empty());
}

/// `ipv6` mode synthesizes only for AAAA-only names whose routed exit has a
/// live IPv6 capability, and never touches a name that already has an A.
#[tokio::test]
async fn ipv6_mode_requires_aaaa_and_live_ipv6_exit() {
    let mock = aaaa_only_upstream();
    let table = table(FakeIpMode::Ipv6);
    let alive = Arc::new(AliveDialerSet::new());
    let (manager, node_id) = v6_group_manager(&alive);
    alive.report_unavailable_forced(node_id, ProbeDomain::Tcp, IpVersion::V6);
    let forwarder = DnsForwarder::new(
        mock.clone() as Arc<dyn DnsUpstreamPool>,
        test_cache(),
        test_router(),
    )
    .with_strategy(DnsStrategy::Both)
    .with_fake_ip_table(table.clone())
    .with_ipv6_route_gate(domain_router(), Arc::new(manager), Default::default());

    let a_query = build_dns_query("example.com", 1);
    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(&a_query, transparent_meta(), udp_ingress())
        .await
        .expect("resolve");
    assert!(
        outcome.answer_ips().is_empty(),
        "no live IPv6 exit -> no synthetic A"
    );

    // Revive the IPv6 exit; the next cached-path A query synthesizes.
    alive.record_probe_latency(
        node_id,
        ProbeDomain::Tcp,
        IpVersion::V6,
        Duration::from_millis(10),
    );
    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(&a_query, transparent_meta(), udp_ingress())
        .await
        .expect("resolve");
    let fake = outcome.answer_ips()[0];
    assert!(is_198_18(fake));
    let mapped = table.lookup_ip(fake).expect("mapping synthesized");
    assert_eq!(mapped.domain, "example.com");
    assert_eq!(mapped.real_ip, Some(IpAddr::from(TEST_V6)));

    // A name that already has a real A is left untouched in `ipv6` mode.
    let mock_a = a_upstream();
    let forwarder = DnsForwarder::new(
        mock_a as Arc<dyn DnsUpstreamPool>,
        test_cache(),
        test_router(),
    )
    .with_strategy(DnsStrategy::Both)
    .with_fake_ip_table(table);
    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(&a_query, transparent_meta(), udp_ingress())
        .await
        .expect("resolve");
    assert_eq!(outcome.answer_ips(), &[IpAddr::from([10, 0, 0, 1])]);
}

/// Preference handling still runs on the real answer: with `prefer_ipv6` a
/// dual-stack A query is suppressed to NODATA (the preferred-family probe
/// never sees the synthetic address).
#[tokio::test]
async fn all_mode_keeps_prefer_ipv6_strategy_authoritative() {
    let mock = a_upstream();
    let table = table(FakeIpMode::All);
    let forwarder = fake_forwarder(mock, DnsStrategy::PreferIpv6, table);
    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(
            &build_dns_query("example.com", 1),
            transparent_meta(),
            udp_ingress(),
        )
        .await
        .expect("resolve");
    assert_eq!(answer_count(outcome.rendered()), 0);
    assert_eq!(outcome.response_class(), ResponseClass::Nodata);
}

/// `off` mode (and polluted lookup on a disabled table) behaves exactly like
/// the pre-Fake-IP build.
#[tokio::test]
async fn off_mode_leaves_answers_untouched() {
    let mock = a_upstream();
    let table = table(FakeIpMode::Off);
    let forwarder = fake_forwarder(mock, DnsStrategy::Both, table.clone());
    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(
            &build_dns_query("example.com", 1),
            transparent_meta(),
            udp_ingress(),
        )
        .await
        .expect("resolve");
    assert_eq!(outcome.status(), OutcomeStatus::Accepted);
    assert_eq!(outcome.answer_ips(), &[IpAddr::from([10, 0, 0, 1])]);
    assert_eq!(table.lookup_ip("198.18.0.1".parse().unwrap()), None);
}

/// A non-A qtype (AAAA) in `all` mode is never rewritten.
#[tokio::test]
async fn all_mode_never_rewrites_aaaa_answers() {
    let mock = a_upstream();
    let table = table(FakeIpMode::All);
    let forwarder = fake_forwarder(mock, DnsStrategy::Both, table);
    let outcome = forwarder
        .resolve_outcome_with_context_and_profile(
            &build_dns_query("example.com", 28),
            transparent_meta(),
            udp_ingress(),
        )
        .await
        .expect("resolve");
    assert_eq!(outcome.answer_ips(), &[IpAddr::from(TEST_V6)]);
}

#[allow(dead_code)]
fn _assert_config_shape() {
    let cfg = DnsConfig {
        fake_ip: FakeIpMode::Off,
        ..Default::default()
    };
    assert_eq!(cfg.fake_ip_range, "198.18.0.0/16");
}
