//! Outbound dialer management — alive detection and recovery state.

pub mod collection;
mod health;
pub mod latencies;
mod observations;
mod probe;
mod runner;
mod urltest;

#[cfg(test)]
mod tests;

use self::collection::DialerCollection;
use crate::group::{ScoreFeedback, ScoreSelectionContext};
pub use observations::{
    GroupHealthObservation, GroupProbeContext, HealthAverages, HealthMeasurement,
    HealthObservation, HealthPurpose, HealthState, HealthTransport, HealthWarmth, ProbeMeasurement,
    ProbeTicket, UrlProbeMember,
};
use parking_lot::{Mutex, RwLock};
pub use runner::{HealthCheckError, HealthProbePermit, ProbeCancellation};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant, SystemTime};
pub use urltest::{IdleActivitySlot, IdleGroupKind, IdleGroupRegistration};
use uuid::Uuid;

type ScoreFeedbackFactory =
    Arc<dyn Fn(Uuid, ScoreSelectionContext) -> Option<ScoreFeedback> + Send + Sync>;

/// Per-(node, check_url) probe state for URLTest groups with a custom
/// `check_url` (sing-box urltest `url` option). Deliberately simpler than
/// [`PerProtocolState`]: TCP-only, no traffic counters, no permanent stop
/// (deep backoff keeps probing on the max-cooldown cadence, same as the
/// global probe path).
#[derive(Debug, Clone)]
struct UrlProbeState {
    alive: bool,
    consecutive_failures: u32,
    consecutive_successes: u32,
    cooldown_until: Instant,
}

impl UrlProbeState {
    fn new() -> Self {
        Self {
            alive: true,
            consecutive_failures: 0,
            consecutive_successes: 0,
            cooldown_until: Instant::now(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeDomain {
    Tcp = 0,
    DnsUdp = 1,
    DataUdp = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpVersion {
    V4 = 0,
    V6 = 1,
}

impl ProbeDomain {
    pub const fn count() -> usize {
        3
    }
}
impl IpVersion {
    pub const fn count() -> usize {
        2
    }
}

pub const ALIVE_STATES_PER_NODE: usize = ProbeDomain::count() * IpVersion::count();

/// Maximum number of consecutive probe failures before permanent backoff stop.
/// Matches Go's `maxProbeBackoffFailures`.
const MAX_PROBE_BACKOFF_FAILURES: u32 = 10;

/// Number of consecutive successful probes needed to revive a dead node.
/// Prevents transient success (e.g. a TCP SYN accepted but proxy handshake
/// rejected) from immediately marking a dead node as alive.
const RECOVERY_SUCCESSES_NEEDED: u32 = 2;

/// Grace period for newly registered nodes. Probe failures during this
/// window don't count toward the death threshold, preventing new nodes
/// from being immediately marked dead before the first probe completes.
pub(crate) const GRACE_PERIOD: Duration = Duration::from_secs(60);

/// Total deadline for one health-check, recovery, or latency-sweep cycle.
/// A normal cycle finishes in 10-30s at gateway scale; only a cycle full
/// of black-holed targets approaches this, and truncating it beats starving
/// the other ticks for twenty minutes.
pub const HEALTH_CYCLE_DEADLINE: Duration = Duration::from_secs(300);

/// Cooldown between emergency probes to protect the health check pool.
/// Matches Go's 2-second cooldown for NotifyCheckTcp/NotifyCheckDnsUdp.
const EMERGENCY_PROBE_COOLDOWN: Duration = Duration::from_secs(2);

#[inline]
pub fn alive_index(domain: ProbeDomain, ipver: IpVersion) -> usize {
    domain as usize * IpVersion::count() + ipver as usize
}

/// Result of one HTTP health probe. Only a complete warm exchange is healthy
/// and contributes latency; setup and target-exchange failures stay distinct
/// for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpProbeResult {
    WarmSuccess(Duration),
    SetupFailure(String),
    ExchangeFailure(String),
    /// The probe failed on the node's own detour (its front): the front could
    /// not carry the leg, so the outcome says nothing about the node itself
    /// and must not charge its health.
    FrontFailure(String),
    LocalRefusal(crate::proxy::PacketRejection),
    Cancelled,
}

#[derive(Debug)]
pub struct HttpProbeOutcome {
    pub result: HttpProbeResult,
    pub observation: Option<HealthObservation>,
}

impl From<HttpProbeResult> for HttpProbeOutcome {
    fn from(result: HttpProbeResult) -> Self {
        Self {
            result,
            observation: None,
        }
    }
}

/// Trait for HTTP-based health check probing through proxy nodes.
///
/// Implemented by `honk-core` to route HTTP requests through the proxy
/// registry, matching Go's `Dialer.HttpCheck`. `url` is the check target
/// (global `tcp_check_url`, or a group's custom `check_url`); `addr` is a
/// pre-resolved IP for that URL's host. Only [`HttpProbeResult::WarmSuccess`]
/// is healthy and carries a ranking RTT.
/// Implementations own timeout handling; callers do not wrap the future in a
/// competing deadline.
/// Cancellation must stop network work and join owned children before returning.
pub trait HttpProber: Send + Sync {
    fn probe_http(
        &self,
        node_id: Uuid,
        addr: SocketAddr,
        url: &str,
        timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send + 'static>>;
}

/// Type-erased HTTP prober stored in `AliveDialerSet`.
pub type HttpProberRef = Arc<dyn HttpProber>;

/// One configured global HTTP check target (a `tcp_check_url` entry) and the
/// addresses its hostname resolved to (literal fallbacks merged in). Each
/// target keeps its own addresses because every resolved IP must be paired
/// with the URL that produced it (the HTTP `Host`/SNI comes from that URL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalCheckTarget {
    pub url: String,
    pub addrs: Vec<SocketAddr>,
}

/// Outcome of one node UDP health probe: two independent signals.
///
/// The DNS exchange against `udp_check_dns` and the Score data-path
/// handshake (a real TLS-in-QUIC handshake to the HTTPS check URL) can
/// disagree when the DNS target is blocked through the node — a common
/// anti-amplification rule on relay servers — while the UDP data path
/// itself works. Treating that as total UDP death excluded healthy nodes
/// from UDP selection permanently (no traffic left to revive them).
#[derive(Debug)]
pub struct UdpProbeOutcome {
    /// Legacy setup-inclusive DNS attempt timing; qualified exchange-only
    /// timing is retained separately in `observations`. `None` means no attempt.
    pub dns: Option<anyhow::Result<Duration>>,
    /// Independent data-path handshake result; `None` when not run (no HTTPS
    /// check URL, no Score group, or target policy skips it).
    pub data_path: Option<anyhow::Result<Duration>>,
    /// Qualified DNS and data measurements.
    pub observations: [Option<HealthObservation>; 2],
    /// Address family the DNS exchange actually probed (the check target's
    /// family). `None` when no DNS exchange ran, or when the attempt failed
    /// before any target family was resolved — such a local/protocol failure
    /// carries no family attribution and applies to both families.
    pub dns_family: Option<IpVersion>,
    /// Address family the data-path handshake actually probed. `None` under
    /// the same rules as `dns_family`.
    pub data_family: Option<IpVersion>,
}

/// Trait for UDP-based health check probing through proxy nodes.
///
/// Implemented by `honk-core` to route a minimal DNS query through the
/// proxy handler's UDP data path (real UDP, UoT, QUIC datagrams — whatever
/// `dial_udp_transport` provides), matching Go's `Dialer.UdpCheck`, plus the
/// Score data-path handshake as an independent second signal.
///
/// This catches nodes whose TCP path works but whose UDP path is broken
/// (e.g. an AnyTLS server without UoT support) — a plain TCP probe can
/// never see that failure mode.
/// Implementations own timeout handling; callers do not wrap the future in a
/// competing deadline.
/// Cancellation preserves completed measurements and joins owned children.
pub trait UdpProber: Send + Sync {
    fn probe_udp(
        &self,
        node_id: Uuid,
        timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send + 'static>>;
}

/// Type-erased UDP prober stored in `AliveDialerSet`.
pub type UdpProberRef = Arc<dyn UdpProber>;

/// Returns the failure threshold for probe-based health checks.
///   TCP probe = 3 (Go dae uses 1; a single transient probe loss used to
///   eject the URLTest incumbent from the candidate set outright, forcing
///   an immediate switch that bypassed tolerance hysteresis — ranking
///   demotion now covers the fast path, liveness exclusion is the backstop)
///   UDP DNS probe = 3 (DNS queries more prone to transient loss)
///   UDP Data probe = 3 (same as DNS)
const fn probe_failure_threshold(domain: ProbeDomain) -> u32 {
    match domain {
        ProbeDomain::Tcp => 3,
        ProbeDomain::DnsUdp => 3,
        ProbeDomain::DataUdp => 3,
    }
}

#[derive(Debug, Clone)]
struct PerProtocolState {
    alive: bool,
    /// A probe or traffic outcome has reached this state; a fresh state's
    /// `alive: true` is only the optimistic default.
    measured: bool,
    /// Probe-based consecutive failures — the only counter that owns
    /// liveness.
    consecutive_failures: u32,
    /// Probe-based consecutive successes (for recovery hysteresis).
    consecutive_successes: u32,
    cooldown_until: Instant,
    /// When true, the node is in deep backoff: probes continue on the slow
    /// max_cooldown cadence until resuscitation.
    stopped: bool,
}

impl PerProtocolState {
    /// Mark the domain alive and clear every failure/backoff counter
    /// (shared by all probe/traffic success paths).
    fn reset_on_success(&mut self) {
        self.alive = true;
        self.measured = true;
        self.consecutive_failures = 0;
        self.consecutive_successes = 0;
        self.stopped = false;
        self.cooldown_until = Instant::now();
    }

    /// A fresh, never-measured state is not clean, so the first success
    /// still records `measured`.
    fn is_clean_alive(&self) -> bool {
        self.measured
            && self.alive
            && self.consecutive_failures == 0
            && self.consecutive_successes == 0
            && !self.stopped
    }

    fn new() -> Self {
        Self {
            alive: true,
            measured: false,
            consecutive_failures: 0,
            consecutive_successes: 0,
            cooldown_until: Instant::now(),
            stopped: false,
        }
    }
}

impl Default for PerProtocolState {
    fn default() -> Self {
        Self::new()
    }
}

fn fresh_states() -> [PerProtocolState; ALIVE_STATES_PER_NODE] {
    std::array::from_fn(|_| PerProtocolState::new())
}

/// Work requested for one node popped from the emergency probe queue.
///
/// Traffic failures and wake-ups for the same node merge into one entry:
/// liveness is decided by probes, so a failing flow asks for the probe that
/// owns its domain instead of touching the alive flag itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct EmergencyProbeRequest {
    /// Run the TCP/HTTP node probe.
    tcp: bool,
    /// Also probe the group's custom check URLs after the global probe.
    custom_urls: bool,
    /// Run the UDP data-path/DNS probe.
    udp: bool,
}

impl EmergencyProbeRequest {
    fn tcp(custom_urls: bool) -> Self {
        Self {
            tcp: true,
            custom_urls,
            udp: false,
        }
    }

    fn udp() -> Self {
        Self {
            tcp: false,
            custom_urls: false,
            udp: true,
        }
    }

    fn merge(&mut self, other: Self) {
        self.tcp |= other.tcp;
        self.custom_urls |= other.custom_urls;
        self.udp |= other.udp;
    }
}

type EbpfAliveCallback = dyn Fn(Uuid, u8, u32, u32, bool) + Send + Sync;

/// Callback fired when a node's (domain, ip-version) state flips
/// alive→dead on the probe path (same trigger as the eBPF connectivity
/// push). Carries the NodeId, the registered display name for logs, the
/// domain that died, and the address family that died: TCP/UDP liveness and
/// the V4/V6 families are tracked separately, so honk-core only purges what
/// belongs to that (domain, ip-version) pair. Fires once per
/// domain/ip-version flip — handlers must be idempotent.
type DeathCallback = dyn Fn(Uuid, &str, ProbeDomain, IpVersion) + Send + Sync;

/// Resolves custom-check members with concrete leaf IDs and optional captured
/// native group/member identities; display tags are not node lookup keys.
pub type UrlMemberResolver = Arc<dyn Fn(&str) -> Vec<UrlProbeMember> + Send + Sync>;

/// Default group idle timeout when the group config has none (sing-box
/// default: 30 minutes). Periodic probing of an automatic group's direct
/// members pauses while the group is idle and resumes on the next selection.
pub const DEFAULT_GROUP_IDLE_TIMEOUT: Duration = Duration::from_secs(1800);

/// Resolves a NodeId to its eBPF outbound index for
/// `OUTBOUND_CONNECTIVITY_MAP` writes (direct=0, block=1, group i → 2+i,
/// matching the control plane's routing push). Returns `None` for nodes
/// without an eBPF outbound id (not in any group) — those state changes
/// are not pushed to the kernel map.
pub type OutboundIdResolver = Arc<dyn Fn(Uuid) -> Option<u8> + Send + Sync>;

/// A node registered for health checking: the content-derived NodeId is
/// the map key; the name is kept only for display and logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredNode {
    pub name: String,
    pub address: String,
}

/// A single probe record for history/API consumption.
#[derive(Debug, Clone)]
pub struct ProbeRecord {
    pub timestamp: Instant,
    pub success: bool,
    pub latency: Option<Duration>,
}

/// Maximum probe history entries per node per domain/IP version.
const MAX_PROBE_HISTORY: usize = 100;

/// Domain resolver for health-check targets: `(host, port) → Result<addrs>`.
/// honk-core installs the DNS-forwarder-backed resolver so all health-check
/// name resolution shares honk's own DNS stack (routing, cache, serve-stale)
/// instead of the raw system resolver; bootstrap DNS stays for node
/// hostnames and startup.
pub type ResolveHook = Arc<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<SocketAddr>>> + Send>>
        + Send
        + Sync,
>;

/// Isolates hot lock words and atomics onto dedicated 64-byte cache lines so
/// concurrent readers do not self-invalidate adjacent map metadata or atomics.
#[repr(align(64))]
struct CachePadded<T>(T);

type PaddedRwLock<T> = CachePadded<RwLock<CachePadded<T>>>;
type NodeCollections = HashMap<Uuid, [Arc<DialerCollection>; ALIVE_STATES_PER_NODE]>;

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

pub struct AliveDialerSet {
    /// Uses parking_lot RwLock/Mutex for synchronous, uncontended access on the
    /// async runtime (parking_lot blocks OS threads without runtime awareness).
    states: PaddedRwLock<HashMap<Uuid, [PerProtocolState; ALIVE_STATES_PER_NODE]>>,
    /// Per-node-per-domain latency collections (Go `collection` struct).
    collections: PaddedRwLock<NodeCollections>,
    registered: RwLock<HashMap<Uuid, Arc<RegisteredNode>>>,

    health_observations: RwLock<Option<observations::HealthHistory>>,
    ebpf_callback: RwLock<Option<Arc<EbpfAliveCallback>>>,
    death_callback: RwLock<Option<Arc<DeathCallback>>>,
    base_cooldown: Duration,
    max_cooldown: Duration,
    /// Bounded node-deduplicated emergency probe queue. A pending node owns
    /// at most one entry, so traffic failure storms cannot grow memory. The
    /// value records which probes the pending wake should run (merged when a
    /// trigger arrives alongside another request for the same node).
    trigger_tx: tokio::sync::mpsc::Sender<Uuid>,
    trigger_rx: Mutex<Option<tokio::sync::mpsc::Receiver<Uuid>>>,
    trigger_pending: Mutex<HashMap<Uuid, EmergencyProbeRequest>>,
    health_control: Mutex<runner::HealthControl>,
    health_mode: tokio::sync::watch::Sender<runner::HealthMode>,
    health_changed: tokio::sync::Notify,
    /// Requests an out-of-band full latency sweep (e.g. right after a
    /// subscription publication swaps in new node identities). Consumed by the
    /// health loop alongside the periodic latency ticker, so sweeps stay
    /// serialized and cannot pile up.
    latency_sweep_trigger: tokio::sync::Notify,
    external_probes: Mutex<tokio::task::JoinSet<()>>,
    #[cfg(feature = "owned-tasks")]
    health_resolver_tasks: Mutex<Option<Arc<crate::runtime::TaskOwner>>>,
    /// Optional `SO_MARK` value applied to probe sockets so the eBPF datapath
    /// treats them as control-plane traffic and does not re-route them.
    so_mark: Option<u32>,
    /// Last emergency probe timestamps per node for cooldown (Go: lastNotifyUdp/lastNotifyTcp).
    last_emergency_tcp: Mutex<HashMap<Uuid, Instant>>,
    last_emergency_udp: Mutex<HashMap<Uuid, Instant>>,
    /// HTTP health prober and the configured global check targets (Go:
    /// TcpCheckOption). When set, probes use HTTP(S) through the proxy
    /// instead of raw TCP. All configured `tcp_check_url` entries are kept:
    /// each family probes every target that has an address of that family and
    /// any success keeps the family alive at the lowest successful latency.
    http_prober: RwLock<Option<HttpProberRef>>,
    check_targets: RwLock<Vec<GlobalCheckTarget>>,
    /// Fallback probe target for the `direct` node (`host:port`) when no HTTP
    /// check target is configured. Defaults to [`DEFAULT_DIRECT_CHECK_ADDR`].
    direct_check_addr: RwLock<String>,
    /// Latest completed data-path observation per address family for the
    /// built-in `direct` node. `None` = never measured. Kept outside the
    /// optional native health history so IPv6 routing decisions work even
    /// when history retention is disabled.
    direct_support: RwLock<[Option<(bool, SystemTime)>; 2]>,
    /// UDP health check prober (Go: UdpCheckOption) installed by honk-core.
    /// When set, each periodic probe cycle runs a DNS-over-UDP exchange
    /// through the node's UDP data path after the TCP probe.
    udp_prober: RwLock<Option<UdpProberRef>>,
    score_feedback: RwLock<Option<ScoreFeedbackFactory>>,
    /// Timestamp when each node was first registered (for grace period).
    node_registered_at: RwLock<HashMap<Uuid, Instant>>,
    /// Per-node per-domain/IP-version probe history for API/UI.
    probe_history: RwLock<HashMap<(Uuid, usize), Vec<ProbeRecord>>>,
    /// NodeId → eBPF outbound index resolver for connectivity pushes.
    outbound_resolver: RwLock<Option<OutboundIdResolver>>,
    /// DNS resolver for check targets (system lookup when unset).
    resolver: RwLock<Option<ResolveHook>>,
    /// Monotonic origin for exact sub-second per-group activity timestamps.
    started_at: Instant,
    /// Monotonic coarse origin (Linux `CLOCK_MONOTONIC_COARSE`, ns) for `>= 1s`
    /// per-group activity timestamps.
    #[cfg(target_os = "linux")]
    started_at_coarse_ns: u64,
    /// Bumped on every idle-group table mutation to invalidate cached
    /// [`IdleActivitySlot`] handles.
    idle_generation: CachePadded<AtomicU64>,
    /// Idle-group membership, timeouts, and per-group activity timestamps.
    idle_groups: RwLock<urltest::IdleGroups>,
    /// Nodes a group holds fixed (manual selection or non-builtin node `final`);
    /// they keep periodic probing while their groups are idle.
    selected_nodes: RwLock<HashSet<Uuid>>,
    /// Members whose health data predates their group's idle wake: their
    /// probes were suspended until the wake, and no fresh probe has landed
    /// yet. Keyed by node id, valued by the wake instant (observability
    /// only — no expiry is derived from it). Selection races such members
    /// instead of trusting them alone (see `mark_group_active_slot`).
    stale_members: RwLock<HashMap<Uuid, Instant>>,
    /// Same staleness as `stale_members`, for custom-`check_url` groups:
    /// (member tag, check URL) pairs whose URL probe data predates the wake.
    stale_url_members: RwLock<HashMap<(String, String), Instant>>,
    /// Automatic group name → pinned member tags that keep custom-`check_url`
    /// probing while the group is idle.
    pinned_url_members: RwLock<HashMap<String, HashSet<String>>>,
    /// Custom-`check_url` groups queued for asynchronous member-probe wakeup
    /// (resolved on the health loop, off caller locks such as `SharedGroupManager`).
    pending_url_group_wakes: Mutex<HashSet<String>>,
    url_group_wake_notify: tokio::sync::Notify,
    /// Group → custom check URL for per-group health check targets
    /// (sing-box urltest `url` option). Members are resolved dynamically
    /// each probe cycle through `url_member_resolver` — sub-group picks
    /// change over time, a static list would go stale.
    group_check_urls: RwLock<HashMap<String, String>>,
    /// Groups whose flows ride a front (`detour:` of their own or inherited):
    /// the health cycle still probes their members, but must not write the
    /// direct measurement into their group observations — the fronted-group
    /// refresh owns those. Synced from config on bootstrap and every reload.
    fronted_groups: RwLock<HashSet<String>>,
    /// Nodes that belong to at least one group: the health check only
    /// probes these, while the latency sweep covers every registered node.
    /// Synced from config on bootstrap and every reload.
    grouped_nodes: RwLock<HashSet<Uuid>>,
    /// Resolves a group's member tags to `(tag, current leaf node)` pairs
    /// for custom-URL probing (installed by honk-core via the group
    /// manager; direct members map to themselves).
    url_member_resolver: RwLock<Option<UrlMemberResolver>>,
    /// (member tag, check_url) → probe state (TCP-only, see [`UrlProbeState`]).
    /// Keyed by member TAG, not NodeId: a member may be a nested sub-group,
    /// which has no node identity (sing-box RealTag semantics).
    url_states: RwLock<HashMap<(String, String), UrlProbeState>>,
    /// (member tag, check_url) → latency collection for selection ranking.
    url_collections: RwLock<HashMap<(String, String), Arc<DialerCollection>>>,
    /// check_url → cached resolved IPs (same caching as `check_url_ips`).
    url_check_ips: RwLock<HashMap<String, Vec<SocketAddr>>>,
}

const _: () = {
    assert!(
        std::mem::align_of::<PaddedRwLock<HashMap<Uuid, [PerProtocolState; ALIVE_STATES_PER_NODE]>>>(
        ) >= 64
    );
    assert!(
        std::mem::size_of::<PaddedRwLock<HashMap<Uuid, [PerProtocolState; ALIVE_STATES_PER_NODE]>>>(
        ) >= 128
    );
    assert!(std::mem::size_of::<PaddedRwLock<NodeCollections>>() >= 128);
    assert!(std::mem::align_of::<CachePadded<AtomicU64>>() >= 64);
};

/// Default probe target for the `direct` node when no `bootstrap_resolver`
/// is configured: a directly-reachable, anycasted resolver.
pub const DEFAULT_DIRECT_CHECK_ADDR: &str = "223.5.5.5:53";

/// Exponential probe backoff: `base * 2^min(failures, 8)`, capped at `max`.
fn probe_backoff(base: Duration, max: Duration, consecutive_failures: u32) -> Duration {
    base.saturating_mul(2u32.pow(consecutive_failures.min(8)))
        .min(max)
}

impl AliveDialerSet {
    pub fn new() -> Self {
        const TRIGGER_QUEUE_CAPACITY: usize = 256;
        let (tx, rx) = tokio::sync::mpsc::channel(TRIGGER_QUEUE_CAPACITY);
        let (health_mode, _) = tokio::sync::watch::channel(runner::HealthMode::Running);
        Self {
            states: CachePadded(RwLock::new(CachePadded(HashMap::new()))),
            collections: CachePadded(RwLock::new(CachePadded(HashMap::new()))),
            registered: RwLock::new(HashMap::new()),
            health_observations: RwLock::new(None),
            ebpf_callback: RwLock::new(None),
            death_callback: RwLock::new(None),
            resolver: RwLock::new(None),
            base_cooldown: Duration::from_secs(5),
            max_cooldown: Duration::from_secs(300),
            trigger_tx: tx,
            trigger_rx: Mutex::new(Some(rx)),
            trigger_pending: Mutex::new(HashMap::new()),
            health_control: Mutex::new(runner::HealthControl::default()),
            health_mode,
            health_changed: tokio::sync::Notify::new(),
            latency_sweep_trigger: tokio::sync::Notify::new(),
            external_probes: Mutex::new(tokio::task::JoinSet::new()),
            #[cfg(feature = "owned-tasks")]
            health_resolver_tasks: Mutex::new(None),
            so_mark: None,
            last_emergency_tcp: Mutex::new(HashMap::new()),
            last_emergency_udp: Mutex::new(HashMap::new()),
            http_prober: RwLock::new(None),
            check_targets: RwLock::new(Vec::new()),
            direct_check_addr: RwLock::new(DEFAULT_DIRECT_CHECK_ADDR.to_string()),
            direct_support: RwLock::new([None, None]),
            udp_prober: RwLock::new(None),
            score_feedback: RwLock::new(None),
            node_registered_at: RwLock::new(HashMap::new()),
            probe_history: RwLock::new(HashMap::new()),
            outbound_resolver: RwLock::new(None),
            started_at: Instant::now(),
            #[cfg(target_os = "linux")]
            started_at_coarse_ns: urltest::monotonic_coarse_ns(),
            idle_generation: CachePadded(AtomicU64::new(0)),
            idle_groups: RwLock::default(),
            selected_nodes: RwLock::new(HashSet::new()),
            stale_members: RwLock::new(HashMap::new()),
            stale_url_members: RwLock::new(HashMap::new()),
            pinned_url_members: RwLock::new(HashMap::new()),
            pending_url_group_wakes: Mutex::new(HashSet::new()),
            url_group_wake_notify: tokio::sync::Notify::new(),
            group_check_urls: RwLock::new(HashMap::new()),
            fronted_groups: RwLock::new(HashSet::new()),
            grouped_nodes: RwLock::new(HashSet::new()),
            url_member_resolver: RwLock::new(None),
            url_states: RwLock::new(HashMap::new()),
            url_collections: RwLock::new(HashMap::new()),
            url_check_ips: RwLock::new(HashMap::new()),
        }
    }

    /// Set the `SO_MARK` value for probe sockets and return `self` for chaining.
    pub fn with_so_mark(mut self, mark: u32) -> Self {
        self.so_mark = Some(mark);
        self
    }

    /// Override the `direct` node's probe target (`host:port`). honk-core
    /// installs the configured `bootstrap_resolver` here.
    pub fn set_direct_check_addr(&self, addr: String) {
        *self.direct_check_addr.write() = addr;
    }

    /// Configure HTTP-based health checks from config (Go: TcpCheckOption).
    /// Single-URL convenience wrapper around [`Self::set_http_probes`].
    pub async fn set_http_probe(
        &self,
        prober: HttpProberRef,
        check_url: String,
        check_method: String,
    ) {
        self.set_http_probes(prober, vec![check_url], check_method)
            .await;
    }

    /// Configure HTTP-based health checks with every configured `tcp_check_url`
    /// entry. Each target's hostname is resolved once at startup and its IPs
    /// cached; probes reuse the cached IPs without repeated DNS lookups,
    /// matching Go's `TcpCheckOptionRaw.Option()` pattern.
    pub async fn set_http_probes(
        &self,
        prober: HttpProberRef,
        check_urls: Vec<String>,
        check_method: String,
    ) {
        *self.http_prober.write() = Some(prober);

        let mut parsed = Vec::new();
        for check_url in check_urls {
            let trimmed = check_url.trim();
            if trimmed.is_empty() {
                continue;
            }
            match honk_config::check::decode_health_http_target(trimmed) {
                Ok(target) => parsed.push((trimmed.to_owned(), target)),
                Err(_) => {
                    // An empty URL is a deliberate "no global check URL" choice,
                    // not a misconfiguration; only a non-empty value that fails
                    // to parse deserves a warning.
                    tracing::warn!("Invalid health check URL; skipping '{trimmed}'");
                }
            }
        }
        if parsed.is_empty() {
            self.check_targets.write().clear();
            return;
        }

        // Resolve every target hostname once at startup; dae-format literal
        // fallback IPs (comma-separated) are merged in so probes still have
        // targets even when DNS resolution fails.
        //
        // The resolve is bounded as a whole (5s): the resolver can stall while
        // the engine is still starting (its upstream may route through the
        // proxy itself), and startup must not wait on it forever. On timeout
        // a target keeps only its literal fallback IPs.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut targets = Vec::with_capacity(parsed.len());
        let mut urls = Vec::with_capacity(parsed.len());
        for (check_url, target) in parsed {
            let (hostname, port) = (target.host(), target.port());
            let addrs = match tokio::time::timeout_at(deadline, self.resolve_host(hostname, port))
                .await
            {
                Ok(Ok(addrs)) => addrs,
                Ok(Err(_)) => Vec::new(),
                Err(_) => {
                    tracing::warn!(
                        "Health check URL '{}' DNS resolution timed out; continuing with literal fallback IPs",
                        hostname
                    );
                    Vec::new()
                }
            };
            if addrs.is_empty() {
                tracing::warn!("Failed to resolve health check URL '{}'", hostname);
            }
            let ips = Self::merge_check_addrs(addrs, &check_url, port);
            tracing::debug!(
                "Health check DNS resolved '{}' → {} IPs",
                hostname,
                ips.len()
            );
            urls.push(check_url.clone());
            targets.push(GlobalCheckTarget {
                url: check_url,
                addrs: ips,
            });
        }
        *self.check_targets.write() = targets;
        tracing::info!(
            "HTTP health check enabled (urls=[{}], method={})",
            urls.join(", "),
            check_method
        );
    }

    /// Resolved cached targets, used by tests and diagnostics.
    pub fn check_targets(&self) -> Vec<GlobalCheckTarget> {
        self.check_targets.read().clone()
    }

    /// Install the UDP health check prober (Go: UdpCheckOption).
    ///
    /// Once installed, the periodic health check cycle runs
    /// [`AliveDialerSet::probe_node_udp`] after each node's TCP probe.
    pub fn set_udp_probe(&self, prober: UdpProberRef) {
        *self.udp_prober.write() = Some(prober);
    }

    pub fn set_score_feedback_factory<F>(&self, factory: F)
    where
        F: Fn(Uuid, ScoreSelectionContext) -> Option<ScoreFeedback> + Send + Sync + 'static,
    {
        *self.score_feedback.write() = Some(Arc::new(factory));
    }

    /// Install the DNS resolver for health-check targets (see [`ResolveHook`]).
    pub fn set_resolver(&self, hook: ResolveHook) {
        *self.resolver.write() = Some(hook);
    }

    /// Resolve `host` via the installed hook. Typed local refusal is returned;
    /// ordinary empty or failed hook results retain marked bootstrap/system fallback.
    pub async fn resolve_host(&self, host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
        let permit = self.acquire_health_probe()?;
        let cancel = permit.cancellation();
        // Boxed: unboxed, this future is large enough in debug builds to overflow
        // the worker stack when the check URL resolves through a proxied upstream.
        let operation = Box::pin(self.resolve_host_inner(host, port));
        cancel
            .run(cancel.scope_resolution(operation))
            .await
            .ok_or(HealthCheckError::Stopped)?
    }

    async fn resolve_host_inner(&self, host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
        let hook = self.resolver.read().clone();
        if let Some(hook) = hook {
            match hook(host.to_string(), port).await {
                Ok(out) if !out.is_empty() => return Ok(out),
                Err(error) if crate::proxy::is_packet_rejection(&error) => return Err(error),
                Ok(_) => {
                    tracing::debug!(
                        "health-check resolver found nothing for {host}; bootstrap/system fallback"
                    )
                }
                Err(_) => {
                    tracing::debug!(
                        "health-check resolver failed for {host}; bootstrap/system fallback"
                    )
                }
            }
        }
        Ok(crate::bootstrap::resolve(host)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    /// Refresh the cached check target IPs.  Called at the start of each full
    /// health check cycle so DNS record changes are eventually picked up.
    /// Matches Go's `TcpCheckOptionRaw.Reset()`.
    pub async fn refresh_check_ips(&self) {
        let mut targets = self.check_targets.read().clone();
        if targets.is_empty() {
            return;
        }
        let mut changed = false;
        for entry in &mut targets {
            let Ok(target) = honk_config::check::decode_health_http_target(&entry.url) else {
                continue;
            };
            let port = target.port();
            let ips = match self.resolve_host(target.host(), port).await {
                Ok(addrs) => Self::merge_check_addrs(addrs, &entry.url, port),
                Err(_) => {
                    // A local refusal is not evidence the addresses went bad:
                    // keep the last-known addresses unless the URL carries
                    // literal fallbacks (trusted anchors), which still take over.
                    let literals = Self::merge_check_addrs(Vec::new(), &entry.url, port);
                    if literals.is_empty() {
                        if entry.addrs.is_empty() {
                            tracing::warn!(
                                "Health check URL resolution failed for '{}'; no addresses available, health probes will skip this cycle",
                                target.host()
                            );
                        } else {
                            tracing::warn!(
                                "Health check URL resolution failed for '{}'; keeping last-known addresses",
                                target.host()
                            );
                        }
                        continue;
                    }
                    tracing::warn!(
                        "Health check URL resolution failed for '{}'; falling back to literal addresses",
                        target.host()
                    );
                    if entry.addrs != literals {
                        entry.addrs = literals;
                        changed = true;
                    }
                    continue;
                }
            };
            if !ips.is_empty() && entry.addrs != ips {
                entry.addrs = ips;
                changed = true;
            }
        }
        if changed {
            *self.check_targets.write() = targets;
        }
    }

    /// Latest completed data-path observation for the built-in `direct`
    /// node and address family. `None` when direct has never been measured
    /// for that family. Healthy/unavailable observations arrive from real
    /// (bypass-marked) direct probes; they never make direct "dead".
    pub fn direct_family_health(&self, ipver: IpVersion) -> Option<bool> {
        let idx = match ipver {
            IpVersion::V4 => 0,
            IpVersion::V6 => 1,
        };
        self.direct_support.read()[idx].map(|(healthy, _)| healthy)
    }

    pub(super) fn note_direct_data_observation(&self, observation: &HealthObservation) {
        if observation.purpose != HealthPurpose::Data {
            return;
        }
        let idx = match observation.ip_version {
            IpVersion::V4 => 0,
            IpVersion::V6 => 1,
        };
        let healthy = observation.state == HealthState::Healthy;
        let mut support = self.direct_support.write();
        let replace = match support[idx] {
            None => true,
            Some((old_healthy, old_at)) => {
                observation.observed_at > old_at
                    || (observation.observed_at == old_at && healthy && !old_healthy)
            }
        };
        if replace {
            support[idx] = Some((healthy, observation.observed_at));
        }
    }

    pub fn set_ebpf_callback(&self, cb: Box<EbpfAliveCallback>) {
        *self.ebpf_callback.write() = Some(cb.into());
    }

    /// Install the callback fired when a node's state flips alive→dead
    /// (see [`DeathCallback`]). Re-callable; pass `None` to remove.
    pub fn set_death_callback(&self, cb: Option<Box<DeathCallback>>) {
        *self.death_callback.write() = cb.map(Arc::from);
    }

    /// Install the node name → eBPF outbound index resolver used by
    /// `push_ebpf`. Re-callable: honk-core re-installs (or refreshes the
    /// captured map) on config reload. Pass `None` to restore the legacy
    /// fallback (outbound 0).
    pub fn set_outbound_resolver(&self, resolver: Option<OutboundIdResolver>) {
        *self.outbound_resolver.write() = resolver;
    }

    pub fn take_trigger_rx(&self) -> Option<tokio::sync::mpsc::Receiver<Uuid>> {
        self.trigger_rx.lock().take()
    }

    /// Request a full latency sweep outside the periodic cadence. Used after
    /// a subscription publication replaces node identities, so the new nodes
    /// gain a latency sample immediately instead of waiting for the next
    /// `latency_interval` tick. The health loop consumes this alongside its
    /// ticker; `Notify` permits are coalesced, so a burst of publications
    /// cannot stack up redundant sweeps.
    pub fn trigger_latency_sweep(&self) {
        self.latency_sweep_trigger.notify_one();
    }

    fn with_state<F, R>(&self, node_id: Uuid, idx: usize, f: F) -> R
    where
        F: FnOnce(&mut PerProtocolState) -> R,
    {
        let mut states = self.states.write();
        let entry = states.entry(node_id).or_insert_with(fresh_states);
        f(&mut entry[idx])
    }

    fn read_state(&self, node_id: Uuid, idx: usize) -> PerProtocolState {
        self.states
            .read()
            .get(&node_id)
            .map(|s| s[idx].clone())
            .unwrap_or_default()
    }

    pub fn is_alive_for(&self, node_id: Uuid, domain: ProbeDomain, ipver: IpVersion) -> bool {
        let idx = alive_index(domain, ipver);
        self.states
            .read()
            .get(&node_id)
            .is_none_or(|s| s[idx].alive)
    }

    /// TCP liveness across address families: alive when any family with a
    /// probe or traffic outcome is alive, or when no family has one yet.
    pub fn tcp_alive_any_measured(&self, node_id: Uuid) -> bool {
        let states = self.states.read();
        let Some(states) = states.get(&node_id) else {
            return true;
        };
        let mut measured = [IpVersion::V4, IpVersion::V6]
            .into_iter()
            .map(|ipver| &states[alive_index(ProbeDomain::Tcp, ipver)])
            .filter(|state| state.measured)
            .peekable();
        measured.peek().is_none() || measured.any(|state| state.alive)
    }

    /// Get (or create) the `DialerCollection` for a given node and domain index.
    fn get_or_create_collection(&self, node_id: Uuid, idx: usize) -> Arc<DialerCollection> {
        let mut cols = self.collections.write();
        let arr = cols
            .entry(node_id)
            .or_insert_with(|| std::array::from_fn(|_| Arc::new(DialerCollection::new())));
        Arc::clone(&arr[idx])
    }

    pub fn register_node(&self, node_id: Uuid, name: String, address: String) {
        let mut registered = self.registered.write();
        registered.insert(node_id, Arc::new(RegisteredNode { name, address }));
        self.node_registered_at
            .write()
            .insert(node_id, Instant::now());
        let mut states = self.states.write();
        states.entry(node_id).or_insert_with(fresh_states);
    }

    /// Snapshot of currently registered nodes (NodeId → name/address), used
    /// by config reload to diff and re-register only what changed.
    pub fn registered_nodes(&self) -> HashMap<Uuid, RegisteredNode> {
        self.registered
            .read()
            .iter()
            .map(|(id, node)| (*id, node.as_ref().clone()))
            .collect()
    }

    /// Registered display name for logs; falls back to
    /// the ID itself for nodes driven without registration (tests).
    pub fn node_name(&self, node_id: Uuid) -> String {
        self.registered
            .read()
            .get(&node_id)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| node_id.to_string())
    }

    pub fn remove_node(&self, node_id: Uuid) {
        let mut registered = self.registered.write();
        let removed = registered.remove(&node_id);
        self.states.write().remove(&node_id);
        self.collections.write().remove(&node_id);
        if let Some(observations) = self.health_observations.write().as_mut() {
            observations.remove_node(node_id);
        }
        self.node_registered_at.write().remove(&node_id);
        self.idle_groups.write().remove_node(node_id);
        self.selected_nodes.write().remove(&node_id);
        {
            let mut history = self.probe_history.write();
            for index in 0..ALIVE_STATES_PER_NODE {
                history.remove(&(node_id, index));
            }
        }
        self.last_emergency_tcp.lock().remove(&node_id);
        self.last_emergency_udp.lock().remove(&node_id);
        self.trigger_pending.lock().remove(&node_id);
        // A removed node must not keep a wake-staleness marker (a later
        // re-registration starts with fresh probe data), and its pinned
        // URL membership must go with it. Pins are keyed by member tag,
        // which is the node name for direct members.
        self.stale_members.write().remove(&node_id);
        if let Some(node) = removed {
            let tag = node.name.clone();
            {
                let mut pinned = self.pinned_url_members.write();
                for members in pinned.values_mut() {
                    members.remove(&tag);
                }
                pinned.retain(|_, members| !members.is_empty());
            }
            self.stale_url_members
                .write()
                .retain(|(member_tag, _), _| member_tag != &tag);
        }
    }

    /// A link/address/route change invalidates probe backoff that may have
    /// been accumulated while the host had no usable uplink. Keep nodes
    /// fail-closed until a fresh probe succeeds, but let that verified
    /// success satisfy the recovery hysteresis immediately.
    pub fn notify_network_change(&self) {
        let node_ids: Vec<Uuid> = self.registered.read().keys().copied().collect();
        let now = Instant::now();
        {
            let mut states = self.states.write();
            for node_id in &node_ids {
                let Some(protocol_states) = states.get_mut(node_id) else {
                    continue;
                };
                for state in protocol_states {
                    state.cooldown_until = now;
                    if !state.alive {
                        state.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
                    }
                }
            }
        }
        let mut dead_urls = HashSet::new();
        {
            let mut url_states = self.url_states.write();
            for ((_, url), state) in url_states.iter_mut() {
                state.cooldown_until = now;
                if !state.alive {
                    state.consecutive_successes = RECOVERY_SUCCESSES_NEEDED - 1;
                    dead_urls.insert(url.clone());
                }
            }
        }
        for node_id in node_ids {
            if self.is_node_grouped(&node_id)
                && (!self.is_probe_suspended(node_id)
                    || self.needs_idle_recovery(node_id, ProbeDomain::Tcp))
            {
                self.trigger_probe_node_only(node_id);
            }
        }
        for (group, url) in self.group_check_urls() {
            if !self.is_group_idle(&group)
                || !self.pinned_url_members_for(&group).is_empty()
                || dead_urls.contains(&url)
            {
                self.enqueue_url_group_wake(&group);
            }
        }
    }

    pub(super) fn enqueue_url_group_wake(&self, group: &str) {
        let _control = self.health_control.lock();
        if *self.health_mode.borrow() != runner::HealthMode::Running {
            return;
        }
        if self.pending_url_group_wakes.lock().insert(group.to_owned()) {
            self.url_group_wake_notify.notify_one();
        }
    }

    pub(super) fn take_pending_url_group_wake(&self) -> Option<String> {
        let mut pending = self.pending_url_group_wakes.lock();
        let group = pending.iter().next()?.clone();
        pending.remove(&group);
        Some(group)
    }

    pub fn trigger_probe(&self, node_id: Uuid) {
        self.enqueue_trigger_probe(node_id, EmergencyProbeRequest::tcp(true));
    }

    pub(super) fn trigger_probe_node_only(&self, node_id: Uuid) {
        self.enqueue_trigger_probe(node_id, EmergencyProbeRequest::tcp(false));
    }

    /// Queue a UDP emergency probe (DNS exchange + data-path handshake).
    pub(super) fn trigger_probe_udp(&self, node_id: Uuid) {
        self.enqueue_trigger_probe(node_id, EmergencyProbeRequest::udp());
    }

    fn enqueue_trigger_probe(&self, node_id: Uuid, request: EmergencyProbeRequest) {
        let _control = self.health_control.lock();
        if *self.health_mode.borrow() != runner::HealthMode::Running {
            return;
        }
        let mut pending = self.trigger_pending.lock();
        if let Some(existing) = pending.get_mut(&node_id) {
            existing.merge(request);
            return;
        }
        pending.insert(node_id, request);
        if self.trigger_tx.try_send(node_id).is_err() {
            // Queue saturation drops this request (a later traffic failure or
            // periodic sweep retries it), and releases its dedup reservation.
            pending.remove(&node_id);
        }
    }

    /// Consume the pending request for a node popped from the emergency
    /// queue. The map entry stays in place until `finish_trigger_probe` so
    /// triggers arriving during the probe still coalesce into this node.
    fn take_trigger_request(&self, node_id: Uuid) -> EmergencyProbeRequest {
        self.trigger_pending
            .lock()
            .get_mut(&node_id)
            .map(std::mem::take)
            .unwrap_or_default()
    }

    pub(crate) fn finish_trigger_probe(&self, node_id: Uuid) {
        self.trigger_pending.lock().remove(&node_id);
    }

    pub fn should_probe(&self, node_id: Uuid, domain: ProbeDomain, ipver: IpVersion) -> bool {
        let idx = alive_index(domain, ipver);
        let state = self.read_state(node_id, idx);
        // Stopped nodes (MAX_PROBE_BACKOFF_FAILURES consecutive failures)
        // still probe, just on the slow max_cooldown cadence their backoff
        // has grown to — never probing again would make the
        // 2-consecutive-success recovery path unreachable and permanently
        // kill single-member Selector groups (sing-box re-tests every
        // interval unconditionally). Emergency probes bypass this via
        // triggered checks.
        Instant::now() >= state.cooldown_until
    }

    /// Extract the comma-separated literal fallback IPs from a dae-format
    /// check URL (`http://host,ip4,ip6`) as socket addresses on the URL's
    /// port. Go: the non-URL entries of `TcpCheckOptionRaw.Raw`.
    fn parse_check_literals(check_url: &str, port: u16) -> Vec<SocketAddr> {
        check_url
            .split(',')
            .skip(1)
            .filter_map(|seg| {
                let ip = seg.trim().parse::<std::net::IpAddr>().ok();
                if ip.is_none() && !seg.trim().is_empty() {
                    tracing::debug!(
                        "ignoring unparseable check URL fallback segment '{}'",
                        seg.trim()
                    );
                }
                ip.map(|ip| SocketAddr::new(ip, port))
            })
            .collect()
    }

    /// Merge resolved and literal check-target addresses, deduplicated.
    fn merge_check_addrs(resolved: Vec<SocketAddr>, check_url: &str, port: u16) -> Vec<SocketAddr> {
        // Operator-declared literal fallbacks are the trusted anchors and
        // are tried first: resolved answers can be DNS-poisoned, and the
        // per-family probe window (first 3) would otherwise fill with
        // poisoned entries and starve the good literals out entirely.
        let mut ips = Self::parse_check_literals(check_url, port);
        for a in resolved {
            if !ips.contains(&a) {
                ips.push(a);
            }
        }
        ips
    }
}

impl Default for AliveDialerSet {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod trigger_tests {
    use super::*;

    #[test]
    fn trigger_queue_is_deduplicated_and_bounded() {
        let set = AliveDialerSet::new();
        let same = Uuid::from_u128(1);
        for _ in 0..1_000 {
            set.trigger_probe(same);
        }
        for index in 0..1_000u128 {
            set.trigger_probe(Uuid::from_u128(index + 2));
        }

        let mut receiver = set.take_trigger_rx().expect("first receiver ownership");
        let mut seen = std::collections::HashSet::new();
        while let Ok(id) = receiver.try_recv() {
            seen.insert(id);
        }
        assert!(seen.len() <= 256);
        assert_eq!(seen.iter().filter(|id| **id == same).count(), 1);
        for id in seen {
            set.finish_trigger_probe(id);
        }
        set.trigger_probe(same);
        assert_eq!(receiver.try_recv(), Ok(same));
        assert_eq!(
            set.take_trigger_request(same),
            EmergencyProbeRequest {
                tcp: true,
                custom_urls: true,
                udp: false,
            }
        );
        assert_eq!(
            set.take_trigger_request(same),
            EmergencyProbeRequest::default()
        );
        set.finish_trigger_probe(same);

        // A failure trigger coalesces custom-URL probing onto a queued node-only wake.
        set.trigger_probe_node_only(same);
        assert_eq!(receiver.try_recv(), Ok(same));
        set.trigger_probe(same);
        assert!(receiver.try_recv().is_err());
        assert_eq!(
            set.take_trigger_request(same),
            EmergencyProbeRequest {
                tcp: true,
                custom_urls: true,
                udp: false,
            }
        );
        set.finish_trigger_probe(same);

        // A UDP traffic failure merges into a pending TCP wake instead of
        // queueing a second probe for the same node.
        set.trigger_probe_node_only(same);
        assert_eq!(receiver.try_recv(), Ok(same));
        set.trigger_probe_udp(same);
        assert!(receiver.try_recv().is_err());
        assert_eq!(
            set.take_trigger_request(same),
            EmergencyProbeRequest {
                tcp: true,
                custom_urls: false,
                udp: true,
            }
        );
        set.finish_trigger_probe(same);
    }
}

#[cfg(test)]
mod merge_check_addrs_tests {
    use super::*;

    #[test]
    fn literals_come_before_resolved_even_when_they_sort_later() {
        let literal: SocketAddr = "142.250.197.238:80".parse().unwrap();
        let poisoned: SocketAddr = "58.63.233.33:80".parse().unwrap();
        let merged = AliveDialerSet::merge_check_addrs(
            vec![poisoned],
            "http://www.google-analytics.com/generate_204,142.250.197.238",
            80,
        );
        assert_eq!(merged.first(), Some(&literal));
        assert!(merged.contains(&poisoned));
        assert_eq!(merged.len(), 2);
    }
}
