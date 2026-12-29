use crate::{RoutingMeta, TASK_COMM_LEN};
use network_types::{
    eth::EthHdr,
    icmp::Icmpv6Hdr,
    ip::{Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

/// Stable tuple-map element; payload snapshots and mutations hold the native lock.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowMapValue<T> {
    pub lock: aya_ebpf_bindings::bindings::bpf_spin_lock,
    pub padding: u32,
    pub value: T,
}

impl<T> FlowMapValue<T> {
    pub const fn new(value: T) -> Self {
        Self {
            lock: aya_ebpf_bindings::bindings::bpf_spin_lock { val: 0 },
            padding: 0,
            value,
        }
    }
}

impl<T: Default> Default for FlowMapValue<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

// SAFETY: Only these payloads have an audited padding-free wrapper layout.
// A generic T: Pod could require alignment greater than the eight-byte prefix.
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FlowMapValue<ConnState> {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FlowMapValue<crate::RedirectEntry> {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FlowMapValue<crate::RoutingHandoffEntry> {}

/// Connection-state payload stored inside [`FlowMapValue`] in CONN_STATE_MAP.
/// Used by both eBPF programs (for conntrack/lifecycle) and userspace janitor
/// (for cleanup).  All fields are repr(C) so the binary layout is identical
/// regardless of compiler or target triple.
///
/// Layout (repr(C), total 72 bytes):
///   offset 0:  is_wan_ingress_direction: u8
///   offset 1:  state: u8 (`TcpState` for TCP, `UdpDecisionState` for UDP)
///   offset 2:  tcp_syn_flags: u16 (ORIGINAL_INTERCEPT eligibility)
///   offset 4:  decision_token: u32 (nonzero only for staged UDP flows)
///   offset 8:  last_seen_ns: u64 (monotonic timestamp from bpf_ktime_get_ns)
///   offset 16: meta: RoutingMeta (cached routing decision)
///   offset 24: mac: [u8; 6] (source MAC)
///   offset 30: padding: [u8; 2]
///   offset 32: pname: [u8; TASK_COMM_LEN] (process name)
///   offset 48: pid: u32
///   offset 52: trace_id: u32 (immutable route witness, independent of decision_token)
///   offset 56: incarnation: u64 (generation-owned identity, independent of UDP tokens)
///   offset 64: tcp_syn_isn: u32 (host-order original sequence, including zero)
///   offset 68: reserved: u32 (always zero)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConnState {
    pub is_wan_ingress_direction: u8,
    pub state: u8,
    pub tcp_syn_flags: u16,
    pub decision_token: u32,
    pub last_seen_ns: u64,
    pub meta: RoutingMeta,
    pub mac: [u8; 6],
    pub padding: [u8; 2],
    pub pname: [u8; TASK_COMM_LEN],
    pub pid: u32,
    pub trace_id: u32,
    pub incarnation: u64,
    pub tcp_syn_isn: u32,
    pub reserved: u32,
}

const _CONN_STATE_SIZE: () = assert!(core::mem::size_of::<ConnState>() == 72);
const _CONN_STATE_ALIGN: () = assert!(core::mem::align_of::<ConnState>() == 8);
const _CONN_STATE_DIRECTION_OFFSET: () =
    assert!(core::mem::offset_of!(ConnState, is_wan_ingress_direction) == 0);
const _CONN_STATE_STATE_OFFSET: () = assert!(core::mem::offset_of!(ConnState, state) == 1);
const _: () = assert!(core::mem::offset_of!(ConnState, tcp_syn_flags) == 2);
const _CONN_STATE_TOKEN_OFFSET: () = assert!(core::mem::offset_of!(ConnState, decision_token) == 4);
const _CONN_STATE_LAST_SEEN_OFFSET: () =
    assert!(core::mem::offset_of!(ConnState, last_seen_ns) == 8);
const _CONN_STATE_META_OFFSET: () = assert!(core::mem::offset_of!(ConnState, meta) == 16);
const _CONN_STATE_MAC_OFFSET: () = assert!(core::mem::offset_of!(ConnState, mac) == 24);
const _CONN_STATE_PADDING_OFFSET: () = assert!(core::mem::offset_of!(ConnState, padding) == 30);
const _CONN_STATE_PNAME_OFFSET: () = assert!(core::mem::offset_of!(ConnState, pname) == 32);
const _CONN_STATE_PID_OFFSET: () = assert!(core::mem::offset_of!(ConnState, pid) == 48);
const _: () = assert!(core::mem::offset_of!(ConnState, trace_id) == 52);
const _: () = assert!(core::mem::offset_of!(ConnState, incarnation) == 56);
const _: () = assert!(core::mem::offset_of!(ConnState, tcp_syn_isn) == 64);
const _: () = assert!(core::mem::offset_of!(ConnState, reserved) == 68);

/// The original forward SYN committed both handoff and redirect before delivery.
/// Native/direct and failed/incomplete publications never set this eligibility bit.
pub const TCP_SYN_ORIGINAL_INTERCEPT: u16 = 1 << 0;

const _: () = assert!(core::mem::offset_of!(FlowMapValue<ConnState>, lock) == 0);
const _: () = assert!(core::mem::offset_of!(FlowMapValue<ConnState>, value) == 8);
const _: () = assert!(core::mem::size_of::<FlowMapValue<ConnState>>() == 80);
const _: () = assert!(core::mem::size_of::<FlowMapValue<crate::RedirectEntry>>() == 48);
const _: () =
    assert!(core::mem::size_of::<FlowMapValue<crate::redirect_need::RoutingHandoffEntry>>() == 80);

// Matches the C enum bpf_stats_key.
// The C enum's underlying type defaults to int (32-bit); use u32 for compatibility.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfStatsKey {
    UdpConnOverflow = 0,
    TcpConnOverflow = 1,
    RedirectTrackInsertFailure = 2,
    RoutingHandoffInsertFailure = 3,
    SocketIdentityCaptureFailure = 4,
    TcpChildProofStorageFailure = 5,
    TcpPublisherClaimFailure = 6,
    NewFlowRateLimited = 7,
    UdpReverseLearningSuspended = 8,
    FragmentVerdictInsertFailure = 9,
}

impl BpfStatsKey {
    pub const ALL: [Self; 10] = [
        Self::UdpConnOverflow,
        Self::TcpConnOverflow,
        Self::RedirectTrackInsertFailure,
        Self::RoutingHandoffInsertFailure,
        Self::SocketIdentityCaptureFailure,
        Self::TcpChildProofStorageFailure,
        Self::TcpPublisherClaimFailure,
        Self::NewFlowRateLimited,
        Self::UdpReverseLearningSuspended,
        Self::FragmentVerdictInsertFailure,
    ];
    pub const COUNT: u32 = Self::ALL.len() as u32;

    pub const fn label(self) -> &'static str {
        match self {
            Self::UdpConnOverflow => "udp_conn_overflow",
            Self::TcpConnOverflow => "tcp_conn_overflow",
            Self::RedirectTrackInsertFailure => "redirect_track_insert_failure",
            Self::RoutingHandoffInsertFailure => "routing_handoff_insert_failure",
            Self::SocketIdentityCaptureFailure => "socket_identity_capture_failure",
            Self::TcpChildProofStorageFailure => "tcp_child_proof_storage_failure",
            Self::TcpPublisherClaimFailure => "tcp_publisher_claim_failure",
            Self::NewFlowRateLimited => "new_flow_rate_limited",
            Self::UdpReverseLearningSuspended => "udp_reverse_learning_suspended",
            Self::FragmentVerdictInsertFailure => "fragment_verdict_insert_failure",
        }
    }
}

/// New flows (pure SYN, first non-DNS UDP packet, every UDP/53 packet) one LAN
/// source may start per second on each CPU before further attempts are dropped.
pub const NEW_FLOW_LIMIT_PER_CPU_SECOND: u32 = 1024;

/// How long a redirected or blocked first fragment condemns the rest of its datagram.
pub const FRAGMENT_VERDICT_TTL_NS: u64 = 30_000_000_000;

/// Identity of one IP datagram under reassembly; every byte is initialized.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FragmentKey {
    pub src_ip: crate::dae_ip::In6Addr,
    pub dst_ip: crate::dae_ip::In6Addr,
    pub id: u32,
    pub l4proto: u8,
    pub padding: [u8; 3],
}

/// First-fragment outcome that later fragments of the same datagram inherit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FragmentVerdict {
    pub verdict: u32,
    pub padding: u32,
    pub ktime_ns: u64,
}

const _: () = assert!(core::mem::size_of::<FragmentKey>() == 40);
const _: () = assert!(core::mem::size_of::<FragmentVerdict>() == 16);

/// CONN_STATE_MAP capacity, shared by the eBPF map and userspace pressure gauge.
pub const MAX_CONN_STATE_NUM: u32 = 65536 * 8;

/// Conn-state entry timeouts used by the eBPF datapath and userspace janitor.
/// TCP ACTIVE expiry is a userspace-only backstop for unowned state; the
/// datapath expires only CLOSING state. UDP remains a 120-second backstop for
/// owned entries; the pure kernel direct-offload cache below uses its own
/// short TTL because the next packet can rebuild its decision in place.
pub const TCP_CONN_STATE_ESTABLISHED_TIMEOUT_NS: u64 = 120_000_000_000; // 120 s
pub const TCP_CONN_STATE_CLOSING_TIMEOUT_NS: u64 = 10_000_000_000; // 10 s
pub const UDP_CONN_STATE_TIMEOUT_NS: u64 = 120_000_000_000; // 120 s backstop

/// Idle lifetime of a pure kernel direct-offload UDP cache entry
/// (`state=None` and `ROUTING_META_FLAG_OFFLOAD`). The entry caches only a
/// routing decision that has no userspace owner and no reply rewrite, so it
/// expires on the QUIC client-idle scale and the next packet rebuilds it in
/// place instead of being dropped until the retirement worker runs.
pub const UDP_DIRECT_CACHE_TTL_NS: u64 = 20_000_000_000; // 20 s

/// Whether a UDP conn-state entry is a pure kernel direct-offload cache:
/// `state=None` with the offload bit (no userspace owner).
#[inline(always)]
pub const fn is_udp_direct_cache_state(state: u8, meta_raw: u64) -> bool {
    state == UdpDecisionState::None as u8 && (meta_raw & crate::ROUTING_META_FLAG_OFFLOAD) != 0
}

/// Idle timeout for a UDP entry from its state byte and cached routing meta.
/// `Aborted` is immediately eligible; a pure direct-offload cache entry uses
/// the short cache TTL; every owned or staged entry keeps the 120 s backstop.
#[inline(always)]
pub const fn udp_conn_state_timeout_for(state: u8, meta_raw: u64) -> u64 {
    if state == UdpDecisionState::Aborted as u8 {
        0
    } else if is_udp_direct_cache_state(state, meta_raw) {
        UDP_DIRECT_CACHE_TTL_NS
    } else {
        UDP_CONN_STATE_TIMEOUT_NS
    }
}

/// Whether a UDP entry described by `state`/`meta_raw`/`last_seen_ns` is
/// expired at `now_ns`.
#[inline(always)]
pub const fn udp_conn_state_expired_at(
    state: u8,
    meta_raw: u64,
    last_seen_ns: u64,
    now_ns: u64,
) -> bool {
    state == UdpDecisionState::Aborted as u8
        || now_ns.saturating_sub(last_seen_ns) > udp_conn_state_timeout_for(state, meta_raw)
}

/// Whether a stored conn-state entry is a pure kernel direct-offload UDP cache.
#[inline(always)]
pub fn is_udp_direct_cache(state: &ConnState) -> bool {
    is_udp_direct_cache_state(state.state, unsafe { state.meta.raw })
}

/// Idle timeout of a stored conn-state entry (same rules as the datapath).
#[inline(always)]
pub fn udp_conn_state_timeout_ns(state: &ConnState) -> u64 {
    udp_conn_state_timeout_for(state.state, unsafe { state.meta.raw })
}

/// Whether a stored conn-state entry is expired at `now_ns`.
#[inline(always)]
pub fn udp_conn_state_expired(state: &ConnState, now_ns: u64) -> bool {
    udp_conn_state_expired_at(
        state.state,
        unsafe { state.meta.raw },
        state.last_seen_ns,
        now_ns,
    )
}

/// Auxiliary tuple-metadata expiry shared by the datapath, retirement and janitor.
pub const ROUTING_HANDOFF_TIMEOUT_NS: u64 = 30_000_000_000;
pub const REDIRECT_TRACK_TIMEOUT_NS: u64 = 120_000_000_000;

/// UDP traffic in either port-53 direction does not own ordinary conn-state.
#[inline(always)]
pub const fn is_stateless_udp_ports(src_port: u16, dst_port: u16) -> bool {
    src_port == 53 || dst_port == 53
}

/// Slots of the `CONN_STATE_OCCUPANCY` per-CPU array: the datapath's
/// cumulative successful inserts / deletes into CONN_STATE_MAP.  Userspace
/// derives the live occupancy estimate as
/// `inserts - ebpf_deletes - janitor_deletes`, recalibrated against the exact
/// count on every janitor sweep.
pub const OCCUPANCY_INSERTS: u32 = 0;
pub const OCCUPANCY_EBPF_DELETES: u32 = 1;

/// Slots of the `AUX_OCCUPANCY` per-CPU array: cumulative successful NOEXIST
/// inserts into REDIRECT_TRACK / ROUTING_HANDOFF_MAP. The datapath never
/// deletes these elements, so userspace derives live occupancy as
/// `inserts - userspace deletes`, including retirement and UDP decision commits.
pub const AUX_OCCUPANCY_REDIRECT_INSERTS: u32 = 0;
pub const AUX_OCCUPANCY_HANDOFF_INSERTS: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub enum TcpState {
    TcpStateActive = 0,
    TcpStateClosing = 1,
}

// `publish_fresh_tcp` writes bytes 0..8 of the fresh state as one zero word,
// which is only correct while Active is 0.
const _TCP_STATE_VALUES: () =
    assert!(TcpState::TcpStateActive as u8 == 0 && TcpState::TcpStateClosing as u8 == 1);

/// Protocol-specific state stored in [`ConnState::state`] for UDP entries.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpDecisionState {
    None = 0,
    Preparing = 1,
    Pending = 2,
    DirectArmed = 3,
    Proxy = 4,
    Block = 5,
    Aborted = 6,
}

const _UDP_DECISION_STATE_SIZE: () = assert!(core::mem::size_of::<UdpDecisionState>() == 1);
const _UDP_DECISION_STATE_VALUES: () = assert!(
    UdpDecisionState::None as u8 == 0
        && UdpDecisionState::Preparing as u8 == 1
        && UdpDecisionState::Pending as u8 == 2
        && UdpDecisionState::DirectArmed as u8 == 3
        && UdpDecisionState::Proxy as u8 == 4
        && UdpDecisionState::Block as u8 == 5
        && UdpDecisionState::Aborted as u8 == 6
);

/// Persistent allocator value shared by the BPF sequence map and userspace.
/// `next` is the full raw token so older binaries can resume allocation after
/// a rollback; `exhausted` retains their ABI and is set only at the final token.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UdpDecisionSequence {
    pub lock: aya_ebpf_bindings::bindings::bpf_spin_lock,
    pub next: u32,
    pub exhausted: u32,
}

impl Default for UdpDecisionSequence {
    fn default() -> Self {
        Self {
            lock: aya_ebpf_bindings::bindings::bpf_spin_lock { val: 0 },
            next: 0,
            exhausted: 0,
        }
    }
}

const _UDP_DECISION_SEQUENCE_SIZE: () = assert!(core::mem::size_of::<UdpDecisionSequence>() == 12);
const _UDP_DECISION_SEQUENCE_ALIGN: () = assert!(core::mem::align_of::<UdpDecisionSequence>() == 4);
const _UDP_DECISION_SEQUENCE_LOCK_OFFSET: () =
    assert!(core::mem::offset_of!(UdpDecisionSequence, lock) == 0);
const _UDP_DECISION_SEQUENCE_NEXT_OFFSET: () =
    assert!(core::mem::offset_of!(UdpDecisionSequence, next) == 4);
const _UDP_DECISION_SEQUENCE_EXHAUSTED_OFFSET: () =
    assert!(core::mem::offset_of!(UdpDecisionSequence, exhausted) == 8);

/// The SYN skb carrier has 56 bits; never truncate a wider allocation domain.
pub const FLOW_INCARNATION_MAX: u64 = (1 << 56) - 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FlowIncarnationSequence {
    pub lock: aya_ebpf_bindings::bindings::bpf_spin_lock,
    pub padding: u32,
    pub next: u64,
}

impl Default for FlowIncarnationSequence {
    fn default() -> Self {
        Self {
            lock: aya_ebpf_bindings::bindings::bpf_spin_lock { val: 0 },
            padding: 0,
            next: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<FlowIncarnationSequence>() == 16);
const _: () = assert!(core::mem::align_of::<FlowIncarnationSequence>() == 8);
const _: () = assert!(core::mem::offset_of!(FlowIncarnationSequence, lock) == 0);
const _: () = assert!(core::mem::offset_of!(FlowIncarnationSequence, padding) == 4);
const _: () = assert!(core::mem::offset_of!(FlowIncarnationSequence, next) == 8);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetirementFence {
    pub owner: u64,
    pub decision_token: u32,
    pub padding: u32,
}

const _: () = assert!(core::mem::size_of::<RetirementFence>() == 16);
const _: () = assert!(core::mem::align_of::<RetirementFence>() == 8);
const _: () = assert!(core::mem::offset_of!(RetirementFence, owner) == 0);
const _: () = assert!(core::mem::offset_of!(RetirementFence, decision_token) == 8);
const _: () = assert!(core::mem::offset_of!(RetirementFence, padding) == 12);

#[inline(always)]
pub fn tcp_conn_state_expired(state: &ConnState, elapsed_ns: u64) -> bool {
    state.state == TcpState::TcpStateClosing as u8 && elapsed_ns > TCP_CONN_STATE_CLOSING_TIMEOUT_NS
}

/// Whether the WAN egress entry must evaluate routing for a UDP packet.
///
/// The tail's fast path only short-circuits a live hit whose routing
/// decision was published (meta bit 56). A hit with an unpublished meta —
/// e.g. one created by a reverse observation before any forward decision —
/// falls through to the tail's miss branch, which applies the decision the
/// entry carried in scratch. The entry must therefore route whenever the
/// tail would take that miss branch: a short-lived flow, a miss, or an
/// unpublished hit.
#[inline(always)]
pub fn udp_wan_entry_needs_routing(short_lived: bool, seen: Option<&ConnState>) -> bool {
    short_lived || seen.is_none_or(|state| !state.meta.is_published())
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ParseTransportCtx {
    pub ethh: EthHdr,         // struct ethhdr
    pub iph: Ipv4Hdr,         // struct ipv4hdr
    pub ipv6h: Ipv6Hdr,       // struct ipv6hdr
    pub icmp6h: Icmpv6Hdr,    // struct icmp6hdr
    pub tcph: TcpHdr,         // struct tcphdr
    pub udph: UdpHdr,         // struct udphdr
    pub ihl: u8,              // IP header length in 4-byte units
    pub l4proto: u8,          // Actual L4 protocol
    pub listener_l4proto: u8, // Listener protocol
    pub is_fragmented: u8,
    pub frag_id: u32, // IPv4 identification or IPv6 fragment identification, host order
}

// Every field is counted, including explicit padding and the lock's u32 value.
const _: () = {
    use aya_ebpf_bindings::bindings::bpf_spin_lock;
    use core::mem::size_of;
    assert!(size_of::<bpf_spin_lock>() == size_of::<u32>());
    assert!(
        size_of::<ConnState>()
            == 1 + 1
                + 2
                + 4
                + 8
                + size_of::<RoutingMeta>()
                + 6
                + 2
                + TASK_COMM_LEN
                + 4
                + 4
                + 8
                + 4
                + 4
    );
    assert!(size_of::<UdpDecisionSequence>() == size_of::<bpf_spin_lock>() + 4 + 4);
    assert!(size_of::<FlowIncarnationSequence>() == size_of::<bpf_spin_lock>() + 4 + 8);
    assert!(size_of::<RetirementFence>() == 8 + 4 + 4);
    assert!(size_of::<FragmentKey>() == 16 + 16 + 4 + 1 + 3);
    assert!(size_of::<FragmentVerdict>() == 4 + 4 + 8);
    assert!(
        size_of::<FlowMapValue<ConnState>>()
            == size_of::<bpf_spin_lock>() + 4 + size_of::<ConnState>()
    );
    assert!(
        size_of::<FlowMapValue<crate::RedirectEntry>>()
            == size_of::<bpf_spin_lock>() + 4 + size_of::<crate::RedirectEntry>()
    );
    assert!(
        size_of::<FlowMapValue<crate::RoutingHandoffEntry>>()
            == size_of::<bpf_spin_lock>() + 4 + size_of::<crate::RoutingHandoffEntry>()
    );
};

// SAFETY: The sums above exclude implicit padding. RoutingMeta and In6Addr
// recursively contain only full-width integer variants; all other leaves are
// integer scalars/arrays. State and flag fields are integers, not Rust enums.
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for ConnState {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for UdpDecisionSequence {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FlowIncarnationSequence {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for RetirementFence {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragmentKey {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragmentVerdict {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_active_never_expires() {
        let state = ConnState {
            state: TcpState::TcpStateActive as u8,
            ..Default::default()
        };

        assert!(!tcp_conn_state_expired(&state, u64::MAX));
    }

    #[test]
    fn tcp_closing_uses_strict_timeout() {
        let state = ConnState {
            state: TcpState::TcpStateClosing as u8,
            ..Default::default()
        };

        assert!(!tcp_conn_state_expired(
            &state,
            TCP_CONN_STATE_CLOSING_TIMEOUT_NS
        ));
        assert!(tcp_conn_state_expired(
            &state,
            TCP_CONN_STATE_CLOSING_TIMEOUT_NS + 1
        ));
    }

    #[test]
    fn udp_wan_entry_routes_unpublished_hit() {
        // A reverse observation creates exactly this: state None, meta raw 0.
        let unpublished = ConnState {
            state: UdpDecisionState::None as u8,
            ..Default::default()
        };
        let published = ConnState {
            state: UdpDecisionState::Proxy as u8,
            meta: RoutingMeta {
                raw: crate::ROUTING_META_FLAG_PUBLISHED,
            },
            ..Default::default()
        };

        // The boundary case: a live non-short-lived hit whose decision was
        // never published must be routed at the entry, or the tail applies a
        // stale scratch decision left by an earlier packet on this CPU.
        assert!(udp_wan_entry_needs_routing(false, Some(&unpublished)));
        // A published hit takes the tail's fast path: no routing at entry.
        assert!(!udp_wan_entry_needs_routing(false, Some(&published)));
        // Short-lived flows and misses always route, published or not.
        assert!(udp_wan_entry_needs_routing(true, Some(&published)));
        assert!(udp_wan_entry_needs_routing(true, Some(&unpublished)));
        assert!(udp_wan_entry_needs_routing(false, None));
        assert!(udp_wan_entry_needs_routing(true, None));
    }

    #[test]
    fn udp_state_and_token_share_the_conn_state_without_aliasing() {
        let mut state = ConnState {
            state: UdpDecisionState::Pending as u8,
            ..Default::default()
        };
        state.decision_token = 0x7fff_ffff;

        assert_eq!(state.state, UdpDecisionState::Pending as u8);
        assert_eq!(state.decision_token, 0x7fff_ffff);
        assert_eq!(UdpDecisionState::None as u8, TcpState::TcpStateActive as u8);
        assert_eq!(
            UdpDecisionState::Preparing as u8,
            TcpState::TcpStateClosing as u8
        );
    }

    #[test]
    fn udp_direct_offload_cache_uses_short_ttl_while_owned_entries_keep_backstop() {
        let cache = ConnState {
            state: UdpDecisionState::None as u8,
            meta: RoutingMeta {
                raw: crate::ROUTING_META_FLAG_PUBLISHED | crate::ROUTING_META_FLAG_OFFLOAD,
            },
            last_seen_ns: 1_000,
            ..Default::default()
        };
        assert!(is_udp_direct_cache(&cache));
        assert_eq!(udp_conn_state_timeout_ns(&cache), UDP_DIRECT_CACHE_TTL_NS);
        assert!(!udp_conn_state_expired(
            &cache,
            1_000 + UDP_DIRECT_CACHE_TTL_NS
        ));
        assert!(udp_conn_state_expired(
            &cache,
            1_000 + UDP_DIRECT_CACHE_TTL_NS + 1
        ));

        // A `state=None` entry without the offload bit (e.g. reverse
        // learning) and a proxied entry are owned and keep the 120 s backstop.
        let learned = ConnState {
            state: UdpDecisionState::None as u8,
            last_seen_ns: 1_000,
            ..Default::default()
        };
        assert!(!is_udp_direct_cache(&learned));
        assert_eq!(
            udp_conn_state_timeout_ns(&learned),
            UDP_CONN_STATE_TIMEOUT_NS
        );
        assert!(!udp_conn_state_expired(
            &learned,
            1_000 + UDP_DIRECT_CACHE_TTL_NS + 1
        ));

        let proxy = ConnState {
            state: UdpDecisionState::Proxy as u8,
            meta: RoutingMeta {
                raw: crate::ROUTING_META_FLAG_PUBLISHED | crate::ROUTING_META_FLAG_OFFLOAD,
            },
            last_seen_ns: 1_000,
            ..Default::default()
        };
        assert!(!is_udp_direct_cache(&proxy));
        assert_eq!(udp_conn_state_timeout_ns(&proxy), UDP_CONN_STATE_TIMEOUT_NS);

        let aborted = ConnState {
            state: UdpDecisionState::Aborted as u8,
            last_seen_ns: u64::MAX,
            ..Default::default()
        };
        assert_eq!(udp_conn_state_timeout_ns(&aborted), 0);
        assert!(udp_conn_state_expired(&aborted, 0));
    }
}
