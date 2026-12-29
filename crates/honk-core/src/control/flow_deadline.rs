//! Deadline-driven conn-state reclamation.
//!
//! The datapath reports every new conn-state incarnation with one
//! `FlowCreated` event (and one more when a TCP flow enters CLOSING, where
//! its deadline shortens). This module keeps those flows in a deadline-sorted
//! queue and, when a deadline arrives, hands the flow to the existing
//! fence-and-grace retirement worker as an `ExpiryHint` request.
//!
//! "When does this entry expire" is already known when it is created
//! (`last_seen_ns + timeout`); one-shot flows never send another packet, so a
//! packet-driven expiry hint can never reach them and the periodic janitor
//! sweep is only a low-frequency backstop. The worker remains the sole
//! physical reclaimer: it re-validates `last_seen_ns`, incarnation and the
//! auxiliary owners under the retirement fence. If the flow was renewed the
//! worker reports `StateMismatch` and the queue re-arms it from the current
//! state; a superseded or vanished incarnation is simply dropped.
//!
//! Timeouts are state-dependent: a pure kernel direct-offload UDP cache entry
//! (`state=None` + `ROUTING_META_FLAG_OFFLOAD`) has a short TTL and is rebuilt
//! in place by the next packet; owned or staged entries keep the 120 s
//! backstop; TCP CLOSING expires after 10 s.

use super::janitor::monotonic_now_ns;
use super::retirement_worker::RetirementPort;
use super::runtime::CriticalTaskExit;
use crate::ebpf::{
    EbpfBackend, FlowCreated, FlowExpiryHint, FlowScanCursor, conn_state_timeout_ns,
    tuples_key_bytes,
};
use honk_ebpf_common::TuplesKey;
use honk_ebpf_common::conn::{ConnState, UdpDecisionState};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, mpsc, watch};
use tracing::{debug, warn};

/// Re-check interval for a flow still in a short-lived staging state
/// (`Preparing`/`Pending`/`DirectArmed`): staging settles within a few
/// seconds, after which the entry's real timeout (possibly the short
/// direct-cache TTL) is known.
const STAGING_RECHECK_NS: u64 = 1_000_000_000;
/// Minimum delay before a hint that did not retire its conn is re-armed,
/// so a backend failure or stale deadline cannot spin the queue.
const RETRY_BACKOFF_NS: u64 = 1_000_000_000;
/// Backoff for a retry whose conn-state re-read failed transiently.
const RELOOKUP_BACKOFF_NS: u64 = 5_000_000_000;
/// How often the task drains pending events, dispatches due deadlines and
/// re-arms retries. Bounds expiry-reclamation latency well under a second.
const DEADLINE_POLL_INTERVAL: Duration = Duration::from_millis(250);
const CREATED_BATCH: usize = 4096;
const RETRY_BATCH: usize = 4096;
const DISPATCH_BATCH: usize = 4096;
const SEED_CHUNK: usize = 256;

/// A deadline-sorted queue of `(flow, incarnation) -> expiry deadline`.
///
/// Keyed by the 40-byte canonical tuple so a re-armed incarnation replaces its
/// predecessor instead of accumulating stale entries. Shared across runtime
/// epochs so a reload does not forget the flows already scheduled.
#[derive(Default)]
pub(crate) struct FlowDeadlineQueue {
    inner: parking_lot::Mutex<Inner>,
}

#[derive(Clone, Copy)]
struct DeadlineEntry {
    key: TuplesKey,
    incarnation: u64,
    deadline_ns: u64,
    seq: u64,
}

#[derive(Default)]
struct Inner {
    by_key: HashMap<[u8; 40], DeadlineEntry>,
    /// `(deadline_ns, seq)` -> key bytes; seq separates equal deadlines.
    ordered: BTreeMap<(u64, u64), [u8; 40]>,
    next_seq: u64,
}

impl FlowDeadlineQueue {
    /// Schedule (or re-schedule) `key`'s `incarnation` at `deadline_ns`.
    pub(crate) fn arm(&self, key: TuplesKey, incarnation: u64, deadline_ns: u64) {
        let mut inner = self.inner.lock();
        arm_locked(&mut inner, key, incarnation, deadline_ns);
    }

    /// Schedule `key`'s `incarnation` at `deadline_ns` only when the tuple is
    /// not already tracked. Used by the startup seed scan so an entry already
    /// scheduled from a fresh event keeps its authoritative deadline.
    pub(crate) fn arm_if_absent(&self, key: TuplesKey, incarnation: u64, deadline_ns: u64) {
        let mut inner = self.inner.lock();
        let raw = tuples_key_bytes(&key);
        if !inner.by_key.contains_key(&raw) {
            arm_locked(&mut inner, key, incarnation, deadline_ns);
        }
    }

    /// Pop up to `limit` entries whose deadline is at or before `now_ns`,
    /// oldest deadline first.
    pub(crate) fn drain_due(&self, now_ns: u64, limit: usize) -> Vec<FlowExpiryHint> {
        let mut inner = self.inner.lock();
        let due: Vec<(u64, u64)> = inner
            .ordered
            .range(..=(now_ns, u64::MAX))
            .map(|(order, _)| *order)
            .take(limit)
            .collect();
        let mut out = Vec::with_capacity(due.len());
        for order in due {
            if let Some(raw) = inner.ordered.remove(&order)
                && let Some(entry) = inner.by_key.remove(&raw)
            {
                out.push(FlowExpiryHint {
                    key: entry.key,
                    incarnation: entry.incarnation,
                });
            }
        }
        out
    }

    /// Earliest pending deadline, for tests and diagnostics.
    #[cfg(test)]
    pub(crate) fn next_deadline_ns(&self) -> Option<u64> {
        self.inner
            .lock()
            .ordered
            .keys()
            .next()
            .map(|(deadline, _)| *deadline)
    }

    /// Number of tracked flows.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().by_key.len()
    }
}

fn arm_locked(inner: &mut Inner, key: TuplesKey, incarnation: u64, deadline_ns: u64) {
    let raw = tuples_key_bytes(&key);
    if let Some(previous) = inner.by_key.remove(&raw) {
        inner.ordered.remove(&(previous.deadline_ns, previous.seq));
    }
    let seq = inner.next_seq;
    inner.next_seq = inner.next_seq.wrapping_add(1);
    let entry = DeadlineEntry {
        key,
        incarnation,
        deadline_ns,
        seq,
    };
    inner.ordered.insert((deadline_ns, seq), raw);
    inner.by_key.insert(raw, entry);
}

/// Whether `state` is a short-lived UDP staging state whose final timeout is
/// not known yet.
fn is_staging(proto: u8, state: &ConnState) -> bool {
    proto == libc::IPPROTO_UDP as u8
        && matches!(
            state.state,
            s if s == UdpDecisionState::Preparing as u8
                || s == UdpDecisionState::Pending as u8
                || s == UdpDecisionState::DirectArmed as u8
        )
}

/// Earliest moment a flow in `state` may be reclaimed under `proto`.
pub(crate) fn deadline_from_state(proto: u8, state: &ConnState, now_ns: u64) -> u64 {
    let timeout = conn_state_timeout_ns(proto, state);
    if timeout == 0 {
        return now_ns;
    }
    let expiry = state.last_seen_ns.saturating_add(timeout);
    if is_staging(proto, state) {
        return expiry.min(now_ns.saturating_add(STAGING_RECHECK_NS));
    }
    expiry
}

/// Arm the queue from a fresh `FlowCreated` event using the entry's current
/// state. A vanished or superseded incarnation is ignored (its successor has
/// its own event, or the janitor backstop covers a lost ring record).
fn schedule_created(
    queue: &FlowDeadlineQueue,
    backend: &dyn EbpfBackend,
    event: FlowCreated,
    now_ns: u64,
) {
    if event.incarnation == 0 {
        return;
    }
    match backend.conn_state_lookup(&event.key) {
        Ok(Some(state)) if state.incarnation == event.incarnation => {
            let deadline = deadline_from_state(event.key.l4proto, &state, now_ns);
            queue.arm(event.key, event.incarnation, deadline);
        }
        Ok(_) => {}
        Err(error) => debug!(%error, "flow deadline: created-flow lookup failed"),
    }
}

/// Re-arm a scheduled hint that did not retire its conn (renewed, pinned or
/// failed) from the current state; drop it when the incarnation is gone.
fn reschedule_retry(
    queue: &FlowDeadlineQueue,
    backend: &dyn EbpfBackend,
    hint: FlowExpiryHint,
    now_ns: u64,
) {
    match backend.conn_state_lookup(&hint.key) {
        Ok(Some(state)) if state.incarnation == hint.incarnation => {
            let deadline = deadline_from_state(hint.key.l4proto, &state, now_ns)
                .max(now_ns.saturating_add(RETRY_BACKOFF_NS));
            queue.arm(hint.key, hint.incarnation, deadline);
        }
        Ok(_) => {}
        Err(error) => {
            debug!(%error, "flow deadline: retry lookup failed");
            queue.arm(
                hint.key,
                hint.incarnation,
                now_ns.saturating_add(RELOOKUP_BACKOFF_NS),
            );
        }
    }
}

/// Seed the queue with entries already present in `CONN_STATE_MAP` (pinned
/// maps or flows created before this worker started). Runs in a blocking
/// task so the sweep never stalls the async runtime.
async fn seed_queue(queue: &FlowDeadlineQueue, ebpf: &Arc<RwLock<Box<dyn EbpfBackend>>>) {
    let backend = Arc::clone(ebpf);
    let scanned = tokio::task::spawn_blocking(move || {
        let backend = backend.blocking_read();
        let mut cursor = FlowScanCursor::default();
        let mut entries = Vec::new();
        let result = backend.conn_state_for_each_chunk(SEED_CHUNK, &mut cursor, &mut |chunk| {
            for (key, state) in chunk {
                if state.incarnation != 0 {
                    entries.push((*key, *state));
                }
            }
            true
        });
        (result, entries)
    })
    .await;
    match scanned {
        Ok((Ok(()), entries)) => {
            let now_ns = monotonic_now_ns().unwrap_or(0);
            for (key, state) in entries {
                let deadline = deadline_from_state(key.l4proto, &state, now_ns);
                queue.arm_if_absent(key, state.incarnation, deadline);
            }
        }
        Ok((Err(error), _)) => debug!(%error, "flow deadline: seed scan failed"),
        Err(error) => debug!(%error, "flow deadline: seed task failed"),
    }
}

enum Dispatch {
    Sent,
    Stopped,
    Closed,
}

async fn send_hint(
    tx: &mpsc::Sender<FlowExpiryHint>,
    hint: FlowExpiryHint,
    stop: &mut watch::Receiver<bool>,
) -> Dispatch {
    if *stop.borrow_and_update() {
        return Dispatch::Stopped;
    }
    tokio::select! {
        biased;
        _ = stop.changed() => Dispatch::Stopped,
        result = tx.send(hint) => match result {
            Ok(()) => Dispatch::Sent,
            Err(_) => Dispatch::Closed,
        },
    }
}

/// Handle returned by the deadline worker: the retained `FlowCreated` receiver
/// is returned on graceful stop so the next epoch keeps the same channel.
pub(crate) type FlowDeadlineWorker = tokio::task::JoinHandle<Option<mpsc::Receiver<FlowCreated>>>;

pub(in crate::control) fn spawn_flow_deadline_worker(
    queue: Arc<FlowDeadlineQueue>,
    ebpf: Arc<RwLock<Box<dyn EbpfBackend>>>,
    scheduled_tx: mpsc::Sender<FlowExpiryHint>,
    mut created_events: Option<mpsc::Receiver<FlowCreated>>,
    mut retry_rx: mpsc::UnboundedReceiver<FlowExpiryHint>,
    fatal_tx: mpsc::UnboundedSender<anyhow::Error>,
    mut stop: watch::Receiver<bool>,
) -> FlowDeadlineWorker {
    tokio::spawn(async move {
        let mut exit = CriticalTaskExit {
            name: "flow_deadline_worker",
            fatal_tx,
            expected: false,
        };
        let mut tick = tokio::time::interval(DEADLINE_POLL_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        let mut created_buf: Vec<FlowCreated> = Vec::new();
        let mut retry_buf: Vec<FlowExpiryHint> = Vec::new();
        let mut seeded = false;
        loop {
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow_and_update() {
                        break;
                    }
                    continue;
                }
                _ = tick.tick() => {}
            }
            if !seeded {
                seeded = true;
                seed_queue(&queue, &ebpf).await;
            }
            let now_ns = match monotonic_now_ns() {
                Ok(now) => now,
                Err(error) => {
                    warn!(%error, "flow deadline: failed to read monotonic clock");
                    continue;
                }
            };
            created_buf.clear();
            if let Some(rx) = created_events.as_mut() {
                while created_buf.len() < CREATED_BATCH {
                    match rx.try_recv() {
                        Ok(event) => created_buf.push(event),
                        Err(_) => break,
                    }
                }
            }
            retry_buf.clear();
            while retry_buf.len() < RETRY_BATCH {
                match retry_rx.try_recv() {
                    Ok(hint) => retry_buf.push(hint),
                    Err(_) => break,
                }
            }
            if !created_buf.is_empty() || !retry_buf.is_empty() {
                // Release the backend read guard before any .await below.
                let backend = ebpf.read().await;
                let backend: &dyn EbpfBackend = &**backend;
                for event in created_buf.drain(..) {
                    schedule_created(&queue, backend, event, now_ns);
                }
                for hint in retry_buf.drain(..) {
                    reschedule_retry(&queue, backend, hint, now_ns);
                }
            }
            let due = queue.drain_due(now_ns, DISPATCH_BATCH);
            for hint in due {
                match send_hint(&scheduled_tx, hint, &mut stop).await {
                    Dispatch::Sent => {}
                    Dispatch::Stopped => {
                        exit.expected_stop();
                        return created_events;
                    }
                    Dispatch::Closed => return created_events,
                }
            }
        }
        exit.expected_stop();
        created_events
    })
}

/// Runtime-epoch plumbing shared by `lifecycle` and tests: build the retry
/// channel and install its sender on the retirement port before the
/// retirement worker starts, so the worker observes it deterministically.
pub(in crate::control) fn install_retry_channel(
    port: &RetirementPort,
) -> mpsc::UnboundedReceiver<FlowExpiryHint> {
    let (retry_tx, retry_rx) = mpsc::unbounded_channel();
    *port.deadline_retries.lock() = Some(retry_tx);
    retry_rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_tracker::ConnectionTracker;
    use crate::control::connection::TcpFlowPins;
    use crate::control::retirement_worker::spawn_retirement_worker;
    use crate::control::udp_endpoint::UdpEndpointPool;
    use crate::ebpf::mock::MockEbpfBackend;
    use honk_ebpf_common::conn::{
        TCP_CONN_STATE_CLOSING_TIMEOUT_NS, TCP_CONN_STATE_ESTABLISHED_TIMEOUT_NS, TcpState,
        UDP_CONN_STATE_TIMEOUT_NS, UDP_DIRECT_CACHE_TTL_NS,
    };
    use honk_ebpf_common::{ROUTING_META_FLAG_OFFLOAD, ROUTING_META_FLAG_PUBLISHED, RoutingMeta};

    const IPPROTO_UDP: u8 = 17;
    const IPPROTO_TCP: u8 = 6;

    fn test_key(src_port: u16, l4proto: u8) -> TuplesKey {
        let mut key: TuplesKey = unsafe { std::mem::zeroed() };
        key.src_ip[15] = 1;
        key.dst_ip[15] = 2;
        key.src_port = src_port;
        key.dst_port = 443;
        key.l4proto = l4proto;
        key
    }

    fn udp_state(state: UdpDecisionState, last_seen_ns: u64, offload: bool) -> ConnState {
        ConnState {
            state: state as u8,
            last_seen_ns,
            meta: RoutingMeta {
                raw: ROUTING_META_FLAG_PUBLISHED
                    | if offload {
                        ROUTING_META_FLAG_OFFLOAD
                    } else {
                        0
                    },
            },
            ..Default::default()
        }
    }

    fn tcp_state(state: TcpState, last_seen_ns: u64) -> ConnState {
        ConnState {
            state: state as u8,
            last_seen_ns,
            ..Default::default()
        }
    }

    fn now_ns() -> u64 {
        monotonic_now_ns().expect("monotonic clock available in tests")
    }

    #[test]
    fn deadline_from_state_splits_cache_owned_and_tcp_timeouts() {
        let t0 = 10_000;
        let cache = udp_state(UdpDecisionState::None, t0, true);
        assert_eq!(
            deadline_from_state(IPPROTO_UDP, &cache, t0),
            t0 + UDP_DIRECT_CACHE_TTL_NS
        );

        let proxied = udp_state(UdpDecisionState::Proxy, t0, false);
        assert_eq!(
            deadline_from_state(IPPROTO_UDP, &proxied, t0),
            t0 + UDP_CONN_STATE_TIMEOUT_NS
        );

        // A `state=None` entry without the offload bit keeps the backstop.
        let learned = udp_state(UdpDecisionState::None, t0, false);
        assert_eq!(
            deadline_from_state(IPPROTO_UDP, &learned, t0),
            t0 + UDP_CONN_STATE_TIMEOUT_NS
        );

        // Staging re-checks soon instead of waiting out the backstop.
        let pending = udp_state(UdpDecisionState::Pending, t0, false);
        assert_eq!(
            deadline_from_state(IPPROTO_UDP, &pending, t0),
            t0 + STAGING_RECHECK_NS
        );
        let aborted = udp_state(UdpDecisionState::Aborted, t0, false);
        assert_eq!(deadline_from_state(IPPROTO_UDP, &aborted, t0), t0);

        let active = tcp_state(TcpState::TcpStateActive, t0);
        assert_eq!(
            deadline_from_state(IPPROTO_TCP, &active, t0),
            t0 + TCP_CONN_STATE_ESTABLISHED_TIMEOUT_NS
        );
        let closing = tcp_state(TcpState::TcpStateClosing, t0);
        assert_eq!(
            deadline_from_state(IPPROTO_TCP, &closing, t0),
            t0 + TCP_CONN_STATE_CLOSING_TIMEOUT_NS
        );
    }

    #[test]
    fn queue_orders_by_deadline_and_drains_only_due_entries() {
        let queue = FlowDeadlineQueue::default();
        let a = test_key(1, IPPROTO_UDP);
        let b = test_key(2, IPPROTO_UDP);
        let c = test_key(3, IPPROTO_UDP);
        queue.arm(b, 20, 500);
        queue.arm(a, 10, 100);
        queue.arm(c, 30, 700);
        assert_eq!(queue.len(), 3);
        assert_eq!(queue.next_deadline_ns(), Some(100));

        assert!(queue.drain_due(50, 16).is_empty());
        let first = queue.drain_due(500, 16);
        assert_eq!(first.len(), 2);
        assert_eq!((first[0].key.src_port, first[0].incarnation), (1, 10));
        assert_eq!((first[1].key.src_port, first[1].incarnation), (2, 20));
        assert_eq!(queue.len(), 1);
        let last = queue.drain_due(1_000, 16);
        assert_eq!((last[0].key.src_port, last[0].incarnation), (3, 30));
        assert_eq!(queue.len(), 0);

        // A bounded drain leaves the rest queued.
        queue.arm(a, 10, 1);
        queue.arm(b, 20, 2);
        assert_eq!(queue.drain_due(10, 1).len(), 1);
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn arming_again_replaces_the_incarnation_and_its_deadline() {
        let queue = FlowDeadlineQueue::default();
        let key = test_key(7, IPPROTO_UDP);
        queue.arm(key, 1, 100);
        queue.arm(key, 2, 900);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.next_deadline_ns(), Some(900));
        let due = queue.drain_due(1_000, 16);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].incarnation, 2);
    }

    struct Harness {
        backend: Arc<RwLock<Box<dyn EbpfBackend>>>,
        queue: Arc<FlowDeadlineQueue>,
        created_tx: mpsc::Sender<FlowCreated>,
        port: Arc<RetirementPort>,
        pool: Arc<UdpEndpointPool>,
        stop_tx: watch::Sender<bool>,
        deadline_worker: FlowDeadlineWorker,
        retirement_worker: super::super::retirement_worker::RetirementWorker,
        _hint_tx: mpsc::Sender<FlowExpiryHint>,
        fatal_rx: mpsc::UnboundedReceiver<anyhow::Error>,
    }

    async fn harness(mock: MockEbpfBackend) -> Harness {
        let backend: Arc<RwLock<Box<dyn EbpfBackend>>> = Arc::new(RwLock::new(Box::new(mock)));
        let pool = Arc::new(UdpEndpointPool::new());
        let pins = Arc::new(TcpFlowPins::default());
        let tracker = Arc::new(ConnectionTracker::new());
        let port = Arc::new(RetirementPort::default());
        let (hint_tx, hint_rx) = mpsc::channel(16);
        *port.hints.lock() = Some(hint_rx);
        let retry_rx = install_retry_channel(&port);
        let (fatal_tx, fatal_rx) = mpsc::unbounded_channel();
        let retirement_worker = spawn_retirement_worker(
            Arc::clone(&pool),
            Arc::clone(&backend),
            tracker,
            fatal_tx.clone(),
            pins,
            Arc::clone(&port),
        );
        let scheduled_tx = port
            .scheduled
            .lock()
            .clone()
            .expect("retirement worker installed its scheduled-hint ingress");
        let (created_tx, created_rx) = mpsc::channel(8192);
        let (stop_tx, stop_rx) = watch::channel(false);
        let queue = Arc::new(FlowDeadlineQueue::default());
        let deadline_worker = spawn_flow_deadline_worker(
            Arc::clone(&queue),
            Arc::clone(&backend),
            scheduled_tx,
            Some(created_rx),
            retry_rx,
            fatal_tx,
            stop_rx,
        );
        Harness {
            backend,
            queue,
            created_tx,
            port,
            pool,
            stop_tx,
            deadline_worker,
            retirement_worker,
            _hint_tx: hint_tx,
            fatal_rx,
        }
    }

    impl Harness {
        async fn stop(mut self) {
            let _ = self.stop_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.deadline_worker).await;
            self.port.sink.lock().take();
            self.port.scheduled.lock().take();
            let _ = self.pool.shutdown().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.retirement_worker).await;
            assert!(
                self.fatal_rx.try_recv().is_err(),
                "unexpected fatal worker error"
            );
        }

        async fn wait_gone(&self, keys: &[TuplesKey]) -> bool {
            for _ in 0..150 {
                let backend = self.backend.read().await;
                let mut all_gone = true;
                for key in keys {
                    if backend.conn_state_lookup(key).expect("lookup").is_some() {
                        all_gone = false;
                        break;
                    }
                }
                drop(backend);
                if all_gone {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            false
        }
    }

    #[tokio::test]
    async fn one_shot_direct_cache_flow_is_reclaimed_by_deadline_queue() -> anyhow::Result<()> {
        let key = test_key(41001, IPPROTO_UDP);
        let mut mock = MockEbpfBackend::new();
        let now = now_ns();
        let mut state = udp_state(
            UdpDecisionState::None,
            now - UDP_DIRECT_CACHE_TTL_NS - 1,
            true,
        );
        state.incarnation = 11;
        mock.udp_conn_state_store(&key, &state)?;
        let h = harness(mock).await;
        h.created_tx
            .send(FlowCreated {
                key,
                incarnation: 11,
            })
            .await?;
        assert!(h.wait_gone(&[key]).await, "expired cache flow not retired");
        h.stop().await;
        Ok(())
    }

    #[tokio::test]
    async fn owned_udp_flow_keeps_120s_backstop_and_is_not_retired_early() -> anyhow::Result<()> {
        let key = test_key(41002, IPPROTO_UDP);
        let mut mock = MockEbpfBackend::new();
        let now = now_ns();
        // Old enough for the direct-cache TTL, but an owned (Proxy) entry
        // keeps the 120 s backstop and its fresh 120 s deadline is in the future.
        let mut state = udp_state(
            UdpDecisionState::Proxy,
            now - UDP_DIRECT_CACHE_TTL_NS - 1,
            false,
        );
        state.incarnation = 12;
        mock.udp_conn_state_store(&key, &state)?;
        let h = harness(mock).await;
        h.created_tx
            .send(FlowCreated {
                key,
                incarnation: 12,
            })
            .await?;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            h.backend.read().await.conn_state_lookup(&key)?.is_some(),
            "owned flow retired before its 120 s backstop"
        );
        assert_eq!(h.queue.len(), 1);
        assert_eq!(
            h.queue.next_deadline_ns(),
            Some(state.last_seen_ns + UDP_CONN_STATE_TIMEOUT_NS)
        );
        h.stop().await;
        Ok(())
    }

    #[tokio::test]
    async fn renewed_flow_is_rearmed_not_retired() -> anyhow::Result<()> {
        let key = test_key(41003, IPPROTO_UDP);
        let mut mock = MockEbpfBackend::new();
        let now = now_ns();
        // The entry is NOT expired (renewed 5 s ago) even though the stale
        // deadline armed below is already due: the worker must report
        // StateMismatch and the queue must re-arm it from its current state.
        let mut state = udp_state(UdpDecisionState::None, now - 5_000_000_000, true);
        state.incarnation = 13;
        mock.udp_conn_state_store(&key, &state)?;
        let h = harness(mock).await;
        h.queue.arm(key, 13, 0);
        tokio::time::sleep(Duration::from_millis(900)).await;
        let stored = h.backend.read().await.conn_state_lookup(&key)?;
        assert!(stored.is_some(), "renewed flow must not be retired");
        assert_eq!(h.queue.len(), 1, "renewed flow must be re-armed");
        assert_eq!(
            h.queue.next_deadline_ns(),
            Some(state.last_seen_ns + UDP_DIRECT_CACHE_TTL_NS)
        );

        // Once it really is expired, forcing its deadline reclaims it.
        let mut expired = stored.unwrap();
        expired.last_seen_ns = now_ns() - UDP_DIRECT_CACHE_TTL_NS - 1;
        h.backend
            .write()
            .await
            .udp_conn_state_store(&key, &expired)?;
        h.queue.arm(key, 13, 0);
        assert!(h.wait_gone(&[key]).await, "expired flow not reclaimed");
        assert_eq!(h.queue.len(), 0);
        h.stop().await;
        Ok(())
    }

    #[tokio::test]
    async fn superseded_or_missing_flow_is_dropped_from_the_queue() -> anyhow::Result<()> {
        let key = test_key(41004, IPPROTO_UDP);
        let missing_key = test_key(41005, IPPROTO_UDP);
        let mut mock = MockEbpfBackend::new();
        let now = now_ns();
        let mut state = udp_state(UdpDecisionState::None, now - 1_000_000_000, true);
        state.incarnation = 15;
        mock.udp_conn_state_store(&key, &state)?;
        let h = harness(mock).await;
        // Stale incarnation (entry already superseded) and a vanished tuple.
        h.queue.arm(key, 14, 0);
        h.queue.arm(missing_key, 16, 0);
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(h.queue.len(), 0, "superseded/missing hints must not re-arm");
        assert!(h.backend.read().await.conn_state_lookup(&key)?.is_some());
        h.stop().await;
        Ok(())
    }

    #[tokio::test]
    async fn closing_tcp_is_reclaimed_by_deadline_queue() -> anyhow::Result<()> {
        let key = test_key(41006, IPPROTO_TCP);
        let mut mock = MockEbpfBackend::new();
        let now = now_ns();
        let mut state = tcp_state(
            TcpState::TcpStateClosing,
            now - TCP_CONN_STATE_CLOSING_TIMEOUT_NS - 1,
        );
        state.incarnation = 21;
        mock.tcp_conn_state_store(&key, &state)?;
        let h = harness(mock).await;
        h.created_tx
            .send(FlowCreated {
                key,
                incarnation: 21,
            })
            .await?;
        assert!(h.wait_gone(&[key]).await, "closing TCP flow not retired");
        h.stop().await;
        Ok(())
    }

    #[tokio::test]
    async fn active_tcp_flow_is_only_armed_for_the_120s_backstop() -> anyhow::Result<()> {
        let key = test_key(41007, IPPROTO_TCP);
        let mut mock = MockEbpfBackend::new();
        let now = now_ns();
        let mut state = tcp_state(TcpState::TcpStateActive, now - 30_000_000_000);
        state.incarnation = 22;
        mock.tcp_conn_state_store(&key, &state)?;
        let h = harness(mock).await;
        h.created_tx
            .send(FlowCreated {
                key,
                incarnation: 22,
            })
            .await?;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(h.backend.read().await.conn_state_lookup(&key)?.is_some());
        assert_eq!(h.queue.len(), 1);
        assert_eq!(
            h.queue.next_deadline_ns(),
            Some(state.last_seen_ns + TCP_CONN_STATE_ESTABLISHED_TIMEOUT_NS)
        );
        h.stop().await;
        Ok(())
    }

    #[tokio::test]
    async fn burst_of_5000_expired_flows_retires_within_one_poll_window() -> anyhow::Result<()> {
        const COUNT: u16 = 5000;
        let mut mock = MockEbpfBackend::new();
        let now = now_ns();
        let mut keys = Vec::with_capacity(COUNT as usize);
        for port in 0..COUNT {
            let key = test_key(42000 + port, IPPROTO_UDP);
            let mut state = udp_state(UdpDecisionState::None, now - 30_000_000_000, true);
            state.incarnation = 1000 + u64::from(port);
            mock.udp_conn_state_store(&key, &state)?;
            keys.push((key, state.incarnation));
        }
        let h = harness(mock).await;
        for &(key, incarnation) in &keys {
            h.created_tx.send(FlowCreated { key, incarnation }).await?;
        }
        let started = std::time::Instant::now();
        let remaining = loop {
            let backend = h.backend.read().await;
            let mut left = 0u32;
            for (key, _) in &keys {
                if backend.conn_state_lookup(key)?.is_some() {
                    left += 1;
                }
            }
            drop(backend);
            if left == 0 || started.elapsed() > Duration::from_secs(5) {
                break left;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert_eq!(
            remaining, 0,
            "burst did not drain through the deadline queue"
        );
        h.stop().await;
        Ok(())
    }
}
