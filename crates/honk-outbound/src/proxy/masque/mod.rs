//! MASQUE connect-ip outbound (RFC 9484).
//!
//! A MASQUE endpoint does not proxy a destination for us — it hands us an IP
//! interface. The tunnel therefore carries *IP packets*, not streams, which
//! makes it structurally different from every other outbound in honk:
//!
//! * we open an extended CONNECT with `:protocol = connect-ip`;
//! * the endpoint replies with ADDRESS_ASSIGN, telling us which source address
//!   our packets must use;
//! * IP packets travel inside DATAGRAM capsules (HTTP/2) or QUIC DATAGRAMs
//!   (HTTP/3).
//!
//! Two backends carry those packets, chosen once at boot by
//! `global.masque_tunnel_mode`:
//!
//! * `tun` (default) exposes the tunnel as a kernel TUN device and lets the
//!   kernel own TCP/UDP. A dialled socket is bound to the device
//!   (`SO_BINDTODEVICE`) and to the assigned source address, so the kernel
//!   routes it with full BBR, window scaling and retransmit behaviour. See
//!   [`tun`] and [`bind`].
//! * `userspace` hands packets to an in-process smoltcp stack that owns
//!   TCP/UDP itself — no TUN device, no `ip` calls, no extra capabilities.
//!   See [`userspace`].
//!
//! Carriers, shuttles and dial paths are written against
//! [`device::TunnelDevice`] and never branch on the backend, so the default
//! kernel path is unchanged.

pub mod bind;
pub mod capsule;
pub mod carrier;
pub mod device;
pub mod http2;
pub mod http3;
pub mod tun;
pub mod tunnel;
pub mod userspace;
pub mod warp;

/// Set the MASQUE tunnel backend chosen from `global.masque_tunnel_mode`.
///
/// Re-exported so the boot path can record the setting once, before any
/// tunnel opens; the value is then read on every tunnel open.
pub use device::{TunnelBackend, set_masque_tunnel_backend};

use async_trait::async_trait;
use honk_config::node::Node;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::watch;

/// Slots a generation's own tunnel (0) and the detour paths it carries (1, 2, …)
/// occupy. Ephemeral runtimes — probes and one-shot dials — open their own
/// tunnel rather than share the generation's, so their slots live in a high
/// range that can never overlap and is unique per ephemeral runtime.
const EPHEMERAL_MASQUE_BASE: usize = 0x8000;
const EPHEMERAL_MASQUE_SPAN: usize = 0x7000;

/// Monotonically handed out to ephemeral MASQUE tunnels so two probes of the
/// same node never ask the kernel for the same TUN device name. Wraps within
/// [`EPHEMERAL_MASQUE_SPAN`]; a slot is only reused once every prior holder has
/// been torn down, and teardown deletes the device first.
static NEXT_EPHEMERAL_MASQUE_SLOT: AtomicUsize = AtomicUsize::new(EPHEMERAL_MASQUE_BASE);

use super::{
    PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, RuntimeOwnedIo, TcpOutbound,
    WarmRequirement, WarmableOutbound,
};
use crate::runtime::{NodeRuntime, ProtocolRuntime};

/// MASQUE outbound handler. Stateless: the tunnel itself lives in the node's
/// generation runtime ([`MasqueRuntime`]) so a reload tears down the old TUN
/// device instead of leaking it.
#[derive(Default)]
pub struct MasqueHandler;

impl MasqueHandler {
    pub fn new() -> Self {
        Self
    }
}

/// Generation-owned MASQUE state: one IP tunnel per path.
///
/// Every flow on the node shares the tunnel for the path it takes — a MASQUE
/// endpoint assigns one address per CONNECT, and each dialled socket simply
/// binds it as its source. Establishing it lazily keeps a node that never
/// carries traffic from owning a TUN device.
///
/// One per path rather than one per node, because the tunnel *is* the path:
/// its carrier is the connection to the endpoint, and a carrier opened over
/// the node's own path is not one a flow that was told to ride a detour may
/// use. Each path therefore gets its own TUN device and its own default-route
/// metric, which is what stops the two from covering each other.
pub struct MasqueRuntime {
    /// Guarded by a plain mutex, not a tokio one: the lock is only ever
    /// held while inspecting the map, never across the CONNECT that builds
    /// a tunnel, and the pending-build guard below must be able to drop a
    /// placeholder from `Drop`, which cannot await.
    tunnels: Mutex<HashMap<Option<String>, TunnelEntry>>,
}

/// One cached tunnel, or one being built.
///
/// A build is claimed in the map before the CONNECT runs, so a second dial
/// for the same path joins the build instead of opening a second tunnel —
/// and a dial for another path is not queued behind it either, because the
/// map lock is released while the CONNECT runs.
enum TunnelEntry {
    Live(TunnelSlot),
    Pending(Arc<PendingBuild>),
}

impl TunnelEntry {
    /// The TUN slot the entry holds, live or still being built. Slot
    /// reservation counts both, so two concurrent builds for different
    /// paths can never take the same device name or route metric.
    fn slot(&self) -> usize {
        match self {
            TunnelEntry::Live(slot) => slot.slot,
            TunnelEntry::Pending(pending) => pending.slot,
        }
    }
}

/// A tunnel build in flight, shared by every dial that asked for its path
/// while the CONNECT runs.
struct PendingBuild {
    key: Option<String>,
    slot: usize,
    carrier: Option<crate::proxy::detour::CarrierSignature>,
    /// `None` until the build finishes, then the tunnel or the failure.
    /// Every waiter holds a receiver on this channel, so one build answers
    /// them all: a failed build is reported once, not retried once per
    /// waiter in series.
    done: watch::Sender<Option<Arc<BuildOutcome>>>,
}

/// The result of one tunnel build, shared with every dial that waited on it.
struct BuildOutcome {
    tunnel: Option<Arc<tunnel::MasqueTunnel>>,
    error: Option<String>,
}

impl BuildOutcome {
    fn ok(tunnel: Arc<tunnel::MasqueTunnel>) -> Self {
        Self {
            tunnel: Some(tunnel),
            error: None,
        }
    }

    fn failed(error: String) -> Self {
        Self {
            tunnel: None,
            error: Some(error),
        }
    }
}

/// Removes a pending build from the cache when its builder goes away
/// without finishing it — a dial cancelled mid-CONNECT, or a runtime
/// teardown. Without this the placeholder would stay in the map forever
/// and every later dial for the path would wait on a build nobody runs.
struct PendingBuildGuard<'a> {
    tunnels: &'a Mutex<HashMap<Option<String>, TunnelEntry>>,
    pending: Arc<PendingBuild>,
    disarmed: bool,
}

impl<'a> PendingBuildGuard<'a> {
    fn new(
        tunnels: &'a Mutex<HashMap<Option<String>, TunnelEntry>>,
        pending: Arc<PendingBuild>,
    ) -> Self {
        Self {
            tunnels,
            pending,
            disarmed: false,
        }
    }

    /// The build finished and published its outcome; dropping the guard
    /// must not overwrite it with an abandonment.
    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for PendingBuildGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Ok(mut map) = self.tunnels.lock()
            && matches!(map.get(&self.pending.key), Some(TunnelEntry::Pending(pending)) if Arc::ptr_eq(pending, &self.pending))
        {
            map.remove(&self.pending.key);
        }
        let _ = self.pending.done.send(Some(Arc::new(BuildOutcome::failed(
            "masque tunnel build was abandoned".to_string(),
        ))));
    }
}

/// A live tunnel and the device slot it holds.
///
/// The slot is kept so a name and a route metric are never handed out twice
/// while a live tunnel still answers to them.
struct TunnelSlot {
    slot: usize,
    tunnel: Arc<tunnel::MasqueTunnel>,
    /// The front members the carrier was opened over, on both networks. A
    /// group can switch its TCP or UDP member while the tunnel is still alive;
    /// the cache must then rebuild instead of handing every new flow the old
    /// front's connection.
    carrier: Option<crate::proxy::detour::CarrierSignature>,
}

impl Default for MasqueRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MasqueRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let established = self.tunnel_count().is_some_and(|count| count != 0);
        formatter
            .debug_struct("MasqueRuntime")
            .field("established", &established)
            .finish()
    }
}

impl MasqueRuntime {
    pub fn new() -> Self {
        Self {
            tunnels: Mutex::new(HashMap::new()),
        }
    }

    /// Lock the tunnel map, recovering from poisoning: a panic while
    /// holding the lock must not wedge every later dial on the node.
    fn lock_tunnels(&self) -> std::sync::MutexGuard<'_, HashMap<Option<String>, TunnelEntry>> {
        self.tunnels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The node's own tunnel, opening it on first use.
    ///
    /// The detour is read from the node's runtime rather than kept here: the
    /// generation binds it in one place, so a carrier can only ever take the
    /// path once.
    pub async fn tunnel(
        &self,
        runtime: &NodeRuntime,
        connect_timeout: Duration,
        ctx: &crate::proxy::detour::DetourDialCtx,
    ) -> anyhow::Result<Arc<tunnel::MasqueTunnel>> {
        let detour = runtime.detour();
        self.tunnel_for(runtime, connect_timeout, detour.as_deref(), ctx)
            .await
    }

    /// The tunnel for a path the caller names, which is how a group's detour
    /// reaches a MASQUE member.
    ///
    /// Callers on the same path share one CONNECT. Callers on different paths
    /// get different tunnels, each with its own TUN device and route metric.
    pub async fn tunnel_for(
        &self,
        runtime: &NodeRuntime,
        connect_timeout: Duration,
        detour: Option<&crate::proxy::detour::DetourPath>,
        ctx: &crate::proxy::detour::DetourDialCtx,
    ) -> anyhow::Result<Arc<tunnel::MasqueTunnel>> {
        let ephemeral = runtime.is_ephemeral();
        self.tunnel_for_with(
            detour.map(|path| path.key()),
            detour.map(|path| path.carrier_signature()),
            ephemeral,
            |slot| {
                carrier::open_tunnel(
                    runtime.node.as_ref(),
                    connect_timeout,
                    detour,
                    slot,
                    device::masque_tunnel_backend(),
                    ctx,
                )
            },
        )
        .await
    }

    /// The coordination behind [`Self::tunnel_for`], with the CONNECT
    /// itself injected so tests can build fake tunnels: the production
    /// caller passes `carrier::open_tunnel`, tests pass a slow fake.
    async fn tunnel_for_with<F, Fut>(
        &self,
        key: Option<String>,
        carrier: Option<crate::proxy::detour::CarrierSignature>,
        ephemeral: bool,
        build: F,
    ) -> anyhow::Result<Arc<tunnel::MasqueTunnel>>
    where
        F: FnOnce(usize) -> Fut + Send,
        Fut: std::future::Future<Output = anyhow::Result<tunnel::MasqueTunnel>> + Send,
    {
        let mut build = Some(build);
        loop {
            enum Step {
                Return(Arc<tunnel::MasqueTunnel>),
                /// Wait for the in-flight build to finish. `true` means
                /// the build is ours (same carrier): its outcome is our
                /// answer. `false` means another carrier's build: wait
                /// it out, then re-evaluate instead of joining it.
                Wait(watch::Receiver<Option<Arc<BuildOutcome>>>, bool),
                Build(Arc<PendingBuild>),
            }
            let step = {
                let mut map = self.lock_tunnels();
                // Reclaim dead tunnels even when their path is never dialled again:
                // their TUN devices and default routes live in the kernel, not in this
                // map, and would otherwise stay behind until a restart.
                // A build in flight is never idle: its placeholder stays.
                map.retain(|_, entry| match entry {
                    TunnelEntry::Live(slot) => slot.tunnel.is_alive(),
                    TunnelEntry::Pending(_) => true,
                });
                if let Some(TunnelEntry::Live(slot)) = map.get(&key)
                    && slot.carrier == carrier
                {
                    Step::Return(Arc::clone(&slot.tunnel))
                } else {
                    // The carrier died or the front changed: drop the tunnel so its TUN
                    // device goes with it, then rebuild over the current path.
                    if matches!(map.get(&key), Some(TunnelEntry::Live(_))) {
                        map.remove(&key);
                    }
                    match map.get(&key) {
                        Some(TunnelEntry::Pending(pending)) => {
                            Step::Wait(pending.done.subscribe(), pending.carrier == carrier)
                        }
                        // A live entry is removed just above, so only
                        // "no entry" reaches here; the wildcard keeps the
                        // match exhaustive without an unreachable arm.
                        _ => {
                            let slot = reserve_slot(&map, ephemeral);
                            let (done, _) = watch::channel(None);
                            let pending = Arc::new(PendingBuild {
                                key: key.clone(),
                                slot,
                                carrier,
                                done,
                            });
                            map.insert(key.clone(), TunnelEntry::Pending(Arc::clone(&pending)));
                            Step::Build(pending)
                        }
                    }
                }
            };
            match step {
                Step::Return(tunnel) => return Ok(tunnel),
                Step::Wait(receiver, ours) => {
                    let outcome = await_build_outcome(receiver).await;
                    if ours {
                        return outcome;
                    }
                    continue;
                }
                Step::Build(pending) => {
                    let guard = PendingBuildGuard::new(&self.tunnels, Arc::clone(&pending));
                    let build = build.take().expect("a build is claimed exactly once");
                    return self.build_tunnel(pending, guard, build).await;
                }
            }
        }
    }

    /// Run one claimed build without the map lock, then publish its
    /// outcome to every waiter and cache the tunnel — but only if the
    /// placeholder is still ours. A runtime that closed while the CONNECT
    /// ran removed it; the tunnel then has nowhere to be cached, so it is
    /// dropped instead of handed out from a closed runtime.
    async fn build_tunnel<F, Fut>(
        &self,
        pending: Arc<PendingBuild>,
        mut guard: PendingBuildGuard<'_>,
        build: F,
    ) -> anyhow::Result<Arc<tunnel::MasqueTunnel>>
    where
        F: FnOnce(usize) -> Fut + Send,
        Fut: std::future::Future<Output = anyhow::Result<tunnel::MasqueTunnel>> + Send,
    {
        match build(pending.slot).await {
            Ok(tunnel) => {
                let tunnel = Arc::new(tunnel);
                let installed = {
                    let mut map = self.lock_tunnels();
                    let ours = matches!(map.get(&pending.key), Some(TunnelEntry::Pending(other)) if Arc::ptr_eq(other, &pending));
                    if ours {
                        map.insert(
                            pending.key.clone(),
                            TunnelEntry::Live(TunnelSlot {
                                slot: pending.slot,
                                tunnel: Arc::clone(&tunnel),
                                carrier: pending.carrier,
                            }),
                        );
                    }
                    ours
                };
                if installed {
                    let _ = pending
                        .done
                        .send(Some(Arc::new(BuildOutcome::ok(Arc::clone(&tunnel)))));
                    guard.disarm();
                    Ok(tunnel)
                } else {
                    let _ = pending.done.send(Some(Arc::new(BuildOutcome::failed(
                        "masque tunnel build finished after the runtime closed".to_string(),
                    ))));
                    guard.disarm();
                    anyhow::bail!("masque tunnel build finished after the runtime closed")
                }
            }
            Err(error) => {
                {
                    let mut map = self.lock_tunnels();
                    if matches!(map.get(&pending.key), Some(TunnelEntry::Pending(other)) if Arc::ptr_eq(other, &pending))
                    {
                        map.remove(&pending.key);
                    }
                }
                let message = format!("{error:#}");
                let _ = pending
                    .done
                    .send(Some(Arc::new(BuildOutcome::failed(message))));
                guard.disarm();
                Err(error)
            }
        }
    }

    /// How many tunnels are up, and `None` while another task is mid-CONNECT.
    pub fn tunnel_count(&self) -> Option<usize> {
        let guard = self.tunnels.try_lock().ok()?;
        if guard
            .values()
            .any(|entry| matches!(entry, TunnelEntry::Pending(_)))
        {
            return None;
        }
        Some(
            guard
                .values()
                .filter(|entry| matches!(entry, TunnelEntry::Live(slot) if slot.tunnel.is_alive()))
                .count(),
        )
    }

    /// Drop the tunnels, deleting their TUN devices.
    pub async fn close(&self) {
        self.lock_tunnels().clear();
    }

    /// Reclaim tunnels that this generation no longer uses.
    ///
    /// A tunnel is generation-level state: its carrier was opened over the
    /// detour that generation bound. A reload rebinds detours on *reused*
    /// runtimes, and a node the new config stops dialling keeps its runtime —
    /// so the map can still hold a live tunnel whose path no longer exists.
    /// `tunnel_for` only runs `retain` when a flow asks for the path, which
    /// for such a node never happens again; nothing then drops the tunnel and
    /// its TUN device and default route stay in the kernel until a restart.
    ///
    /// Each dial clones the tunnel's Arc into the flow's I/O owner (see
    /// `RuntimeOwnedIo` in the dial paths), so a live flow keeps the count
    /// above one and is left alone.
    pub async fn prune_idle(&self) {
        let mut guard = self.lock_tunnels();
        guard.retain(|_, entry| match entry {
            TunnelEntry::Live(slot) => {
                keep_tunnel(slot.tunnel.is_alive(), Arc::strong_count(&slot.tunnel))
            }
            TunnelEntry::Pending(_) => true,
        });
    }
}

/// The lowest TUN slot nobody holds, live or still building. A generation's
/// own tunnel is slot 0 and the detours it carries are the small slots 1,
/// 2, …; those names and route metrics must stay free for the traffic that
/// actually rides them. An ephemeral runtime (a probe or a one-shot dial)
/// owns nothing in the generation, so it takes a slot from a high range
/// that is unique per call — otherwise its TUN device or default route
/// would collide with the generation's and either fail to open or
/// silently steal the generation's route.
fn reserve_slot(map: &HashMap<Option<String>, TunnelEntry>, ephemeral: bool) -> usize {
    if ephemeral {
        let raw = NEXT_EPHEMERAL_MASQUE_SLOT.fetch_add(1, Ordering::Relaxed);
        EPHEMERAL_MASQUE_BASE + (raw % EPHEMERAL_MASQUE_SPAN)
    } else {
        (0..=map.len())
            .find(|candidate| !map.values().any(|entry| entry.slot() == *candidate))
            .unwrap_or(map.len())
    }
}

/// Wait for one in-flight build to publish its outcome: the tunnel it
/// built, or the failure every waiter shares.
async fn await_build_outcome(
    mut receiver: watch::Receiver<Option<Arc<BuildOutcome>>>,
) -> anyhow::Result<Arc<tunnel::MasqueTunnel>> {
    loop {
        if let Some(outcome) = receiver.borrow().as_ref() {
            return match (&outcome.tunnel, &outcome.error) {
                (Some(tunnel), _) => Ok(Arc::clone(tunnel)),
                (None, Some(error)) => Err(anyhow::anyhow!("{error}")),
                (None, None) => Err(anyhow::anyhow!(
                    "masque tunnel build ended without a result"
                )),
            };
        }
        receiver
            .changed()
            .await
            .map_err(|_| anyhow::anyhow!("masque tunnel build was abandoned"))?;
    }
}

/// Whether a cached tunnel is still worth keeping. Kept separate from the
/// lock so the ownership rule can be checked without a real TUN device (which
/// needs root and is therefore out of reach of unit tests).
fn keep_tunnel(is_alive: bool, owners: usize) -> bool {
    is_alive && owners > 1
}

/// Resolve the node's MASQUE runtime, so both dial paths share one message
/// when a node is dispatched without its generation.
fn masque_runtime(runtime: &NodeRuntime) -> anyhow::Result<&MasqueRuntime> {
    match &runtime.runtime {
        ProtocolRuntime::Masque(runtime) => Ok(runtime),
        _ => anyhow::bail!(
            "masque node {} has no masque runtime; it cannot be dialled without its generation",
            runtime.node.name
        ),
    }
}

#[async_trait]
impl TcpOutbound for MasqueHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::bail!(
            "masque node {} needs a generation runtime to own its tunnel; target {target} not dialled",
            node.name
        )
    }

    /// TCP through the tunnel: the backend decides how. The kernel backend
    /// binds a real socket to the TUN device; the userspace backend opens the
    /// connection inside smoltcp. Both return the same stream, so this stays
    /// backend-agnostic.
    async fn dial_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        self.dial_runtime_ctx(
            runtime,
            target,
            target_domain,
            connect_timeout,
            &crate::proxy::detour::DetourDialCtx::root(connect_timeout),
        )
        .await
    }

    async fn dial_runtime_ctx(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        ctx: &crate::proxy::detour::DetourDialCtx,
    ) -> anyhow::Result<ProxyStream> {
        let masque = masque_runtime(runtime.as_ref())?;
        let tunnel = masque
            .tunnel(runtime.as_ref(), connect_timeout, ctx)
            .await?;
        let stream = tunnel
            .dial(target, connect_timeout)
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "masque node {} cannot reach {target} through {}: {error}",
                    runtime.node.name,
                    tunnel.label()
                )
            })?;
        // Fail the flow as soon as the carrier dies: the socket is bound to
        // a packet device nobody reads anymore, and without this the relay
        // would feed it until the kernel's retransmit timers give up.
        let stream = tunnel.bind_stream(stream);
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        // The flow owns a reference to the tunnel: while its socket rides the
        // tunnel (a bound kernel socket or a smoltcp flow), pruning must not
        // pull the device out from under it. Once the flow ends, the map is
        // the only owner again.
        Ok(ProxyStream {
            stream: Box::new(RuntimeOwnedIo::new(stream, Arc::clone(&tunnel))),
            target_addr: target,
            target_domain: target_domain.map(str::to_string),
        })
    }

    /// The same dial over a detour the caller names.
    ///
    /// The tunnel *is* the path — its carrier is the one connection to the
    /// endpoint that every flow on the node shares — so a flow that was told
    /// to ride a detour cannot use the tunnel that was opened over the
    /// node's own path. It gets the tunnel for *this* path, which the node
    /// opens on its own device if it does not have one yet.
    async fn dial_runtime_detoured(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        detour: &Arc<crate::proxy::detour::DetourPath>,
    ) -> anyhow::Result<ProxyStream> {
        self.dial_runtime_detoured_ctx(
            runtime,
            target,
            target_domain,
            connect_timeout,
            detour,
            &crate::proxy::detour::DetourDialCtx::root(connect_timeout),
        )
        .await
    }

    async fn dial_runtime_detoured_ctx(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        detour: &Arc<crate::proxy::detour::DetourPath>,
        ctx: &crate::proxy::detour::DetourDialCtx,
    ) -> anyhow::Result<ProxyStream> {
        let masque = masque_runtime(runtime.as_ref())?;
        let tunnel = masque
            .tunnel_for(
                runtime.as_ref(),
                connect_timeout,
                Some(detour.as_ref()),
                ctx,
            )
            .await?;
        let stream = tunnel
            .dial(target, connect_timeout)
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "masque node {} cannot reach {target} through {}: {error}",
                    runtime.node.name,
                    tunnel.label()
                )
            })?;
        // Fail the flow as soon as the carrier dies: the socket is bound to
        // a packet device nobody reads anymore, and without this the relay
        // would feed it until the kernel's retransmit timers give up.
        let stream = tunnel.bind_stream(stream);
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        // The flow owns a reference to the tunnel: while its socket rides the
        // tunnel (a bound kernel socket or a smoltcp flow), pruning must not
        // pull the device out from under it. Once the flow ends, the map is
        // the only owner again.
        Ok(ProxyStream {
            stream: Box::new(RuntimeOwnedIo::new(stream, Arc::clone(&tunnel))),
            target_addr: target,
            target_domain: target_domain.map(str::to_string),
        })
    }
}

impl MasqueHandler {
    /// Bind a UDP socket to the tunnel carrying this flow's path, and keep the
    /// tunnel alive as long as the socket exists. `prune_idle()` reclaims a
    /// tunnel nobody holds, so the socket itself has to count as a holder —
    /// otherwise the TUN device disappears from under a live UDP flow.
    async fn dial_udp_via_tunnel(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        connect_timeout: Duration,
        detour: Option<&crate::proxy::detour::DetourPath>,
        ctx: &crate::proxy::detour::DetourDialCtx,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let masque = masque_runtime(runtime.as_ref())?;
        let tunnel = match detour {
            Some(detour) => {
                masque
                    .tunnel_for(runtime.as_ref(), connect_timeout, Some(detour), ctx)
                    .await?
            }
            None => {
                masque
                    .tunnel(runtime.as_ref(), connect_timeout, ctx)
                    .await?
            }
        };
        let transport = tunnel
            .dial_udp(target, connect_timeout)
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "masque node {} cannot reach UDP {target} through {}: {error}",
                    runtime.node.name,
                    tunnel.label()
                )
            })?;
        // Fail the flow as soon as the carrier dies, same as the TCP side:
        // a dead carrier leaves the packet device unread, so datagrams would
        // otherwise wait out their reply timeouts instead of retiring.
        let transport = tunnel.bind_packet_transport(transport);
        Ok(crate::proxy::packet_transport_with_owner(
            transport,
            Arc::clone(&tunnel),
        ))
    }
}

#[async_trait]
impl PacketOutbound for MasqueHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        anyhow::bail!(
            "masque node {} needs a generation runtime to own its tunnel; UDP {target} not dialled",
            node.name
        )
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.dial_udp_transport_runtime_ctx(
            runtime,
            target,
            _target_domain,
            connect_timeout,
            &crate::proxy::detour::DetourDialCtx::root(connect_timeout),
        )
        .await
    }

    async fn dial_udp_transport_runtime_ctx(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
        ctx: &crate::proxy::detour::DetourDialCtx,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.dial_udp_via_tunnel(runtime, target, connect_timeout, None, ctx)
            .await
    }

    async fn dial_udp_transport_runtime_detoured(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
        detour: &Arc<crate::proxy::detour::DetourPath>,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.dial_udp_transport_runtime_detoured_ctx(
            runtime,
            target,
            _target_domain,
            connect_timeout,
            detour,
            &crate::proxy::detour::DetourDialCtx::root(connect_timeout),
        )
        .await
    }

    async fn dial_udp_transport_runtime_detoured_ctx(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
        detour: &Arc<crate::proxy::detour::DetourPath>,
        ctx: &crate::proxy::detour::DetourDialCtx,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        // The tunnel *is* the path for MASQUE: every flow on a node shares one
        // carrier, so a detoured flow cannot join the generation's own tunnel.
        self.dial_udp_via_tunnel(runtime, target, connect_timeout, Some(detour.as_ref()), ctx)
            .await
    }
}

#[async_trait]
impl WarmableOutbound for MasqueHandler {
    /// Establish the tunnel ahead of the first flow. UDP needs nothing extra:
    /// whichever backend owns the packet device owns UDP too.
    async fn warm(
        &self,
        runtime: Arc<NodeRuntime>,
        connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        let masque = masque_runtime(runtime.as_ref())?;
        masque
            .tunnel(
                runtime.as_ref(),
                connect_timeout,
                &crate::proxy::detour::DetourDialCtx::root(connect_timeout),
            )
            .await?;
        Ok(())
    }
}

impl ProbeableOutbound for MasqueHandler {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tunnel nobody holds is the leak: it has a live carrier, so the old
    /// `retain(is_alive)` would have kept it forever. A flow's owner clone is
    /// what separates it from a tunnel that is merely cached.
    #[test]
    fn only_a_held_and_live_tunnel_survives_pruning() {
        assert!(keep_tunnel(true, 2), "a flow is holding this tunnel");
        assert!(
            !keep_tunnel(true, 1),
            "an idle tunnel with a live carrier is exactly what leaked"
        );
        assert!(!keep_tunnel(false, 2), "a dead carrier is never reusable");
        assert!(!keep_tunnel(false, 1));
    }

    #[tokio::test]
    async fn pruning_an_empty_runtime_is_a_no_op() {
        let runtime = MasqueRuntime::new();
        runtime.prune_idle().await;
        assert_eq!(runtime.tunnel_count(), Some(0));
    }

    /// A tunnel over the userspace packet device, standing in for a real
    /// CONNECT: no TUN device, no network, but a real `MasqueTunnel` the
    /// cache can hand out and count.
    fn fake_tunnel(slot: usize) -> anyhow::Result<tunnel::MasqueTunnel> {
        let device = device::TunnelDevice::create(
            device::TunnelBackend::Userspace,
            "test",
            &["172.16.0.2".parse().unwrap()],
            1280,
            slot,
        )?;
        let (alive, shutdown, _) = tunnel::MasqueTunnel::liveness();
        Ok(tunnel::MasqueTunnel::new(
            device,
            vec!["172.16.0.2".parse().unwrap()],
            alive,
            shutdown,
        ))
    }

    /// A tunnel build that sleeps before answering and counts how many
    /// builds ran, so the tests can tell one shared build from serial
    /// retries.
    async fn slow_fake_build(
        builds: Arc<AtomicUsize>,
        delay: Duration,
        slot: usize,
    ) -> anyhow::Result<tunnel::MasqueTunnel> {
        builds.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(delay).await;
        fake_tunnel(slot)
    }

    /// Five dials for one path must share one CONNECT and all receive the
    /// same tunnel — never five tunnels, never five handshakes.
    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_dials_for_one_path_share_a_single_build() {
        let runtime = Arc::new(MasqueRuntime::new());
        let builds = Arc::new(AtomicUsize::new(0));
        let mut dials = Vec::new();
        for _ in 0..5 {
            let runtime = Arc::clone(&runtime);
            let builds = Arc::clone(&builds);
            dials.push(tokio::spawn(async move {
                runtime
                    .tunnel_for_with(None, None, false, move |slot: usize| {
                        slow_fake_build(builds, Duration::from_millis(300), slot)
                    })
                    .await
            }));
        }
        let mut tunnels = Vec::new();
        for dial in dials {
            tunnels.push(dial.await.unwrap().expect("the shared build must succeed"));
        }
        assert_eq!(
            builds.load(Ordering::SeqCst),
            1,
            "five dials for one path must run one CONNECT, not five"
        );
        for tunnel in &tunnels[1..] {
            assert!(
                Arc::ptr_eq(&tunnels[0], tunnel),
                "every dial must receive the same tunnel"
            );
        }
        assert_eq!(runtime.tunnel_count(), Some(1));
    }

    /// Dials for different paths must build concurrently: with the map lock
    /// held across the CONNECT, the second path waited out the first
    /// handshake and the pair took twice as long.
    #[tokio::test(flavor = "multi_thread")]
    async fn dials_for_different_paths_build_concurrently() {
        let runtime = Arc::new(MasqueRuntime::new());
        let builds = Arc::new(AtomicUsize::new(0));
        let started = std::time::Instant::now();
        let first = {
            let runtime = Arc::clone(&runtime);
            let builds = Arc::clone(&builds);
            tokio::spawn(async move {
                runtime
                    .tunnel_for_with(Some("a".to_string()), None, false, move |slot: usize| {
                        slow_fake_build(builds, Duration::from_millis(500), slot)
                    })
                    .await
            })
        };
        let second = {
            let runtime = Arc::clone(&runtime);
            let builds = Arc::clone(&builds);
            tokio::spawn(async move {
                runtime
                    .tunnel_for_with(Some("b".to_string()), None, false, move |slot: usize| {
                        slow_fake_build(builds, Duration::from_millis(500), slot)
                    })
                    .await
            })
        };
        let first = first.await.unwrap().expect("first build must succeed");
        let second = second.await.unwrap().expect("second build must succeed");
        assert!(
            !Arc::ptr_eq(&first, &second),
            "different paths must get different tunnels"
        );
        assert_eq!(
            builds.load(Ordering::SeqCst),
            2,
            "each path builds its own tunnel"
        );
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "two 500ms builds took {:?}; the second waited behind the first",
            started.elapsed()
        );
        assert_eq!(runtime.tunnel_count(), Some(2));
    }

    /// A failed build is reported once to every waiter: with the map lock
    /// held across the CONNECT, each waiter retried in turn and the carrier
    /// was dialled once per waiter instead of once.
    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_dials_share_one_failed_build() {
        let runtime = Arc::new(MasqueRuntime::new());
        let builds = Arc::new(AtomicUsize::new(0));
        let mut dials = Vec::new();
        for _ in 0..5 {
            let runtime = Arc::clone(&runtime);
            let builds = Arc::clone(&builds);
            dials.push(tokio::spawn(async move {
                runtime
                    .tunnel_for_with(None, None, false, move |slot: usize| {
                        let builds = Arc::clone(&builds);
                        async move {
                            builds.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            let _ = slot;
                            anyhow::bail!("carrier refused")
                        }
                    })
                    .await
            }));
        }
        for dial in dials {
            match dial.await.unwrap() {
                Ok(_) => panic!("the shared build must fail"),
                Err(error) => assert!(
                    error.to_string().contains("carrier refused"),
                    "waiters must see the shared failure, got {error:#}"
                ),
            }
        }
        assert_eq!(
            builds.load(Ordering::SeqCst),
            1,
            "five dials must share one failed CONNECT, not retry it five times"
        );
        assert_eq!(runtime.tunnel_count(), Some(0));
    }

    /// Cancelling the dial that claimed a build must not wedge the path:
    /// the placeholder goes away with its builder, and the next dial
    /// builds fresh instead of waiting on a build nobody runs.
    #[tokio::test(flavor = "multi_thread")]
    async fn cancelling_the_builder_unblocks_the_next_dial() {
        let runtime = Arc::new(MasqueRuntime::new());
        let first = {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move {
                runtime
                    .tunnel_for_with(None, None, false, |_| async {
                        std::future::pending::<anyhow::Result<tunnel::MasqueTunnel>>().await
                    })
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            runtime.tunnel_count(),
            None,
            "a build in flight must report as mid-CONNECT"
        );
        first.abort();
        let _ = first.await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let tunnel = tokio::time::timeout(
            Duration::from_secs(5),
            runtime.tunnel_for_with(None, None, false, |slot| async move { fake_tunnel(slot) }),
        )
        .await
        .expect("the next dial must not hang on the abandoned build")
        .expect("the next dial must build a fresh tunnel");
        assert!(tunnel.is_alive());
        assert_eq!(runtime.tunnel_count(), Some(1));
    }
}
