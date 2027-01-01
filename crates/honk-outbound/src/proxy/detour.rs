//! The path a node takes out when it names a detour.
//!
//! A server the direct path out cannot reach is often reachable from another
//! node, so a node may name one — or a group, whose current member carries it.
//! Turning that name into a dial needs the node set, the groups and the proxy
//! registry, so the generation resolves it once and hands the node a
//! [`DetourPath`]. A group is the one part that cannot be resolved that early,
//! and it is resolved again on every dial instead.
//!
//! There are two callers: a node's own `dialer-proxy` is bound once per
//! generation, while a group's `detour` is resolved into a fresh path on each
//! dial and takes precedence over the node's binding.
//!
//! A dial through it yields the same byte stream a socket would, and for UDP
//! the same framed transport, so the protocol above does not have to know
//! which path it is on.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use honk_config::node::Node;
use honk_config::types::NodeProtocol;

use crate::alive::{IpVersion, ProbeDomain};
use crate::group::GroupManager;
use crate::proxy::{AsyncReadWrite, PacketTransport, ProxyRegistry};
use crate::runtime::OutboundRuntimeRegistry;

/// Refuse a dial for a node that names a detour this generation has not bound.
///
/// A node on a detour has to ride it. Dialling the direct path because the
/// binding is missing would send its traffic out of the real interface while
/// looking like a perfectly ordinary connection.
pub fn ensure_bound(node: &Node, detour: Option<&DetourPath>) -> anyhow::Result<()> {
    if detour.is_none()
        && let Some(name) = node.detour_name()
    {
        anyhow::bail!(
            "node {}: detour {name:?} is not bound in this generation",
            node.name
        );
    }
    Ok(())
}

/// Error context shared by every fronted QUIC dial. Keeping the wording in one
/// place means a `QuicClient` handshake and a MASQUE h3 tunnel report the same
/// failure identically, and there is a single place to change it.
pub(crate) fn udp_carry_context(addr: impl std::fmt::Display) -> String {
    format!("detour could not carry UDP to {addr}")
}

pub(crate) fn quic_endpoint_context(addr: impl std::fmt::Display) -> String {
    format!("QUIC endpoint over the detour to {addr}")
}

pub(crate) fn transport_error_context(cause: impl std::fmt::Display) -> String {
    format!("QUIC transport error: {cause}")
}

/// Per-dial detour context: which leg this dial is, and when the whole chain
/// runs out of time. Created once at the dial entry, threaded down, never
/// stored on a shared struct (a runtime is shared across concurrent dials;
/// a dial's hop is not a property of the node). Public because honk-core
/// constructs a root ctx at its dial entries.
#[derive(Clone, Copy, Debug)]
pub struct DetourDialCtx {
    /// Zero-based detour leg: 0 is the rider's own leg, 1 the front's, …
    pub hop: usize,
    /// Absolute deadline for the whole detour dial; every leg waits at most
    /// what is left of it.
    pub deadline: tokio::time::Instant,
}

/// Deepest a detour may nest: four legs, the same cap upstream puts on its
/// static chains. A cycle past this fails fast instead of burning the dial
/// timeout one leg at a time.
pub(crate) const MAX_DETOUR_HOPS: usize = 4;

impl DetourDialCtx {
    /// A root context for a dial that enters without one (probes, one-shot
    /// dials): hop 0, deadline three connect timeouts out — the same horizon
    /// the per-candidate dial timeout and the REALITY setup deadline already
    /// use, so a leg entered this way is bounded exactly as its caller is.
    ///
    /// Public because the control plane (another crate) roots its dial race
    /// here; the leg-local helpers stay crate-private.
    pub fn root(connect_timeout: Duration) -> Self {
        Self {
            hop: 0,
            deadline: tokio::time::Instant::now() + connect_timeout * 3,
        }
    }

    /// A root context on a deadline the caller already owns: hop 0, the
    /// caller's overall dial deadline. The control plane roots its race
    /// here, so every leg of the race shares the one deadline the race
    /// itself is bounded by.
    pub fn root_at(deadline: tokio::time::Instant) -> Self {
        Self { hop: 0, deadline }
    }

    /// The context the next leg down dials with: one hop further out, the
    /// same deadline.
    pub(crate) fn child(&self) -> Self {
        Self {
            hop: self.hop + 1,
            deadline: self.deadline,
        }
    }

    /// What this leg may still wait: the nominal timeout, capped at the time
    /// left on the dial — upstream's `budget()` formula, verbatim.
    pub(crate) fn budget(&self, connect_timeout: Duration) -> Duration {
        connect_timeout.min(
            self.deadline
                .saturating_duration_since(tokio::time::Instant::now()),
        )
    }
}

/// Which group member carries a detour, on each network a MASQUE tunnel can be
/// dialled on. The tunnel cache compares the whole signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CarrierSignature {
    pub tcp: Option<uuid::Uuid>,
    pub udp: Option<uuid::Uuid>,
}

/// Read a group's current carrier without advancing its selection state.
fn peek_carrier(manager: &GroupManager, name: &str, domain: ProbeDomain) -> Option<uuid::Uuid> {
    manager
        .peek_selection_plan_for_domain(name, domain, IpVersion::V4)
        .nodes
        .first()
        .map(|node| node.id)
}

/// Resolve a `host:port` pair to every address a detour can dial, in answer order.
///
/// The detour is dialled by address, so the name has to be resolved here
/// rather than inside the detour node: only this end knows which host the
/// node's traffic is actually for.
///
/// The lookup goes through the bootstrap resolver, the same path every
/// direct server dial takes (`connect_marked`): libc NSS resolution is
/// deliberately not used anywhere in the control plane, and a detoured
/// node's hostname must not resolve differently from an undetoured one.
///
/// Every address comes back so the caller can race them the way a direct dial
/// does: betting the whole dial on the first answer strands the node when
/// that one address is dead while a later one answers.
pub async fn resolve_endpoints(address: &str) -> anyhow::Result<Vec<SocketAddr>> {
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("endpoint {address} is not a host:port pair"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow::anyhow!("endpoint {address} has a bad port"))?;
    // The resolver future is large; box it so callers that compose this dial
    // into deep async stacks do not blow the crate recursion limit while the
    // compiler computes nested future layouts (same trick `connect_marked`
    // uses for its flow-observed resolution).
    let resolution = Box::pin(crate::bootstrap::resolve(host));
    let ips = resolution.await?;
    if ips.is_empty() {
        anyhow::bail!("endpoint {address} resolved to nothing");
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// What the operator named: one node, or a group that picks one.
///
/// A group is resolved at dial time rather than at bind time. That is the
/// point of naming one — the front follows the group's current choice, so a
/// selector the operator has just switched, or a fallback that has failed over
/// since the last reload, carries the next dial without a reload of its own.
enum DetourTarget {
    Node(uuid::Uuid),
    Group {
        name: String,
        manager: Arc<GroupManager>,
    },
}

/// The node this one dials through, pinned to the generation that built it.
///
/// Dials stay inside that generation: a retired one refuses them, and the node
/// is rebuilt with the next.
pub struct DetourPath {
    proxies: Arc<ProxyRegistry>,
    generation: Arc<OutboundRuntimeRegistry>,
    target: DetourTarget,
    /// Whether the node riding this path is itself MASQUE. A node target is
    /// judged when it is bound, and again at dial time for a group detour
    /// naming a node; a group gives no answer until the dial asks.
    rider_is_masque: bool,
}

impl std::fmt::Debug for DetourPath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("DetourPath");
        match &self.target {
            DetourTarget::Node(node_id) => debug.field("node_id", node_id),
            DetourTarget::Group { name, .. } => debug.field("group", name),
        };
        debug.finish_non_exhaustive()
    }
}

impl DetourPath {
    /// Pin a detour to the generation whose node set named it.
    ///
    /// The rider comes along because the pair cannot be judged from the
    /// target alone: a MASQUE rider must not nest tunnels through a MASQUE
    /// front, and a node target is only judged at bind time for a node's own
    /// detour, not for a group detour naming a node.
    pub fn new(
        proxies: Arc<ProxyRegistry>,
        generation: Arc<OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        rider: NodeProtocol,
    ) -> Self {
        Self {
            proxies,
            generation,
            target: DetourTarget::Node(node_id),
            rider_is_masque: rider == NodeProtocol::Masque,
        }
    }

    /// Pin a detour to a group, resolved on each dial to whichever node the
    /// group then picks for that network.
    ///
    /// The rider's protocol comes along because the pair cannot be judged
    /// before the group answers.
    pub fn to_group(
        proxies: Arc<ProxyRegistry>,
        generation: Arc<OutboundRuntimeRegistry>,
        name: &str,
        manager: Arc<GroupManager>,
        rider: NodeProtocol,
    ) -> Self {
        Self {
            proxies,
            generation,
            target: DetourTarget::Group {
                name: name.to_string(),
                manager,
            },
            rider_is_masque: rider == NodeProtocol::Masque,
        }
    }

    /// A stable name for the logical path this detour takes.
    ///
    /// Something a node owns one of — a MASQUE tunnel, say — has to be one
    /// per path rather than one per node, because the one that was opened
    /// over this path is not the one a flow on another path may use. A group
    /// is keyed by name: which member carries it is resolved per dial, so the
    /// owner of a long-lived resource compares `carrier_id` as well before
    /// reusing the one it built for a previous member.
    pub(crate) fn key(&self) -> String {
        match &self.target {
            DetourTarget::Node(node_id) => format!("node:{node_id}"),
            DetourTarget::Group { name, .. } => format!("group:{name}"),
        }
    }

    /// A human name for what this path points at, for error reports that
    /// fail before any front is chosen: the group name, or the node's name.
    /// What this path names — a node's name or a group's name — for messages
    /// that do not care which kind it is.
    pub fn target_description(&self) -> String {
        match &self.target {
            DetourTarget::Node(node_id) => self
                .generation
                .get(node_id)
                .map(|runtime| runtime.node.name.clone())
                .unwrap_or_else(|| format!("node:{node_id}")),
            DetourTarget::Group { name, .. } => name.clone(),
        }
    }

    /// The member carrying this path on each network, read without advancing
    /// group state (round-robin cursors, URLTest caches, marks).
    ///
    /// A MASQUE tunnel is not like an ordinary stream: it dials its server
    /// once and every later flow rides that same carrier. A group's current
    /// member can therefore change while the tunnel is still alive, and the
    /// cache must notice that the tunnel belongs to the old front.
    /// `resolve_udp_carrier` selects with `ProbeDomain::DataUdp` while a TCP dial uses
    /// `Tcp`, so both have to take part in that comparison.
    pub(crate) fn carrier_signature(&self) -> CarrierSignature {
        match &self.target {
            DetourTarget::Node(node_id) => CarrierSignature {
                tcp: Some(*node_id),
                udp: Some(*node_id),
            },
            DetourTarget::Group { name, manager } => CarrierSignature {
                tcp: peek_carrier(manager, name, ProbeDomain::Tcp),
                udp: peek_carrier(manager, name, ProbeDomain::DataUdp),
            },
        }
    }

    /// The node that carries this dial, for this network.
    ///
    /// A group is selected once per dial, not once per attempted address:
    /// callers racing addresses resolve first and dial every attempt
    /// through the node that came back, so one dial is one selection.
    pub(crate) fn resolve(&self, domain: ProbeDomain) -> anyhow::Result<uuid::Uuid> {
        match &self.target {
            DetourTarget::Node(node_id) => {
                // A group detour naming a node is judged here, at dial time:
                // the bind-time check only covers a node's own detour. A
                // front the generation no longer holds stays pass-through;
                // the dial fails on it later, as before.
                if self.rider_is_masque
                    && let Some(runtime) = self.generation.get(node_id)
                    && runtime.node.protocol() == NodeProtocol::Masque
                {
                    anyhow::bail!(
                        "detour node {:?} is MASQUE and would nest tunnels",
                        self.target_description()
                    );
                }
                Ok(*node_id)
            }
            DetourTarget::Group { name, manager } => {
                let node = manager
                    .select_node_for_domain(name, domain, IpVersion::V4)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "detour group {name:?} has no node that can carry this dial"
                        )
                    })?;
                if self.rider_is_masque && node.protocol() == NodeProtocol::Masque {
                    anyhow::bail!(
                        "detour group {name:?} selected {:?}, which is MASQUE and would nest \
                         tunnels",
                        node.name
                    );
                }
                Ok(node.id)
            }
        }
    }

    /// The front that carries this UDP dial, screened before dialing.
    ///
    /// A group front is picked from the group's ordered DataUdp plan: the
    /// first member passing the composed UDP screen (front capability,
    /// liveness, and target port policy). A front that cannot hand the rider
    /// a working UDP transport is skipped for the next member; when none
    /// passes, the dial fails here instead of burning the dial timeout on a
    /// front that was never going to answer.
    ///
    /// One dial resolves once: the plan is taken a single time, so one dial
    /// is one selection even when several members are screened.
    pub(crate) fn resolve_udp_carrier(&self, target: SocketAddr) -> anyhow::Result<uuid::Uuid> {
        match &self.target {
            DetourTarget::Node(node_id) => {
                // No GroupManager on a node-target path, so liveness is not
                // screened here; the static capability and port policy are,
                // and a dial failure still teaches the alive set.
                let runtime = self.generation.get(node_id).ok_or_else(|| {
                    anyhow::anyhow!(
                        "detour node {node_id} is not in the captured runtime generation"
                    )
                })?;
                let front = &runtime.node;
                // The pair is judged before capability: a MASQUE rider must
                // not nest tunnels through a MASQUE front, the same ban the
                // group branch enforces by skipping the front.
                if self.rider_is_masque && front.protocol() == NodeProtocol::Masque {
                    anyhow::bail!(
                        "detour node {:?} is MASQUE and would nest tunnels",
                        front.name
                    );
                }
                if !crate::descriptor::node_carries_udp(front)
                    || !crate::descriptor::udp_target_allowed(front, target.port())
                {
                    anyhow::bail!("{}", udp_carry_context(target));
                }
                Ok(*node_id)
            }
            DetourTarget::Group { name, manager } => {
                let plan =
                    manager.selection_plan_for_domain(name, ProbeDomain::DataUdp, IpVersion::V4);
                if plan.nodes.is_empty() {
                    anyhow::bail!("detour group {name:?} has no node that can carry this dial");
                }
                for front in plan.nodes {
                    if self.rider_is_masque && front.protocol() == NodeProtocol::Masque {
                        continue;
                    }
                    if manager.front_carries_udp_for(front, target.port()) {
                        return Ok(front.id);
                    }
                }
                anyhow::bail!("{}", udp_carry_context(target));
            }
        }
    }

    /// Open a stream to `target` through the detour node.
    ///
    /// A detour that cannot carry the stream fails the dial. Falling back to
    /// the direct path would send traffic out of the real interface without
    /// saying so, which is worse than a node that is simply down.
    pub async fn connect(
        &self,
        target: SocketAddr,
        timeout: Duration,
        ctx: &DetourDialCtx,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let node_id = self
            .resolve(ProbeDomain::Tcp)
            .map_err(|error| self.wrap_setup_error(error, ctx.hop))?;
        self.connect_via(node_id, target, timeout, ctx).await
    }

    /// Wrap a front dial failure per the leg rules: an error that already
    /// names its hop, or a target refusal, passes through untouched; anything
    /// else is this leg's failure, tagged with its hop and its front.
    fn wrap_leg_error(
        &self,
        error: anyhow::Error,
        hop: usize,
        node_id: uuid::Uuid,
    ) -> anyhow::Error {
        if crate::proxy::failed_hop(&error).is_some() || crate::proxy::target_failure(&error) {
            return error;
        }
        let node_name = self
            .generation
            .get(&node_id)
            .map(|runtime| runtime.node.name.clone())
            .unwrap_or_else(|| node_id.to_string());
        crate::proxy::DetourHopFailure {
            hop,
            node: Some(node_id),
            node_name,
            error,
        }
        .into()
    }

    /// Wrap a failure that happened before any front was chosen: the leg
    /// never started, so there is no node to blame, but the hop still says
    /// where in the chain the setup gave up.
    pub(crate) fn wrap_setup_error(&self, error: anyhow::Error, hop: usize) -> anyhow::Error {
        if crate::proxy::failed_hop(&error).is_some() {
            return error;
        }
        crate::proxy::DetourHopFailure {
            hop,
            node: None,
            node_name: self.target_description(),
            error,
        }
        .into()
    }

    /// Open a stream to `target` through the already-resolved front node.
    ///
    /// This is the one TCP leg point: `connect` and `connect_raced` both
    /// funnel through here, so the depth cap, the shared-deadline budget and
    /// the hop tagging each live in exactly one place. The leg dial is
    /// wrapped in its budget as a hard timeout — the timeout parameter alone
    /// cannot bound a front that accepts the connection and then goes silent
    /// (a SOCKS5 handshake, for one, has fixed per-step timeouts of its own).
    pub(crate) async fn connect_via(
        &self,
        node_id: uuid::Uuid,
        target: SocketAddr,
        timeout: Duration,
        ctx: &DetourDialCtx,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        if ctx.hop >= MAX_DETOUR_HOPS {
            anyhow::bail!(crate::proxy::DetourHopFailure {
                hop: ctx.hop,
                node: None,
                node_name: self.target_description(),
                error: anyhow::anyhow!("detour depth exceeds {MAX_DETOUR_HOPS}"),
            });
        }
        let budget = ctx.budget(timeout);
        let timed_out = || {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("detour leg dial timed out after {budget:?}"),
            )
        };
        if budget.is_zero() {
            return Err(self.wrap_leg_error(timed_out().into(), ctx.hop, node_id));
        }
        let child = ctx.child();
        let dial = self.proxies.dial_runtime_ctx(
            Arc::clone(&self.generation),
            node_id,
            target,
            None,
            budget,
            &child,
        );
        let stream = match tokio::time::timeout(budget, dial).await {
            Ok(result) => result.map_err(|error| self.wrap_leg_error(error, ctx.hop, node_id))?,
            Err(_elapsed) => {
                return Err(self.wrap_leg_error(timed_out().into(), ctx.hop, node_id));
            }
        };
        Ok(stream.stream)
    }

    /// Open a stream through the detour to the first of `endpoints` that
    /// answers, racing them the way a direct dial races resolved addresses.
    /// The winning address comes back with the stream: a caller that has to
    /// re-dial the same peer (REALITY) must reuse it, not resolve again and
    /// risk landing on a different first answer.
    ///
    /// The front is resolved once for the whole race: a group front selected
    /// per attempt would burn one round-robin turn per address tried, and
    /// the attempts could ride different fronts.
    pub(crate) async fn connect_raced(
        &self,
        endpoints: &[SocketAddr],
        timeout: Duration,
        ctx: &DetourDialCtx,
    ) -> anyhow::Result<(Box<dyn AsyncReadWrite>, SocketAddr)> {
        let node_id = self
            .resolve(ProbeDomain::Tcp)
            .map_err(|error| self.wrap_setup_error(error, ctx.hop))?;
        crate::address_race::race_resolved_addrs(endpoints, |endpoint| {
            let this = self;
            let ctx = *ctx;
            async move {
                this.connect_via(node_id, endpoint, timeout, &ctx)
                    .await
                    .map(|stream| (stream, endpoint))
            }
        })
        .await
        .ok_or_else(|| {
            self.wrap_setup_error(anyhow::anyhow!("no resolved address to dial"), ctx.hop)
        })?
    }

    /// Open a framed UDP transport to `target` through the already-resolved
    /// front node. Callers racing addresses resolve the front once and hand
    /// it here, so one dial is one group selection.
    pub(crate) async fn connect_udp_via(
        &self,
        node_id: uuid::Uuid,
        target: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
        ctx: &DetourDialCtx,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        if ctx.hop >= MAX_DETOUR_HOPS {
            anyhow::bail!(crate::proxy::DetourHopFailure {
                hop: ctx.hop,
                node: None,
                node_name: self.target_description(),
                error: anyhow::anyhow!("detour depth exceeds {MAX_DETOUR_HOPS}"),
            });
        }
        let budget = ctx.budget(timeout);
        let timed_out = || {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("detour leg dial timed out after {budget:?}"),
            )
        };
        if budget.is_zero() {
            return Err(self.wrap_leg_error(timed_out().into(), ctx.hop, node_id));
        }
        let child = ctx.child();
        let dial = self.proxies.dial_udp_transport_runtime_ctx(
            Arc::clone(&self.generation),
            node_id,
            target,
            target_domain,
            budget,
            &child,
        );
        match tokio::time::timeout(budget, dial).await {
            Ok(result) => result.map_err(|error| self.wrap_leg_error(error, ctx.hop, node_id)),
            Err(_elapsed) => Err(self.wrap_leg_error(timed_out().into(), ctx.hop, node_id)),
        }
    }
}

/// Wrap a named-but-unbound detour refusal as a setup failure of this leg:
/// the dial never started, so there is no front to blame, but the hop still
/// says where in the chain the setup gave up.
pub(crate) fn wrap_unbound_detour(error: anyhow::Error, node: &Node, hop: usize) -> anyhow::Error {
    crate::proxy::DetourHopFailure {
        hop,
        node: None,
        node_name: node.detour_name().unwrap_or("detour").to_string(),
        error,
    }
    .into()
}

/// Open the connection to a node's own server: through its detour when the
/// node names one, and to the real network when it does not.
///
/// Every protocol that reaches its server over a socket of its own has to come
/// through here rather than connecting directly. One that connects directly
/// ignores a detour the operator configured and sends the node's traffic out
/// of the real interface, which looks exactly like an ordinary connection —
/// the one outcome this feature exists to prevent.
pub(crate) async fn connect_server(
    node: &Node,
    detour: Option<&DetourPath>,
    connect_timeout: Duration,
    ctx: &DetourDialCtx,
) -> anyhow::Result<crate::transport_quality::tcp::Carrier> {
    ensure_bound(node, detour).map_err(|error| wrap_unbound_detour(error, node, ctx.hop))?;
    let address = crate::proxy::transport::endpoint_address(node);
    let Some(path) = detour else {
        return Ok(crate::transport_quality::tcp::Carrier::Socket(
            crate::util::connect_outbound(&address, connect_timeout).await?,
        ));
    };
    let endpoints = resolve_endpoints(&address)
        .await
        .map_err(|error| path.wrap_setup_error(error, ctx.hop))?;
    let (stream, _) = path
        .connect_raced(&endpoints, connect_timeout, ctx)
        .await
        .map_err(|error| {
            let context = format!(
                "node {}: detour could not reach {address}: {error}",
                node.name
            );
            error.context(context)
        })?;
    Ok(crate::transport_quality::tcp::Carrier::Chained(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn node_named(name: &str) -> Node {
        Node {
            name: name.to_string(),
            host: "example.com".to_string(),
            address: "example.com:443".to_string(),
            port: 443,
            ..Default::default()
        }
    }

    /// A node that names a detour it does not have must fail its dial rather
    /// than quietly take the direct path: the operator asked for the traffic to
    /// leave through another node.
    #[test]
    fn a_named_detour_without_a_binding_refuses_the_dial() {
        let mut node = node_named("back");
        node.detour = Some("front".into());
        let error = ensure_bound(&node, None).unwrap_err().to_string();
        assert!(
            error.contains("is not bound in this generation") && error.contains("back"),
            "{error}"
        );
    }

    #[test]
    fn a_node_on_its_own_path_needs_no_binding() {
        ensure_bound(&node_named("plain"), None).unwrap();
    }

    /// The check is about the binding, not the name: with one bound the dial
    /// proceeds however it was named.
    #[test]
    fn a_bound_detour_satisfies_the_check() {
        let generation = Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::new()),
            Arc::clone(&generation),
            uuid::Uuid::new_v4(),
            NodeProtocol::SS,
        );
        let mut node = node_named("back");
        node.detour = Some("front".into());
        ensure_bound(&node, Some(&path)).unwrap();
    }

    /// The registry carries no group: nothing on the dial path can resolve one,
    /// which is why configuration drops those names before they get this far.
    #[test]
    fn the_path_is_pinned_to_one_node() {
        let generation = Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap());
        let node_id = uuid::Uuid::new_v4();
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::new()),
            generation,
            node_id,
            NodeProtocol::Trojan,
        );
        assert!(
            format!("{path:?}").contains(&node_id.to_string()),
            "the debug form names the node it rides: {path:?}"
        );
    }

    fn group_path(name: &str) -> DetourPath {
        DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            name,
            Arc::new(GroupManager::new(&[], &[])),
            NodeProtocol::Trojan,
        )
    }

    /// A group detour has no node to name, so it names the group instead.
    #[test]
    fn a_group_detour_names_the_group_it_resolves() {
        let path = group_path("fronts");
        assert!(
            format!("{path:?}").contains("fronts"),
            "the debug form names the group: {path:?}"
        );
    }

    /// A group that can produce nothing refuses the dial. Sending it on its own
    /// path would be indistinguishable from a node with no detour at all.
    #[test]
    fn a_group_with_no_member_refuses_to_carry_the_dial() {
        let path = group_path("empty");
        let error = path
            .resolve(ProbeDomain::Tcp)
            .expect_err("an empty group carries nothing")
            .to_string();
        assert!(error.contains("empty"), "{error}");
    }

    /// A MASQUE tunnel is a long-lived carrier, so its owner must see the
    /// front it was opened over change. Keying the tunnel by group name alone
    /// used to hand every later flow the old member's connection until a full
    /// restart — even after a reload had already switched the front.
    #[test]
    fn a_switched_front_changes_the_reported_carrier() {
        use honk_config::node::{Group, GroupPolicy};

        let first = uuid::Uuid::new_v4();
        let second = uuid::Uuid::new_v4();
        let nodes = vec![
            Node {
                id: first,
                name: "front-a".into(),
                ..Default::default()
            },
            Node {
                id: second,
                name: "front-b".into(),
                ..Default::default()
            },
        ];
        let group = Group {
            name: "fronts".into(),
            policy: GroupPolicy::Selector,
            nodes: vec![first, second],
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::new(&[group], &nodes));
        let path = DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            "fronts",
            Arc::clone(&manager),
            NodeProtocol::Trojan,
        );

        assert_eq!(path.carrier_signature().tcp, Some(first));
        manager
            .set_selector_choice("fronts", "front-b", crate::group::SelectorNetworks::Both)
            .unwrap();
        assert_eq!(path.carrier_signature().tcp, Some(second));
    }

    /// A VLESS front that refuses UDP to 443 is screened out for 443 but not
    /// for 53: the port policy is part of the UDP screen, so a group detour
    /// must try the next member instead of burning the dial timeout on a
    /// front that was never going to answer.
    #[test]
    fn udp_carrier_skips_a_front_that_refuses_the_target_port() {
        use honk_config::node::{Group, GroupPolicy, Udp443Policy, VlessMultiplex};

        let mut reject = Node::from_share_link(
            "vless://00000000-0000-0000-0000-000000000002@127.0.0.1:443#vless-reject",
        )
        .unwrap();
        reject.vless_mut().unwrap().multiplex = VlessMultiplex::xray(8, 0, Udp443Policy::Reject);
        reject.id = reject.derive_id();
        let socks = Node::from_share_link("socks5://127.0.0.1:1080#socks").unwrap();
        let nodes = vec![reject.clone(), socks.clone()];
        let group = Group {
            name: "fronts".into(),
            policy: GroupPolicy::URLTest,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::new(std::slice::from_ref(&group), &nodes));
        // A cold URLTest plan lists every eligible leaf in declaration
        // order, so the screened-out front is provably first.
        let plan = manager.selection_plan_for_domain("fronts", ProbeDomain::DataUdp, IpVersion::V4);
        assert_eq!(
            plan.nodes.iter().map(|node| node.id).collect::<Vec<_>>(),
            vec![reject.id, socks.id]
        );
        let path = DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            "fronts",
            Arc::clone(&manager),
            NodeProtocol::Hysteria2,
        );
        assert_eq!(
            path.resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
                .unwrap(),
            socks.id,
            "the 443-rejecting front is skipped for the next member"
        );
        assert_eq!(
            path.resolve_udp_carrier("1.2.3.4:53".parse().unwrap())
                .unwrap(),
            reject.id,
            "the same front carries UDP to a port it allows"
        );
    }

    /// When every member is screened out the dial fails at resolution, with
    /// the same wording a failed dial reports — only sooner. An empty group
    /// keeps the older wording: nothing was screened, there was nothing.
    #[test]
    fn udp_carrier_fails_fast_when_no_member_can_carry_it() {
        use honk_config::node::{Group, GroupPolicy, Udp443Policy, VlessMultiplex};

        let mut reject = Node::from_share_link(
            "vless://00000000-0000-0000-0000-000000000002@127.0.0.1:443#vless-reject",
        )
        .unwrap();
        reject.vless_mut().unwrap().multiplex = VlessMultiplex::xray(8, 0, Udp443Policy::Reject);
        reject.id = reject.derive_id();
        let group = Group {
            name: "fronts".into(),
            policy: GroupPolicy::URLTest,
            nodes: vec![reject.id],
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::new(
            std::slice::from_ref(&group),
            std::slice::from_ref(&reject),
        ));
        let path = DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            "fronts",
            Arc::clone(&manager),
            NodeProtocol::Hysteria2,
        );
        let error = path
            .resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
            .expect_err("no member can carry UDP to 443")
            .to_string();
        assert!(
            error.contains("detour could not carry UDP to 1.2.3.4:443"),
            "{error}"
        );

        let empty = DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            "empty",
            Arc::new(GroupManager::new(&[], &[])),
            NodeProtocol::Hysteria2,
        );
        let error = empty
            .resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
            .expect_err("an empty group carries nothing")
            .to_string();
        assert!(
            error.contains("has no node that can carry this dial"),
            "{error}"
        );
    }

    /// A MASQUE rider must not nest tunnels: a MASQUE front is skipped for
    /// the next member, and when it is the only member the dial fails fast.
    #[test]
    fn udp_carrier_skips_a_masque_front_for_a_masque_rider() {
        use honk_config::node::{Group, GroupPolicy, MasqueConfig, OutboundConfig};

        let masque = Node {
            name: "masque-front".into(),
            address: "127.0.0.1:443".into(),
            host: "127.0.0.1".into(),
            port: 443,
            outbound: OutboundConfig::Masque(MasqueConfig {
                network: Some("quic".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let masque = {
            let mut node = masque;
            node.id = node.derive_id();
            node
        };
        let socks = Node::from_share_link("socks5://127.0.0.1:1080#socks").unwrap();
        let nodes = vec![masque.clone(), socks.clone()];
        let group = Group {
            name: "fronts".into(),
            policy: GroupPolicy::URLTest,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::new(std::slice::from_ref(&group), &nodes));
        let path = DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            "fronts",
            Arc::clone(&manager),
            NodeProtocol::Masque,
        );
        assert_eq!(
            path.resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
                .unwrap(),
            socks.id,
            "a MASQUE front is skipped, not nested"
        );

        let only_masque = Group {
            name: "only-masque".into(),
            policy: GroupPolicy::URLTest,
            nodes: vec![masque.id],
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::new(
            std::slice::from_ref(&only_masque),
            std::slice::from_ref(&masque),
        ));
        let path = DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            "only-masque",
            Arc::clone(&manager),
            NodeProtocol::Masque,
        );
        let error = path
            .resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
            .expect_err("a lone MASQUE front cannot carry a MASQUE rider")
            .to_string();
        assert!(
            error.contains("detour could not carry UDP to 1.2.3.4:443"),
            "{error}"
        );
    }

    /// A node front has no next member, so the nest ban is a refusal, not a
    /// skip: a MASQUE front for a MASQUE rider fails the UDP dial here.
    #[test]
    fn udp_carrier_refuses_a_masque_node_front_for_a_masque_rider() {
        let masque = masque_node("masque-front");
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&masque)).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::new()),
            Arc::clone(&generation),
            masque.id,
            NodeProtocol::Masque,
        );
        let error = path
            .resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
            .expect_err("a MASQUE node front cannot carry a MASQUE rider")
            .to_string();
        assert!(
            error.contains("would nest tunnels"),
            "the refusal names the nest ban: {error}"
        );

        let trojan_rider = DetourPath::new(
            Arc::new(ProxyRegistry::new()),
            Arc::clone(&generation),
            masque.id,
            NodeProtocol::Trojan,
        );
        assert_eq!(
            trojan_rider
                .resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
                .unwrap(),
            masque.id,
            "a non-MASQUE rider still uses the MASQUE front"
        );

        let socks = Node::from_share_link("socks5://127.0.0.1:1080#socks").unwrap();
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&socks)).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::new()),
            Arc::clone(&generation),
            socks.id,
            NodeProtocol::Masque,
        );
        assert_eq!(
            path.resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
                .unwrap(),
            socks.id,
            "a MASQUE rider still uses a non-MASQUE front"
        );
    }

    /// The TCP arm of the same ban: a MASQUE node front for a MASQUE rider
    /// refuses at resolution, before any dial.
    #[test]
    fn tcp_resolve_refuses_a_masque_node_front_for_a_masque_rider() {
        let masque = masque_node("masque-front");
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&masque)).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::new()),
            Arc::clone(&generation),
            masque.id,
            NodeProtocol::Masque,
        );
        let error = path
            .resolve(ProbeDomain::Tcp)
            .expect_err("a MASQUE node front cannot carry a MASQUE rider")
            .to_string();
        assert!(
            error.contains("would nest tunnels"),
            "the refusal names the nest ban: {error}"
        );

        let trojan_rider = DetourPath::new(
            Arc::new(ProxyRegistry::new()),
            Arc::clone(&generation),
            masque.id,
            NodeProtocol::Trojan,
        );
        assert_eq!(
            trojan_rider.resolve(ProbeDomain::Tcp).unwrap(),
            masque.id,
            "a non-MASQUE rider still uses the MASQUE front"
        );
    }

    /// The group-branch TCP arm, the last untested nest arm: a group whose
    /// selected front is MASQUE refuses a MASQUE rider at resolution.
    #[test]
    fn tcp_resolve_refuses_a_masque_group_front_for_a_masque_rider() {
        use honk_config::node::{Group, GroupPolicy};

        let masque = masque_node("masque-front");
        let group = Group {
            name: "fronts".into(),
            policy: GroupPolicy::URLTest,
            nodes: vec![masque.id],
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::new(
            std::slice::from_ref(&group),
            std::slice::from_ref(&masque),
        ));
        let path = DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            "fronts",
            Arc::clone(&manager),
            NodeProtocol::Masque,
        );
        let error = path
            .resolve(ProbeDomain::Tcp)
            .expect_err("a MASQUE group front cannot carry a MASQUE rider")
            .to_string();
        assert!(
            error.contains("would nest tunnels"),
            "the refusal names the nest ban: {error}"
        );
    }

    /// A node front has no next member: a screened-out front fails the dial
    /// at resolution, a capable one is returned as-is.
    #[test]
    fn udp_carrier_screens_a_single_node_front() {
        use honk_config::node::{Udp443Policy, VlessMultiplex};

        let mut reject = Node::from_share_link(
            "vless://00000000-0000-0000-0000-000000000002@127.0.0.1:443#vless-reject",
        )
        .unwrap();
        reject.vless_mut().unwrap().multiplex = VlessMultiplex::xray(8, 0, Udp443Policy::Reject);
        reject.id = reject.derive_id();
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&reject)).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::new()),
            Arc::clone(&generation),
            reject.id,
            NodeProtocol::VLess,
        );
        let error = path
            .resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
            .expect_err("the lone front refuses UDP to 443")
            .to_string();
        assert!(
            error.contains("detour could not carry UDP to 1.2.3.4:443"),
            "{error}"
        );
        assert_eq!(
            path.resolve_udp_carrier("1.2.3.4:53".parse().unwrap())
                .unwrap(),
            reject.id
        );

        let socks = Node::from_share_link("socks5://127.0.0.1:1080#socks").unwrap();
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&socks)).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::new()),
            Arc::clone(&generation),
            socks.id,
            NodeProtocol::Socks5,
        );
        assert_eq!(
            path.resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
                .unwrap(),
            socks.id
        );
    }

    /// An SS front that names its own detour cannot carry UDP as a detour
    /// front — its leaf refuses the dial — so the screen skips it for the
    /// next member. A front naming `direct`, or none at all, still carries.
    #[test]
    fn udp_carrier_skips_a_front_naming_its_own_detour() {
        use honk_config::node::{Group, GroupPolicy};

        let socks = Node::from_share_link("socks5://127.0.0.1:1080#socks").unwrap();
        let resolve = |front: Node| {
            let nodes = vec![front, socks.clone()];
            let group = Group {
                name: "fronts".into(),
                policy: GroupPolicy::URLTest,
                nodes: nodes.iter().map(|node| node.id).collect(),
                ..Default::default()
            };
            let manager = Arc::new(GroupManager::new(std::slice::from_ref(&group), &nodes));
            let path = DetourPath::to_group(
                Arc::new(ProxyRegistry::new()),
                Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
                "fronts",
                Arc::clone(&manager),
                NodeProtocol::Hysteria2,
            );
            path.resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
        };

        let mut ss =
            Node::from_share_link("ss://aes-128-gcm:test-password@127.0.0.1:8388#ss-a").unwrap();
        ss.detour = Some("socks".into());
        ss.id = ss.derive_id();
        assert_eq!(
            resolve(ss).unwrap(),
            socks.id,
            "the SS front naming a detour is skipped for the next member"
        );

        let mut ss_direct =
            Node::from_share_link("ss://aes-128-gcm:test-password@127.0.0.1:8388#ss-a").unwrap();
        ss_direct.detour = Some("direct".into());
        ss_direct.id = ss_direct.derive_id();
        assert_eq!(
            resolve(ss_direct.clone()).unwrap(),
            ss_direct.id,
            "naming `direct` is no detour, so the front still carries"
        );

        let ss_plain =
            Node::from_share_link("ss://aes-128-gcm:test-password@127.0.0.1:8388#ss-a").unwrap();
        assert_eq!(
            resolve(ss_plain.clone()).unwrap(),
            ss_plain.id,
            "an SS front with no detour still carries"
        );
    }

    /// When the only member is screened out for naming its own detour the
    /// dial fails at resolution, with the same wording as any other screened
    /// front — only sooner.
    #[test]
    fn udp_carrier_fails_fast_when_the_only_front_names_a_detour() {
        use honk_config::node::{Group, GroupPolicy};

        let mut ss =
            Node::from_share_link("ss://aes-128-gcm:test-password@127.0.0.1:8388#ss-a").unwrap();
        ss.detour = Some("front".into());
        ss.id = ss.derive_id();
        let group = Group {
            name: "fronts".into(),
            policy: GroupPolicy::URLTest,
            nodes: vec![ss.id],
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::new(
            std::slice::from_ref(&group),
            std::slice::from_ref(&ss),
        ));
        let path = DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            "fronts",
            Arc::clone(&manager),
            NodeProtocol::Hysteria2,
        );
        let error = path
            .resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
            .expect_err("no member can carry UDP past its own detour")
            .to_string();
        assert!(
            error.contains("detour could not carry UDP to 1.2.3.4:443"),
            "{error}"
        );
    }

    /// Same skip as T1 for the other leaf-guarded protocol: a SOCKS5 front
    /// naming its own detour is skipped for the next member.
    #[test]
    fn udp_carrier_skips_a_socks5_front_naming_its_own_detour() {
        use honk_config::node::{Group, GroupPolicy};

        let socks = Node::from_share_link("socks5://127.0.0.1:1080#socks").unwrap();
        let mut detoured = Node::from_share_link("socks5://127.0.0.1:1081#socks-detour").unwrap();
        detoured.detour = Some("socks".into());
        detoured.id = detoured.derive_id();
        let nodes = vec![detoured.clone(), socks.clone()];
        let group = Group {
            name: "fronts".into(),
            policy: GroupPolicy::URLTest,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::new(std::slice::from_ref(&group), &nodes));
        let path = DetourPath::to_group(
            Arc::new(ProxyRegistry::new()),
            Arc::new(OutboundRuntimeRegistry::build(&[]).unwrap()),
            "fronts",
            Arc::clone(&manager),
            NodeProtocol::Hysteria2,
        );
        assert_eq!(
            path.resolve_udp_carrier("1.2.3.4:443".parse().unwrap())
                .unwrap(),
            socks.id,
            "the SOCKS5 front naming a detour is skipped for the next member"
        );
    }

    /// Fake DNS wire reply: echo the query, answer with `ips` in the queried family.
    fn fake_dns_response(query: &[u8], ips: &[IpAddr]) -> Vec<u8> {
        let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
        let mut resp = query.to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        let mut count = 0u16;
        for ip in ips {
            let rdata = match (qtype, ip) {
                (1, IpAddr::V4(ip)) => ip.octets().to_vec(),
                (28, IpAddr::V6(ip)) => ip.octets().to_vec(),
                _ => continue,
            };
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(&rdata);
            count += 1;
        }
        resp[6..8].copy_from_slice(&count.to_be_bytes());
        resp
    }

    /// Loopback TCP DNS stub: A answers `[dead, live]` in that order, AAAA
    /// answers nothing. UDP is unusable in this sandbox, so the stub speaks
    /// DNS over TCP (length-prefixed messages).
    async fn spawn_tcp_dns_stub(dead: Ipv4Addr, live: Ipv4Addr) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    loop {
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u16::from_be_bytes(len_buf) as usize;
                        let mut query = vec![0u8; len];
                        if stream.read_exact(&mut query).await.is_err() {
                            break;
                        }
                        let reply =
                            fake_dns_response(&query, &[IpAddr::V4(dead), IpAddr::V4(live)]);
                        if stream
                            .write_all(&(reply.len() as u16).to_be_bytes())
                            .await
                            .is_err()
                        {
                            break;
                        }
                        if stream.write_all(&reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    /// The builtin direct node is the only Direct node the config accepts:
    /// name `direct`, the builtin id, no host or address.
    fn direct_node() -> Node {
        honk_config::config::Config::builtin_direct_node()
    }

    /// A SOCKS5 node dialing the fake server at `server`.
    fn socks5_node(name: &str, server: SocketAddr) -> Node {
        Node {
            name: name.to_string(),
            host: server.ip().to_string(),
            address: server.ip().to_string(),
            port: server.port(),
            outbound: honk_config::node::OutboundConfig::Socks5(Default::default()),
            ..Default::default()
        }
    }

    /// Minimal SOCKS5 server: no-auth greeting, then a CONNECT it proxies
    /// through to the requested address, so a SOCKS5 front can carry a dial
    /// to a loopback listener in tests.
    async fn spawn_fake_socks5() -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    if stream.read_exact(&mut greeting).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; greeting[1] as usize];
                    if stream.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if stream.write_all(&[5, 0]).await.is_err() {
                        return;
                    }
                    let mut head = [0u8; 4];
                    if stream.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let target = match head[3] {
                        1 => {
                            let mut buf = [0u8; 6];
                            if stream.read_exact(&mut buf).await.is_err() {
                                return;
                            }
                            SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3])),
                                u16::from_be_bytes([buf[4], buf[5]]),
                            )
                        }
                        _ => return,
                    };
                    match TcpStream::connect(target).await {
                        Ok(mut upstream) => {
                            if stream
                                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                        }
                        Err(_) => {
                            let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                        }
                    }
                });
            }
        });
        addr
    }

    /// Resolution returns every address in answer order: the dial race needs
    /// the whole set, not just the first answer.
    #[tokio::test]
    async fn resolve_endpoints_returns_every_address_in_answer_order() {
        if crate::bootstrap::run_global_test_in_child(
            "proxy::detour::tests::resolve_endpoints_returns_every_address_in_answer_order",
        ) {
            return;
        }
        let dead = Ipv4Addr::new(127, 0, 0, 2);
        let live = Ipv4Addr::new(127, 0, 0, 1);
        let stub = spawn_tcp_dns_stub(dead, live).await;
        crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
            "tcp://{stub}"
        )));
        let endpoints = resolve_endpoints("back.invalid:8443").await.unwrap();
        crate::bootstrap::set_global(None);
        assert_eq!(
            endpoints,
            vec![
                SocketAddr::new(dead.into(), 8443),
                SocketAddr::new(live.into(), 8443),
            ]
        );
    }

    /// A detour dial must reach a server whose first resolved address refuses
    /// the connection: the dial races every resolved address the way a direct
    /// dial does, instead of betting the whole dial on the first one.
    #[tokio::test]
    async fn detour_dial_races_resolved_addresses() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        if crate::bootstrap::run_global_test_in_child(
            "proxy::detour::tests::detour_dial_races_resolved_addresses",
        ) {
            return;
        }
        let dead = Ipv4Addr::new(127, 0, 0, 2);
        let live = Ipv4Addr::new(127, 0, 0, 1);
        let stub = spawn_tcp_dns_stub(dead, live).await;
        crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
            "tcp://{stub}"
        )));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            buf
        });

        let front = direct_node();
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&front)).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::default_resolver().unwrap()),
            Arc::clone(&generation),
            front.id,
            NodeProtocol::SS,
        );
        let mut back = node_named("back");
        back.host = "back.invalid".to_string();
        back.address = format!("back.invalid:{port}");
        back.port = port;
        back.detour = Some("direct".into());
        back.id = back.derive_id();

        let dialed = connect_server(
            &back,
            Some(&path),
            Duration::from_secs(5),
            &DetourDialCtx::root(Duration::from_secs(5)),
        )
        .await;
        crate::bootstrap::set_global(None);
        let mut carrier = dialed
            .expect("detour dial reaches the live address although the first resolved one refuses");
        carrier.write_all(b"ping").await.unwrap();
        assert_eq!(accepted.await.unwrap(), *b"ping");
    }

    /// One raced dial is one group selection: a LoadBalance front must be
    /// picked once for the whole race, not once per attempted address.
    /// Picking per attempt burns two round-robin turns for one dial, and the
    /// attempts can ride different fronts.
    #[tokio::test]
    async fn detour_group_front_is_selected_once_per_raced_dial() {
        use honk_config::node::{Group, GroupPolicy};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        if crate::bootstrap::run_global_test_in_child(
            "proxy::detour::tests::detour_group_front_is_selected_once_per_raced_dial",
        ) {
            return;
        }
        let dead = Ipv4Addr::new(127, 0, 0, 2);
        let live = Ipv4Addr::new(127, 0, 0, 1);
        let stub = spawn_tcp_dns_stub(dead, live).await;
        crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
            "tcp://{stub}"
        )));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            buf
        });

        // Two SOCKS5 fronts in a LoadBalance group: the round-robin cursor
        // is the observable for how many selections one dial consumed.
        // A Direct front cannot be duplicated — the runtime registry only
        // accepts the one builtin `direct` node — so the fronts are SOCKS5
        // nodes, each served by its own fake server that proxies CONNECTs
        // through. The servers must listen on different ports: a node's
        // derived id covers protocol, host and port, so two fronts on one
        // server would be the same node.
        let socks_a = spawn_fake_socks5().await;
        let socks_b = spawn_fake_socks5().await;
        let mut front_a = socks5_node("socks-a", socks_a);
        front_a.id = front_a.derive_id();
        let mut front_b = socks5_node("socks-b", socks_b);
        front_b.id = front_b.derive_id();
        let fronts = [front_a, front_b];
        let group = Group {
            name: "front".into(),
            policy: GroupPolicy::LoadBalance,
            nodes: fronts.iter().map(|node| node.id).collect(),
            tolerance: 50,
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::new(std::slice::from_ref(&group), &fronts));
        let generation = Arc::new(OutboundRuntimeRegistry::build(&fronts).unwrap());
        let mut back = node_named("back");
        back.host = "back.invalid".to_string();
        back.address = format!("back.invalid:{port}");
        back.port = port;
        back.detour = Some("front".into());
        back.id = back.derive_id();
        let path = DetourPath::to_group(
            Arc::new(ProxyRegistry::default_resolver().unwrap()),
            Arc::clone(&generation),
            "front",
            Arc::clone(&manager),
            back.protocol(),
        );

        let dialed = connect_server(
            &back,
            Some(&path),
            Duration::from_secs(5),
            &DetourDialCtx::root(Duration::from_secs(5)),
        )
        .await;
        crate::bootstrap::set_global(None);
        let mut carrier = dialed.expect(
            "detour dial through a group front reaches the live address although the first resolved one refuses",
        );
        carrier.write_all(b"ping").await.unwrap();
        assert_eq!(accepted.await.unwrap(), *b"ping");
        // The race tried two addresses but the group was selected once: the
        // next pick is the second member, not the first one again.
        assert_eq!(manager.select_node("front").unwrap().name, "socks-b");
    }

    /// A port nothing listens on: bind, take the address, drop the listener.
    async fn closed_port() -> SocketAddr {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    /// A TCP listener that accepts connections and then stays silent forever:
    /// the peer's handshake waits until its own timeout fires.
    async fn spawn_silent_tcp() -> SocketAddr {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _stream = stream;
                    std::future::pending::<()>().await;
                });
            }
        });
        addr
    }

    /// A dial that dies on its front reports the front, not the rider: the
    /// error names hop 0 and the front's id, and a direct dial of the same
    /// node carries no hop tag at all.
    #[tokio::test]
    async fn detour_hop_failure_names_the_failing_front() {
        let mut front = socks5_node("socks-a", closed_port().await);
        front.id = front.derive_id();
        let mut rider = socks5_node("rider", spawn_fake_socks5().await);
        rider.detour = Some("socks-a".into());
        rider.id = rider.derive_id();
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(&[front.clone(), rider.clone()]).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::default_resolver().unwrap()),
            Arc::clone(&generation),
            front.id,
            NodeProtocol::Socks5,
        );

        let error = connect_server(
            &rider,
            Some(&path),
            Duration::from_secs(5),
            &DetourDialCtx::root(Duration::from_secs(5)),
        )
        .await
        .unwrap_err();
        let hop = crate::proxy::failed_hop(&error).expect("a front failure is hop-tagged");
        assert_eq!(hop.hop, 0);
        assert_eq!(hop.node, Some(front.id));
        let text = error.to_string();
        assert!(
            text.contains("detour hop 0") && text.contains("socks-a"),
            "{text}"
        );

        // The same dead node dialled direct carries no hop tag: the tag is a
        // detour-leg fact, not a property of the failure itself.
        let direct = connect_server(
            &front,
            None,
            Duration::from_secs(5),
            &DetourDialCtx::root(Duration::from_secs(5)),
        )
        .await
        .unwrap_err();
        assert!(crate::proxy::failed_hop(&direct).is_none());
    }

    /// A second hop that goes silent fails on the shared deadline, not on the
    /// front's own handshake timeout: the whole two-hop dial returns in well
    /// under the five seconds the silent leg would otherwise burn.
    #[tokio::test]
    async fn detour_second_hop_does_not_wait_out_its_full_timeout() {
        let mut f2 = socks5_node("f2", spawn_silent_tcp().await);
        f2.id = f2.derive_id();
        let mut f1 = socks5_node("f1", spawn_fake_socks5().await);
        f1.detour = Some("f2".into());
        f1.id = f1.derive_id();
        let mut rider = socks5_node("rider", spawn_fake_socks5().await);
        rider.detour = Some("f1".into());
        rider.id = rider.derive_id();
        let generation = Arc::new(
            OutboundRuntimeRegistry::build(&[f1.clone(), f2.clone(), rider.clone()]).unwrap(),
        );
        let proxies = Arc::new(ProxyRegistry::default_resolver().unwrap());
        let path_to_f2 = Arc::new(DetourPath::new(
            Arc::clone(&proxies),
            Arc::clone(&generation),
            f2.id,
            NodeProtocol::Socks5,
        ));
        assert!(generation.bind_detour(f1.id, Arc::clone(&path_to_f2)));
        let path_to_f1 = DetourPath::new(
            proxies,
            Arc::clone(&generation),
            f1.id,
            NodeProtocol::Socks5,
        );

        let started = std::time::Instant::now();
        let error = connect_server(
            &rider,
            Some(&path_to_f1),
            Duration::from_secs(5),
            &DetourDialCtx::root_at(tokio::time::Instant::now() + Duration::from_secs(2)),
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "a silent second hop waited {elapsed:?}"
        );
        let hop = crate::proxy::failed_hop(&error).expect("a silent second hop is hop-tagged");
        assert_eq!(hop.hop, 1);
        assert_eq!(hop.node, Some(f2.id));
        let timed_out = error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
        });
        assert!(
            timed_out,
            "the second hop failed on the shared deadline: {error}"
        );
    }

    /// A Trojan node dialing the fake server at `server`: its UDP control
    /// connection is a TCP stream, so its own detour nests through the TCP leg.
    fn trojan_node(name: &str, server: SocketAddr) -> Node {
        Node {
            name: name.to_string(),
            host: server.ip().to_string(),
            address: server.ip().to_string(),
            port: server.port(),
            outbound: honk_config::node::OutboundConfig::Trojan(Default::default()),
            ..Default::default()
        }
    }

    /// A MASQUE node with no `ip`/`ipv6` configured: dialing it bails at the
    /// ADDRESS_ASSIGN check before any handshake, which is what makes a
    /// refused dial fail fast in tests.
    fn masque_node(name: &str) -> Node {
        let mut node = Node {
            name: name.to_string(),
            address: "127.0.0.1:443".into(),
            host: "127.0.0.1".into(),
            port: 443,
            outbound: honk_config::node::OutboundConfig::Masque(honk_config::node::MasqueConfig {
                network: Some("quic".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    }

    /// A UDP leg at the depth cap refuses before dialling: the cap is a leg
    /// property, not a TCP-only one.
    #[tokio::test]
    async fn detour_udp_depth_cap_rejects_at_four_hops() {
        let mut front = socks5_node("front", closed_port().await);
        front.id = front.derive_id();
        let generation = Arc::new(OutboundRuntimeRegistry::build(&[front.clone()]).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::default_resolver().unwrap()),
            Arc::clone(&generation),
            front.id,
            NodeProtocol::Trojan,
        );
        let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let error = path
            .connect_udp_via(
                front.id,
                target,
                None,
                Duration::from_secs(5),
                &DetourDialCtx {
                    hop: MAX_DETOUR_HOPS,
                    deadline: tokio::time::Instant::now() + Duration::from_secs(5),
                },
            )
            .await
            .unwrap_err();
        let hop = crate::proxy::failed_hop(&error).expect("a cap failure is hop-tagged");
        assert_eq!(hop.hop, MAX_DETOUR_HOPS);
        assert!(
            error.to_string().contains("detour depth exceeds 4"),
            "{error}"
        );
    }

    /// A nested UDP leg shares the caller's deadline: the front's own detour
    /// leg reports hop 1 on the shared deadline instead of restarting the
    /// hop count and the deadline.
    #[tokio::test]
    async fn detour_udp_nested_leg_shares_the_caller_deadline() {
        let mut f2 = socks5_node("f2", spawn_silent_tcp().await);
        f2.id = f2.derive_id();
        let mut f1 = trojan_node("f1", closed_port().await);
        f1.detour = Some("f2".into());
        f1.id = f1.derive_id();
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(&[f1.clone(), f2.clone()]).unwrap());
        let proxies = Arc::new(ProxyRegistry::default_resolver().unwrap());
        let path_to_f2 = Arc::new(DetourPath::new(
            Arc::clone(&proxies),
            Arc::clone(&generation),
            f2.id,
            NodeProtocol::Trojan,
        ));
        assert!(generation.bind_detour(f1.id, Arc::clone(&path_to_f2)));
        let path_to_f1 = DetourPath::new(
            proxies,
            Arc::clone(&generation),
            f1.id,
            NodeProtocol::Trojan,
        );

        let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let started = std::time::Instant::now();
        let error = path_to_f1
            .connect_udp_via(
                f1.id,
                target,
                None,
                Duration::from_secs(5),
                &DetourDialCtx::root_at(tokio::time::Instant::now() + Duration::from_millis(300)),
            )
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1500),
            "a silent nested UDP leg waited {elapsed:?}"
        );
        let hop = crate::proxy::failed_hop(&error).expect("a nested UDP failure is hop-tagged");
        assert_eq!(hop.hop, 1);
        let timed_out = error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
        });
        assert!(
            timed_out,
            "the nested leg failed on the shared deadline: {error}"
        );
    }

    /// An expired deadline fails fast with a hop-tagged timeout and never
    /// dials. A behaviour pin, not an ablation target: `timeout(0, dial)`
    /// would give the same observable outcome, so this pins the outcome,
    /// not the fast path that produces it.
    #[tokio::test]
    async fn detour_udp_zero_budget_fails_fast_without_dialing() {
        let mut front = socks5_node("front", closed_port().await);
        front.id = front.derive_id();
        let generation = Arc::new(OutboundRuntimeRegistry::build(&[front.clone()]).unwrap());
        let path = DetourPath::new(
            Arc::new(ProxyRegistry::default_resolver().unwrap()),
            Arc::clone(&generation),
            front.id,
            NodeProtocol::Trojan,
        );
        let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let error = path
            .connect_udp_via(
                front.id,
                target,
                None,
                Duration::from_secs(5),
                &DetourDialCtx::root_at(tokio::time::Instant::now() - Duration::from_secs(1)),
            )
            .await
            .unwrap_err();
        let hop = crate::proxy::failed_hop(&error).expect("an expired deadline is hop-tagged");
        assert_eq!(hop.hop, 0);
        let timed_out = error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
        });
        assert!(
            timed_out,
            "an expired deadline fails with a timeout: {error}"
        );
    }

    /// A detour that points back at itself fails fast on the depth cap: two
    /// nodes naming each other as detours stop at hop 4, long before the dial
    /// timeout — the cycle never even opens a socket, it just descends.
    #[tokio::test]
    async fn detour_depth_cap_rejects_a_cycle_fast() {
        let mut a = socks5_node("a", spawn_fake_socks5().await);
        a.detour = Some("b".into());
        a.id = a.derive_id();
        let mut b = socks5_node("b", spawn_fake_socks5().await);
        b.detour = Some("a".into());
        b.id = b.derive_id();
        let mut rider = socks5_node("rider", spawn_fake_socks5().await);
        rider.detour = Some("a".into());
        rider.id = rider.derive_id();
        let generation = Arc::new(
            OutboundRuntimeRegistry::build(&[a.clone(), b.clone(), rider.clone()]).unwrap(),
        );
        let proxies = Arc::new(ProxyRegistry::default_resolver().unwrap());
        let path_to_a = Arc::new(DetourPath::new(
            Arc::clone(&proxies),
            Arc::clone(&generation),
            a.id,
            NodeProtocol::Socks5,
        ));
        let path_to_b = Arc::new(DetourPath::new(
            Arc::clone(&proxies),
            Arc::clone(&generation),
            b.id,
            NodeProtocol::Socks5,
        ));
        assert!(generation.bind_detour(a.id, Arc::clone(&path_to_b)));
        assert!(generation.bind_detour(b.id, Arc::clone(&path_to_a)));

        let started = std::time::Instant::now();
        let error = connect_server(
            &rider,
            Some(&path_to_a),
            Duration::from_secs(12),
            &DetourDialCtx::root(Duration::from_secs(12)),
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "a detour cycle burned {elapsed:?}"
        );
        let hop = crate::proxy::failed_hop(&error).expect("a cycle failure is hop-tagged");
        assert_eq!(hop.hop, 4);
        assert!(
            error.to_string().contains("detour depth exceeds 4"),
            "{error}"
        );
    }
}
