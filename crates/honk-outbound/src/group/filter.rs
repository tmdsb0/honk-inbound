//! Candidate capability and liveness filtering before any policy pick.

use super::*;

impl GroupManager {
    /// Whether the built-in direct egress currently has a healthy record for
    /// `ipver`. Without an alive set (uninstrumented tests) nothing can be
    /// judged, so the caller keeps its existing behavior.
    fn direct_family_available(&self, ipver: IpVersion) -> bool {
        match &self.alive_set {
            Some(alive) => alive.direct_family_health(ipver) == Some(true),
            None => true,
        }
    }

    fn node_family_available(
        &self,
        node: &honk_config::node::Node,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> bool {
        match node.protocol() {
            honk_config::types::NodeProtocol::Direct => self.direct_family_available(ipver),
            honk_config::types::NodeProtocol::Block => false,
            _ => self.is_node_selectable_for_domain(node.id, domain, ipver),
        }
    }

    /// Whether a routed outbound name (group tag, bare node name, or builtin
    /// `direct`/`block`) currently has a usable exit for `domain` over
    /// `ipver`. Pure in-memory lookup of the router target and health table;
    /// no network I/O and no selection side effects. Unknown outbound names
    /// return `true` so a missing manager/snapshot never suppresses routing.
    pub fn outbound_has_alive_family(
        &self,
        outbound: &str,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> bool {
        if outbound.eq_ignore_ascii_case("direct") {
            return self.direct_family_available(ipver);
        }
        if outbound.eq_ignore_ascii_case("block") {
            return false;
        }
        if let Some(node) = self.node_by_name(outbound) {
            return self.node_family_available(node, domain, ipver);
        }
        if self.groups.contains_key(outbound) {
            let plan = self.peek_selection_plan_for_domain(outbound, domain, ipver);
            return plan
                .nodes
                .iter()
                .any(|node| self.node_family_available(node, domain, ipver));
        }
        true
    }

    /// Whether a node is selectable for this traffic domain and IP version.
    ///
    /// UDP capability is required even without health tracking; block remains
    /// a terminal action. Data UDP accepts either UDP probe domain after UDP
    /// state exists; otherwise capable nodes inherit TCP liveness.
    pub fn is_node_selectable_for_domain(
        &self,
        node_id: uuid::Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> bool {
        if matches!(domain, ProbeDomain::DataUdp | ProbeDomain::DnsUdp)
            && let Some(node) = self.nodes.get(&node_id)
            && node.protocol() != honk_config::types::NodeProtocol::Block
            && !(crate::descriptor::descriptor(node.protocol()).supports_udp)(node)
        {
            return false;
        }
        let Some(alive) = &self.alive_set else {
            return true;
        };
        if domain == ProbeDomain::DataUdp {
            return if alive.has_udp_state(node_id) {
                alive.is_alive_for(node_id, ProbeDomain::DataUdp, ipver)
                    || alive.is_alive_for(node_id, ProbeDomain::DnsUdp, ipver)
            } else {
                alive.is_alive_for(node_id, ProbeDomain::Tcp, ipver)
            };
        }
        alive.is_alive_for(node_id, domain, ipver)
    }

    /// Whether the node carries UDP itself.
    #[inline]
    pub fn node_carries_udp(&self, node: &Node) -> bool {
        crate::descriptor::node_carries_udp(node)
    }

    /// Whether `front` can hand a UDP-transport rider a working UDP transport
    /// to `target_port`.
    ///
    /// The screen is the composed check: the front's own UDP capability, its
    /// DataUdp liveness (a capable front with no UDP state yet inherits TCP
    /// liveness), and its VLESS port policy for the target port. MASQUE
    /// nesting is judged by the caller, which knows whether the rider is
    /// MASQUE.
    pub fn front_carries_udp_for(&self, front: &Node, target_port: u16) -> bool {
        self.node_carries_udp(front)
            && self.is_node_selectable_for_domain(front.id, ProbeDomain::DataUdp, IpVersion::V4)
            && crate::descriptor::udp_target_allowed(front, target_port)
            && !crate::descriptor::own_detour_blocks_udp_front(front)
    }

    /// Keep only capable, alive leaves; absent health tracking skips only health.
    ///
    /// When the group has a custom `check_url` (sing-box urltest `url`
    /// option), TCP liveness and ranking come from the per-(node, url)
    /// probe state instead of the global one — a node that cannot reach
    /// the group's own target is excluded here even if it is globally
    /// healthy. UDP domains always use the global state.
    ///
    /// Capable, unprobed UDP leaves inherit TCP liveness; explicit failures in
    /// both UDP domains exclude them even while TCP remains alive.
    pub(super) fn filter_alive_candidates<'a>(
        &self,
        candidates: Vec<Candidate<'a>>,
        domain: ProbeDomain,
        ipver: IpVersion,
        check_url: Option<&str>,
    ) -> Vec<Candidate<'a>> {
        if domain == ProbeDomain::Tcp
            && let Some(url) = check_url
            && let Some(alive) = &self.alive_set
        {
            // Per-URL state is keyed by member TAG (sing-box RealTag
            // semantics): a sub-group is ranked as a unit — the probe
            // dialed its current pick and recorded the result under the
            // sub-group's tag, so a sub-pick change re-evaluates with the
            // tag's state instead of leaking the old leaf's.
            return candidates
                .into_iter()
                .filter(|c| {
                    let eligible = alive.is_alive_for_url(c.tag(), url);
                    observation::candidate(
                        c,
                        eligible,
                        if eligible {
                            "eligible"
                        } else {
                            "custom_url_unavailable"
                        },
                    );
                    eligible
                })
                .collect();
        }
        candidates
            .into_iter()
            .filter(|c| {
                let eligible = self.is_node_selectable_for_domain(c.node.id, domain, ipver);
                observation::candidate(
                    c,
                    eligible,
                    if eligible {
                        "eligible"
                    } else {
                        "capability_or_health_unavailable"
                    },
                );
                eligible
            })
            .collect()
    }
}
