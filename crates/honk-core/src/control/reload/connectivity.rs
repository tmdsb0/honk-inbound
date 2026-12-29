use super::*;

/// Collect reachable leaf ids through membership and explicit final edges.
/// Config retains cycles cut from GroupManager's copy, so both walks use
/// a path guard and the shared group-depth cap.
pub(in crate::control) fn collect_group_leaf_ids<'a>(
    group: &'a Group,
    config: &'a Config,
    groups_by_name: &std::collections::HashMap<&'a str, &'a Group>,
    depth: usize,
    visited: &mut Vec<&'a str>,
    out: &mut std::collections::BTreeSet<uuid::Uuid>,
) {
    if depth >= honk_outbound::group::MAX_GROUP_DEPTH || visited.contains(&group.name.as_str()) {
        return;
    }
    visited.push(group.name.as_str());
    out.extend(group.nodes.iter().copied());
    for tag in &group.groups {
        if let Some(sub) = groups_by_name.get(tag.as_str()) {
            collect_group_leaf_ids(sub, config, groups_by_name, depth + 1, visited, out);
        }
    }
    if let Some(final_name) = group.final_outbound.as_deref() {
        match final_name {
            Config::BUILTIN_DIRECT_NODE => {
                out.insert(honk_config::config::DIRECT_NODE_ID);
            }
            Config::BUILTIN_BLOCK_NODE => {
                out.insert(honk_config::config::BLOCK_NODE_ID);
            }
            name => {
                if let Some(node) = config.nodes.iter().find(|node| node.name == name) {
                    out.insert(node.id);
                } else if let Some(sub) = groups_by_name.get(name) {
                    collect_group_leaf_ids(sub, config, groups_by_name, depth + 1, visited, out);
                }
            }
        }
    }
    visited.pop();
}

/// Group lookup by name for [`collect_group_leaf_ids`].
pub(in crate::control) fn groups_by_name(
    config: &Config,
) -> std::collections::HashMap<&str, &Group> {
    config.groups.iter().map(|g| (g.name.as_str(), g)).collect()
}

/// Nodes reachable through group membership or explicit finals: the input to
/// [`AliveDialerSet::sync_grouped_nodes`]. The health check probes these; the
/// latency sweep covers every registered node. The built-in `direct` node is
/// always included so its IPv4/IPv6 support record stays fresh for DNS and
/// dial capability decisions; `block` is never probed.
pub(in crate::control) fn grouped_node_ids(config: &Config) -> Vec<uuid::Uuid> {
    let by_name = groups_by_name(config);
    let mut ids = std::collections::BTreeSet::new();
    for group in &config.groups {
        collect_group_leaf_ids(group, config, &by_name, 0, &mut Vec::new(), &mut ids);
    }
    ids.insert(honk_config::config::DIRECT_NODE_ID);
    ids.remove(&honk_config::config::BLOCK_NODE_ID);
    ids.into_iter().collect()
}

/// Every configured node except the built-in `block` node registers for
/// health checks, plus the built-in `direct` node even if a config omitted
/// it: the latency sweep is what keeps every panel node covered, so
/// registration must not depend on group membership. `direct` is probed
/// through the configured check targets with its real bypass-marked egress
/// and its results only record IPv4/IPv6 support (it is never judged dead).
/// Returns `(NodeId, node name, address)` triples.
pub(in crate::control) fn health_check_targets(
    config: &Config,
) -> Vec<(uuid::Uuid, String, String)> {
    let mut targets: Vec<(uuid::Uuid, String, String)> = config
        .nodes
        .iter()
        .filter(|n| n.id != honk_config::config::BLOCK_NODE_ID)
        .map(|n| (n.id, n.name.clone(), n.address.clone()))
        .collect();
    if !targets
        .iter()
        .any(|(id, _, _)| *id == honk_config::config::DIRECT_NODE_ID)
    {
        targets.push((
            honk_config::config::DIRECT_NODE_ID,
            Config::BUILTIN_DIRECT_NODE.to_string(),
            String::new(),
        ));
    }
    targets
}

/// Synchronize alive-set health-check registrations with the config:
/// register nodes that are new or whose name/address changed, remove nodes
/// that left the config. Unchanged registrations keep their probe state and
/// grace period. The grouped-node set is published from the same snapshot.
/// Returns `(added, removed)` counts.
pub(in crate::control) fn sync_health_check_nodes(
    alive_set: &AliveDialerSet,
    config: &Config,
) -> (usize, usize) {
    alive_set.sync_grouped_nodes(&grouped_node_ids(config));
    let desired: std::collections::HashMap<uuid::Uuid, (String, String)> =
        health_check_targets(config)
            .into_iter()
            .map(|(id, name, addr)| (id, (name, addr)))
            .collect();
    let current = alive_set.registered_nodes();
    let mut added = 0usize;
    for (id, (name, addr)) in &desired {
        let unchanged = current
            .get(id)
            .is_some_and(|r| &r.name == name && &r.address == addr);
        if !unchanged {
            alive_set.register_node(*id, name.clone(), addr.clone());
            added += 1;
        }
    }
    let mut removed = 0usize;
    for id in current.keys() {
        if !desired.contains_key(id) {
            alive_set.remove_node(*id);
            removed += 1;
        }
    }
    (added, removed)
}

/// Direct idle-group registrations for the alive set, covering every policy.
///
/// Each entry lists only that group's direct node members and any direct-node
/// `final` edge so activating an automatic group wakes its own members while
/// chosen subgroups activate on traversal, and `Selector` groups stay isolated
/// to their fixed selections. Automatic groups also carry their reachable
/// non-builtin TCP and UDP recovery leaves for datapath-parity idle recovery.
///
/// Leaves shared with a non-URLTest Automatic group are excluded from every
/// entry's `members`: those nodes are probed unconditionally (main's rule),
/// so only URLTest-only nodes and nodes held by a Selector can ever suspend.
/// Selector groups do not contribute to the exclusion set — an unselected
/// Selector member stays suspended by design. Recovery leaves are untouched.
pub(in crate::control) fn idle_group_registrations(
    config: &Config,
) -> Vec<honk_outbound::alive::IdleGroupRegistration> {
    // The fork has no `GroupGraph`; reachable leaves come from the fork's own
    // `collect_group_leaf_ids` (membership + explicit final edges, path-guarded).
    let by_name = groups_by_name(config);
    let node_by_id: std::collections::HashMap<uuid::Uuid, &honk_config::node::Node> =
        config.nodes.iter().map(|node| (node.id, node)).collect();
    let leaf_ids = |g: &Group| {
        let mut ids = std::collections::BTreeSet::new();
        collect_group_leaf_ids(g, config, &by_name, 0, &mut Vec::new(), &mut ids);
        ids
    };
    // Nodes a non-URLTest Automatic group can select must keep fresh health
    // data: exclude them from the suspension index entirely. Builtins are
    // not real nodes and never enter the set.
    let always_probed_node_ids: std::collections::BTreeSet<uuid::Uuid> = config
        .groups
        .iter()
        .filter(|g| g.policy != GroupPolicy::URLTest && g.policy != GroupPolicy::Selector)
        .flat_map(&leaf_ids)
        .filter(|id| {
            *id != honk_config::config::DIRECT_NODE_ID && *id != honk_config::config::BLOCK_NODE_ID
        })
        .collect();
    config
        .groups
        .iter()
        .map(|group| {
            let mut members: std::collections::BTreeSet<uuid::Uuid> =
                group.nodes.iter().copied().collect();
            match group.final_outbound.as_deref() {
                None => {}
                Some(Config::BUILTIN_DIRECT_NODE) => {
                    members.insert(honk_config::config::DIRECT_NODE_ID);
                }
                Some(Config::BUILTIN_BLOCK_NODE) => {
                    members.insert(honk_config::config::BLOCK_NODE_ID);
                }
                Some(name) => {
                    if let Some(node) = config.nodes.iter().find(|node| node.name == name) {
                        members.insert(node.id);
                    }
                }
            }
            members.retain(|id| !always_probed_node_ids.contains(id));
            let (kind, tcp_recovery_members, udp_recovery_members) =
                if group.policy == GroupPolicy::Selector {
                    (
                        honk_outbound::alive::IdleGroupKind::Selector,
                        Vec::new(),
                        Vec::new(),
                    )
                } else {
                    let tcp: Vec<uuid::Uuid> = leaf_ids(group)
                        .into_iter()
                        .filter(|id| {
                            *id != honk_config::config::DIRECT_NODE_ID
                                && *id != honk_config::config::BLOCK_NODE_ID
                        })
                        .collect();
                    let udp: Vec<uuid::Uuid> = tcp
                        .iter()
                        .copied()
                        .filter(|id| {
                            node_by_id.get(id).is_some_and(|node| {
                                honk_outbound::descriptor::node_carries_udp(node)
                            })
                        })
                        .collect();
                    (honk_outbound::alive::IdleGroupKind::Automatic, tcp, udp)
                };
            honk_outbound::alive::IdleGroupRegistration {
                name: group.name.clone(),
                members: members.into_iter().collect(),
                idle_timeout: group.idle_timeout.map(std::time::Duration::from_secs),
                kind,
                tcp_recovery_members,
                udp_recovery_members,
            }
        })
        .collect()
}

/// Build `(group name, check_url)` for every group with a custom
/// `check_url` (sing-box urltest `url` option) — the input to
/// [`AliveDialerSet::sync_group_check_urls`]. Selector groups are
/// excluded (their check_url is ignored, sing-box parity). Members are
/// resolved dynamically each probe cycle through the group manager (the
/// url member resolver installed in `ControlPlane`), so sub-group picks
/// never go stale here.
pub(in crate::control) fn group_check_url_registrations(config: &Config) -> Vec<(String, String)> {
    config
        .groups
        .iter()
        .filter(|g| g.policy != GroupPolicy::Selector && g.check_url.is_some())
        .map(|group| {
            (
                group.name.clone(),
                group.check_url.clone().unwrap_or_default(),
            )
        })
        .collect()
}

/// Build the names of groups whose flows ride a front — the input to
/// [`AliveDialerSet::sync_fronted_groups`]. A group counts when it names a
/// `detour:` of its own (including `direct`) or inherits one from a nested
/// group, the same predicate the fronted-group refresh uses.
pub(in crate::control) fn fronted_group_names(config: &Config) -> Vec<String> {
    config
        .groups
        .iter()
        .filter(|group| crate::control::node_detour::group_has_detour(config, &group.name))
        .map(|group| group.name.clone())
        .collect()
}

/// Publish idle-group membership, custom `check_url` targets, and fixed probe
/// selections under the caller's publication guards. Call `wake()` on the
/// returned token only after dropping those guards.
pub(in crate::control) fn publish_group_probe_state(
    alive_set: &AliveDialerSet,
    group_manager: &GroupManager,
    idle_groups: &[honk_outbound::alive::IdleGroupRegistration],
    check_urls: &[(String, String)],
    fronted_groups: &[String],
) -> honk_outbound::group::SelectedProbeWake {
    alive_set.sync_idle_groups(idle_groups);
    alive_set.sync_group_check_urls(check_urls);
    alive_set.sync_fronted_groups(fronted_groups);
    group_manager.stage_selected_probe_wake()
}

/// Automatic policy changes cancel captured group/network owners without rebuilding provenance.
pub(in crate::control) fn install_interrupt_callback(
    group_manager: &GroupManager,
    groups: &[honk_config::group::Group],
    tracker: &Arc<ConnectionTracker>,
    diagnostics: &crate::config_diagnostics::SharedDiagnostics,
    generation: u64,
    #[cfg(feature = "native-api")] native: Option<&Arc<crate::observe::Observation>>,
) {
    if group_manager.has_interrupt_connections() {
        tracker.enable_for_interrupts();
    }
    let identities: std::collections::HashMap<_, _> = groups
        .iter()
        .map(|group| (group.name.clone(), group.id.to_string()))
        .collect();
    let tracker = Arc::clone(tracker);
    let diagnostics = Arc::clone(diagnostics);
    #[cfg(feature = "native-api")]
    let native = native.cloned();
    group_manager.set_interrupt_callback(Some(Arc::new(move |name, network| {
        if diagnostics.read().generation != generation {
            return;
        }
        let identity = identities.get(name).cloned();
        #[cfg(feature = "native-api")]
        let identity = if let Some(native) = &native {
            native.catalog.snapshot().groups.get(name).cloned()
        } else {
            identity
        };
        let Some(identity) = identity else {
            return;
        };
        let network = match network {
            honk_outbound::group::SelectionNetwork::Tcp => "tcp",
            honk_outbound::group::SelectionNetwork::Udp => "udp",
        };
        for selected in tracker.snapshot_group(&identity, Some(network)) {
            // The transport/removal owner, not this synchronous callback, owns completion.
            drop(tracker.start_close(selected));
        }
    })));
}

/// Wake the Selector warm coordinator after a manual choice changes. The
/// task re-resolves every Selector so shared/nested leaves stay reference
/// correct without putting async work in the synchronous group callback.
pub(in crate::control) fn install_selector_warm_callback(
    group_manager: &GroupManager,
    notify: &Arc<tokio::sync::Notify>,
) {
    let notify = Arc::clone(notify);
    group_manager.set_selector_change_callback(Some(Arc::new(move || {
        notify.notify_waiters();
    })));
}

/// Build the NodeId → eBPF outbound id map used for
/// `OUTBOUND_CONNECTIVITY_MAP` pushes. Numbering matches
/// `push_routing_to_ebpf`: direct=0, block=1, group i → `UserBase + i`;
/// Reachable leaves inherit their group's id (first group wins), expanding
/// membership and explicit final edges so final-only health transitions also
/// update the containing group's slot. Unreachable nodes are absent.
pub(in crate::control) fn build_outbound_id_map(
    config: &Config,
) -> std::collections::HashMap<uuid::Uuid, u8> {
    let by_name = groups_by_name(config);
    let mut map = std::collections::HashMap::new();
    for (i, group) in config.groups.iter().enumerate() {
        let id = OutboundIndex::UserBase as u8 + i as u8;
        let mut leaf_ids = std::collections::BTreeSet::new();
        collect_group_leaf_ids(group, config, &by_name, 0, &mut Vec::new(), &mut leaf_ids);
        for node_id in leaf_ids {
            map.entry(node_id).or_insert(id);
        }
    }
    map
}

type GroupConnectivity = (u8, u32, u32, bool);

/// A sole TCP leaf with no configured fallback remains a userspace last resort:
/// suppressing it in TC would prevent real traffic from proving recovery.
pub(in crate::control) fn group_datapath_alive(
    group: &Group,
    group_manager: &GroupManager,
    alive_set: &crate::outbound::AliveDialerSet,
    domain: ProbeDomain,
    ipver: IpVersion,
) -> bool {
    (domain == ProbeDomain::Tcp
        && group.final_outbound.is_none()
        && group_manager.leaf_nodes_in_group(&group.name).len() == 1)
        || group_manager
            .reachable_leaf_nodes_in_group(&group.name)
            .iter()
            .any(|node| {
                (domain == ProbeDomain::Tcp
                    || node.protocol() == NodeProtocol::Block
                    || (honk_outbound::descriptor::descriptor(node.protocol()).supports_udp)(node))
                    && alive_set.is_alive_for(node.id, domain, ipver)
            })
}

pub(crate) fn group_connectivity_snapshot(
    config: &Config,
    group_manager: &GroupManager,
    alive_set: &crate::outbound::AliveDialerSet,
) -> Vec<GroupConnectivity> {
    let mut snapshot = Vec::with_capacity(config.groups.len() * 6);
    for (index, group) in config.groups.iter().enumerate() {
        let outbound = OutboundIndex::UserBase as u8 + index as u8;
        for (domain_index, domain) in [ProbeDomain::Tcp, ProbeDomain::DnsUdp, ProbeDomain::DataUdp]
            .into_iter()
            .enumerate()
        {
            for (ip_index, ipver) in [IpVersion::V4, IpVersion::V6].into_iter().enumerate() {
                snapshot.push((
                    outbound,
                    domain_index as u32,
                    ip_index as u32,
                    group_datapath_alive(group, group_manager, alive_set, domain, ipver),
                ));
            }
        }
    }
    snapshot
}

pub(crate) fn publish_group_connectivity(
    ebpf: &mut dyn EbpfBackend,
    snapshot: &[GroupConnectivity],
) -> anyhow::Result<()> {
    for &(outbound, domain, ipver, alive) in snapshot {
        ebpf.set_outbound_alive(outbound, domain, ipver, alive)?;
    }
    Ok(())
}

pub(crate) fn open_group_connectivity(
    ebpf: &mut dyn EbpfBackend,
    group_count: usize,
) -> anyhow::Result<()> {
    for index in 0..group_count {
        let offset = u8::try_from(index)
            .map_err(|_| anyhow::anyhow!("too many outbound groups: {group_count}"))?;
        let outbound = (OutboundIndex::UserBase as u8)
            .checked_add(offset)
            .ok_or_else(|| anyhow::anyhow!("too many outbound groups: {group_count}"))?;
        for domain in 0..3 {
            for ipver in 0..2 {
                ebpf.set_outbound_alive(outbound, domain, ipver, true)?;
            }
        }
    }
    Ok(())
}

impl ControlPlane {
    /// Rebuild the [`GroupManager`] from the current config after a reload.
    ///
    /// A fresh manager is installed into the shared cell so every holder
    /// (control plane, per-connection handles, clash API) picks up new or
    /// changed groups at once. Runtime selector choices migrate by group
    /// name (choices whose group or selected node vanished are dropped);
    /// choices kept in the state db survive because every change is persisted
    /// at set time, so no restore runs here. The alive set's
    /// health-check registrations and group idle-probe table are refreshed
    /// from the new config, and the node → eBPF outbound id map
    /// (`outbound_id_map`, already refreshed by the reload path) is built
    /// from the same config, keeping the two consistent.
    pub async fn reload_group_manager(&self) {
        let (groups, nodes) = {
            let config = self.config.read().await;
            (config.groups.clone(), config.nodes.clone())
        };
        let new_gm = GroupManager::with_alive_set_and_score_state(
            &groups,
            &nodes,
            Some(self.alive_set.clone()),
            self.group_manager.read().score_state(),
        );
        let runtimes = self.runtime_registry.read().clone();
        new_gm.bind_transport_quality(&runtimes);
        // Migrate runtime choices before wiring callbacks: migration must
        // not fire persistence or connection interruption.
        new_gm.migrate_selector_choices_from(&self.group_manager.read());
        install_interrupt_callback(
            &new_gm,
            &groups,
            &self.connection_tracker,
            &self.diagnostics,
            self.diagnostics.read().generation,
            #[cfg(feature = "native-api")]
            self.native.as_ref(),
        );
        if let Some(ref db) = self.cache_db {
            let db_cb = db.clone();
            new_gm.set_persist_callback(Some(Arc::new(move |group, network, member| {
                db_cb.save_network_selector(group, network, member);
            })));
        }
        // Refresh health-check registrations and the group idle-probe table
        // from the new config. The idle probe state is published
        // atomically under the manager guard; the deferred wake runs after it.
        let config = self.config.read().await;
        let (added, removed) = sync_health_check_nodes(&self.alive_set, &config);
        let idle_groups = idle_group_registrations(&config);
        let check_urls = group_check_url_registrations(&config);
        let fronted_groups = fronted_group_names(&config);
        let probe_wake = {
            let mut group_manager = self.group_manager.write();
            new_gm.publish_score_membership();
            let probe_wake = publish_group_probe_state(
                &self.alive_set,
                &new_gm,
                &idle_groups,
                &check_urls,
                &fronted_groups,
            );
            *group_manager = Arc::new(new_gm);
            probe_wake
        };
        probe_wake.wake();
        info!(
            "Group manager rebuilt: {} group(s), health checks +{}/-{} node(s)",
            config.groups.len(),
            added,
            removed,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(name: &str, detour: Option<&str>, groups: &[&str]) -> Group {
        Group {
            name: name.into(),
            detour: detour.map(str::to_string),
            groups: groups.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn fronted_group_names_covers_explicit_direct_and_inherited() {
        let mut config = Config::default();
        config
            .groups
            .push(group("fronted", Some("some-front"), &[]));
        config.groups.push(group("plain", None, &[]));
        config.groups.push(group("direct", Some("direct"), &[]));
        config.groups.push(group("inner", Some("some-front"), &[]));
        config.groups.push(group("outer", None, &["inner"]));
        assert_eq!(
            fronted_group_names(&config),
            vec![
                "fronted".to_string(),
                "direct".to_string(),
                "inner".to_string(),
                "outer".to_string(),
            ]
        );
    }
}
