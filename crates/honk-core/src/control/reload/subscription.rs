use super::*;
use crate::config_diagnostics::DiagnosticUpdate;

/// Build the config produced by merging one subscription's freshly fetched
/// nodes. A non-empty result replaces the previous node set for
/// `subscription_id`; an empty result leaves the current config untouched.
/// Group memberships derived from replaced nodes are pruned and filter-based
/// membership is re-resolved against the merged node set. Nodes from other
/// subscriptions and static config nodes are untouched. Re-merging the same
/// subscription is idempotent — nodes are replaced, never duplicated.
pub(in crate::control) fn config_with_subscription_nodes(
    current: &Config,
    subscription_id: uuid::Uuid,
    nodes: Vec<Node>,
) -> Config {
    if nodes.is_empty() {
        return current.clone();
    }
    let mut config = current.clone();
    config
        .nodes
        .retain(|n| n.subscription_id != Some(subscription_id));
    config.nodes.extend(nodes);
    // Stable node IDs may survive a rename or move between subscriptions, so
    // prune dead members and rebuild filter-derived membership from provenance.
    let live: std::collections::HashSet<uuid::Uuid> = config.nodes.iter().map(|n| n.id).collect();
    for group in &mut config.groups {
        group.nodes.retain(|id| live.contains(id));
    }
    honk_config::parser::resolve_group_filters(
        &mut config.groups,
        &config.nodes,
        &config.subscriptions,
    );
    config
}
fn subscription_provenance_error(index: usize) -> honk_config::error::DetailedConfigError {
    let ordinal = index + 1;
    let source = honk_config::diagnostic::DiagnosticSources::new(None).root();
    let mut error = honk_config::error::DetailedConfigError::new(
        honk_config::error::ErrorCategory::Validation,
        "invalid-subscription-provenance",
        source,
        honk_config::diagnostic::SettingPath::new("nodes").index(ordinal),
        "subscription node provenance does not match the authorized provider",
    );
    error.diagnostic.value = honk_config::diagnostic::SafeValue::Ordinal(ordinal);
    error.diagnostic.entry_index = Some(ordinal);
    error
}

impl ControlPlane {
    async fn merge_subscription_nodes_locked(
        &self,
        subscription_id: uuid::Uuid,
        mut nodes: Vec<Node>,
        mut diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
        drain: &DrainTracker,
    ) -> Result<ReloadOutcome, honk_config::error::DetailedConfigError> {
        // Stamp provenance before validation: the node ID derives from it, so
        // assigning it afterwards would leave a non-canonical ID behind.
        for node in &mut nodes {
            if node.subscription_id.is_none() {
                node.subscription_id = Some(subscription_id);
                node.id = node.derive_id();
            }
        }
        honk_config::node::validate_node_collection(&nodes)?;
        if let Some(index) = nodes.iter().position(|node| {
            node.subscription_id
                .is_some_and(|provider| provider != subscription_id)
        }) {
            return Err(subscription_provenance_error(index));
        }
        let config_guard = self.config.read().await;
        let current = Arc::clone(&config_guard);
        crate::subscription::drop_nodes_published_elsewhere(
            &current.nodes,
            &current.subscriptions,
            subscription_id,
            &mut nodes,
        );
        if nodes.is_empty() {
            return Ok(ReloadOutcome::Noop {
                generation: self
                    .dns_controller
                    .runtime_provider()
                    .current_generation()
                    .get(),
            });
        }
        let incoming_len = nodes.len();
        let mut new_config = config_with_subscription_nodes(&current, subscription_id, nodes);
        new_config.validate_assembled()?;
        if let Some(subscription) = current
            .subscriptions
            .iter()
            .find(|subscription| subscription.id == subscription_id)
        {
            crate::config_diagnostics::declare_provider_diagnostics(subscription, &mut diagnostics);
        }
        let diagnostic_update = DiagnosticUpdate::ReplaceProvider {
            id: subscription_id,
            diagnostics,
        };
        let candidate_start = new_config.nodes.len() - incoming_len;
        if subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut new_config.nodes[candidate_start..],
        ) {
            drop(config_guard);
            let _config = self.config.write().await;
            self.diagnostics.write().buckets.apply(diagnostic_update);
            debug!(
                subscription_id = %subscription_id,
                "subscription unchanged; skipping runtime rebuild"
            );
            return Ok(ReloadOutcome::Noop {
                generation: self.diagnostics.read().generation,
            });
        }
        drop(config_guard);
        crate::dns::ecs::resolve_client_subnet(&mut new_config.dns).await;
        let outcome = self
            .apply_resolved_runtime_config_locked(
                new_config,
                drain,
                diagnostic_update,
                None,
                #[cfg(feature = "native-api")]
                None,
            )
            .await;
        if outcome.as_ref().is_ok_and(|outcome| outcome.accepted()) {
            // A publication swaps in fresh node identities (masque SNI is
            // part of the derived UUID). Kick an out-of-band latency sweep so
            // the new nodes get a sample now instead of waiting out the next
            // 300s latency tick. Serialized on the health loop, and reached
            // only when the node set actually changed — policy/SIGHUP reloads
            // and identity-free refreshes (the Noop short-circuit above) do
            // not come through here.
            self.alive_set.trigger_latency_sweep();
        }
        outcome
    }

    pub(in crate::control) async fn merge_authorized_subscription_nodes_with_drain(
        &self,
        subscription_id: uuid::Uuid,
        revision: u64,
        authorizations: &crate::subscription::SubscriptionAuthorizations,
        nodes: Vec<Node>,
        diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
        drain: &DrainTracker,
    ) -> Result<ReloadOutcome, honk_config::error::DetailedConfigError> {
        let _reload = self.reload_lock.lock().await;
        if !authorizations.authorizes(subscription_id, revision) {
            debug!(
                %subscription_id,
                revision,
                "discarding stale subscription refresh"
            );
            return Ok(ReloadOutcome::Rejected);
        }
        self.merge_subscription_nodes_locked(subscription_id, nodes, diagnostics, drain)
            .await
    }

    /// Publish a programmatic provider candidate and its diagnostics.
    /// An empty node set leaves active nodes and diagnostics untouched.
    pub async fn merge_subscription_nodes(
        &self,
        subscription_id: uuid::Uuid,
        nodes: Vec<Node>,
        diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
    ) {
        let drain = Arc::clone(&self.drain_tracker);
        let _reload = self.reload_lock.lock().await;
        if let Err(error) = self
            .merge_subscription_nodes_locked(subscription_id, nodes, diagnostics, &drain)
            .await
        {
            crate::report_runtime_admission_error(&error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::node::Group;

    fn subscription_node(subscription_id: uuid::Uuid) -> Node {
        let mut node = Node {
            name: "node".into(),
            outbound: honk_config::node::OutboundConfig::from_protocol(
                honk_config::types::NodeProtocol::Socks5,
            ),
            address: "127.0.0.1:1080".into(),
            subscription_id: Some(subscription_id),
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    }

    #[test]
    fn effective_subscription_state_ignores_parse_timestamps_only() {
        let subscription_id = uuid::Uuid::new_v4();
        let node = subscription_node(subscription_id);
        let mut current = Config::default();
        current.nodes.push(node.clone());

        let mut reparsed = node.clone();
        reparsed.created_at += chrono::Duration::seconds(1);
        reparsed.updated_at += chrono::Duration::seconds(1);
        assert!(subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [reparsed.clone()]
        ));

        reparsed.address = "127.0.0.1:1081".into();
        assert!(!subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [reparsed]
        ));
    }

    #[test]
    fn effective_subscription_state_detects_membership_and_order_changes() {
        let subscription_id = uuid::Uuid::new_v4();
        let first = subscription_node(subscription_id);
        let mut second = subscription_node(subscription_id);
        second.name = "second".into();
        second.address = "127.0.0.1:1081".into();
        second.id = second.derive_id();
        let mut current = Config::default();
        current.nodes.extend([first.clone(), second.clone()]);

        assert!(subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [first.clone(), second.clone()]
        ));
        assert!(!subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [second.clone(), first.clone()]
        ));
        assert!(!subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [first]
        ));
    }

    /// A subscription's `dialer-proxy` may name a group, and the bind resolves
    /// a group on each dial to whichever member it then picks. Nothing about
    /// the merge is allowed to take that name away.
    #[test]
    fn a_subscription_detour_naming_a_group_survives_the_merge() {
        let subscription_id = uuid::Uuid::new_v4();
        let mut node = subscription_node(subscription_id);
        node.detour = Some("front".into());
        node.id = node.derive_id();
        let mut current = Config::default();
        current.groups.push(Group {
            name: "front".into(),
            ..Default::default()
        });

        let merged = config_with_subscription_nodes(&current, subscription_id, vec![node]);

        assert_eq!(
            merged.nodes[0].detour_name(),
            Some("front"),
            "a group is a detour the bind can resolve, so it must reach it"
        );
    }

    /// Settling away a group name is a repair, not a purge: a detour naming a
    /// node is the whole point, so the merge must leave it exactly as written.
    #[test]
    fn a_subscription_detour_naming_a_node_survives_the_merge() {
        let subscription_id = uuid::Uuid::new_v4();
        let mut front = subscription_node(subscription_id);
        front.name = "front".into();
        front.id = front.derive_id();
        let mut rider = subscription_node(subscription_id);
        rider.name = "rider".into();
        // The identity is content-derived, so a second hop needs a server of
        // its own or it is simply the same node again.
        rider.address = "127.0.0.1:1081".into();
        rider.detour = Some("front".into());
        rider.id = rider.derive_id();

        let merged =
            config_with_subscription_nodes(&Config::default(), subscription_id, vec![front, rider]);

        let rider = merged
            .nodes
            .iter()
            .find(|node| node.name == "rider")
            .expect("the chained node must merge");
        assert_eq!(
            rider.detour_name(),
            Some("front"),
            "a node detour is what the merge exists to keep"
        );
    }

    #[tokio::test]
    async fn invalid_ech_subscription_entry_does_not_block_healthy_sibling_publication() {
        use honk_config::subscription::Subscription;
        use honk_config::types::SubscriptionType;

        let valid_ech = crate::test_support::VALID_ECH_CONFIG_B64;
        let healthy_uri = format!("trojan://secret@good.example:443?ech={valid_ech}#healthy");
        let healthy_clash = format!(
            "  - {{name: healthy, type: trojan, server: good.example, port: 443, password: secret, ech-opts: {{enable: true, config: '{valid_ech}'}}}}"
        );

        for bad_ech in ["not!base64", "AA=="] {
            let bad_uri = format!("trojan://secret@bad.example:443?ech={bad_ech}#bad");
            let bad_clash = format!(
                "  - {{name: bad, type: trojan, server: bad.example, port: 443, password: secret, ech-opts: {{enable: true, config: '{bad_ech}'}}}}"
            );

            for (sub_type, bad_first, body) in [
                (
                    SubscriptionType::Simple,
                    true,
                    format!("{bad_uri}\n{healthy_uri}\n"),
                ),
                (
                    SubscriptionType::Simple,
                    false,
                    format!("{healthy_uri}\n{bad_uri}\n"),
                ),
                (
                    SubscriptionType::Clash,
                    true,
                    format!("proxies:\n{bad_clash}\n{healthy_clash}\n"),
                ),
                (
                    SubscriptionType::Clash,
                    false,
                    format!("proxies:\n{healthy_clash}\n{bad_clash}\n"),
                ),
            ] {
                let sub = Subscription {
                    id: uuid::Uuid::new_v4(),
                    name: "ech-provider".into(),
                    url: "https://example.invalid/ech".into(),
                    sub_type,
                    ..Default::default()
                };
                let mut config = Config {
                    subscriptions: vec![sub.clone()],
                    groups: vec![Group {
                        name: "proxy".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                };
                config.ensure_builtin_nodes();
                config.global.nfqueue_enable = false;
                let cp = crate::control::tests::support::control_plane(config);
                let before_generation = cp
                    .dns_controller
                    .runtime_provider()
                    .current_generation()
                    .get();

                let mut diagnostics = Vec::new();
                let nodes = crate::subscription::parse_subscription_content_with_diagnostics(
                    &sub,
                    &body,
                    &mut diagnostics,
                )
                .unwrap();
                assert_eq!(
                    nodes
                        .iter()
                        .map(|node| node.name.as_str())
                        .collect::<Vec<_>>(),
                    ["healthy"],
                    "bad_ech={bad_ech} bad_first={bad_first}"
                );
                assert_eq!(diagnostics.len(), 1);
                assert_eq!(diagnostics[0].code, "malformed-subscription-entry");
                assert_eq!(
                    diagnostics[0].entry_index,
                    Some(if bad_first { 1 } else { 2 })
                );

                cp.merge_subscription_nodes(sub.id, nodes, diagnostics)
                    .await;

                let after_generation = cp
                    .dns_controller
                    .runtime_provider()
                    .current_generation()
                    .get();
                assert!(
                    after_generation > before_generation,
                    "bad_ech={bad_ech} bad_first={bad_first}"
                );
                let config_handle = cp.config_handle();
                let active = config_handle.read().await;
                let active_sub_nodes: Vec<_> = active
                    .nodes
                    .iter()
                    .filter(|node| node.subscription_id == Some(sub.id))
                    .map(|node| node.name.as_str())
                    .collect();
                assert_eq!(active_sub_nodes, ["healthy"]);
                let retained = cp.diagnostics.read();
                let provider_diags = retained
                    .buckets
                    .providers
                    .iter()
                    .find(|(id, _)| *id == sub.id)
                    .map(|(_, rows)| rows.as_slice())
                    .unwrap_or_default();
                assert_eq!(provider_diags.len(), 1);
                assert_eq!(provider_diags[0].code, "malformed-subscription-entry");
            }
        }
    }
}
