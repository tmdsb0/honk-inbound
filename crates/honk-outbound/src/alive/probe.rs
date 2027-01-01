use super::*;
use crate::group::{
    ScoreOutcome, ScoreReporter, ScoreSelectionContext, ScoreSource, SelectionNetwork,
};

impl AliveDialerSet {
    fn raw_probe_reporter(&self, node_id: Uuid, ipver: IpVersion) -> Option<ScoreReporter> {
        let factory = self.score_feedback.read().clone();
        factory
            .and_then(|factory| {
                factory(
                    node_id,
                    ScoreSelectionContext::aggregate(
                        SelectionNetwork::Tcp,
                        ProbeDomain::Tcp,
                        ipver,
                    ),
                )
            })
            .map(|feedback| feedback.with_source(ScoreSource::HealthProbe).start())
    }
}

impl AliveDialerSet {
    pub(super) fn same_registration(
        current: Option<&Arc<RegisteredNode>>,
        captured: Option<&Arc<RegisteredNode>>,
    ) -> bool {
        match (current, captured) {
            (Some(current), Some(captured)) => Arc::ptr_eq(current, captured),
            (None, None) => true,
            _ => false,
        }
    }

    fn apply_probe_result(
        &self,
        node_id: Uuid,
        registration: Option<&Arc<RegisteredNode>>,
        domain: ProbeDomain,
        ipver: IpVersion,
        latency: Option<Duration>,
    ) {
        let registered = self.registered.read();
        if !Self::same_registration(registered.get(&node_id), registration) {
            return;
        }
        let changed = match latency {
            Some(latency) => self.record_probe_latency_state(node_id, domain, ipver, latency),
            None => self.mark_unavailable_state(node_id, domain, ipver, false),
        };
        // Removal and result mutation have one order. Notifications run unlocked;
        // a reentrant resolver/callback must not authorize another old update.
        drop(registered);
        if changed {
            self.notify_health_change(node_id, domain, ipver, latency.is_some(), || {
                Self::same_registration(self.registered.read().get(&node_id), registration)
            });
        }
    }

    /// Probe a single node's TCP reachability.
    ///
    /// When an HTTP prober and at least one `tcp_check_url` target are
    /// configured (Go: `TcpCheckOption`), this resolves every configured
    /// target's hostname per address family and sends a pinned HTTP request
    /// through the proxy node, validating the status code. A family stays
    /// alive when any target succeeds there, recording the lowest successful
    /// latency. Falls back to raw TCP connect when no HTTP target is set.
    pub async fn probe_node(&self, node_id: Uuid, timeout: Duration) -> bool {
        let Ok(permit) = self.acquire_health_probe() else {
            return false;
        };
        let cancel = permit.cancellation();
        // block has no liveness to measure.
        if node_id == honk_config::config::BLOCK_NODE_ID {
            return true;
        }
        let registered = self.registered.read().get(&node_id).cloned();
        let Some(registered) = registered else {
            return false;
        };
        // Clone the Arc out of the lock before awaiting (parking_lot guard is !Send).
        let prober = self.http_prober.read().clone();
        let has_check_targets = !self.check_targets.read().is_empty();
        if let Some(prober) = &prober
            && has_check_targets
        {
            return self
                .probe_node_http(node_id, &registered, timeout, prober, &cancel)
                .await;
        }
        // direct has no server address of its own; when no HTTP check target
        // is configured, fall back to the bootstrap resolver target via raw TCP.
        if node_id == honk_config::config::DIRECT_NODE_ID {
            let target = self.direct_check_addr.read().clone();
            return self
                .probe_node_tcp(
                    node_id,
                    "direct",
                    &target,
                    timeout,
                    Some(&registered),
                    &cancel,
                )
                .await;
        }
        self.probe_node_tcp(
            node_id,
            &registered.name,
            &registered.address,
            timeout,
            Some(&registered),
            &cancel,
        )
        .await
    }

    /// HTTP-based health check: probes every configured check target per
    /// address family with the family-pinned address resolved for that target.
    /// Any target success marks the family usable at the minimum successful
    /// latency; a target without an address in this family is skipped and is
    /// not counted as a failure. Within one target, up to 3 addresses of the
    /// family are tried and the first success ends that target's turn.
    async fn probe_node_http(
        &self,
        node_id: Uuid,
        registered: &Arc<RegisteredNode>,
        timeout: Duration,
        prober: &HttpProberRef,
        cancel: &ProbeCancellation,
    ) -> bool {
        let node_name = registered.name.as_str();
        let targets = self.check_targets.read().clone();
        if targets.is_empty() {
            return self
                .probe_node_tcp(
                    node_id,
                    node_name,
                    &registered.address,
                    timeout,
                    Some(registered),
                    cancel,
                )
                .await;
        }

        // Build per-family per-target pinned candidates from the cached
        // startup resolution. Each target contributes at most 3 addresses of
        // the family; an absent family is skipped rather than treated as a
        // failed target. The address is always pinned to its own URL's
        // Host/SNI, so an IPv4 probe can never fall back to an IPv6 address.
        let mut by_family: [Vec<Vec<(String, SocketAddr)>>; 2] = [Vec::new(), Vec::new()];
        for target in &targets {
            let mut per_family: [Vec<(String, SocketAddr)>; 2] = [Vec::new(), Vec::new()];
            for a in &target.addrs {
                let idx = if a.is_ipv4() { 0 } else { 1 };
                if per_family[idx].len() < 3 {
                    per_family[idx].push((target.url.clone(), *a));
                }
            }
            for (idx, addrs) in per_family.into_iter().enumerate() {
                if !addrs.is_empty() {
                    by_family[idx].push(addrs);
                }
            }
        }

        let mut any_ok = false;
        for (idx, family_targets) in by_family.iter().enumerate() {
            let ipver = if idx == 0 {
                IpVersion::V4
            } else {
                IpVersion::V6
            };
            if family_targets.is_empty() {
                // No configured target has an address in this family: no
                // evidence either way (see #46).
                continue;
            }

            let mut best_success: Option<(Duration, Option<HealthObservation>)> = None;
            let mut family_failed = false;
            // A family whose addresses were all locally refused — or all failed
            // on the node's own front — carries no node evidence either way.
            let mut family_refused_only = true;
            let mut last_failure_observation: Option<HealthObservation> = None;
            let mut cancelled = false;
            'targets: for target_addrs in family_targets {
                for (check_url, a) in target_addrs {
                    let outcome = prober
                        .probe_http(node_id, *a, check_url, timeout, cancel.clone())
                        .await;
                    match outcome.result {
                        HttpProbeResult::Cancelled => {
                            if let Some(observation) = outcome.observation {
                                last_failure_observation = Some(observation);
                            }
                            cancelled = true;
                            break 'targets;
                        }
                        HttpProbeResult::WarmSuccess(elapsed) => {
                            tracing::debug!(
                                "HTTP health check succeeded for node '{}' via {} ({}, {}ms)",
                                node_name,
                                a,
                                check_url,
                                elapsed.as_millis()
                            );
                            family_refused_only = false;
                            let replace = best_success
                                .as_ref()
                                .is_none_or(|(best, _)| elapsed < *best);
                            if replace {
                                best_success = Some((elapsed, outcome.observation));
                            }
                            // First success for this target; continue with the
                            // next target to compare latencies.
                            continue 'targets;
                        }
                        HttpProbeResult::LocalRefusal(error) => {
                            // Cancellation still aborts the probe outright; any
                            // other local refusal only skips this address.
                            if error == crate::proxy::PacketRejection::Cancelled {
                                cancelled = true;
                                break 'targets;
                            }
                            tracing::debug!(%error, "HTTP health probe locally refused");
                            continue;
                        }
                        HttpProbeResult::FrontFailure(error) => {
                            // The node's own front failed to carry the leg: the
                            // front's health, not this node's. It is no evidence
                            // about the node, so the family stays as unmeasured
                            // as a local refusal.
                            tracing::debug!(
                                "HTTP health check front failed for node '{}' via {} ({}): {error}",
                                node_name,
                                a,
                                check_url
                            );
                            continue;
                        }
                        HttpProbeResult::SetupFailure(error) => {
                            family_failed = true;
                            family_refused_only = false;
                            if let Some(observation) = outcome.observation {
                                last_failure_observation = Some(observation);
                            }
                            tracing::debug!(
                                "HTTP health check establishment failed for node '{}' via {} ({}): {}",
                                node_name,
                                a,
                                check_url,
                                error
                            );
                        }
                        HttpProbeResult::ExchangeFailure(error) => {
                            family_failed = true;
                            family_refused_only = false;
                            if let Some(observation) = outcome.observation {
                                last_failure_observation = Some(observation);
                            }
                            tracing::debug!(
                                "HTTP health check warm exchange failed for node '{}' via {} ({}): {}",
                                node_name,
                                a,
                                check_url,
                                error
                            );
                        }
                    }
                }
            }
            if cancelled {
                if family_failed {
                    if let Some(observation) = last_failure_observation.take() {
                        self.record_health_observation(node_id, Some(registered), observation);
                    }
                    self.apply_probe_result(
                        node_id,
                        Some(registered),
                        ProbeDomain::Tcp,
                        ipver,
                        None,
                    );
                }
                return any_ok;
            }
            if let Some((elapsed, observation)) = best_success {
                if let Some(observation) = observation {
                    self.record_health_observation(node_id, Some(registered), observation);
                }
                self.apply_probe_result(
                    node_id,
                    Some(registered),
                    ProbeDomain::Tcp,
                    ipver,
                    Some(elapsed),
                );
                any_ok = true;
            } else if !family_refused_only {
                if let Some(observation) = last_failure_observation.take() {
                    self.record_health_observation(node_id, Some(registered), observation);
                }
                self.apply_probe_result(node_id, Some(registered), ProbeDomain::Tcp, ipver, None);
            }
        }

        if any_ok {
            tracing::debug!("Node '{}' is alive after HTTP health check", node_name);
        } else {
            tracing::debug!(
                "Node '{}' failed HTTP health check through proxy endpoint {}",
                node_name,
                registered.address
            );
        }

        any_ok
    }

    /// Probe a group member against a custom per-group check URL
    /// (sing-box urltest `url` option). `tag` is the member identity the
    /// result is recorded under (a direct member's node name, or a
    /// sub-group's tag); `leaf` is the concrete node actually dialed (for
    /// sub-group member, its current pick). TCP-only HTTP like the global
    /// path: try up to 3 resolved addresses (any family),
    /// first success wins. State is tracked per (tag, url) and never
    /// touches the global six domains.
    pub(super) async fn probe_node_with_url(
        &self,
        tag: &str,
        leaf: Uuid,
        url: &str,
        timeout: Duration,
        native: Option<(GroupProbeContext, Uuid)>,
    ) -> bool {
        let Ok(permit) = self.acquire_health_probe() else {
            return false;
        };
        let cancel = permit.cancellation();
        // direct/block exemption, same rationale as probe_node. The
        // vacuous success still advances the (tag, url) liveness machine:
        // the tag may carry failures earned by a previous non-builtin leaf,
        // and leaving them would filter this member forever.
        if matches!(
            leaf,
            honk_config::config::DIRECT_NODE_ID | honk_config::config::BLOCK_NODE_ID
        ) {
            self.mark_url_probe_succeeded(tag, url);
            return true;
        }
        let registration = self.registered.read().get(&leaf).cloned();
        let prober_opt = self.http_prober.read().clone();
        let Some(ref prober) = prober_opt else {
            return false;
        };
        let addrs = match self.check_ips_for_url(url).await {
            Ok(addrs) => addrs,
            Err(_) => {
                tracing::debug!("Health check target resolution was locally refused for '{url}'");
                return false;
            }
        };
        if cancel.is_cancelled() {
            return false;
        }
        if addrs.is_empty() {
            tracing::debug!(
                "Health check found no addresses for '{}' (member '{}')",
                url,
                tag
            );
            self.record_url_probe_failure(tag, url);
            return false;
        }

        let mut any_ok = false;
        let mut failed = false;
        // All addresses locally refused carries no node evidence; without
        // this marker the loop-end failure below would charge the member
        // for a local refusal.
        let mut refused_only = true;
        for a in addrs.into_iter().take(3) {
            let outcome = prober
                .probe_http(leaf, a, url, timeout, cancel.clone())
                .await;
            if let (Some(observation), Some((context, epoch))) = (outcome.observation, native) {
                self.record_group_health_observation(
                    leaf,
                    registration.as_ref(),
                    context,
                    epoch,
                    observation,
                );
            }
            match outcome.result {
                HttpProbeResult::Cancelled => {
                    if failed {
                        self.record_url_probe_failure(tag, url);
                    }
                    return any_ok;
                }
                HttpProbeResult::WarmSuccess(elapsed) => {
                    tracing::debug!(
                        "HTTP health check succeeded for member '{}' (leaf '{}') via {} ({}ms, url={})",
                        tag,
                        leaf,
                        a,
                        elapsed.as_millis(),
                        url
                    );
                    self.record_url_probe_success(tag, url, elapsed);
                    any_ok = true;
                    refused_only = false;
                    break;
                }
                HttpProbeResult::LocalRefusal(error) => {
                    // Cancellation still aborts the probe outright; any other
                    // local refusal only skips this address so the remaining
                    // addresses still run.
                    if error == crate::proxy::PacketRejection::Cancelled {
                        return false;
                    }
                    tracing::debug!(%error, "Custom HTTP health probe locally refused");
                    continue;
                }
                HttpProbeResult::FrontFailure(error) => {
                    // A front failure says nothing about the member it carried,
                    // so it is not charged to this (tag, url) liveness.
                    tracing::debug!(
                        "Custom HTTP health check front failed for member '{}' (leaf '{}') via {} (url={}): {error}",
                        tag,
                        leaf,
                        a,
                        url
                    );
                    continue;
                }
                HttpProbeResult::SetupFailure(error) => {
                    failed = true;
                    refused_only = false;
                    tracing::debug!(
                        "HTTP health check establishment failed for member '{}' (leaf '{}') via {} (url={}): {}",
                        tag,
                        leaf,
                        a,
                        url,
                        error
                    );
                }
                HttpProbeResult::ExchangeFailure(error) => {
                    failed = true;
                    refused_only = false;
                    tracing::debug!(
                        "HTTP health check warm exchange failed for member '{}' (leaf '{}') via {} (url={}): {}",
                        tag,
                        leaf,
                        a,
                        url,
                        error
                    );
                }
            }
        }
        if !any_ok && !refused_only {
            tracing::debug!(
                "Member '{}' (leaf '{}') failed HTTP health check against custom URL '{}'",
                tag,
                leaf,
                url
            );
            self.record_url_probe_failure(tag, url);
        }
        any_ok
    }

    /// Raw TCP connect health check (fallback when no HTTP prober configured).
    async fn probe_node_tcp(
        &self,
        node_id: Uuid,
        node_name: &str,
        node_addr: &str,
        timeout: Duration,
        registration: Option<&Arc<RegisteredNode>>,
        cancel: &ProbeCancellation,
    ) -> bool {
        let addr = node_addr.to_string();
        let (host, port) = match addr.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(port) => (h.to_string(), port),
                Err(_) => (addr.clone(), 80),
            },
            None => (addr.clone(), 80),
        };
        let addrs = match self.resolve_host(&host, port).await {
            Ok(addrs) if !addrs.is_empty() => addrs,
            Ok(_) => {
                tracing::debug!(
                    "Health check DNS resolution failed for node '{}' ({}): system lookup failed",
                    node_name,
                    addr
                );
                self.apply_probe_result(
                    node_id,
                    registration,
                    ProbeDomain::Tcp,
                    IpVersion::V4,
                    None,
                );
                self.apply_probe_result(
                    node_id,
                    registration,
                    ProbeDomain::Tcp,
                    IpVersion::V6,
                    None,
                );
                return false;
            }
            Err(_) => {
                tracing::debug!(
                    "Health check target resolution was locally refused for node '{}' ({})",
                    node_name,
                    addr
                );
                return false;
            }
        };

        let mut probe_addrs: Vec<SocketAddr> = Vec::new();
        let mut any_v4 = false;
        let mut any_v6 = false;
        for a in &addrs {
            if a.is_ipv4() {
                if !any_v4 {
                    any_v4 = true;
                    probe_addrs.push(*a);
                }
            } else if !any_v6 {
                any_v6 = true;
                probe_addrs.push(*a);
            }
            if probe_addrs.len() >= IpVersion::count() {
                break;
            }
        }

        let mut any_ok = false;
        for a in &probe_addrs {
            let ipver = if a.is_ipv4() {
                IpVersion::V4
            } else {
                IpVersion::V6
            };

            let reporter = self.raw_probe_reporter(node_id, ipver);

            let start = Instant::now();
            let Some(result) = cancel
                .run(tokio::time::timeout(
                    timeout,
                    crate::util::connect_marked_addr(
                        *a,
                        Some(self.so_mark.unwrap_or_else(crate::util::bypass_mark)),
                        timeout,
                    ),
                ))
                .await
            else {
                return any_ok;
            };
            let elapsed = start.elapsed();
            self.record_health_observation(
                node_id,
                registration,
                HealthObservation::probe(
                    ProbeDomain::Tcp,
                    HealthMeasurement::TcpConnect,
                    ipver,
                    matches!(&result, Ok(Ok(_))).then_some(elapsed),
                    std::time::SystemTime::now(),
                ),
            );

            match result {
                Ok(Ok(_stream)) => {
                    if let Some(reporter) = &reporter {
                        reporter.setup_succeeded();
                        reporter.probe_latency(elapsed);
                        reporter.finish_setup_only();
                    }
                    tracing::debug!(
                        "Health check probe succeeded for node '{}' via {} ({}ms)",
                        node_name,
                        a,
                        elapsed.as_millis()
                    );
                    self.apply_probe_result(
                        node_id,
                        registration,
                        ProbeDomain::Tcp,
                        ipver,
                        Some(elapsed),
                    );
                    any_ok = true;
                }
                Ok(Err(e)) => {
                    if let Some(reporter) = &reporter {
                        reporter.finish(if e.kind() == std::io::ErrorKind::TimedOut {
                            ScoreOutcome::Timeout
                        } else {
                            ScoreOutcome::Io(e.kind())
                        });
                    }
                    tracing::debug!(
                        "Health check probe failed for node '{}' via {}: {}",
                        node_name,
                        a,
                        e
                    );
                    self.apply_probe_result(node_id, registration, ProbeDomain::Tcp, ipver, None);
                }
                Err(_) => {
                    if let Some(reporter) = &reporter {
                        reporter.finish(ScoreOutcome::Timeout);
                    }
                    tracing::debug!(
                        "Health check probe timed out for node '{}' via {} after {:?}",
                        node_name,
                        a,
                        timeout
                    );
                    self.apply_probe_result(node_id, registration, ProbeDomain::Tcp, ipver, None);
                }
            }
        }

        // A node address that resolves to a single address family says
        // nothing about the other family's reachability through the tunnel —
        // leave it untouched rather than dead-marking it without evidence.
        if any_ok {
            tracing::debug!("Node '{}' is alive after TCP health check", node_name);
        } else {
            tracing::debug!(
                "Node '{}' failed TCP health check against all addresses ({})",
                node_name,
                addr
            );
        }

        any_ok
    }

    /// Probe a single node's UDP data path (Go: UdpCheck) through the
    /// installed [`UdpProber`]: honk-core routes a minimal DNS query through
    /// the proxy handler's `dial_udp_transport` and awaits the answer, then —
    /// for Score group members with an HTTPS check URL — independently runs a
    /// real TLS-in-QUIC handshake against the check target.
    ///
    /// DNS success marks BOTH UDP domains (DataUdp + DnsUdp) alive for the
    /// address family the DNS target actually probed, and records the
    /// round-trip latency for URLTest ranking. A probe that ran over one
    /// family never marks the other family alive: a V4-only check target
    /// cannot prove V6 works, and pretending otherwise flipped V6 alive every
    /// few seconds on nodes without IPv6 until the next V6 packet killed it.
    /// When the DNS target is unreachable but the data-path handshake
    /// succeeded, only DnsUdp records a probe failure (on the DNS family) and
    /// DataUdp is marked alive from the handshake (on the data family) — a
    /// blocked `:53` check target must not condemn a working UDP path, because
    /// excluded nodes receive no traffic that could revive them. Total failure
    /// records one probe failure against each domain on the family that was
    /// actually probed (probe threshold 3, exponential backoff via
    /// `mark_unavailable_internal`). TCP state is never touched. Without an
    /// installed prober this is a no-op returning `false`, and no state is
    /// recorded — nodes keep the legacy TCP-fallback selection semantics (see
    /// [`AliveDialerSet::has_udp_state`]).
    pub async fn probe_node_udp(&self, node_id: Uuid, timeout: Duration) -> bool {
        let registration = self.registered.read().get(&node_id).cloned();
        self.probe_node_udp_registered(node_id, timeout, registration)
            .await
    }

    pub(super) async fn probe_node_udp_registered(
        &self,
        node_id: Uuid,
        timeout: Duration,
        registration: Option<Arc<RegisteredNode>>,
    ) -> bool {
        let Ok(permit) = self.acquire_health_probe() else {
            return false;
        };
        if !Self::same_registration(self.registered.read().get(&node_id), registration.as_ref()) {
            return false;
        }
        // direct/block UDP liveness carries no verdict: the builtins are
        // never marked dead, and the UDP check target (e.g. 8.8.8.8) is not
        // a reliable direct-egress signal either.
        if matches!(
            node_id,
            honk_config::config::DIRECT_NODE_ID | honk_config::config::BLOCK_NODE_ID
        ) {
            return true;
        }
        // Clone the Arc out of the lock before awaiting (parking_lot guard
        // is !Send).
        let prober = self.udp_prober.read().clone();
        let Some(prober) = &prober else {
            return false;
        };

        let node_name = registration
            .as_ref()
            .map(|node| node.name.clone())
            .unwrap_or_else(|| node_id.to_string());
        const IPVERS: [IpVersion; 2] = [IpVersion::V4, IpVersion::V6];
        let outcome = prober
            .probe_udp(node_id, timeout, permit.cancellation())
            .await;
        for observation in outcome.observations.into_iter().flatten() {
            self.record_health_observation(node_id, registration.as_ref(), observation);
        }
        let measured = |result: Option<anyhow::Result<Duration>>| {
            result.filter(|result| {
                !result
                    .as_ref()
                    .is_err_and(crate::proxy::is_packet_rejection)
            })
        };
        // Only the family a signal actually probed receives its result. A
        // `None` family means the attempt failed before a family was resolved
        // (no probe ran against either family), which stays a node-wide
        // verdict and covers both families.
        let families = |family: Option<IpVersion>| match family {
            Some(family) => vec![family],
            None => IPVERS.to_vec(),
        };
        match (measured(outcome.dns), measured(outcome.data_path)) {
            (Some(Ok(elapsed)), _) => {
                tracing::debug!(
                    "UDP health check succeeded for node '{}' ({}ms)",
                    node_name,
                    elapsed.as_millis()
                );
                for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
                    for ipver in families(outcome.dns_family) {
                        self.apply_probe_result(
                            node_id,
                            registration.as_ref(),
                            domain,
                            ipver,
                            Some(elapsed),
                        );
                    }
                }
                true
            }
            (Some(Err(dns_err)), Some(Ok(data_elapsed))) => {
                tracing::debug!(
                    "UDP DNS check failed for node '{}' but the data-path handshake succeeded ({}ms): {}",
                    node_name,
                    data_elapsed.as_millis(),
                    dns_err
                );
                for ipver in families(outcome.dns_family) {
                    self.apply_probe_result(
                        node_id,
                        registration.as_ref(),
                        ProbeDomain::DnsUdp,
                        ipver,
                        None,
                    );
                }
                for ipver in families(outcome.data_family) {
                    self.apply_probe_result(
                        node_id,
                        registration.as_ref(),
                        ProbeDomain::DataUdp,
                        ipver,
                        Some(data_elapsed),
                    );
                }
                true
            }
            (Some(Err(err_msg)), data_path) => {
                match &data_path {
                    Some(Err(data_err)) => tracing::debug!(
                        "UDP health check failed for node '{}': {}; data-path handshake: {}",
                        node_name,
                        err_msg,
                        data_err
                    ),
                    _ => tracing::debug!(
                        "UDP health check failed for node '{}': {}",
                        node_name,
                        err_msg
                    ),
                }
                let mut failed = Vec::new();
                for ipver in families(outcome.dns_family) {
                    failed.push((ProbeDomain::DataUdp, ipver));
                    failed.push((ProbeDomain::DnsUdp, ipver));
                }
                if matches!(data_path, Some(Err(_))) {
                    for ipver in families(outcome.data_family) {
                        if !failed.contains(&(ProbeDomain::DataUdp, ipver)) {
                            failed.push((ProbeDomain::DataUdp, ipver));
                        }
                    }
                }
                for (domain, ipver) in failed {
                    self.apply_probe_result(node_id, registration.as_ref(), domain, ipver, None);
                }
                false
            }
            (None, Some(Ok(data_elapsed))) => {
                for ipver in families(outcome.data_family) {
                    self.apply_probe_result(
                        node_id,
                        registration.as_ref(),
                        ProbeDomain::DataUdp,
                        ipver,
                        Some(data_elapsed),
                    );
                }
                true
            }
            (None, Some(Err(_))) => {
                for ipver in families(outcome.data_family) {
                    self.apply_probe_result(
                        node_id,
                        registration.as_ref(),
                        ProbeDomain::DataUdp,
                        ipver,
                        None,
                    );
                }
                false
            }
            (None, None) => false,
        }
    }

    /// Get recent probe history for a node for API/UI consumption.
    ///
    /// Returns the last `MAX_PROBE_HISTORY` probe records for the given
    /// node, domain, and IP version.  Returns an empty `Vec` if no history
    /// exists.
    pub fn get_probe_history(
        &self,
        node_id: Uuid,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> Vec<ProbeRecord> {
        let idx = alive_index(domain, ipver);
        let key = (node_id, idx);
        self.probe_history
            .read()
            .get(&key)
            .cloned()
            .unwrap_or_default()
    }
}
