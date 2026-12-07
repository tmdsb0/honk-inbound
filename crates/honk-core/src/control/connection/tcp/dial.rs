use super::*;

pub(super) struct TcpDialWinner {
    pub(super) stream: crate::proxy::ProxyStream,
    pub(super) node: Node,
    pub(super) reporter: Option<crate::group::ScoreReporter>,
    #[cfg(feature = "native-api")]
    pub(super) attempt_id: Option<uuid::Uuid>,
    #[cfg(feature = "native-api")]
    pub(super) observer: Option<honk_outbound::runtime::flow_observation::FlowObserver>,
}

impl ControlPlaneHandle {
    /// Race the candidate dials: the first success wins, losers are
    /// cancelled, and fresh connections for losers are deposited into the
    /// pool (≤2 per race, off the critical path). Failures are reported via
    /// traffic-based thresholds to avoid killing a node from a single
    /// transient failure. Returns the winning stream and its already-owned
    /// node; `Ok(None)` means every candidate failed. Local refusal remains
    /// terminal as `Err`; close accounting stays with the caller. A close
    /// requested while the race is running aborts it at once (started
    /// reporters settle as `Cancelled`) instead of waiting out the dial,
    /// and also reports `Ok(None)` — the caller tells the two apart with
    /// `close_requested`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn race_candidates(
        &self,
        candidates: &[&Node],
        target: SocketAddr,
        target_domain: Option<String>,
        outbound_name: &str,
        outbound_kind: crate::stats::OutboundKind,
        direct_mark: Option<honk_outbound::proxy::DirectMark>,
        connect_timeout: Duration,
        dial_deadline: tokio::time::Instant,
        runtime_generation: Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
        ipver: IpVersion,
        feedback: &HashMap<uuid::Uuid, crate::group::ScoreAttempt>,
        cold_urltest: bool,
        close: Option<&CloseCompletion>,
        #[cfg(feature = "native-api")] selection_chains: &HashMap<uuid::Uuid, Vec<String>>,
        #[cfg(feature = "native-api")] native: &ConnectionObservation,
    ) -> anyhow::Result<Option<TcpDialWinner>> {
        anyhow::ensure!(
            !runtime_generation.is_shutdown(),
            "outbound runtime generation is shut down"
        );
        if tokio::time::Instant::now() >= dial_deadline {
            #[cfg(feature = "native-api")]
            native.tcp_deadline();
            return Ok(None);
        }
        let ctx = self.clone();
        let outbound = outbound_name.to_string();
        // One shared deadline for the whole race: every leg of every
        // candidate dial waits at most what is left of it, so a detour
        // chain cannot outlive the race that started it.
        let dial_ctx = honk_outbound::proxy::detour::DetourDialCtx::root_at(dial_deadline);

        let mut set = futures::stream::FuturesUnordered::new();
        let started_reporters = Arc::new(parking_lot::Mutex::new(Vec::new()));
        for (idx, node) in candidates.iter().enumerate() {
            let ctx = ctx.clone();
            // The group name the flow came through, which the dial needs to
            // look up that group's detour. Cloned per candidate because the
            // async block below moves its capture, and the caller still
            // attributes the outcome to the same name afterwards.
            let outbound = outbound.clone();
            let node = (*node).clone();
            let target_domain = target_domain.clone();
            let generation = Arc::clone(&runtime_generation);
            let feedback = feedback.get(&node.id).cloned();
            let started_reporters = Arc::clone(&started_reporters);
            #[cfg(feature = "native-api")]
            let chain = selection_chains
                .get(&node.id)
                .map(Vec::as_slice)
                .unwrap_or_default();
            #[cfg(feature = "native-api")]
            if candidates.len() == 1 {
                native.selected(chain, &node);
            }
            set.push(
                std::panic::AssertUnwindSafe(async move {
                    if cold_urltest {
                        // Unreleased parent-owned futures hold no dial permit.
                        wait_for_cold_urltest_release(idx).await;
                    }
                    #[cfg(feature = "native-api")]
                    let mut native_attempt = native.attempt(chain, &node, target_domain.as_deref());
                    #[cfg(feature = "native-api")]
                    let native_observer = native_attempt
                        .as_ref()
                        .and_then(|attempt| attempt.observer());
                    let business = match feedback
                        .as_ref()
                        .map(crate::group::ScoreAttempt::begin)
                        .transpose()
                    {
                        Ok(business) => business,
                        Err(error) => {
                            let error: anyhow::Error = error.into();
                            #[cfg(feature = "native-api")]
                            if let Some(attempt) = &mut native_attempt {
                                attempt.tcp_finished(Some(&error), &node);
                            }
                            #[cfg(feature = "native-api")]
                            let native = (None, None);
                            #[cfg(not(feature = "native-api"))]
                            let native = ();
                            return (Err(error), idx, Duration::ZERO, node, None, native);
                        }
                    };
                    let score = Arc::new(parking_lot::Mutex::new((business, None)));
                    let on_start = {
                        let score = Arc::clone(&score);
                        move || {
                            let mut score = score.lock();
                            let started =
                                score.0.take().map(crate::group::ScoreBusinessGuard::start);
                            if let Some(reporter) = &started {
                                started_reporters.lock().push(reporter.clone());
                            }
                            score.1 = started;
                        }
                    };
                    let scope = generation.dial_scope(on_start);
                    // The detour the flow's group names, if any: it belongs to
                    // the group rather than to the node, so it is resolved
                    // here where both are known.
                    //
                    // When a candidate was reached through a group's `final:`
                    // fallback, `outbound` still names the routing group (e.g.
                    // "Final"), which carries no `detour:` of its own and is not
                    // linked to the fallback group by a member edge — so looking
                    // the detour up by `outbound` returns nothing and the front
                    // is silently dropped. The selection chain records the real
                    // owning group as its second-to-last element (e.g.
                    // "Lianshi"); if the routing group resolves to no detour we
                    // fall back to that owning group, so its `detour:` (and
                    // anything it inherits) still applies to the dial.
                    let group_detour = {
                        // `config` is a tokio lock and `group_manager` a
                        // parking_lot one: only the first is a future.
                        let config = ctx.config.read().await;
                        let manager = ctx.group_manager.read();
                        // The selection chain (native-api only) records the real
                        // owning group as its second-to-last element; the shared
                        // resolver falls back to it when the routing group itself
                        // resolves to none (the `final:` fallback case).
                        #[cfg(feature = "native-api")]
                        let owning_group = chain
                            .get(chain.len().saturating_sub(2))
                            .map(String::as_str)
                            .filter(|g| {
                                !g.is_empty() && *g != node.name.as_str() && *g != outbound.as_str()
                            });
                        #[cfg(not(feature = "native-api"))]
                        let owning_group: Option<&str> = None;
                        crate::control::node_detour::group_detour_for_chain(
                            &config,
                            &ctx.proxy_registry,
                            &generation,
                            &manager,
                            &outbound,
                            owning_group,
                            node.protocol(),
                        )
                    };
                    let start = std::time::Instant::now();
                    let per_dial_timeout = connect_timeout * 3;
                    let result = {
                        let dial = Self::dial_pooled(
                            &ctx.proxy_registry,
                            &ctx.connection_pool,
                            &generation,
                            &node,
                            (target, target_domain.as_deref()),
                            connect_timeout,
                            direct_mark,
                            &scope,
                            group_detour,
                            &dial_ctx,
                        );
                        #[cfg(feature = "native-api")]
                        let dial = match &native_observer {
                            Some(observer) => futures::future::Either::Left(observer.scope(dial)),
                            None => futures::future::Either::Right(dial),
                        };
                        let mut dial = std::pin::pin!(dial);
                        // Poll the dial before the timer, and keep its pending
                        // acquisitions alive until the timeout is classified.
                        tokio::time::timeout(per_dial_timeout, dial.as_mut())
                            .await
                            .unwrap_or_else(|_| {
                                if scope.is_waiting_for_admission() {
                                    return Err(
                                        honk_outbound::proxy::PacketRejection::Capacity.into()
                                    );
                                }
                                Err(anyhow::Error::new(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    format!("dial timed out after {per_dial_timeout:?}"),
                                )))
                            })
                    };
                    let elapsed = start.elapsed();
                    let mut score = score.lock();
                    let reporter = score.1.clone();
                    match &result {
                        Ok(_) => {
                            if let Some(reporter) = &reporter {
                                reporter.setup_succeeded();
                            }
                        }
                        Err(error) => {
                            if let Some(business) = score.0.take() {
                                business.finish(score_runtime_outcome(&generation, error));
                            }
                            if let Some(reporter) = &reporter {
                                reporter.setup_failed(score_runtime_outcome(&generation, error));
                            }
                        }
                    }
                    #[cfg(feature = "native-api")]
                    if let Some(attempt) = &mut native_attempt {
                        attempt.tcp_finished(result.as_ref().err(), &node);
                    }
                    #[cfg(feature = "native-api")]
                    let native = (
                        native_attempt.as_ref().map(|attempt| attempt.id()),
                        native_observer,
                    );
                    #[cfg(not(feature = "native-api"))]
                    let native = ();
                    (result, idx, elapsed, node, reporter, native)
                })
                .catch_unwind(),
            );
        }

        let mut last_err: Option<(String, String)> = None;
        let mut first_err: Option<(String, String)> = None;
        let mut rejection = None;
        let mut timeout_count: usize = 0;
        let mut winner = None;
        let mut remaining = set.len();
        let mut closed = false;

        loop {
            if remaining == 0 {
                break;
            }
            remaining -= 1;
            // A close requested mid-dial must cut the race short, not wait
            // it out: a cellular h3 handshake takes 1.2-1.7s and a retry
            // longer, and a close that only lands after the dial reports
            // Failed instead of Closed. With no close registered this
            // branch pends forever and the race is unchanged.
            tokio::select! {
                biased;
                _ = wait_for_close(close) => {
                    for reporter in started_reporters.lock().iter() {
                        reporter.setup_failed(crate::group::ScoreOutcome::Cancelled);
                    }
                    closed = true;
                    break;
                }
                result = tokio::time::timeout_at(dial_deadline, set.next()) => match result {
                Ok(Some(task_result)) => match task_result {
                    Ok((Ok((stream, fresh)), idx, elapsed, node, reporter, native)) => {
                        ctx.alive_set
                            .report_available_traffic(node.id, ProbeDomain::Tcp, ipver);
                        // Real-traffic degradation fast path: a fresh
                        // network dial far above the node's own EMA
                        // counts toward strike demotion (3 in a row);
                        // the emergency probe verifies the suspicion.
                        if fresh
                            && ctx.alive_set.report_dial_latency(
                                node.id,
                                ProbeDomain::Tcp,
                                ipver,
                                elapsed,
                            )
                        {
                            ctx.alive_set.notify_check_tcp(node.id);
                        }
                        winner = Some((stream, idx, node, reporter, native));
                        break;
                    }
                    Ok((Err(e), _idx, _elapsed, node, _reporter, _native)) => {
                        debug!("Parallel dial to {} failed: {}", node.name, e);
                        if node.protocol() != honk_config::types::NodeProtocol::Block {
                            ctx.stats.record_error(&outbound, outbound_kind);
                        }
                        if honk_outbound::proxy::is_packet_rejection(&e)
                            || runtime_generation.is_shutdown()
                        {
                            rejection = Some(e);
                            break;
                        }
                        // A hop-tagged failure blames the front that actually
                        // failed, not the rider that asked for the dial; a
                        // setup failure names no front — the leg never got a
                        // node — so the rider that asked for the dial is
                        // charged, as before the hop attribution landed.
                        match honk_outbound::proxy::failed_hop(&e) {
                            Some(hop) => {
                                let blamed = hop.node.unwrap_or(node.id);
                                report_dial_failure_if_current(
                                    &runtime_generation,
                                    &ctx.alive_set,
                                    blamed,
                                    ProbeDomain::Tcp,
                                    ipver,
                                );
                            }
                            None => {
                                report_dial_failure_if_current(
                                    &runtime_generation,
                                    &ctx.alive_set,
                                    node.id,
                                    ProbeDomain::Tcp,
                                    ipver,
                                );
                            }
                        }
                        // The hop wrapper rewrites the error text, so a
                        // timeout is recognised by its cause, not by the
                        // message the outer timer used to mint.
                        let timed_out = e.chain().any(|cause| {
                            cause
                                .downcast_ref::<std::io::Error>()
                                .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
                        });
                        if timed_out {
                            timeout_count += 1;
                        }
                        let msg = e.to_string();
                        if first_err.is_none() {
                            first_err = Some((msg.clone(), node.name.clone()));
                        }
                        if remaining == 0 {
                            last_err = Some((msg, node.name.clone()));
                        }
                    }
                    Err(_join_err) => {}
                },
                Ok(None) => break,
                Err(_elapsed) => {
                    #[cfg(feature = "native-api")]
                    native.tcp_deadline();
                    if runtime_generation.is_shutdown() {
                        for reporter in started_reporters.lock().iter() {
                            reporter.finish(crate::group::ScoreOutcome::Shutdown);
                        }
                    } else {
                        timeout_started_score_reporters(&started_reporters);
                    }
                    debug!(
                        "Overall dial deadline reached for outbound '{}' ({} candidates, {} remaining)",
                        outbound_name,
                        candidates.len(),
                        remaining
                    );
                    break;
                }
                }
            }
        }

        if closed {
            // The caller reports no winner; a rejection that happened to
            // complete alongside the close must not turn an intentional
            // close into an error.
            set.clear();
            return Ok(None);
        }

        while let Some(Some(result)) = set.next().now_or_never() {
            if let Ok((Err(error), ..)) = result
                && (honk_outbound::proxy::is_packet_rejection(&error)
                    || runtime_generation.is_shutdown())
            {
                rejection.get_or_insert(error);
            }
        }
        set.clear();
        if let Some(error) = rejection {
            return Err(error);
        }

        // so the pool stays warm after a parallel-dial race. Limit to 2 deposits
        // per race to avoid thundering herd on the proxy servers.
        // Ready-capable handlers get a fully-dialed stream (handshake
        // included, paid off the critical path); others get a bare TCP.
        if outbound_name != "direct"
            && outbound_name != "block"
            && let Some((_, winning_idx, ..)) = &winner
        {
            let mut deposit_count = 0u32;
            for (idx, node) in candidates.iter().enumerate() {
                if idx == *winning_idx {
                    continue;
                }
                if deposit_count >= 2 {
                    break;
                }
                let node = (*node).clone();
                let node_addr = format!("{}:{}", node.host(), node.port);
                let pool = ctx.connection_pool.clone();
                let registry = ctx.proxy_registry.clone();
                let target_domain = target_domain.clone();
                let generation = Arc::clone(&runtime_generation);
                let pool_feedback = feedback.get(&node.id).cloned();
                let pool_health_family = ipver;
                deposit_count += 1;
                let _ = runtime_generation.spawn_background(async move {
                    let (ready_capable, bare_capable) = registry
                        .find(node.protocol())
                        .map(|entry| {
                            (
                                (entry.descriptor.pool_ready_streams)(&node),
                                (entry.descriptor.pool_bare_tcp)(&node),
                            )
                        })
                        .unwrap_or((false, false));
                    if ready_capable {
                        let key = ConnectionPool::ready_key(
                            generation.generation(),
                            node.id,
                            target,
                            target_domain.as_deref(),
                        );
                        // Only hot targets earn a speculative ready
                        // dial; a one-off flow gets none.
                        let Some(_warm_guard) = pool.try_begin_warm(generation.generation(), &key)
                        else {
                            return;
                        };
                        let pool_reporter = pool_feedback.map(|attempt| {
                            let context = attempt.context().clone();
                            attempt.start_warmup(context)
                        });
                        // A warm dial is not part of the race, so it
                        // roots its own context on this dial's timeout.
                        let dial_ctx =
                            honk_outbound::proxy::detour::DetourDialCtx::root(connect_timeout);
                        match registry
                            .dial_runtime_ctx(
                                Arc::clone(&generation),
                                node.id,
                                target,
                                target_domain.as_deref(),
                                connect_timeout,
                                &dial_ctx,
                            )
                            .await
                        {
                            Ok(stream) => {
                                if generation.is_shutdown() {
                                    if let Some(reporter) = &pool_reporter {
                                        reporter.finish(crate::group::ScoreOutcome::Shutdown);
                                    }
                                    return;
                                }
                                if let Some(reporter) = &pool_reporter {
                                    reporter.setup_succeeded();
                                    reporter.finish_setup_only();
                                }
                                pool.deposit_ready(generation.generation(), &key, stream)
                                    .await;
                            }
                            Err(e) => {
                                if let Some(reporter) = &pool_reporter {
                                    reporter.setup_failed(score_runtime_outcome(&generation, &e));
                                }
                                debug!(
                                    "Post-race pool deposit: ready dial to {} via {} failed: {}",
                                    target, node_addr, e
                                );
                            }
                        }
                        return;
                    }
                    if !bare_capable {
                        // Multiplexed protocols pool whole sessions
                        // instead; a bare TCP is useless to them.
                        return;
                    }
                    let pool_reporter = pool_feedback.map(|attempt| {
                        attempt.start_warmup(crate::group::ScoreSelectionContext::aggregate(
                            SelectionNetwork::Tcp,
                            ProbeDomain::Tcp,
                            pool_health_family,
                        ))
                    });
                    match generation
                        .scope_dials(honk_outbound::util::connect_outbound(
                            &node_addr,
                            connect_timeout,
                        ))
                        .await
                    {
                        Ok(stream) => {
                            if generation.is_shutdown() {
                                if let Some(reporter) = &pool_reporter {
                                    reporter.finish(crate::group::ScoreOutcome::Shutdown);
                                }
                                return;
                            }
                            if pool.deposit_tcp(&node_addr, stream).await {
                                if let Some(reporter) = &pool_reporter {
                                    reporter.setup_succeeded();
                                    reporter.finish_setup_only();
                                }
                            } else {
                                if let Some(reporter) = &pool_reporter {
                                    reporter.setup_failed(crate::group::ScoreOutcome::Io(
                                        std::io::ErrorKind::ConnectionReset,
                                    ));
                                }
                                debug!("Post-race pool deposit: stream to {} is dead", node_addr);
                            }
                        }
                        Err(e) => {
                            if let Some(reporter) = &pool_reporter {
                                reporter.setup_failed(if generation.is_shutdown() {
                                    crate::group::ScoreOutcome::Shutdown
                                } else {
                                    crate::group::ScoreOutcome::from_io_error(&e)
                                });
                            }
                            debug!(
                                "Post-race pool deposit: connect to {} failed: {}",
                                node_addr, e
                            );
                        }
                    }
                });
            }
        }

        Ok(match winner {
            Some((stream, _, node, reporter, _native)) => Some(TcpDialWinner {
                stream,
                node,
                reporter,
                #[cfg(feature = "native-api")]
                attempt_id: _native.0,
                #[cfg(feature = "native-api")]
                observer: _native.1,
            }),
            None => {
                if let Some((last_msg, last_name)) = last_err {
                    let (first_msg, first_name) =
                        first_err.unwrap_or_else(|| (last_msg.clone(), last_name.clone()));
                    if outbound_name == "direct" || outbound_name == "block" {
                        debug!(
                            "Direct/block dial to {} failed ({}): {}",
                            target, last_name, last_msg
                        );
                    } else {
                        debug!(
                            "All {} candidate(s) failed to dial {} ({} timed out; first error from '{}': {}; last error from '{}': {})",
                            candidates.len(),
                            target,
                            timeout_count,
                            first_name,
                            first_msg,
                            last_name,
                            last_msg
                        );
                    }
                }
                None
            }
        })
    }

    pub(super) fn replenish_tcp_pool(
        &self,
        node: Node,
        target: (SocketAddr, Option<String>),
        runtime_generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
        connect_timeout: Duration,
        score_reporter: Option<crate::group::ScoreReporter>,
        health_ipver: IpVersion,
    ) {
        let (original_dst, target_domain) = target;
        let pool = self.connection_pool.clone();
        let registry = self.proxy_registry.clone();
        let generation = Arc::clone(runtime_generation);
        let pool_feedback = score_reporter;
        let pool_health_family = health_ipver;
        let _ = runtime_generation.spawn_background(async move {
            let (ready_capable, bare_capable) = registry
                .find(node.protocol())
                .map(|entry| {
                    (
                        (entry.descriptor.pool_ready_streams)(&node),
                        (entry.descriptor.pool_bare_tcp)(&node),
                    )
                })
                .unwrap_or((false, false));
            if ready_capable {
                let key = ConnectionPool::ready_key(
                    generation.generation(),
                    node.id,
                    original_dst,
                    target_domain.as_deref(),
                );
                // Only hot targets earn a speculative ready
                // dial; a one-off flow gets none.
                if !pool.note_target(generation.generation(), &key) {
                    return;
                }
                let pool_reporter = pool_feedback.map(|reporter| {
                    reporter.start_warmup(tcp_score_context(
                        original_dst,
                        target_domain.as_deref(),
                        pool_health_family,
                    ))
                });
                // A warm dial is not part of the race, so it roots its
                // own context on this dial's timeout.
                let dial_ctx = honk_outbound::proxy::detour::DetourDialCtx::root(connect_timeout);
                match registry
                    .dial_runtime_ctx(
                        Arc::clone(&generation),
                        node.id,
                        original_dst,
                        target_domain.as_deref(),
                        connect_timeout,
                        &dial_ctx,
                    )
                    .await
                {
                    Ok(stream) => {
                        if generation.is_shutdown() {
                            if let Some(reporter) = &pool_reporter {
                                reporter.finish(crate::group::ScoreOutcome::Shutdown);
                            }
                            return;
                        }
                        if let Some(reporter) = &pool_reporter {
                            reporter.setup_succeeded();
                            reporter.finish_setup_only();
                        }
                        pool.deposit_ready(generation.generation(), &key, stream)
                            .await;
                    }
                    Err(e) => {
                        if let Some(reporter) = &pool_reporter {
                            reporter.setup_failed(score_runtime_outcome(&generation, &e));
                        }
                        debug!(
                            "Pool deposit: ready dial to {} via {}:{} failed: {}",
                            original_dst,
                            node.host(),
                            node.port,
                            e
                        );
                    }
                }
                return;
            }
            if !bare_capable {
                // Multiplexed protocols pool whole sessions
                // instead; a bare TCP is useless to them.
                return;
            }
            let node_addr = format!("{}:{}", node.host(), node.port);
            let pool_reporter = pool_feedback.map(|reporter| {
                reporter.start_warmup(crate::group::ScoreSelectionContext::aggregate(
                    SelectionNetwork::Tcp,
                    ProbeDomain::Tcp,
                    pool_health_family,
                ))
            });
            match generation
                .scope_dials(honk_outbound::util::connect_outbound(
                    &node_addr,
                    connect_timeout,
                ))
                .await
            {
                Ok(stream) => {
                    if generation.is_shutdown() {
                        if let Some(reporter) = &pool_reporter {
                            reporter.finish(crate::group::ScoreOutcome::Shutdown);
                        }
                        return;
                    }
                    if pool.deposit_tcp(&node_addr, stream).await {
                        if let Some(reporter) = &pool_reporter {
                            reporter.setup_succeeded();
                            reporter.finish_setup_only();
                        }
                    } else {
                        if let Some(reporter) = &pool_reporter {
                            reporter.setup_failed(crate::group::ScoreOutcome::Io(
                                std::io::ErrorKind::ConnectionReset,
                            ));
                        }
                        debug!("Pool deposit: stream to {} is dead", node_addr);
                    }
                }
                Err(e) => {
                    if let Some(reporter) = &pool_reporter {
                        reporter.setup_failed(if generation.is_shutdown() {
                            crate::group::ScoreOutcome::Shutdown
                        } else {
                            crate::group::ScoreOutcome::from_io_error(&e)
                        });
                    }
                    debug!("Pool deposit: connect to {} failed: {}", node_addr, e);
                }
            }
        });
    }

    /// Dial through a node using the TCP connection pool.
    ///
    /// Acquisition order:
    /// 1. a pooled *ready* stream (full handshake already completed for
    ///    this exact node+target) — skips both the TCP connect and the
    ///    protocol handshake;
    /// 2. a pooled raw `TcpStream` to the proxy server — skips the TCP
    ///    connect, protocol handshake still runs via `dial_with_tcp()`;
    /// 3. a fresh full `dial()`.
    ///
    /// Set `HONK_POOL_DISABLE=1` to bypass both pools entirely (fresh dial
    /// every time) — an A/B switch for diagnosing pool-related stalls.
    ///
    /// Returns the stream plus `fresh_network`: false ONLY on a ready-pool
    /// acquire (local pool pop, no network round trip); bare-pool
    /// handshakes, warm logical streams, and fresh dials all perform ≥1
    /// round trip through the node and report true.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) async fn dial_pooled(
        registry: &ProxyRegistry,
        pool: &ConnectionPool,
        generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
        node: &Node,
        target: (SocketAddr, Option<&str>),
        connect_timeout: Duration,
        direct_mark: Option<honk_outbound::proxy::DirectMark>,
        scope: &Arc<honk_outbound::runtime::DialScope>,
        group_detour: Option<Arc<honk_outbound::proxy::detour::DetourPath>>,
        ctx: &honk_outbound::proxy::detour::DetourDialCtx,
    ) -> anyhow::Result<(crate::proxy::ProxyStream, bool)> {
        anyhow::ensure!(
            !generation.is_shutdown(),
            "outbound runtime generation is shut down"
        );
        let (target, target_domain) = target;
        // A connection opened over a detour the caller names is not one the
        // pools can offer: theirs were opened over some other path, and
        // reusing one would send this flow down whichever that happened to be.
        if let Some(detour) = group_detour {
            return scope
                .scope(async {
                    registry
                        .dial_runtime_detoured_ctx(
                            Arc::clone(generation),
                            node.id,
                            target,
                            target_domain,
                            connect_timeout,
                            detour,
                            ctx,
                        )
                        .await
                        .map(|stream| (stream, true))
                })
                .await;
        }
        // A marked socket belongs to exactly one flow, so it never touches a pool.
        if let Some(mark) = direct_mark {
            return scope
                .scope(async {
                    registry
                        .dial_runtime_marked(
                            Arc::clone(generation),
                            node.id,
                            target,
                            target_domain,
                            connect_timeout,
                            mark,
                        )
                        .await
                        .map(|stream| (stream, true))
                })
                .await;
        }
        static POOL_DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let pool_disabled = *POOL_DISABLED.get_or_init(|| {
            std::env::var("HONK_POOL_DISABLE")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
        });
        // A node that names a detour must not ride a pooled socket. Every
        // socket in the pool was opened over some other path — usually
        // direct, always whatever the node rode when it was opened — and a
        // detour replaces exactly that. Skipping the pools sends the dial
        // through the generation, whose runtime carries the binding; the
        // pooled path (`dial_with_tcp`) has no runtime to read one from and
        // would refuse the dial with "detour ... is not bound".
        let node_detour = generation
            .get(&node.id)
            .and_then(|runtime| runtime.detour());
        let pools_usable = !pool_disabled && node_detour.is_none();

        let addr = format!("{}:{}", node.host(), node.port);
        let protocol = node.protocol();
        let entry = registry
            .find(protocol)
            .ok_or_else(|| anyhow::anyhow!("No handler for protocol {:?}", protocol))?;

        if pools_usable && (entry.descriptor.pool_ready_streams)(node) {
            let key =
                ConnectionPool::ready_key(generation.generation(), node.id, target, target_domain);
            if let Some(stream) = pool.acquire_ready(&key).await {
                tracing::debug!(
                    "Pooled ready stream via {} acquired for {} (handshake skipped)",
                    addr,
                    target
                );
                if let Some(observer) = honk_outbound::runtime::flow_observation::current() {
                    observer.publish(
                        honk_outbound::runtime::flow_observation::FlowEvent::TransportAttached {
                            server_addr: None,
                            resolution_location: honk_outbound::runtime::flow_observation::ResolutionLocation::Reused,
                        },
                    );
                }
                scope.start();
                return Ok((stream, false));
            }
        }

        let dial = async {
            // A raw pooled TCP still needs its protocol handshake. Multiplexed
            // protocols opt out because their node runtime owns the transport.
            if pools_usable
                && (entry.descriptor.pool_bare_tcp)(node)
                && let Some(tcp) = pool.acquire_tcp(&addr).await
            {
                scope.start();
                tracing::debug!("Pooled TCP to {} acquired for {}", addr, target);
                if let Some(observer) = honk_outbound::runtime::flow_observation::current() {
                    observer.publish(
                        honk_outbound::runtime::flow_observation::FlowEvent::TransportAttached {
                            server_addr: tcp.peer_addr().ok(),
                            resolution_location: honk_outbound::runtime::flow_observation::ResolutionLocation::Reused,
                        },
                    );
                }
                let dial =
                    entry
                        .tcp
                        .dial_with_tcp(node, target, target_domain, tcp, connect_timeout);
                return match generation.get(&node.id) {
                    Some(runtime) => {
                        runtime
                            .scope_tasks(runtime.transport_quality().scope(dial))
                            .await
                    }
                    None => dial.await,
                }
                .map(|stream| (stream, true));
            }

            // Pool miss (or pools disabled) — fresh connect through the
            // flow's pinned generation. A candidate absent from the generation
            // (e.g. a hand-built test config without the built-in nodes
            // injected) falls back to the stateless node-based dial.
            tracing::debug!("Fresh TCP connect to {} for {}", addr, target);
            if generation.get(&node.id).is_some() {
                registry
                    .dial_runtime_ctx(
                        Arc::clone(generation),
                        node.id,
                        target,
                        target_domain,
                        connect_timeout,
                        ctx,
                    )
                    .await
                    .map(|stream| (stream, true))
            } else {
                entry
                    .tcp
                    .dial(node, target, target_domain, connect_timeout)
                    .await
                    .map(|stream| (stream, true))
            }
        };
        scope.scope(dial).await
    }
}
