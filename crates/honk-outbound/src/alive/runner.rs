use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HealthMode {
    Running,
    Stopped,
    Failed,
}

#[derive(Default)]
pub(super) struct HealthControl {
    active: usize,
    loop_running: bool,
    failed: bool,
}

/// Spawn/completion counts shared between a cycle body and its deadline
/// wrapper, so a truncated cycle can still report how far it got.
#[derive(Default)]
struct CycleProgress {
    spawned: std::sync::atomic::AtomicUsize,
    completed: std::sync::atomic::AtomicUsize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HealthCheckError {
    #[error("health checks are stopped")]
    Stopped,
    #[error("health probe capacity exhausted")]
    Busy,
    #[error("health-check drain timed out")]
    DrainTimeout,
    #[error("health-check worker failed")]
    WorkerFailed,
}

/// A captured health generation. Cancellation drops only the supplied I/O future;
/// callers must finish child/transport cleanup outside `run`.
#[derive(Clone, Default)]
pub struct ProbeCancellation {
    mode: Option<tokio::sync::watch::Sender<HealthMode>>,
    #[cfg(feature = "owned-tasks")]
    resolver_tasks: Option<Arc<crate::runtime::TaskOwner>>,
}

impl ProbeCancellation {
    pub fn is_cancelled(&self) -> bool {
        self.mode
            .as_ref()
            .is_some_and(|mode| *mode.borrow() != HealthMode::Running)
    }
    pub async fn cancelled(&self) {
        let Some(sender) = self.mode.as_ref() else {
            return std::future::pending().await;
        };
        let mut mode = sender.subscribe();
        while *mode.borrow_and_update() == HealthMode::Running {
            if mode.changed().await.is_err() {
                return;
            }
        }
    }

    pub fn report_cleanup_failure(&self) {
        if let Some(mode) = &self.mode {
            mode.send_replace(HealthMode::Failed);
        }
    }

    pub async fn run<F: Future>(&self, future: F) -> Option<F::Output> {
        if self.is_cancelled() {
            return None;
        }
        tokio::select! {
            biased;
            result = future => Some(result),
            _ = self.cancelled() => None,
        }
    }

    /// Keep blocking fallback lookups in the health generation, including when
    /// the measured node itself reuses a warm production runtime.
    pub async fn scope_resolution<T>(
        &self,
        future: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        #[cfg(feature = "owned-tasks")]
        if let Some(owner) = &self.resolver_tasks {
            return owner.scope(future).await;
        }
        future.await
    }
}

/// Retain through network cleanup and synchronous result publication.
pub struct HealthProbePermit<'a> {
    alive: &'a AliveDialerSet,
    cancel: ProbeCancellation,
}

impl HealthProbePermit<'_> {
    pub fn cancellation(&self) -> ProbeCancellation {
        self.cancel.clone()
    }
}

impl Drop for HealthProbePermit<'_> {
    fn drop(&mut self) {
        self.alive.finish_health_probe();
    }
}

struct ExternalProbePermit(Arc<AliveDialerSet>);

impl Drop for ExternalProbePermit {
    fn drop(&mut self) {
        self.0.finish_health_probe();
    }
}

struct HealthLoopGuard {
    alive: Arc<AliveDialerSet>,
    terminal: bool,
}

impl Drop for HealthLoopGuard {
    fn drop(&mut self) {
        let mut control = self.alive.health_control.lock();
        control.loop_running = false;
        if !self.terminal {
            control.failed = true;
            self.alive.health_mode.send_replace(HealthMode::Stopped);
        }
        self.alive.health_changed.notify_waiters();
    }
}

impl AliveDialerSet {
    pub fn acquire_health_probe(&self) -> Result<HealthProbePermit<'_>, HealthCheckError> {
        let cancel = self.admit_health_probe()?;
        Ok(HealthProbePermit {
            alive: self,
            cancel,
        })
    }

    fn admit_health_probe(&self) -> Result<ProbeCancellation, HealthCheckError> {
        let mut control = self.health_control.lock();
        if control.failed {
            return Err(HealthCheckError::WorkerFailed);
        }
        match *self.health_mode.borrow() {
            HealthMode::Running => {}
            HealthMode::Stopped => return Err(HealthCheckError::Stopped),
            HealthMode::Failed => return Err(HealthCheckError::WorkerFailed),
        }
        control.active += 1;
        Ok(ProbeCancellation {
            mode: Some(self.health_mode.clone()),
            #[cfg(feature = "owned-tasks")]
            resolver_tasks: self.health_observations.read().is_some().then(|| {
                Arc::clone(
                    self.health_resolver_tasks
                        .lock()
                        .get_or_insert_with(|| Arc::new(crate::runtime::TaskOwner::production())),
                )
            }),
        })
    }

    fn finish_health_probe(&self) {
        let mut control = self.health_control.lock();
        control.active -= 1;
        self.health_changed.notify_waiters();
    }

    /// The closure owns measurement, cleanup and publication. Dropping the
    /// response future does not abandon the registered job.
    pub async fn run_external_probe<T, F>(
        self: &Arc<Self>,
        make: impl FnOnce(ProbeCancellation) -> F + Send + 'static,
    ) -> Result<T, HealthCheckError>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        let cancel = self.admit_health_probe()?;
        let permit = ExternalProbePermit(Arc::clone(self));
        let (reply, receive) = tokio::sync::oneshot::channel();
        {
            let mut tasks = self.external_probes.lock();
            while let Some(result) = tasks.try_join_next() {
                if let Err(error) = result {
                    Self::log_probe_task_panic(&error);
                }
            }
            if tasks.len() >= 10 {
                return Err(HealthCheckError::Busy);
            }
            tasks.spawn(async move {
                let result = if cancel.is_cancelled() {
                    Err(HealthCheckError::Stopped)
                } else {
                    Ok(make(cancel).await)
                };
                drop(permit);
                let _ = reply.send(result);
            });
        }
        receive.await.map_err(|_| HealthCheckError::WorkerFailed)?
    }

    /// Terminal stop; the caller still joins the retained health-loop handle.
    pub async fn shutdown_health_checks(&self) -> Result<(), HealthCheckError> {
        self.close_health_admission();
        self.wait_health_drained().await
    }

    fn close_health_admission(&self) {
        let _control = self.health_control.lock();
        let closed = self.health_mode.send_if_modified(|mode| {
            if *mode != HealthMode::Running {
                return false;
            }
            *mode = HealthMode::Stopped;
            true
        });
        if closed {
            self.advance_probe_epoch();
        }
    }

    async fn wait_health_drained(&self) -> Result<(), HealthCheckError> {
        let drain = async {
            loop {
                let changed = self.health_changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let drained = {
                    let control = self.health_control.lock();
                    control.active == 0
                        && !control.loop_running
                        && self.external_probes.lock().is_empty()
                };
                if drained {
                    #[cfg(feature = "owned-tasks")]
                    {
                        let owner = self.health_resolver_tasks.lock().clone();
                        if let Some(owner) = owner {
                            owner.close().await;
                            if owner.has_failed() {
                                self.health_worker_failed();
                            }
                        }
                    }
                    let control = self.health_control.lock();
                    return if control.failed || *self.health_mode.borrow() == HealthMode::Failed {
                        Err(HealthCheckError::WorkerFailed)
                    } else {
                        Ok(())
                    };
                }
                tokio::select! {
                    _ = &mut changed => {}
                    result = std::future::poll_fn(|cx| {
                        let mut tasks = self.external_probes.lock();
                        if tasks.is_empty() {
                            std::task::Poll::Pending
                        } else {
                            tasks.poll_join_next(cx)
                        }
                    }) => {
                        if let Some(Err(error)) = result {
                            Self::log_probe_task_panic(&error);
                        }
                    }
                }
            }
        };
        tokio::pin!(drain);
        match tokio::time::timeout(Duration::from_secs(5), &mut drain).await {
            Ok(result) => result,
            Err(_) => {
                // A missed deadline is failure, not permission to detach blocking cleanup.
                drain.await?;
                Err(HealthCheckError::DrainTimeout)
            }
        }
    }

    /// A single probe task dying is not the health loop dying: log a panic
    /// and keep draining. Cancellation (a dropped or aborted `JoinSet`)
    /// stays silent. The loop's own death is still terminal and stays with
    /// `HealthLoopGuard`.
    fn log_probe_task_panic(error: &tokio::task::JoinError) {
        if error.is_panic() {
            tracing::error!(%error, "probe task panicked; continuing without it");
        }
    }

    /// Log a cycle cut short by its total deadline, with how far it got.
    /// The unfinished nodes keep their previous observations and are due
    /// again next cycle; nothing here is a failure verdict.
    fn log_cycle_truncated(cycle: &str, progress: &CycleProgress, cycle_deadline: Duration) {
        let completed = progress
            .completed
            .load(std::sync::atomic::Ordering::Relaxed);
        let spawned = progress.spawned.load(std::sync::atomic::Ordering::Relaxed);
        tracing::warn!(
            "{cycle} cycle exceeded the total deadline ({cycle_deadline:?}); kept {completed} of {spawned} probe results, the rest stay on their previous observations"
        );
    }

    #[cfg(feature = "owned-tasks")]
    fn health_worker_failed(&self) {
        self.health_control.lock().failed = true;
        self.health_mode.send_replace(HealthMode::Stopped);
        self.health_changed.notify_waiters();
    }
    pub async fn run_health_check_cycle(
        self: &Arc<Self>,
        timeout: Duration,
        cycle_deadline: Duration,
    ) {
        self.run_health_check_cycle_concurrent(timeout, 1, cycle_deadline)
            .await;
    }

    /// Probe only dead protocol families whose exponential backoff elapsed.
    /// This runs between full configured health cycles so a long check
    /// interval cannot turn a transient uplink outage into a long lockout.
    /// Suspended nodes only recover when an owning idle automatic group has
    /// no alive recovery leaf left on `(Tcp, V4)` or `(DataUdp, V4)`.
    pub(crate) async fn run_recovery_check_cycle_concurrent(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        cycle_deadline: Duration,
    ) {
        let progress = CycleProgress::default();
        let truncated = tokio::time::timeout(
            cycle_deadline,
            self.run_recovery_check_cycle_inner(timeout, concurrency, &progress),
        )
        .await
        .is_err();
        if truncated {
            Self::log_cycle_truncated("recovery", &progress, cycle_deadline);
        }
    }

    async fn run_recovery_check_cycle_inner(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        progress: &CycleProgress,
    ) {
        let Ok(permit) = self.acquire_health_probe() else {
            return;
        };
        let cancel = permit.cancellation();
        let nodes: Vec<_> = self
            .registered
            .read()
            .iter()
            .map(|(id, node)| (*id, Arc::clone(node)))
            .collect();
        let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
        let mut join_set = tokio::task::JoinSet::new();

        for (id, registration) in nodes {
            if !self.is_node_grouped(&id) {
                continue;
            }
            // Suspended nodes only recover when an owning idle automatic group
            // has no alive recovery leaf left on `(Tcp, V4)` or `(DataUdp, V4)`
            // (TC ignores DnsUdp and allows V6→V4 fallback, never V4→V6).
            let suspended = self.is_probe_suspended(id);
            let tcp_due = if suspended {
                self.needs_idle_recovery(id, ProbeDomain::Tcp)
                    && !self.is_alive_for(id, ProbeDomain::Tcp, IpVersion::V4)
                    && self.should_probe(id, ProbeDomain::Tcp, IpVersion::V4)
            } else {
                [IpVersion::V4, IpVersion::V6].into_iter().any(|ipver| {
                    !self.is_alive_for(id, ProbeDomain::Tcp, ipver)
                        && self.should_probe(id, ProbeDomain::Tcp, ipver)
                })
            };
            let udp_due = if suspended {
                self.needs_idle_recovery(id, ProbeDomain::DataUdp)
                    && !self.is_alive_for(id, ProbeDomain::DataUdp, IpVersion::V4)
                    && self.should_probe(id, ProbeDomain::DataUdp, IpVersion::V4)
            } else {
                [ProbeDomain::DataUdp, ProbeDomain::DnsUdp]
                    .into_iter()
                    .any(|domain| {
                        [IpVersion::V4, IpVersion::V6].into_iter().any(|ipver| {
                            !self.is_alive_for(id, domain, ipver)
                                && self.should_probe(id, domain, ipver)
                        })
                    })
            };
            if !tcp_due && !udp_due {
                continue;
            }
            progress
                .spawned
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let this = self.clone();
            let permit = semaphore.clone();
            join_set.spawn(async move {
                let _permit = permit.acquire().await;
                if tcp_due {
                    this.probe_node(id, timeout).await;
                }
                if udp_due {
                    this.probe_node_udp_registered(id, timeout, Some(registration))
                        .await;
                }
            });
        }

        while let Some(result) = join_set.join_next().await {
            if let Err(error) = result {
                Self::log_probe_task_panic(&error);
            } else {
                progress
                    .completed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        if !cancel.is_cancelled() {
            self.run_custom_url_recovery_cycle(timeout, concurrency, &cancel, progress)
                .await;
        }
    }

    /// Full latency sweep: probe every registered node on TCP, ignoring
    /// idle suspension, so nodes that only belong to URLTest groups still
    /// gain a fresh latency record. Backoff still gates (`should_probe`),
    /// so a shorter-than-default sweep interval cannot hammer dead nodes;
    /// UDP is not swept (TCP latency is what selection ranks on).
    pub async fn run_full_latency_sweep_concurrent(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        cycle_deadline: Duration,
    ) {
        let progress = CycleProgress::default();
        let truncated = tokio::time::timeout(
            cycle_deadline,
            self.run_full_latency_sweep_inner(timeout, concurrency, &progress),
        )
        .await
        .is_err();
        if truncated {
            Self::log_cycle_truncated("latency sweep", &progress, cycle_deadline);
        }
    }

    async fn run_full_latency_sweep_inner(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        progress: &CycleProgress,
    ) {
        // Held for the whole sweep so probe accounting outlives the cycle.
        let Ok(_permit) = self.acquire_health_probe() else {
            return;
        };
        let nodes: Vec<_> = self
            .registered
            .read()
            .iter()
            .map(|(id, node)| (*id, Arc::clone(node)))
            .collect();
        let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
        let mut join_set = tokio::task::JoinSet::new();

        for (id, _registration) in nodes {
            // Suspension is ignored here by design; only backoff gates.
            let tcp_due = [IpVersion::V4, IpVersion::V6]
                .into_iter()
                .any(|ipver| self.should_probe(id, ProbeDomain::Tcp, ipver));
            if !tcp_due {
                continue;
            }
            progress
                .spawned
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let this = self.clone();
            let permit = semaphore.clone();
            join_set.spawn(async move {
                let _permit = permit.acquire().await;
                this.probe_node(id, timeout).await;
            });
        }

        while let Some(result) = join_set.join_next().await {
            if let Err(error) = result {
                Self::log_probe_task_panic(&error);
            } else {
                progress
                    .completed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    async fn run_custom_url_recovery_cycle(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        cancel: &ProbeCancellation,
        progress: &CycleProgress,
    ) {
        let group_urls = self.group_check_urls();
        if group_urls.is_empty() || cancel.is_cancelled() {
            return;
        }
        let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
        let mut join_set = tokio::task::JoinSet::new();
        let native_epoch = self.health_epoch();
        for (group, url) in group_urls {
            if cancel.is_cancelled() {
                break;
            }
            let members = self.url_members_for(&group);
            if members.is_empty()
                || members
                    .iter()
                    .all(|member| self.is_alive_for_url(&member.tag, &url))
            {
                continue;
            }
            let idle = self.is_group_idle(&group);
            let all_dead = !members
                .iter()
                .any(|member| self.is_alive_for_url(&member.tag, &url));
            let pinned = (idle && !all_dead).then(|| self.pinned_url_members_for(&group));
            if pinned.as_ref().is_some_and(HashSet::is_empty) {
                continue;
            }
            for member in members {
                if cancel.is_cancelled() {
                    break;
                }
                if self.is_alive_for_url(&member.tag, &url)
                    || !self.should_probe_url(&member.tag, &url)
                {
                    continue;
                }
                if pinned
                    .as_ref()
                    .is_some_and(|pins| !pins.contains(&member.tag))
                {
                    continue;
                }
                progress
                    .spawned
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let this = Arc::clone(self);
                let url = url.clone();
                let permit = Arc::clone(&semaphore);
                let native = self.url_probe_context(&group, &member, native_epoch);
                join_set.spawn(async move {
                    let _p = permit.acquire().await;
                    this.probe_node_with_url(&member.tag, member.leaf, &url, timeout, native)
                        .await;
                });
            }
        }
        while let Some(result) = join_set.join_next().await {
            if let Err(error) = result {
                Self::log_probe_task_panic(&error);
            } else {
                progress
                    .completed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    async fn probe_triggered_custom_urls(
        &self,
        node_id: Uuid,
        timeout: Duration,
        cancel: &ProbeCancellation,
    ) {
        let group_urls = self.group_check_urls();
        if group_urls.is_empty() || cancel.is_cancelled() {
            return;
        }
        let native_epoch = self.health_epoch();
        let now = Instant::now();
        for (group, url) in group_urls {
            if cancel.is_cancelled() {
                break;
            }
            let members = self.url_members_for(&group);
            if !members.iter().any(|member| member.leaf == node_id) {
                continue;
            }
            let idle = self.is_group_idle(&group);
            let all_dead = !members
                .iter()
                .any(|member| self.is_alive_for_url(&member.tag, &url));
            let pinned = (idle && !all_dead).then(|| self.pinned_url_members_for(&group));
            if pinned.as_ref().is_some_and(HashSet::is_empty) {
                continue;
            }
            for member in members {
                if cancel.is_cancelled() {
                    break;
                }
                if member.leaf != node_id {
                    continue;
                }
                if pinned
                    .as_ref()
                    .is_some_and(|pins| !pins.contains(&member.tag))
                {
                    continue;
                }
                if let Some(state) = self
                    .url_states
                    .write()
                    .get_mut(&(member.tag.clone(), url.clone()))
                {
                    state.cooldown_until = now;
                }
                self.probe_node_with_url(
                    &member.tag,
                    member.leaf,
                    &url,
                    timeout,
                    self.url_probe_context(&group, &member, native_epoch),
                )
                .await;
            }
        }
    }

    async fn probe_woken_custom_url_group(
        self: &Arc<Self>,
        group: &str,
        timeout: Duration,
        concurrency: usize,
    ) {
        let Ok(permit) = self.acquire_health_probe() else {
            return;
        };
        let cancel = permit.cancellation();
        let Some(url) = self.group_check_urls.read().get(group).cloned() else {
            return;
        };
        let members = self.url_members_for(group);
        if members.is_empty() || cancel.is_cancelled() {
            return;
        }
        let idle = self.is_group_idle(group);
        let all_dead = !members
            .iter()
            .any(|member| self.is_alive_for_url(&member.tag, &url));
        let pinned = (idle && !all_dead).then(|| self.pinned_url_members_for(group));
        if pinned.as_ref().is_some_and(HashSet::is_empty) {
            return;
        }
        let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
        let mut join_set = tokio::task::JoinSet::new();
        let native_epoch = self.health_epoch();
        let now = Instant::now();
        for member in members {
            if cancel.is_cancelled() {
                break;
            }
            if pinned
                .as_ref()
                .is_some_and(|pins| !pins.contains(&member.tag))
            {
                continue;
            }
            if let Some(state) = self
                .url_states
                .write()
                .get_mut(&(member.tag.clone(), url.clone()))
            {
                state.cooldown_until = now;
            }
            let this = Arc::clone(self);
            let url = url.clone();
            let permit = Arc::clone(&semaphore);
            let native = self.url_probe_context(group, &member, native_epoch);
            join_set.spawn(async move {
                let _p = permit.acquire().await;
                this.probe_node_with_url(&member.tag, member.leaf, &url, timeout, native)
                    .await;
            });
        }
        while let Some(result) = join_set.join_next().await {
            if let Err(error) = result {
                Self::log_probe_task_panic(&error);
            }
        }
    }

    /// Run health check cycle with concurrent probing.
    ///
    /// A semaphore limits concurrent probing (default 10, matching sing-box).
    /// TCP backoff does not gate the shared UDP probe; nodes with neither path
    /// due at dispatch are skipped. Recovery revisits due dead states between
    /// full cycles; emergency TCP probes use their own bounded worker set.
    pub async fn run_health_check_cycle_concurrent(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        cycle_deadline: Duration,
    ) {
        let progress = CycleProgress::default();
        let truncated = tokio::time::timeout(
            cycle_deadline,
            self.run_health_check_cycle_inner(timeout, concurrency, &progress),
        )
        .await
        .is_err();
        if truncated {
            Self::log_cycle_truncated("health check", &progress, cycle_deadline);
        }
    }

    async fn run_health_check_cycle_inner(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        progress: &CycleProgress,
    ) {
        let Ok(permit) = self.acquire_health_probe() else {
            return;
        };
        let cancel = permit.cancellation();
        // Refresh cached check URL IPs at start of each full cycle.
        // Matches Go's TcpCheckOptionRaw.Reset().
        self.refresh_check_ips().await;

        let nodes: Vec<_> = self
            .registered
            .read()
            .iter()
            .map(|(id, node)| (*id, Arc::clone(node)))
            .collect();
        if nodes.is_empty() {
            return;
        }

        let concurrency = concurrency.max(1);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
        let mut join_set = tokio::task::JoinSet::new();

        for (id, registration) in nodes {
            // Group idle suspension: skip nodes whose groups are all idle
            // (lazy start: never-active groups start suspended).
            if self.is_probe_suspended(id) {
                tracing::trace!("Skipping health check for '{}' (groups idle)", id);
                continue;
            }
            // The health check only covers nodes that carry traffic; display
            // coverage for the rest belongs to the latency sweep.
            if !self.is_node_grouped(&id) {
                tracing::trace!("Skipping health check for '{}' (not in any group)", id);
                continue;
            }
            // Stopped nodes are probed too — on their slow max_cooldown
            // cadence — so recovery stays reachable (see `should_probe`).
            let tcp_due = self.should_probe(id, ProbeDomain::Tcp, IpVersion::V4);
            if !tcp_due && !self.should_probe(id, ProbeDomain::DataUdp, IpVersion::V4) {
                continue;
            }
            progress
                .spawned
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let this = self.clone();
            let permit = semaphore.clone();
            join_set.spawn(async move {
                let _p = permit.acquire().await;
                if tcp_due {
                    this.probe_node(id, timeout).await;
                }
                // Keep UDP backoff independent of TCP, including after waiting
                // for the TCP probe. Deep backoff retains its capped cadence.
                if this.should_probe(id, ProbeDomain::DataUdp, IpVersion::V4) {
                    this.probe_node_udp_registered(id, timeout, Some(registration))
                        .await;
                }
            });
        }

        while let Some(result) = join_set.join_next().await {
            if let Err(error) = result {
                Self::log_probe_task_panic(&error);
            } else {
                progress
                    .completed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        if cancel.is_cancelled() {
            return;
        }

        // Per-group custom check URLs (sing-box urltest `url` option):
        // probe each group's members against its own target. Members are
        // (tag, leaf) pairs resolved fresh every cycle — for a sub-group
        // member the probe dials its CURRENT pick, and the result is
        // recorded under the sub-group's tag (sing-box RealTag semantics),
        // so nested groups rank correctly even as sub-picks change.
        let native_epoch = self.health_epoch();
        for (group, url) in self.group_check_urls() {
            let idle = self.is_group_idle(&group);
            let pinned = idle.then(|| self.pinned_url_members_for(&group));
            if pinned.as_ref().is_some_and(HashSet::is_empty) {
                tracing::trace!(
                    "Skipping custom-URL health checks for idle group '{}'",
                    group
                );
                continue;
            }
            for member in self.url_members_for(&group) {
                if pinned
                    .as_ref()
                    .is_some_and(|pins| !pins.contains(&member.tag))
                {
                    continue;
                }
                if !self.should_probe_url(&member.tag, &url) {
                    continue;
                }
                progress
                    .spawned
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let this = self.clone();
                let url = url.clone();
                let permit = semaphore.clone();
                let native = self.url_probe_context(&group, &member, native_epoch);
                join_set.spawn(async move {
                    let _p = permit.acquire().await;
                    this.probe_node_with_url(&member.tag, member.leaf, &url, timeout, native)
                        .await;
                });
            }
        }

        while let Some(result) = join_set.join_next().await {
            if let Err(error) = result {
                Self::log_probe_task_panic(&error);
            } else {
                progress
                    .completed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    pub fn spawn_health_check_loop(
        self: &Arc<Self>,
        interval: Duration,
        latency_interval: Duration,
        timeout: Duration,
        cycle_deadline: Duration,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_health_check_loop_concurrent(
            interval,
            latency_interval,
            timeout,
            10,
            cycle_deadline,
        )
    }

    /// Spawn periodic, recovery, and emergency probes through bounded worker
    /// pools. Triggered work is node-deduplicated; full periodic cycles and
    /// dead-node recovery checks remain independently scheduled. A slow
    /// `latency_interval` ticker additionally sweeps every registered node
    /// regardless of idle suspension, once at startup and then every interval
    /// (see [`Self::run_full_latency_sweep_concurrent`]).
    pub fn spawn_health_check_loop_concurrent(
        self: &Arc<Self>,
        interval: Duration,
        latency_interval: Duration,
        timeout: Duration,
        concurrency: usize,
        cycle_deadline: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let mut control = self.health_control.lock();
        assert!(!control.loop_running, "health loop already running");
        let mut trigger_rx = self
            .take_trigger_rx()
            .expect("health trigger receiver owned");
        control.loop_running = true;
        let mut mode = self.health_mode.subscribe();
        let mut owner = HealthLoopGuard {
            alive: Arc::clone(self),
            terminal: false,
        };
        drop(control);
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let concurrency = concurrency.max(1);
            let mut emergency_workers = tokio::task::JoinSet::new();
            let stagger_max = std::cmp::min(interval / 4, Duration::from_secs(5));
            let jitter = Duration::from_millis(
                rand::random::<u64>() % stagger_max.as_millis().max(1) as u64,
            );
            let mut ticker =
                tokio::time::interval_at(tokio::time::Instant::now() + jitter, interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let recovery_interval = interval.min(this.base_cooldown).max(Duration::from_secs(1));
            let mut recovery_ticker = tokio::time::interval_at(
                tokio::time::Instant::now() + recovery_interval,
                recovery_interval,
            );
            recovery_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Full latency sweeps ignore idle suspension, so they run on
            // their own slow cadence instead of counting full cycles.
            // The first tick fires at startup so URLTest-only nodes gain a
            // latency record immediately instead of waiting out a whole
            // interval after a restart. A zero interval cannot come from
            // config (validated positive); clamp defensively so a direct
            // caller cannot panic the ticker.
            let latency_interval = latency_interval.max(Duration::from_secs(1));
            let mut latency_ticker =
                tokio::time::interval_at(tokio::time::Instant::now(), latency_interval);
            latency_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if *mode.borrow_and_update() != HealthMode::Running {
                    while let Some(result) = emergency_workers.join_next().await {
                        if let Err(error) = result {
                            Self::log_probe_task_panic(&error);
                        }
                    }
                    owner.terminal = true;
                    drop(owner);
                    return;
                }
                while emergency_workers.len() < concurrency {
                    let Some(group) = this.take_pending_url_group_wake() else {
                        break;
                    };
                    let this = Arc::clone(&this);
                    emergency_workers.spawn(async move {
                        this.probe_woken_custom_url_group(&group, timeout, concurrency)
                            .await;
                    });
                }
                tokio::select! {
                    biased;
                    _ = mode.changed() => {}
                    Some(result) = emergency_workers.join_next(), if !emergency_workers.is_empty() => {
                        if let Err(error) = result {
                            Self::log_probe_task_panic(&error);
                        }
                    }
                    _ = this.url_group_wake_notify.notified(), if emergency_workers.len() < concurrency => {}
                    node = trigger_rx.recv(), if emergency_workers.len() < concurrency => {
                        if let Some(id) = node {
                            let request = this.take_trigger_request(id);
                            if request.tcp || request.udp {
                                let mut states = this.states.write();
                                if let Some(entry) = states.get_mut(&id) {
                                    if request.tcp {
                                        for ipver in [IpVersion::V4, IpVersion::V6] {
                                            entry[alive_index(ProbeDomain::Tcp, ipver)]
                                                .cooldown_until = Instant::now();
                                        }
                                    }
                                    if request.udp {
                                        for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
                                            for ipver in [IpVersion::V4, IpVersion::V6] {
                                                entry[alive_index(domain, ipver)].cooldown_until =
                                                    Instant::now();
                                            }
                                        }
                                    }
                                }
                            }
                            let this = Arc::clone(&this);
                            emergency_workers.spawn(async move {
                                if let Ok(permit) = this.acquire_health_probe() {
                                    let cancel = permit.cancellation();
                                    if request.tcp {
                                        this.probe_node(id, timeout).await;
                                    }
                                    if request.custom_urls {
                                        this.probe_triggered_custom_urls(id, timeout, &cancel)
                                            .await;
                                    }
                                    if request.udp {
                                        let registration =
                                            this.registered.read().get(&id).cloned();
                                        this.probe_node_udp_registered(id, timeout, registration)
                                            .await;
                                    }
                                }
                                this.finish_trigger_probe(id);
                            });
                        }
                    }
                    _ = ticker.tick() => {
                        this.run_health_check_cycle_concurrent(timeout, concurrency, cycle_deadline).await;
                    }
                    _ = recovery_ticker.tick() => {
                        this.run_recovery_check_cycle_concurrent(timeout, concurrency, cycle_deadline).await;
                    }
                    _ = latency_ticker.tick() => {
                        this.run_full_latency_sweep_concurrent(timeout, concurrency, cycle_deadline).await;
                    }
                    _ = this.latency_sweep_trigger.notified() => {
                        // Out-of-band request (e.g. a subscription publication
                        // swapped in fresh node identities). Handled on the
                        // same loop as the ticker so sweeps never overlap.
                        this.run_full_latency_sweep_concurrent(timeout, concurrency, cycle_deadline).await;
                    }
                }
            }
        })
    }
}
