use super::*;
use honk_ebpf_common::RoutingHandoffEntry;

async fn live_conn_count(backend: &Arc<RwLock<Box<dyn EbpfBackend>>>) -> anyhow::Result<usize> {
    let backend = backend.read().await;
    let mut cursor = crate::ebpf::FlowScanCursor::default();
    let mut count = 0;
    backend.conn_state_for_each_chunk(JANITOR_SCAN_CHUNK, &mut cursor, &mut |chunk| {
        count += chunk.len();
        true
    })?;
    Ok(count)
}

#[tokio::test]
async fn incomplete_conn_scan_feeds_backlog_and_keeps_fast_cadence() -> anyhow::Result<()> {
    let count = JANITOR_BASE_CANDIDATES + 400;
    let now_ns = UDP_CONN_STATE_TIMEOUT_NS + 1;
    let mut model = MockEbpfBackend::new();
    for port in 0..count as u16 {
        let key = test_tuple(port, 17);
        model.udp_conn_state_store(&key, &test_state(TcpState::TcpStateActive, 0))?;
    }
    let backend: Arc<RwLock<Box<dyn EbpfBackend>>> = Arc::new(RwLock::new(Box::new(model)));
    let janitor = BpfJanitor::new(Arc::clone(&backend), Arc::new(TcpFlowPins::default()));
    let start = tokio::time::Instant::now();
    let mut state = tick::TickState::new(start);

    // Steady 60 s cadence fires one bounded sweep: 1,024 of 1,424 expire.
    janitor
        .tick(&mut state, start + Duration::from_secs(60), Some(now_ns))
        .await?;
    assert_eq!(
        live_conn_count(&backend).await?,
        count - JANITOR_BASE_CANDIDATES
    );

    // The incomplete conn scan must keep the fast cadence: a tick only two
    // seconds later drains the backlog instead of waiting another 60 s.
    janitor
        .tick(&mut state, start + Duration::from_secs(62), Some(now_ns))
        .await?;
    assert_eq!(live_conn_count(&backend).await?, 0);
    Ok(())
}

#[tokio::test]
async fn auxiliary_occupancy_drives_real_ticks_and_drains_backlog() -> anyhow::Result<()> {
    let count = (AUX_MAP_CAPACITY as f64 * CONN_STATE_PRESSURE_WATERMARK).ceil() as u16;
    let now_ns = REDIRECT_TRACK_TIMEOUT_NS + 1;
    for (handoff, count) in [(false, 1), (false, count), (true, count)] {
        let pressured = count > 1;
        let mut model = MockEbpfBackend::new();
        for port in 0..count {
            let key = test_tuple(port, IPPROTO_TCP);
            if handoff {
                model.tcp_conn_state_store(&key, &test_state(TcpState::TcpStateActive, now_ns))?;
            } else {
                model.redirect_track_store(
                    &RedirectTuple::from_tuples(&key),
                    &RedirectEntry::default(),
                )?;
            }
        }
        if handoff {
            for key in model.tcp_conn_states.keys() {
                model
                    .routing_handoffs
                    .lock()
                    .insert(*key, RoutingHandoffEntry::default());
            }
        }
        let backend: Arc<RwLock<Box<dyn EbpfBackend>>> = Arc::new(RwLock::new(Box::new(model)));
        let janitor = BpfJanitor::new(Arc::clone(&backend), Arc::new(TcpFlowPins::default()));
        let start = tokio::time::Instant::now();
        let mut state = tick::TickState::new(start);
        let max_ticks = usize::from(count).div_ceil(JANITOR_MAX_CANDIDATES) + 1;
        let mut previous = u64::from(count);
        for tick in 1..=max_ticks {
            let elapsed = if pressured {
                tick as u64 * 2
            } else if tick == 1 {
                2
            } else {
                60
            };
            janitor
                .tick(
                    &mut state,
                    start + Duration::from_secs(elapsed),
                    Some(now_ns),
                )
                .await?;
            if tick == 1 {
                assert_eq!(state.pressure.active, pressured);
            }
            let (redirect, handoffs) = backend.read().await.aux_occupancy()?;
            let remaining = if handoff { handoffs } else { redirect };
            assert!(previous - remaining <= JANITOR_MAX_CANDIDATES as u64);
            if !pressured && tick == 1 {
                assert_eq!(
                    remaining, previous,
                    "low occupancy keeps the steady cadence"
                );
            } else {
                assert!(
                    remaining < previous || previous == 0,
                    "every cleanup tick must make progress"
                );
            }
            previous = remaining;
        }
        assert_eq!(previous, 0, "bounded ticks must drain the auxiliary map");
    }
    Ok(())
}
