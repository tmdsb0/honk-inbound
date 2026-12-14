use super::*;

#[tokio::test]
async fn panel_close_during_dial_aborts_dial_and_cleans_row() -> anyhow::Result<()> {
    use crate::connection_tracker::CloseOutcome;
    tokio::time::timeout(Duration::from_secs(30), async {
        // A SOCKS5 peer that accepts the TCP connect and then never answers
        // the handshake: the dial blocks on it, so the test can tell an
        // aborted dial from a timed-out one by the clock.
        let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let blackhole_addr = blackhole.local_addr()?;
        tokio::spawn(async move {
            while let Ok((stream, _)) = blackhole.accept().await {
                tokio::spawn(async move {
                    std::future::pending::<()>().await;
                    drop(stream);
                });
            }
        });
        let mut fixture = Fixture::with_config("peer", "ip", false, |config| {
            config.global.connect_timeout_ms = 1_000;
            // Point the fixture's SOCKS5 peer at the blackhole. The node id
            // derives from host+port, so it and the group membership move too.
            if let Some(peer) = config.nodes.iter_mut().find(|node| node.name == "peer") {
                peer.address = blackhole_addr.ip().to_string();
                peer.port = blackhole_addr.port();
                peer.id = peer.derive_id();
            }
            if let Some(inner) = config.groups.iter_mut().find(|group| group.name == "inner") {
                inner.nodes = config
                    .nodes
                    .iter()
                    .filter(|node| node.name == "peer")
                    .map(|node| node.id)
                    .collect();
            }
        })
        .await?;
        let tracker = &fixture.handle.connection_tracker;
        // The row must already be visible while the dial is still running:
        // without early registration there is no row to close at all.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let id = loop {
            if let Some(row) = tracker.snapshot().into_iter().next() {
                break row.id;
            }
            if std::time::Instant::now() > deadline {
                panic!("no tracker row appeared while dialing");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let started = std::time::Instant::now();
        assert_eq!(tracker.close_id(&id).await, CloseOutcome::Closed);
        // Without the close the race runs to the per-dial timeout
        // (connect_timeout x 3 ≈ 3s); the aborted serve must finish well
        // before that.
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "panel close did not abort the dial promptly"
        );
        (&mut fixture.task).await??;
        assert!(tracker.snapshot().is_empty());
        fixture.finish_removals().await?;
        fixture.server.shutdown().await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn native_tcp_delete_closes_both_peers_without_recording() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut fixture = Fixture::with_recording("direct", "ip", false).await?;
        let (mut upstream, _) = fixture.listener.accept().await?;
        fixture.client.write_all(b"live").await?;
        let mut bytes = [0; 4];
        upstream.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"live");
        let tracker = &fixture.handle.connection_tracker;
        let catalog = fixture.handle.native.as_ref().unwrap().catalog.snapshot();
        assert_eq!(
            tracker
                .snapshot_group(&catalog.groups["outer"], Some("tcp"))
                .len(),
            1
        );
        assert!(
            tracker
                .snapshot_group(&catalog.groups["inner"], Some("udp"))
                .is_empty()
        );
        fixture
            .handle
            .group_manager
            .read()
            .set_selector_choice(
                "inner",
                "block",
                honk_outbound::group::SelectorNetworks::Both,
            )
            .unwrap();
        let connection = tracker.snapshot().pop().unwrap();
        assert_eq!(
            tracker
                .snapshot_group(&catalog.groups["inner"], Some("tcp"))
                .len(),
            1
        );
        let path = format!("{}/connections/{}", fixture.api, connection.id);
        let response = fixture
            .http
            .delete(&path)
            .header("idempotency-key", "close-once")
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::NO_CONTENT);
        assert_eq!(fixture.client.read(&mut bytes).await?, 0);
        assert_eq!(upstream.read(&mut bytes).await?, 0);
        (&mut fixture.task).await??;
        assert!(tracker.snapshot().is_empty());
        assert_eq!(fixture.handle.stats.snapshot()["outer"].tx_bytes, 4);
        let again = fixture
            .http
            .delete(&path)
            .header("idempotency-key", "close-once")
            .send()
            .await?;
        assert_eq!(again.status(), reqwest::StatusCode::NOT_FOUND);
        fixture.finish_removals().await?;
        fixture.server.shutdown().await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn tcp_close_claims_share_guard_retirement() -> anyhow::Result<()> {
    use crate::connection_tracker::CloseOutcome;
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut fixture = Fixture::with_recording("direct", "ip", false).await?;
        let (mut upstream, _) = fixture.listener.accept().await?;
        fixture.client.write_all(b"x").await?;
        let mut byte = [0];
        upstream.read_exact(&mut byte).await?;
        let tracker = &fixture.handle.connection_tracker;
        let connection = tracker.snapshot().pop().unwrap();
        let backend = fixture.handle.ebpf.write().await;
        let tcp = crate::connection_tracker::ConnectionFilter {
            network: Some("tcp"),
            ..Default::default()
        };
        let selected = tracker.snapshot_close(&tcp, 1000).unwrap().pop().unwrap();
        let disappeared = tracker.snapshot_close(&tcp, 1000).unwrap().pop().unwrap();
        let completion = tracker.start_close(selected);
        let mut duplicate = Box::pin(tracker.close_id(&connection.id));
        assert!(futures::poll!(&mut duplicate).is_pending());
        assert_eq!(upstream.read(&mut byte).await?, 0);
        let mut completion = Box::pin(completion.wait());
        assert!(futures::poll!(&mut completion).is_pending());
        // The row is reclaimed at retirement admission (handoff.rs retire()),
        // while the close only completes once the worker settles the kernel
        // retirement behind the ebpf write lock held above.
        assert!(tracker.snapshot().is_empty());
        drop(backend);
        assert_eq!(completion.await, CloseOutcome::Closed);
        assert_eq!(duplicate.await, CloseOutcome::Closed);
        assert_eq!(fixture.client.read(&mut byte).await?, 0);
        (&mut fixture.task).await??;
        assert_eq!(
            tracker.close_selected(disappeared).await,
            CloseOutcome::Gone
        );
        fixture.finish_removals().await?;
        fixture.server.shutdown().await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn native_bulk_oversize_counts_unowned_mapped_sources_before_any_close() -> anyhow::Result<()>
{
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut fixture = Fixture::with_recording("direct", "ip", false).await?;
        let (mut upstream, _) = fixture.listener.accept().await?;
        fixture.client.write_all(b"x").await?;
        let mut byte = [0];
        upstream.read_exact(&mut byte).await?;
        let tracker = &fixture.handle.connection_tracker;
        for index in 0..1000 {
            tracker.register(crate::connection_tracker::ConnectionEntry {
                id: format!("observed-{index}"),
                source: format!("[::ffff:127.0.0.1]:{}", index + 1),
                src_mac: None,
                destination: "192.0.2.1:443".into(),
                proxy: "direct".into(),
                routed_outbound: None,
                native_flow_id: None,
                rule: String::new(),
                rule_payload: String::new(),
                chains: Vec::new(),
                upload: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                download: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                start_time: std::time::Instant::now(),
                domain: None,
                network: "tcp".into(),
                process: None,
                process_path: None,
            });
        }
        let base = format!("{}/connections", fixture.api);
        let unfiltered = fixture
            .http
            .delete(format!("{base}?type=all"))
            .send()
            .await?;
        assert_eq!(unfiltered.status(), reqwest::StatusCode::BAD_REQUEST);
        let oversized = fixture
            .http
            .delete(format!("{base}?type=tcp&src=127.0.0.1"))
            .send()
            .await?;
        assert_eq!(oversized.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
        fixture.client.write_all(b"y").await?;
        upstream.read_exact(&mut byte).await?;
        assert_eq!(&byte, b"y");
        let unowned = fixture
            .http
            .delete(format!("{base}/observed-0"))
            .send()
            .await?;
        assert_eq!(unowned.status(), reqwest::StatusCode::CONFLICT);
        for index in 0..1000 {
            tracker.remove(&format!("observed-{index}"));
        }
        let closed: Value = fixture
            .http
            .delete(format!("{base}?type=tcp&src=::ffff:127.0.0.1"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(closed, serde_json::json!({"closed":1,"skipped":0}));
        assert_eq!(fixture.client.read(&mut byte).await?, 0);
        assert_eq!(upstream.read(&mut byte).await?, 0);
        (&mut fixture.task).await??;
        fixture.finish_removals().await?;
        fixture.server.shutdown().await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn aborted_tcp_close_does_not_acknowledge_guard_retirement() -> anyhow::Result<()> {
    use crate::connection_tracker::CloseOutcome;
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut fixture = Fixture::new("direct", "ip").await?;
        let (mut upstream, _) = fixture.listener.accept().await?;
        fixture.client.write_all(b"x").await?;
        let mut byte = [0];
        upstream.read_exact(&mut byte).await?;
        let tracker = &fixture.handle.connection_tracker;
        let backend = fixture.handle.ebpf.write().await;
        let retiring = fixture.flow("active").await?;
        assert!(retiring["ended_at"].is_null());
        assert!(
            !steps(&retiring, "connection")
                .iter()
                .any(|step| step["data"]["milestone"] == "terminal")
        );
        let tcp = crate::connection_tracker::ConnectionFilter {
            network: Some("tcp"),
            ..Default::default()
        };
        let selected = tracker.snapshot_close(&tcp, 1000).unwrap().pop().unwrap();
        let completion = tracker.start_close(selected);
        let mut duplicate = Box::pin(
            tracker.close_selected(tracker.snapshot_close(&tcp, 1000).unwrap().pop().unwrap()),
        );
        assert!(futures::poll!(&mut duplicate).is_pending());
        fixture.task.abort();
        assert!((&mut fixture.task).await.unwrap_err().is_cancelled());
        assert_eq!(completion.wait().await, CloseOutcome::Failed);
        assert_eq!(duplicate.await, CloseOutcome::Failed);
        assert_eq!(upstream.read(&mut byte).await?, 0);
        assert_eq!(fixture.client.read(&mut byte).await?, 0);
        drop(backend);
        let cancelled = fixture.flow("failed").await?;
        let terminals: Vec<_> = steps(&cancelled, "connection")
            .into_iter()
            .filter(|step| step["data"]["milestone"] == "terminal")
            .collect();
        assert_eq!(terminals.len(), 1);
        assert_eq!(terminals[0]["data"]["reason"], "cancelled");
        fixture.finish_removals().await?;
        fixture.server.shutdown().await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn native_tcp_handoff_mac_propagates_and_bulk_closes() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        for handoff_mac in [
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            Some([0; 6]),
            None,
        ] {
            let mut fixture = Fixture::with_handoff_mac("direct", "ip", false, handoff_mac).await?;
            let (mut upstream, _) = fixture.listener.accept().await?;
            fixture.client.write_all(b"mac").await?;
            let mut bytes = [0; 3];
            upstream.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"mac");
            let base = format!("{}/connections", fixture.api);
            let expected = handoff_mac
                .filter(|mac| *mac != [0; 6])
                .map(|_| serde_json::json!("aa:bb:cc:dd:ee:ff"))
                .unwrap_or(Value::Null);
            let full: Value = fixture
                .http
                .get(format!("{base}?detail=full"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            assert_eq!(full["total_tcp"], 1);
            assert_eq!(full["tcp"][0]["src_mac"], expected);
            if expected.is_string() {
                let filtered: Value = fixture
                    .http
                    .get(format!("{base}?mac=AA-BB-CC-DD-EE-FF"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                assert_eq!(filtered["total_tcp"], 1);
                assert_eq!(filtered["tcp"][0]["src_mac"], "aa:bb:cc:dd:ee:ff");
                let closed: Value = fixture
                    .http
                    .delete(format!("{base}?mac=aabb.ccdd.eeff"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                assert_eq!(closed, serde_json::json!({"closed": 1, "skipped": 0}));
            } else {
                let zero: Value = fixture
                    .http
                    .get(format!("{base}?mac=00:00:00:00:00:00"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                assert_eq!(zero["total_tcp"], 0);
                let closed: Value = fixture
                    .http
                    .delete(format!("{base}?type=tcp"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                assert_eq!(closed, serde_json::json!({"closed": 1, "skipped": 0}));
            }
            assert_eq!(fixture.client.read(&mut bytes).await?, 0);
            assert_eq!(upstream.read(&mut bytes).await?, 0);
            (&mut fixture.task).await??;
            assert!(fixture.handle.connection_tracker.snapshot().is_empty());
            fixture.finish_removals().await?;
            fixture.server.shutdown().await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
