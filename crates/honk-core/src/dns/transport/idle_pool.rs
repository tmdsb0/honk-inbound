use std::future::Future;
use std::time::Duration;

const MAX_IDLE_STREAMS: usize = 4;

pub(super) enum IdlePoolState {
    Open,
    Closed,
}

/// Pop an idle stream or dial a fresh one, run one length-prefixed exchange,
/// and return the stream to the pool on success (DoT / plain-TCP shared shape).
pub(super) async fn idle_pool_exchange<S, Dial, DialFut>(
    lifecycle: &tokio::sync::RwLock<IdlePoolState>,
    idle: &parking_lot::Mutex<Vec<S>>,
    dial: Dial,
    raw_query: &[u8],
    query_timeout: Duration,
    reporter: Option<&honk_outbound::group::ScoreReporter>,
) -> anyhow::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    Dial: FnOnce() -> DialFut,
    DialFut: Future<Output = anyhow::Result<S>>,
{
    let lifecycle = lifecycle.read().await;
    match *lifecycle {
        IdlePoolState::Open => {}
        IdlePoolState::Closed => anyhow::bail!("DNS transport pool is closed"),
    }
    let taken = idle.lock().pop();
    let reused = taken.is_some();
    let mut stream = match taken {
        Some(s) => {
            super::lifecycle::attached();
            s
        }
        None => dial().await?,
    };
    if let Some(reporter) = reporter {
        reporter.setup_succeeded();
    }
    let resp = super::framing::exchange_length_prefixed_reported(
        &mut stream,
        raw_query,
        query_timeout,
        reporter,
    )
    .await
    .inspect_err(|_| {
        // The upstream may have closed the others with it, and the retry pops one.
        if reused {
            idle.lock().clear();
        }
    })?;
    let mut guard = idle.lock();
    if guard.len() < MAX_IDLE_STREAMS {
        guard.push(stream);
    }
    drop(lifecycle);
    Ok(resp)
}

pub(super) async fn close_idle_pool<S>(
    lifecycle: &tokio::sync::RwLock<IdlePoolState>,
    idle: &parking_lot::Mutex<Vec<S>>,
    timeout: Duration,
) where
    S: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let mut lifecycle = lifecycle.write().await;
    match *lifecycle {
        IdlePoolState::Closed => return,
        IdlePoolState::Open => *lifecycle = IdlePoolState::Closed,
    }
    let streams = std::mem::take(&mut *idle.lock());
    for mut stream in streams {
        let _ = tokio::time::timeout(timeout, stream.shutdown()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    async fn serve_one(mut server: DuplexStream) {
        let mut length = [0u8; 2];
        server.read_exact(&mut length).await.expect("query length");
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
        server.read_exact(&mut query).await.expect("query");
        let response = [0u8; 12];
        server
            .write_all(&(response.len() as u16).to_be_bytes())
            .await
            .expect("response length");
        server.write_all(&response).await.expect("response");
    }

    #[tokio::test]
    async fn reused_stream_failure_clears_idle_pool_for_the_retry() {
        let lifecycle = tokio::sync::RwLock::new(IdlePoolState::Open);
        let idle = parking_lot::Mutex::new(Vec::<DuplexStream>::new());
        for _ in 0..2 {
            let (client, server) = tokio::io::duplex(64);
            drop(server);
            idle.lock().push(client);
        }
        let query = [0u8; 12];
        let error = idle_pool_exchange(
            &lifecycle,
            &idle,
            || async {
                Err::<DuplexStream, anyhow::Error>(anyhow::anyhow!(
                    "dial must not run while a reused stream is pooled"
                ))
            },
            &query,
            Duration::from_secs(1),
            None,
        )
        .await
        .expect_err("the closed peer fails the first exchange");
        assert!(!error.to_string().is_empty());
        assert!(
            idle.lock().is_empty(),
            "a failed reused stream clears the idle pool so the retry dials"
        );

        let dials = AtomicUsize::new(0);
        let dials_ref = &dials;
        let (client, server) = tokio::io::duplex(256);
        let server_task = tokio::spawn(serve_one(server));
        let response = idle_pool_exchange(
            &lifecycle,
            &idle,
            || async move {
                dials_ref.fetch_add(1, Ordering::SeqCst);
                Ok::<_, anyhow::Error>(client)
            },
            &query,
            Duration::from_secs(1),
            None,
        )
        .await
        .expect("the retry dials a fresh stream");
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert_eq!(response, vec![0u8; 12]);
        assert_eq!(idle.lock().len(), 1);
        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn successful_reused_stream_keeps_the_other_idle_streams() {
        let lifecycle = tokio::sync::RwLock::new(IdlePoolState::Open);
        let idle = parking_lot::Mutex::new(Vec::<DuplexStream>::new());
        let mut servers = Vec::new();
        for _ in 0..2 {
            let (client, server) = tokio::io::duplex(256);
            idle.lock().push(client);
            servers.push(tokio::spawn(serve_one(server)));
        }
        let response = idle_pool_exchange(
            &lifecycle,
            &idle,
            || async {
                Err::<DuplexStream, anyhow::Error>(anyhow::anyhow!(
                    "dial must not run while idle streams are available"
                ))
            },
            &[0u8; 12],
            Duration::from_secs(1),
            None,
        )
        .await
        .expect("a live reused stream succeeds");
        assert_eq!(response, vec![0u8; 12]);
        assert_eq!(idle.lock().len(), 2);
        drop(idle.lock().drain(..));
        for server in servers {
            server.abort();
            let _ = server.await;
        }
    }
}
