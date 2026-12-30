use clap::Parser;
use honk_core::Cli;

/// musl's stock malloc is slow under contention; route all Rust
/// allocations through jemalloc in the shipped binary.
#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Default jemalloc options for the shipped binary. Without them jemalloc
/// keeps freed large allocations as dirty pages in each arena (background
/// threads off, 10 s dirty decay), so reload spikes never return to the idle
/// RSS. Decay dirty and muzzy pages immediately and let a background thread
/// do it, while `_RJEM_MALLOC_CONF` in the environment still overrides these
/// defaults (jemalloc parses the environment after this symbol).
#[cfg(all(feature = "jemalloc", target_os = "linux"))]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static JEMALLOC_MALLOC_CONF: Option<&'static libc::c_char> = Some(unsafe {
    // The symbol is a `const char *`; build it from a byte string so it works
    // whichever signedness `libc::c_char` has on the target.
    union CStrPtr {
        bytes: &'static u8,
        chars: &'static libc::c_char,
    }
    CStrPtr {
        bytes: &b"background_thread:true,dirty_decay_ms:0,muzzy_decay_ms:0\0"[0],
    }
    .chars
});

/// Keep the gateway's RSS high-water mark accountable at base-page
/// granularity: with transparent huge pages, the allocator's page-granular
/// returns to the OS stay backed in 2 MiB units.
#[cfg(all(feature = "jemalloc", target_os = "linux"))]
fn disable_transparent_huge_pages() -> std::io::Result<()> {
    // SAFETY: prctl receives fixed integer arguments and no pointers.
    let result = unsafe {
        libc::prctl(
            libc::PR_SET_THP_DISABLE,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn block_on_worker<F, T>(runtime: &tokio::runtime::Runtime, future: F) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>> + Send + 'static,
    T: Send + 'static,
{
    runtime.block_on(runtime.spawn(future))?
}

fn main() -> anyhow::Result<()> {
    #[cfg(all(feature = "jemalloc", target_os = "linux"))]
    disable_transparent_huge_pages()?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    block_on_worker(&runtime, async_main())
}

async fn async_main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    if cli.command.is_some() {
        return honk_core::handle_clash_command(&cli).await;
    }

    // Mirror fatal failures through tracing: the anyhow return only reaches
    // stderr, but deployments commonly collect just the log file.
    let result = honk_core::run(cli).await;
    if let Err(error) = &result {
        tracing::error!("fatal error, shutting down: {error:#}");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_level_future_runs_on_a_runtime_worker() {
        let caller = std::thread::current().id();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();

        let worker = block_on_worker(&runtime, async {
            Ok::<_, anyhow::Error>(std::thread::current().id())
        })
        .unwrap();

        assert_ne!(caller, worker);
    }

    #[test]
    fn explicit_runtime_keeps_time_and_io_enabled() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let client = tokio::spawn(async move { tokio::net::TcpStream::connect(address).await });
            let (_, peer) = listener.accept().await.unwrap();
            assert_eq!(peer.ip(), address.ip());
            client.await.unwrap().unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        });
    }

    #[cfg(all(feature = "jemalloc", target_os = "linux"))]
    #[test]
    fn jemalloc_conf_enables_background_thread_and_immediate_decay() {
        use std::ffi::CStr;

        // The exported symbol must win over jemalloc's weak default so the
        // shipped binary parses these defaults.
        let conf = unsafe { tikv_jemalloc_sys::malloc_conf }.expect("exported malloc_conf");
        let conf = unsafe { CStr::from_ptr(conf) }.to_str().unwrap();
        assert_eq!(
            conf,
            "background_thread:true,dirty_decay_ms:0,muzzy_decay_ms:0"
        );

        fn opt<T: Copy>(name: &CStr) -> T {
            let mut value = std::mem::MaybeUninit::<T>::uninit();
            let mut len = std::mem::size_of::<T>();
            // SAFETY: `value` and `len` match `T`, and `name` is a valid,
            // NUL-terminated mallctl name.
            let rc = unsafe {
                tikv_jemalloc_sys::mallctl(
                    name.as_ptr(),
                    value.as_mut_ptr().cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            assert_eq!(rc, 0, "mallctl {name:?}");
            assert_eq!(len, std::mem::size_of::<T>());
            unsafe { value.assume_init() }
        }

        // The options jemalloc actually parsed, not just our string.
        assert!(opt::<bool>(c"opt.background_thread"));
        assert_eq!(opt::<isize>(c"opt.dirty_decay_ms"), 0);
        assert_eq!(opt::<isize>(c"opt.muzzy_decay_ms"), 0);
    }
}
