use std::backtrace::Backtrace;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::time::timeout;

use crate::logging;
use crate::metrics::ReadinessState;
use crate::test_support::{lock_unpoison, read_unpoison, write_unpoison};

pub type DrainFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
pub type DrainHook = Box<dyn FnOnce() -> DrainFuture + Send>;

/// Build-then-swap container prepared for `SIGHUP` live configuration reloads.
#[derive(Debug)]
pub struct Live<T> {
    inner: Arc<RwLock<Arc<T>>>,
}

impl<T> Clone for Live<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Live<T> {
    pub fn new(initial: T) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(initial))),
        }
    }

    pub fn get(&self) -> Arc<T> {
        Arc::clone(&read_unpoison(&self.inner))
    }

    /// Replaces the current value with a newly built instance atomically.
    pub fn swap(&self, next: T) {
        let mut guard = write_unpoison(&self.inner);
        *guard = Arc::new(next);
    }

    /// Runs `builder` outside the lock and swaps only if it succeeds.
    pub fn try_reload<E>(&self, builder: impl FnOnce() -> Result<T, E>) -> Result<(), E> {
        let next = builder()?;
        self.swap(next);
        Ok(())
    }
}

/// Restores `SIGPIPE` to `SIG_DFL` for non-server CLI subcommands so piping to
/// closed consumers behaves like a standard Unix utility.
#[cfg(unix)]
pub fn restore_sigpipe_default() {
    // SAFETY: Setting standard signal disposition for SIGPIPE.
    unsafe {
        let _ = libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
pub fn restore_sigpipe_default() {}

/// Ignores `SIGPIPE` in `server` mode so broken client sockets return `EPIPE`
/// instead of terminating the daemon.
#[cfg(unix)]
pub fn ignore_sigpipe() {
    // SAFETY: Setting standard signal disposition for SIGPIPE.
    unsafe {
        let _ = libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

#[cfg(not(unix))]
pub fn ignore_sigpipe() {}

/// Checks whether a panic file location originates inside `hiqlite` or `openraft`.
pub fn is_fatal_consensus_location(file: &str) -> bool {
    let norm = file.replace('\\', "/");
    norm.contains("/hiqlite/")
        || norm.contains("/hiqlite-")
        || norm.contains("/openraft/")
        || norm.contains("/openraft-")
        || norm.starts_with("hiqlite/")
        || norm.starts_with("openraft/")
}

/// Checks whether a backtrace string originates inside `/hiqlite` or `/openraft`.
pub fn is_fatal_consensus_panic(backtrace_text: &str) -> bool {
    backtrace_text.contains("/hiqlite") || backtrace_text.contains("/openraft")
}

/// Release-safe consensus panic check combining `PanicHookInfo::location().file()`
/// (which remains populated in stripped release builds) with backtrace fallback.
pub fn is_fatal_consensus_panic_info(location_file: Option<&str>, backtrace_text: &str) -> bool {
    if let Some(file) = location_file
        && is_fatal_consensus_location(file)
    {
        return true;
    }
    is_fatal_consensus_panic(backtrace_text)
}

/// Installs a panic hook that flushes logs and immediately exits with code `1`
/// if a panic originates inside `hiqlite` or `openraft` (works in both debug and release builds).
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc_file = info.location().map(|loc| loc.file());
        let bt = Backtrace::force_capture();
        let bt_text = bt.to_string();
        let fatal = is_fatal_consensus_panic_info(loc_file, &bt_text);
        previous(info);
        if fatal {
            let _ = logging::flush_global(Duration::from_secs(2));
            std::process::exit(1);
        }
    }));
}

/// Coordinates two-phase graceful shutdown:
/// 1. Transition readiness (`/readyz`) to `false` (503).
/// 2. Run registered drain hooks up to `drain_timeout` (skippable by a second `SIGTERM`).
/// 3. Run the final log flush closure.
pub struct ShutdownCoordinator {
    readiness: ReadinessState,
    drain_hooks: Mutex<Vec<DrainHook>>,
    drain_timeout: Duration,
}

impl ShutdownCoordinator {
    pub fn new(readiness: ReadinessState, drain_timeout: Duration) -> Self {
        Self {
            readiness,
            drain_hooks: Mutex::new(Vec::new()),
            drain_timeout,
        }
    }

    pub fn readiness(&self) -> ReadinessState {
        self.readiness.clone()
    }

    pub fn register_drain(&self, hook: DrainHook) {
        lock_unpoison(&self.drain_hooks).push(hook);
    }

    /// Executes the two-phase shutdown sequence.
    /// Returns `true` if draining completed normally, or `false` if timed out
    /// or skipped by `force_skip_drain`.
    pub async fn execute<F, G>(self, force_skip_drain: F, flush_logs: G) -> bool
    where
        F: Future<Output = ()>,
        G: FnOnce(),
    {
        // Phase 1: drop readiness immediately so /readyz returns 503.
        self.readiness.set_ready(false);

        // Phase 2: drain registered hooks with deadline and force-skip support.
        let hooks: Vec<DrainHook> = {
            let mut guard = lock_unpoison(&self.drain_hooks);
            std::mem::take(&mut *guard)
        };

        let drain_all = async {
            for hook in hooks {
                hook().await;
            }
        };

        let drained_cleanly = tokio::select! {
            biased;
            () = force_skip_drain => false,
            res = timeout(self.drain_timeout, drain_all) => res.is_ok(),
        };

        // Phase 3: flush logs after drain finishes (or is skipped/timed out).
        flush_logs();
        drained_cleanly
    }
}

/// Registers `SIGHUP` (earliest), `SIGTERM`, and `SIGINT` for `server` mode.
/// `SIGHUP` executes `on_sighup` on a blocking thread via `spawn_blocking`.
#[cfg(unix)]
pub async fn await_server_termination<F>(
    on_sighup: F,
) -> Result<tokio::sync::oneshot::Receiver<()>, std::io::Error>
where
    F: Fn() + Send + Sync + 'static,
{
    use tokio::signal::unix::{SignalKind, signal};

    // Register SIGHUP earliest before other handlers.
    let mut sighup = signal(SignalKind::hangup())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let on_sighup = Arc::new(on_sighup);
    let sighup_cb = Arc::clone(&on_sighup);
    let sighup_task = tokio::spawn(async move {
        while sighup.recv().await.is_some() {
            let cb = Arc::clone(&sighup_cb);
            let _ = tokio::task::spawn_blocking(move || cb()).await;
        }
    });

    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }

    sighup_task.abort();

    // Channel fires if a second SIGTERM arrives during drain.
    let (skip_tx, skip_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if sigterm.recv().await.is_some() {
            let _ = skip_tx.send(());
        }
    });

    Ok(skip_rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn live_build_then_swap() -> Result<(), String> {
        let live = Live::new(10_u32);
        assert_eq!(*live.get(), 10);

        let err_res: Result<(), &str> = live.try_reload(|| Err("bad config"));
        assert!(err_res.is_err());
        assert_eq!(*live.get(), 10);

        live.try_reload(|| -> Result<u32, &str> { Ok(20) })
            .map_err(|e| e.to_string())?;
        assert_eq!(*live.get(), 20);
        Ok(())
    }

    #[test]
    fn detects_hiqlite_and_openraft_panics() -> Result<(), String> {
        assert!(is_fatal_consensus_panic(
            "at /cargo/registry/src/hiqlite-0.1/src/store.rs:42"
        ));
        assert!(is_fatal_consensus_panic(
            "at /cargo/registry/src/openraft-0.9/src/engine.rs:10"
        ));
        assert!(!is_fatal_consensus_panic("at src/cli.rs:12"));
        Ok(())
    }

    #[tokio::test]
    async fn two_phase_shutdown_orders_readiness_drain_and_flush() -> Result<(), String> {
        let readiness = ReadinessState::new(true);
        let coordinator = ShutdownCoordinator::new(readiness.clone(), Duration::from_secs(5));
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let readiness_in_drain = readiness.clone();
        let order_in_drain = Arc::clone(&order);
        coordinator.register_drain(Box::new(move || {
            Box::pin(async move {
                assert!(!readiness_in_drain.is_ready());
                lock_unpoison(&order_in_drain).push("drain");
            })
        }));

        let order_in_flush = Arc::clone(&order);
        let drained = coordinator
            .execute(std::future::pending::<()>(), move || {
                lock_unpoison(&order_in_flush).push("flush");
            })
            .await;

        assert!(drained);
        assert!(!readiness.is_ready());
        let recorded = lock_unpoison(&order).clone();
        assert_eq!(recorded, vec!["drain", "flush"]);
        Ok(())
    }

    #[tokio::test]
    async fn second_sigterm_skips_remaining_drain() -> Result<(), String> {
        let readiness = ReadinessState::new(true);
        let coordinator = ShutdownCoordinator::new(readiness.clone(), Duration::from_secs(30));
        let flushed = Arc::new(AtomicBool::new(false));
        let flushed_clone = Arc::clone(&flushed);

        coordinator.register_drain(Box::new(|| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
            })
        }));

        let (skip_tx, skip_rx) = tokio::sync::oneshot::channel::<()>();
        let _ = skip_tx.send(());

        let drained = coordinator
            .execute(
                async move {
                    let _ = skip_rx.await;
                },
                move || {
                    flushed_clone.store(true, Ordering::Release);
                },
            )
            .await;

        assert!(!drained);
        assert!(!readiness.is_ready());
        assert!(flushed.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn fatal_consensus_panic_detected_from_location_file() {
        // Simulates a stripped release build where backtrace contains no crate path.
        assert!(is_fatal_consensus_panic_info(
            Some("/cargo/registry/src/index.crates.io/hiqlite-0.17.0/src/node.rs"),
            "<unknown>"
        ));
        assert!(is_fatal_consensus_panic_info(
            Some("/cargo/registry/src/index.crates.io/openraft-0.9.21/src/core.rs"),
            ""
        ));
        assert!(!is_fatal_consensus_panic_info(
            Some("crates/stanzad/src/router.rs"),
            "0: stanzad::router::send"
        ));
    }
}
