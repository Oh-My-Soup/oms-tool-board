//! Cancellation-aware in-process workspace mutex coordinating concurrent [`ConfinedSqliteDir`](super::confined::ConfinedSqliteDir) writers.

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, OnceLock, Weak},
    time::{Duration, Instant},
};

use oms_sdk::CancelSignal;

/// Cooperative cancellation polling interval while waiting on the in-process workspace mutex.
const IN_PROCESS_LOCK_POLL_SLICE: Duration = Duration::from_millis(5);

static IN_PROCESS_LOCKS: OnceLock<Mutex<BTreeMap<PathBuf, Weak<WorkspaceLock>>>> = OnceLock::new();

/// Per-workspace in-process lock supporting immediate wakeup on release and bounded,
/// cancellation-aware waiting while another thread holds the lock.
pub(super) struct WorkspaceLock {
    held: Mutex<bool>,
    released: Condvar,
    #[cfg(test)]
    waiters: AtomicUsize,
}

impl WorkspaceLock {
    const fn new() -> Self {
        Self {
            held: Mutex::new(false),
            released: Condvar::new(),
            #[cfg(test)]
            waiters: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    fn waiter_count(&self) -> usize {
        self.waiters.load(Ordering::SeqCst)
    }
}

/// Reason acquiring [`WorkspaceLock`] did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InProcessLockError {
    Cancelled,
    TimedOut,
    Poisoned,
}

/// RAII guard holding [`WorkspaceLock`] until dropped.
pub(super) struct WorkspaceLockGuard {
    lock: Arc<WorkspaceLock>,
}

impl Drop for WorkspaceLockGuard {
    fn drop(&mut self) {
        let mut held = self
            .lock
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *held = false;
        self.lock.released.notify_one();
    }
}

#[cfg(test)]
struct WaiterCounterGuard<'a> {
    counter: &'a AtomicUsize,
}

#[cfg(test)]
impl Drop for WaiterCounterGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Look up or initialize the process-wide [`WorkspaceLock`] keyed by `canonical_root`.
pub(super) fn get_in_process_lock(canonical_root: &Path) -> Arc<WorkspaceLock> {
    let map_mutex = IN_PROCESS_LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut map = map_mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = map.get(canonical_root).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(WorkspaceLock::new());
    map.insert(canonical_root.to_path_buf(), Arc::downgrade(&created));
    created
}

/// Acquire `lock` cooperatively, checking `cancel` before blocking, on every bounded wait slice,
/// and upon wakeup so a cancelled waiter exits promptly even while another thread holds the lock.
pub(super) fn acquire_in_process_lock(
    lock: &Arc<WorkspaceLock>,
    cancel: &CancelSignal,
    start: Instant,
    timeout: Duration,
) -> Result<WorkspaceLockGuard, InProcessLockError> {
    let mut held = lock.held.lock().map_err(|_| InProcessLockError::Poisoned)?;

    if cancel.is_cancelled() {
        if !*held {
            lock.released.notify_one();
        }
        return Err(InProcessLockError::Cancelled);
    }
    if !*held {
        *held = true;
        return Ok(WorkspaceLockGuard {
            lock: Arc::clone(lock),
        });
    }

    #[cfg(test)]
    let _waiter_guard = {
        lock.waiters.fetch_add(1, Ordering::SeqCst);
        WaiterCounterGuard {
            counter: &lock.waiters,
        }
    };

    while *held {
        if cancel.is_cancelled() {
            return Err(InProcessLockError::Cancelled);
        }
        let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
            return Err(InProcessLockError::TimedOut);
        };
        if remaining.is_zero() {
            return Err(InProcessLockError::TimedOut);
        }
        let wait_slice = remaining.min(IN_PROCESS_LOCK_POLL_SLICE);
        let (next_held, _) = lock
            .released
            .wait_timeout(held, wait_slice)
            .map_err(|_| InProcessLockError::Poisoned)?;
        held = next_held;
    }

    if cancel.is_cancelled() {
        lock.released.notify_one();
        return Err(InProcessLockError::Cancelled);
    }
    *held = true;
    Ok(WorkspaceLockGuard {
        lock: Arc::clone(lock),
    })
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    use super::*;
    use crate::database::confined::{ConfinedSqliteDir, WriteBudgetMeter};

    #[derive(Debug)]
    enum LockOutcome {
        Cancelled,
        Budget,
        Path,
    }

    #[test]
    fn in_process_lock_contention_cancels_promptly_while_holder_remains_locked() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();

        let dir_holder = Arc::new(
            ConfinedSqliteDir::open_or_create(&workspace, ".beads", "oms-graph.sqlite", None, None)
                .unwrap_or_else(|_| panic!("open confined dir")),
        );
        let dir_waiter = Arc::clone(&dir_holder);
        let lock = get_in_process_lock(dir_holder.canonical_root());

        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let holder_thread = thread::spawn(move || {
            let res: Result<(), LockOutcome> = dir_holder.with_exclusive_lock(
                &CancelSignal::never(),
                None,
                || LockOutcome::Cancelled,
                |_, _| LockOutcome::Budget,
                |_| LockOutcome::Path,
                |_budget| {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(())
                },
            );
            res.unwrap();
        });

        // Wait deterministically until holder owns the in-process lock and `.lock` file.
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder thread must acquire exclusive lock");

        let (cancel_tx, cancel_signal) = CancelSignal::channel();
        let action_invoked = Arc::new(AtomicBool::new(false));
        let action_invoked_bg = Arc::clone(&action_invoked);

        let waiter_thread = thread::spawn(move || {
            let mut meter = WriteBudgetMeter::new(Some(65_536), 0);
            let started = Instant::now();
            let outcome: Result<(), LockOutcome> = dir_waiter.with_exclusive_lock(
                &cancel_signal,
                Some(&mut meter),
                || LockOutcome::Cancelled,
                |_, _| LockOutcome::Budget,
                |_| LockOutcome::Path,
                |_budget| {
                    action_invoked_bg.store(true, Ordering::SeqCst);
                    Ok(())
                },
            );
            (outcome, started.elapsed(), meter.bytes_written())
        });

        // Deterministically wait until waiter has passed the pre-lock cancel check and is actively
        // blocked inside `acquire_in_process_lock`.
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while lock.waiter_count() == 0 {
            assert!(
                Instant::now() < wait_deadline,
                "waiter thread never entered in-process lock wait queue"
            );
            thread::sleep(Duration::from_millis(1));
        }

        // Trigger cancellation WHILE holder STILL owns the lock (release_tx has NOT been sent).
        let cancel_sent = Instant::now();
        cancel_tx.send(true).unwrap();

        let (outcome, total_elapsed, charged_bytes) = waiter_thread.join().unwrap();
        let cancel_latency = cancel_sent.elapsed();
        assert!(
            matches!(outcome, Err(LockOutcome::Cancelled)),
            "contending waiter must cancel cleanly, got {outcome:?}"
        );
        assert!(
            cancel_latency < Duration::from_secs(1),
            "cancellation while lock held took too long: {cancel_latency:?} (total {total_elapsed:?})"
        );
        assert!(
            !action_invoked.load(Ordering::SeqCst),
            "cancelled waiter must never invoke locked action"
        );
        assert_eq!(
            charged_bytes, 0,
            "cancelled waiter must not charge write budget"
        );

        // Only now release the holder and verify a subsequent uncancelled caller succeeds.
        release_tx.send(()).unwrap();
        holder_thread.join().unwrap();

        let dir_after =
            ConfinedSqliteDir::open_or_create(&workspace, ".beads", "oms-graph.sqlite", None, None)
                .unwrap_or_else(|_| panic!("reopen confined dir"));
        let ran = dir_after
            .with_exclusive_lock(
                &CancelSignal::never(),
                None,
                || LockOutcome::Cancelled,
                |_, _| LockOutcome::Budget,
                |_| LockOutcome::Path,
                |_budget| Ok(42_u32),
            )
            .unwrap();
        assert_eq!(ran, 42);
    }

    #[test]
    fn external_lockfile_contention_cancels_promptly_without_breaking_fresh_peer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();

        let dir = Arc::new(
            ConfinedSqliteDir::open_or_create(&workspace, ".beads", "oms-graph.sqlite", None, None)
                .unwrap_or_else(|_| panic!("open confined dir")),
        );

        // Simulate a live peer process holding `.beads/oms-graph.sqlite.lock`.
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let peer_payload = format!("{now_ms}\n");
        let lock_file_path = workspace.join(".beads").join("oms-graph.sqlite.lock");
        fs::write(&lock_file_path, &peer_payload).unwrap();

        let (cancel_tx, cancel_signal) = CancelSignal::channel();
        let dir_waiter = Arc::clone(&dir);
        let waiter = thread::spawn(move || {
            let mut meter = WriteBudgetMeter::new(Some(65_536), 0);
            let outcome: Result<(), LockOutcome> = dir_waiter.with_exclusive_lock(
                &cancel_signal,
                Some(&mut meter),
                || LockOutcome::Cancelled,
                |_, _| LockOutcome::Budget,
                |_| LockOutcome::Path,
                |_budget| Ok(()),
            );
            (outcome, meter.bytes_written())
        });

        thread::sleep(Duration::from_millis(25));
        let cancel_sent = Instant::now();
        cancel_tx.send(true).unwrap();

        let (outcome, charged_bytes) = waiter.join().unwrap();
        assert!(
            matches!(outcome, Err(LockOutcome::Cancelled)),
            "waiter contending on peer lockfile must cancel cleanly, got {outcome:?}"
        );
        assert!(
            cancel_sent.elapsed() < Duration::from_secs(1),
            "peer lockfile contention cancellation exceeded 1s"
        );
        assert_eq!(
            charged_bytes, 0,
            "cancelled peer-lock waiter must not charge write budget"
        );
        assert_eq!(
            fs::read_to_string(&lock_file_path).unwrap(),
            peer_payload,
            "cancelled waiter must not disturb live peer lockfile"
        );
    }

    #[test]
    fn in_process_lock_times_out_bounded_when_holder_does_not_release() {
        let lock = Arc::new(WorkspaceLock::new());
        let _guard = acquire_in_process_lock(
            &lock,
            &CancelSignal::never(),
            Instant::now(),
            Duration::from_secs(1),
        )
        .unwrap();

        let started = Instant::now();
        let timed_out = acquire_in_process_lock(
            &lock,
            &CancelSignal::never(),
            started,
            Duration::from_millis(30),
        );
        assert!(matches!(timed_out, Err(InProcessLockError::TimedOut)));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
