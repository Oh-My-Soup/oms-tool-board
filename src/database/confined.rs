//! Handle-confined, zero-ambient-open SQLite snapshot storage across Linux, macOS, and Windows.
//!
//! SQLite runs strictly in memory (`Connection::open_in_memory()` + `rusqlite::serialize` /
//! `deserialize_read_exact`) so bundled `sqlite3` NEVER opens any ambient disk pathname or creates
//! `-wal`/`-shm`/`-journal` sidecars. Every disk read, atomic write, lockfile acquisition,
//! sidecar check, and private permission/ACL hardening (`fchmod(0o600)` on the open confined fd on
//! Unix; handle-confined atomic replacement with `OwnerOnlyDescriptor` on Windows) executes
//! strictly relative to a held [`ConfinedRoot`] directory handle pinned to the canonical workspace
//! root and subdirectory.

use std::{
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError};
use oms_sdk::CancelSignal;
use rusqlite::{Connection, MAIN_DB};

use super::{
    SQLITE_SIDECAR_SUFFIXES, SqlitePathCheckError, check_existing_workspace_root_dir,
    confined_lock::{InProcessLockError, acquire_in_process_lock, get_in_process_lock},
    confined_platform as platform, ensure_workspace_root_dir, sqlite_sidecar_path,
};

/// Hard pre-allocation cap on a single serialized code-graph SQLite snapshot (`128 MiB`, `CS-37`).
pub(crate) const MAX_CONFINED_SQLITE_BYTES: usize = 128 * 1024 * 1024;

/// Maximum time to wait for a peer process holding `.beads/<db>.lock`.
const LOCK_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Sleep duration between exclusive lockfile retry attempts.
const LOCK_BUSY_PAUSE: Duration = Duration::from_millis(5);

/// Age after which an unremoved `.lock` file from a crashed process is broken safely.
const STALE_LOCK_MS: u64 = 60_000;

/// Maximum attempts to cross-verify read-only handles if an atomic DB replacement occurs between
/// opening through `root_pin` and `dir_pin`.
const READONLY_BIND_VERIFY_ATTEMPTS: usize = 3;

/// Standard 16-byte SQLite header magic checked before deserializing untrusted snapshot bytes.
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Exact byte-for-byte physical write-sink meter enforcing `FsWrite.max_write_bytes` BEFORE
/// writing a single byte to disk.
#[derive(Debug, Clone)]
pub(crate) struct WriteBudgetMeter {
    limit_bytes: Option<u64>,
    bytes_written: u64,
}

impl WriteBudgetMeter {
    pub(crate) const fn new(limit_bytes: Option<u64>, initial_bytes_written: u64) -> Self {
        Self {
            limit_bytes,
            bytes_written: initial_bytes_written,
        }
    }

    pub(crate) const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Reserve `next_bytes` against the write budget BEFORE writing them to disk.
    pub(crate) fn check_additional(&self, next_bytes: u64) -> Result<(), (u64, u64)> {
        let Some(limit) = self.limit_bytes else {
            return Ok(());
        };
        let projected = self.bytes_written.saturating_add(next_bytes);
        if projected > limit {
            return Err((projected, limit));
        }
        Ok(())
    }

    /// Record `written_bytes` after checking they fit within the budget.
    pub(crate) fn charge(&mut self, written_bytes: u64) -> Result<(), (u64, u64)> {
        self.check_additional(written_bytes)?;
        self.bytes_written = self.bytes_written.saturating_add(written_bytes);
        Ok(())
    }
}

/// Pinned OS directory handles and handle-relative SQLite snapshot I/O for a workspace database.
pub(crate) struct ConfinedSqliteDir {
    canonical_root: PathBuf,
    canonical_dir: PathBuf,
    db_path: PathBuf,
    rel_dir: String,
    db_filename: String,
    lock_filename: String,
    db_rel_path: String,
    lock_rel_path: String,
    root_pin: platform::PinnedDir,
    dir_pin: platform::PinnedDir,
    root_id: platform::DirIdentity,
    dir_id: platform::DirIdentity,
}

impl std::fmt::Debug for ConfinedSqliteDir {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConfinedSqliteDir")
            .field("canonical_root", &self.canonical_root)
            .field("canonical_dir", &self.canonical_dir)
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl ConfinedSqliteDir {
    /// Pin `workspace_root` and `<rel_dir>` for read-write handle-confined SQLite snapshot I/O.
    ///
    /// Creates `<rel_dir>` strictly through the pinned workspace [`ConfinedRoot`] when missing,
    /// checking `budget` BEFORE writing any bootstrap file so under-budget calls write zero bytes,
    /// and validates that no symlinks, reparse points, or non-regular entries occupy `<rel_dir>`,
    /// `<db_filename>`, `.lock`, or any `-wal`/`-shm`/`-journal` sidecars.
    pub(crate) fn open_or_create(
        workspace_root: &Path,
        rel_dir: &str,
        db_filename: &str,
        bootstrap_file: Option<(&str, &[u8])>,
        budget: Option<&mut WriteBudgetMeter>,
    ) -> Result<Self, SaveSnapshotError> {
        validate_single_component(rel_dir).map_err(SaveSnapshotError::Path)?;
        validate_single_component(db_filename).map_err(SaveSnapshotError::Path)?;
        ensure_workspace_root_dir(workspace_root).map_err(SaveSnapshotError::Path)?;

        let canonical_root = oms_platform_user::canonicalize(workspace_root)
            .map_err(|err| SaveSnapshotError::Path(SqlitePathCheckError::Io(err)))?;
        let (root_pin, root_id) =
            platform::pin_directory(&canonical_root).map_err(SaveSnapshotError::Path)?;

        match root_pin.confined().stat_entry(rel_dir) {
            Ok(info) if info.kind == EntryKind::Directory => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(SaveSnapshotError::Path(SqlitePathCheckError::Rejected(
                    format!(
                        "`{}` must not be a symlink",
                        canonical_root.join(rel_dir).display()
                    ),
                )));
            }
            Ok(_) => {
                return Err(SaveSnapshotError::Path(SqlitePathCheckError::Rejected(
                    format!(
                        "`{}` must be a directory",
                        canonical_root.join(rel_dir).display()
                    ),
                )));
            }
            Err(FsSafeError::NotFound { .. }) => {
                create_rel_dir_confined(root_pin.confined(), rel_dir, bootstrap_file, budget)?;
            }
            Err(err) => {
                return Err(SaveSnapshotError::Path(map_fs_safe_error(
                    err,
                    &canonical_root.join(rel_dir),
                )));
            }
        }

        let canonical_dir = canonical_root.join(rel_dir);
        let (dir_pin, dir_id) =
            platform::pin_directory(&canonical_dir).map_err(SaveSnapshotError::Path)?;
        let db_path = canonical_dir.join(db_filename);
        let lock_filename = format!("{db_filename}.lock");
        let db_rel_path = format!("{rel_dir}/{db_filename}");
        let lock_rel_path = format!("{rel_dir}/{lock_filename}");

        let dir = Self {
            canonical_root,
            canonical_dir,
            db_path,
            rel_dir: rel_dir.to_owned(),
            db_filename: db_filename.to_owned(),
            lock_filename,
            db_rel_path,
            lock_rel_path,
            root_pin,
            dir_pin,
            root_id,
            dir_id,
        };
        dir.verify_confinement(false)
            .map_err(SaveSnapshotError::Path)?;
        Ok(dir)
    }

    /// Pin an existing `workspace_root/<rel_dir>/<db_filename>` strictly read-only without
    /// creating directories, lockfiles, or mutating any permissions or files on disk.
    pub(crate) fn open_existing_readonly(
        workspace_root: &Path,
        rel_dir: &str,
        db_filename: &str,
    ) -> Result<Self, SqlitePathCheckError> {
        validate_single_component(rel_dir)?;
        validate_single_component(db_filename)?;
        check_existing_workspace_root_dir(workspace_root)?;

        let canonical_root =
            oms_platform_user::canonicalize(workspace_root).map_err(SqlitePathCheckError::Io)?;
        let (root_pin, root_id) = platform::pin_directory(&canonical_root)?;

        match root_pin.confined().stat_entry(rel_dir) {
            Ok(info) if info.kind == EntryKind::Directory => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must not be a symlink",
                    canonical_root.join(rel_dir).display()
                )));
            }
            Ok(_) => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must be a directory",
                    canonical_root.join(rel_dir).display()
                )));
            }
            Err(FsSafeError::NotFound { .. }) => return Err(SqlitePathCheckError::NotFound),
            Err(err) => return Err(map_fs_safe_error(err, &canonical_root.join(rel_dir))),
        }

        let canonical_dir = canonical_root.join(rel_dir);
        let (dir_pin, dir_id) = platform::pin_directory(&canonical_dir)?;
        let db_path = canonical_dir.join(db_filename);
        let lock_filename = format!("{db_filename}.lock");
        let db_rel_path = format!("{rel_dir}/{db_filename}");
        let lock_rel_path = format!("{rel_dir}/{lock_filename}");

        let dir = Self {
            canonical_root,
            canonical_dir,
            db_path,
            rel_dir: rel_dir.to_owned(),
            db_filename: db_filename.to_owned(),
            lock_filename,
            db_rel_path,
            lock_rel_path,
            root_pin,
            dir_pin,
            root_id,
            dir_id,
        };
        dir.verify_confinement(true)?;
        dir.verify_readonly_handle_binding()?;
        Ok(dir)
    }

    pub(crate) fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    pub(crate) const fn workspace_handle(&self) -> &Arc<ConfinedRoot> {
        self.root_pin.confined()
    }

    const fn dir_handle(&self) -> &Arc<ConfinedRoot> {
        self.dir_pin.confined()
    }

    /// Cross-verify that `root_pin` and `dir_pin` resolve the exact same `oms-graph.sqlite` file
    /// at open time, retrying briefly only if an atomic writer commit swapped the file's inode
    /// between the two handle-relative opens while directory identities remain intact.
    fn verify_readonly_handle_binding(&self) -> Result<(), SqlitePathCheckError> {
        let mut last_err = None;
        for _ in 0..READONLY_BIND_VERIFY_ATTEMPTS {
            platform::verify_directory_identity(&self.canonical_root, self.root_id)?;
            platform::verify_directory_identity(&self.canonical_dir, self.dir_id)?;
            match platform::verify_same_confined_file(
                self.workspace_handle(),
                &self.db_rel_path,
                self.dir_handle(),
                &self.db_filename,
                &self.db_path,
            ) {
                Ok(()) => return Ok(()),
                Err(err @ SqlitePathCheckError::Rejected(_)) => {
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            SqlitePathCheckError::Rejected(format!(
                "`{}` diverged between pinned workspace and directory handles",
                self.db_path.display()
            ))
        }))
    }

    /// Re-verify that the pinned workspace root and target subdirectory still match their pinned
    /// identities (non-symlink / non-reparse-point) and inspect the database file, lockfile, and
    /// `-wal`/`-shm`/`-journal` sidecars strictly via handle-relative `stat_entry` (zero ambient
    /// path races on volatile child files).
    pub(crate) fn verify_confinement(
        &self,
        db_must_exist: bool,
    ) -> Result<(), SqlitePathCheckError> {
        platform::verify_directory_identity(&self.canonical_root, self.root_id)?;
        platform::verify_directory_identity(&self.canonical_dir, self.dir_id)?;

        match self.workspace_handle().stat_entry(&self.rel_dir) {
            Ok(info) if info.kind == EntryKind::Directory => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must not be a symlink",
                    self.canonical_dir.display()
                )));
            }
            Ok(_) => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must be a directory",
                    self.canonical_dir.display()
                )));
            }
            Err(FsSafeError::NotFound { .. }) => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "confined directory `{}` disappeared",
                    self.canonical_dir.display()
                )));
            }
            Err(err) => return Err(map_fs_safe_error(err, &self.canonical_dir)),
        }

        verify_entry_confined(
            self.workspace_handle(),
            &self.db_rel_path,
            &self.db_path,
            db_must_exist,
            "SQLite database file",
        )?;

        let lock_abs = sqlite_sidecar_path(&self.db_path, ".lock");
        verify_entry_confined(
            self.workspace_handle(),
            &self.lock_rel_path,
            &lock_abs,
            false,
            "SQLite lockfile",
        )?;

        for suffix in SQLITE_SIDECAR_SUFFIXES {
            let rel = format!("{}{suffix}", self.db_rel_path);
            let abs = sqlite_sidecar_path(&self.db_path, suffix);
            verify_entry_confined(
                self.workspace_handle(),
                &rel,
                &abs,
                false,
                "SQLite sidecar file",
            )?;
        }

        Ok(())
    }

    /// Execute `action` while holding both the in-process workspace mutex and the handle-confined
    /// exclusive lockfile `.beads/<db>.lock`, honoring cooperative cancellation, cross-handle lock
    /// binding verification, and exact write-budget metering.
    pub(crate) fn with_exclusive_lock<T, E>(
        &self,
        cancel: &CancelSignal,
        mut budget: Option<&mut WriteBudgetMeter>,
        on_cancelled: impl Fn() -> E,
        on_budget: impl Fn(u64, u64) -> E,
        on_path_err: impl Fn(SqlitePathCheckError) -> E,
        action: impl FnOnce(Option<&mut WriteBudgetMeter>) -> Result<T, E>,
    ) -> Result<T, E> {
        if cancel.is_cancelled() {
            return Err(on_cancelled());
        }
        self.verify_confinement(false).map_err(&on_path_err)?;

        let start = Instant::now();
        let workspace_lock = get_in_process_lock(&self.canonical_root);
        let _in_process_guard =
            match acquire_in_process_lock(&workspace_lock, cancel, start, LOCK_BUSY_TIMEOUT) {
                Ok(guard) => guard,
                Err(InProcessLockError::Cancelled) => return Err(on_cancelled()),
                Err(InProcessLockError::TimedOut) => {
                    return Err(on_path_err(SqlitePathCheckError::Io(io::Error::new(
                        ErrorKind::WouldBlock,
                        "timed out waiting for confined SQLite workspace lock",
                    ))));
                }
                Err(InProcessLockError::Poisoned) => {
                    return Err(on_path_err(SqlitePathCheckError::Rejected(
                        "workspace lock mutex poisoned".into(),
                    )));
                }
            };

        if cancel.is_cancelled() {
            return Err(on_cancelled());
        }
        let now_ms = unix_now_ms();
        let lock_payload = format!("{now_ms}\n");
        let lock_bytes = u64::try_from(lock_payload.len()).unwrap_or(u64::MAX);
        if let Some(meter) = budget.as_deref() {
            if let Err((written, limit)) = meter.check_additional(lock_bytes) {
                return Err(on_budget(written, limit));
            }
        }

        let lock_abs = sqlite_sidecar_path(&self.db_path, ".lock");
        loop {
            if cancel.is_cancelled() {
                return Err(on_cancelled());
            }
            self.verify_confinement(false).map_err(&on_path_err)?;
            match self.workspace_handle().write_file_atomic(
                &self.lock_rel_path,
                lock_payload.as_bytes(),
                false,
                false,
            ) {
                Ok(()) => break,
                Err(FsSafeError::AlreadyExists { .. }) => {
                    if is_stale_lock(self.workspace_handle(), &self.lock_rel_path, unix_now_ms()) {
                        let _ignored = self.workspace_handle().remove_file(&self.lock_rel_path);
                        continue;
                    }
                    let Some(remaining) = LOCK_BUSY_TIMEOUT.checked_sub(start.elapsed()) else {
                        return Err(on_path_err(SqlitePathCheckError::Io(io::Error::new(
                            ErrorKind::WouldBlock,
                            "timed out waiting for confined SQLite workspace lock",
                        ))));
                    };
                    if remaining.is_zero() {
                        return Err(on_path_err(SqlitePathCheckError::Io(io::Error::new(
                            ErrorKind::WouldBlock,
                            "timed out waiting for confined SQLite workspace lock",
                        ))));
                    }
                    thread::sleep(remaining.min(LOCK_BUSY_PAUSE));
                }
                Err(err) => {
                    return Err(on_path_err(map_fs_safe_error(err, &lock_abs)));
                }
            }
        }

        let _file_lock_guard = FileLockCleanup {
            workspace_handle: Arc::clone(self.workspace_handle()),
            lock_rel_path: self.lock_rel_path.clone(),
        };

        if let Some(meter) = budget.as_deref_mut() {
            if let Err((written, limit)) = meter.charge(lock_bytes) {
                return Err(on_budget(written, limit));
            }
        }

        // While holding the exclusive lockfile, prove that `root_pin` and `dir_pin` resolve the
        // exact same lockfile inode (eliminating any disconnected-handle race at open time).
        platform::verify_same_confined_file(
            self.workspace_handle(),
            &self.lock_rel_path,
            self.dir_handle(),
            &self.lock_filename,
            &lock_abs,
        )
        .map_err(&on_path_err)?;

        action(budget)
    }

    /// Load the current `.beads/<db>` snapshot strictly through the pinned workspace handle and
    /// deserialize it into an in-memory SQLite [`Connection`].
    ///
    /// Returns `Ok(None)` when `must_exist == false` and the file does not exist yet or is empty
    /// (`0` bytes). Returns `SqlitePathCheckError::NotFound` when `must_exist == true` and absent.
    pub(crate) fn load_in_memory_connection(
        &self,
        read_only: bool,
        must_exist: bool,
    ) -> Result<Option<Connection>, SqlitePathCheckError> {
        self.verify_confinement(must_exist)?;
        let bounded = match self
            .workspace_handle()
            .read_file_bounded(&self.db_rel_path, MAX_CONFINED_SQLITE_BYTES)
        {
            Ok(read) => read,
            Err(FsSafeError::NotFound { .. }) => {
                if must_exist {
                    return Err(SqlitePathCheckError::NotFound);
                }
                return Ok(None);
            }
            Err(err) => return Err(map_fs_safe_error(err, &self.db_path)),
        };

        if bounded.truncated {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` exceeds maximum confined SQLite snapshot size ({MAX_CONFINED_SQLITE_BYTES} bytes)",
                self.db_path.display()
            )));
        }

        if bounded.bytes.is_empty() {
            if must_exist {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` is empty",
                    self.db_path.display()
                )));
            }
            return Ok(None);
        }

        if bounded.bytes.len() < 100
            || bounded.bytes.get(..16) != Some(SQLITE_HEADER_MAGIC.as_slice())
        {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` does not have a valid SQLite database header",
                self.db_path.display()
            )));
        }

        let mut conn = open_fresh_in_memory_connection(read_only)?;
        let len = bounded.bytes.len();
        conn.deserialize_read_exact(MAIN_DB, bounded.bytes.as_slice(), len, read_only)
            .map_err(|err| map_sqlite_err(&err))?;
        configure_in_memory_pragmas(&conn, read_only)?;
        Ok(Some(conn))
    }

    /// Create a fresh empty in-memory SQLite connection configured with `page_size = 1024` and
    /// `foreign_keys = ON`.
    pub(crate) fn open_empty_in_memory() -> Result<Connection, SqlitePathCheckError> {
        let conn = open_fresh_in_memory_connection(false)?;
        conn.execute_batch("PRAGMA page_size = 1024;")
            .map_err(|err| map_sqlite_err(&err))?;
        Ok(conn)
    }

    /// Serialize `conn` in memory, enforce `budget` BEFORE writing a single byte, ensure private
    /// permissions (`0o600` on Unix via `fchmod` on the confined fd; protected owner-only DACL on
    /// Windows via handle-confined atomic replacement), and atomically publish the snapshot.
    pub(crate) fn save_in_memory_connection(
        &self,
        conn: &mut Connection,
        mut budget: Option<&mut WriteBudgetMeter>,
    ) -> Result<u64, SaveSnapshotError> {
        self.verify_confinement(false)
            .map_err(SaveSnapshotError::Path)?;
        let serialized = conn
            .serialize(MAIN_DB)
            .map_err(|err| SaveSnapshotError::Path(map_sqlite_err(&err)))?;
        let bytes: &[u8] = &serialized;
        let byte_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);

        if let Some(meter) = budget.as_deref_mut() {
            if let Err((written, limit)) = meter.check_additional(byte_len) {
                return Err(SaveSnapshotError::BudgetExceeded {
                    written_bytes: written,
                    limit_bytes: limit,
                });
            }
        }

        #[cfg(unix)]
        {
            // On Unix, seed an empty 0o600 file before writing any DB bytes so `write_file_atomic`
            // preserves `0o600` on the sibling temporary file from byte 0.
            self.ensure_private_seed_before_write()
                .map_err(SaveSnapshotError::Path)?;

            self.workspace_handle()
                .write_file_atomic(&self.db_rel_path, bytes, false, true)
                .map_err(|err| SaveSnapshotError::Path(map_fs_safe_error(err, &self.db_path)))?;

            self.harden_sqlite_file().map_err(SaveSnapshotError::Path)?;
        }

        #[cfg(windows)]
        {
            // On Windows, create a fresh sibling file carrying a protected owner-only DACL from
            // byte 0 and atomically rename it strictly through our held `ConfinedRoot` handle.
            platform::write_private_confined_file(&self.private_write_target(), bytes)
                .map_err(SaveSnapshotError::Path)?;
        }

        if let Some(meter) = budget {
            if let Err((written, limit)) = meter.charge(byte_len) {
                return Err(SaveSnapshotError::BudgetExceeded {
                    written_bytes: written,
                    limit_bytes: limit,
                });
            }
        }

        Ok(byte_len)
    }

    /// Re-verify confinement and enforce owner-only permissions while the caller ALREADY holds
    /// [`Self::with_exclusive_lock`].
    ///
    /// On Unix this applies `fchmod(0o600)` on the open confined descriptor (0 disk bytes written).
    #[cfg(unix)]
    pub(crate) fn harden_sqlite_file_locked(
        &self,
        _budget: Option<&mut WriteBudgetMeter>,
    ) -> Result<(), SaveSnapshotError> {
        self.verify_confinement(true)
            .map_err(SaveSnapshotError::Path)?;
        platform::harden_confined_file(self.workspace_handle(), &self.db_rel_path, &self.db_path)
            .map_err(SaveSnapshotError::Path)
    }

    /// Re-verify confinement and enforce owner-only permissions while the caller ALREADY holds
    /// [`Self::with_exclusive_lock`].
    ///
    /// On Windows this reads the confined snapshot handle-relatively and atomically replaces it
    /// with a fresh file carrying a protected owner-only DACL (charging `budget` before writing).
    #[cfg(windows)]
    pub(crate) fn harden_sqlite_file_locked(
        &self,
        budget: Option<&mut WriteBudgetMeter>,
    ) -> Result<(), SaveSnapshotError> {
        self.verify_confinement(true)
            .map_err(SaveSnapshotError::Path)?;
        platform::verify_same_confined_file(
            self.workspace_handle(),
            &self.db_rel_path,
            self.dir_handle(),
            &self.db_filename,
            &self.db_path,
        )
        .map_err(SaveSnapshotError::Path)?;
        let bounded = self
            .workspace_handle()
            .read_file_bounded(&self.db_rel_path, MAX_CONFINED_SQLITE_BYTES)
            .map_err(|err| SaveSnapshotError::Path(map_fs_safe_error(err, &self.db_path)))?;
        if bounded.truncated {
            return Err(SaveSnapshotError::Path(SqlitePathCheckError::Rejected(
                format!(
                    "`{}` exceeds maximum confined SQLite snapshot size ({MAX_CONFINED_SQLITE_BYTES} bytes)",
                    self.db_path.display()
                ),
            )));
        }
        let byte_len = u64::try_from(bounded.bytes.len()).unwrap_or(u64::MAX);
        if let Some(meter) = budget.as_deref() {
            if let Err((written, limit)) = meter.check_additional(byte_len) {
                return Err(SaveSnapshotError::BudgetExceeded {
                    written_bytes: written,
                    limit_bytes: limit,
                });
            }
        }
        platform::write_private_confined_file(&self.private_write_target(), &bounded.bytes)
            .map_err(SaveSnapshotError::Path)?;
        if let Some(meter) = budget {
            if let Err((written, limit)) = meter.charge(byte_len) {
                return Err(SaveSnapshotError::BudgetExceeded {
                    written_bytes: written,
                    limit_bytes: limit,
                });
            }
        }
        Ok(())
    }

    /// Re-verify confinement and apply owner-only permissions (`0o600` on Unix via `fchmod` on the
    /// open handle-confined fd; handle-confined atomic private replacement under exclusive lock on
    /// Windows).
    pub(crate) fn harden_sqlite_file(&self) -> Result<(), SqlitePathCheckError> {
        self.verify_confinement(true)?;

        #[cfg(unix)]
        {
            platform::harden_confined_file(
                self.workspace_handle(),
                &self.db_rel_path,
                &self.db_path,
            )
        }

        #[cfg(windows)]
        {
            self.with_exclusive_lock(
                &CancelSignal::never(),
                None,
                || SqlitePathCheckError::Io(io::Error::new(ErrorKind::Interrupted, "cancelled")),
                |_written, _limit| {
                    SqlitePathCheckError::Rejected("unexpected write budget failure".into())
                },
                std::convert::identity,
                |_budget| {
                    self.harden_sqlite_file_locked(None)
                        .map_err(|err| match err {
                            SaveSnapshotError::Path(path_err) => path_err,
                            SaveSnapshotError::BudgetExceeded { .. } => {
                                SqlitePathCheckError::Rejected(
                                    "unexpected write budget failure".into(),
                                )
                            }
                        })
                },
            )
        }
    }

    #[cfg(windows)]
    fn private_write_target(&self) -> platform::PrivateWriteTarget<'_> {
        platform::PrivateWriteTarget {
            canonical_dir: &self.canonical_dir,
            workspace_handle: self.workspace_handle(),
            dir_handle: self.dir_handle(),
            rel_dir: &self.rel_dir,
            ws_rel_path: &self.db_rel_path,
            abs_path: &self.db_path,
        }
    }

    #[cfg(unix)]
    fn ensure_private_seed_before_write(&self) -> Result<(), SqlitePathCheckError> {
        match self.workspace_handle().stat_entry(&self.db_rel_path) {
            Ok(info) if info.kind == EntryKind::File => {
                platform::harden_confined_file(
                    self.workspace_handle(),
                    &self.db_rel_path,
                    &self.db_path,
                )?;
            }
            Ok(_) => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must be a regular SQLite database file",
                    self.db_path.display()
                )));
            }
            Err(FsSafeError::NotFound { .. }) => {
                match self.workspace_handle().write_file_atomic(
                    &self.db_rel_path,
                    b"",
                    false,
                    false,
                ) {
                    Ok(()) | Err(FsSafeError::AlreadyExists { .. }) => {}
                    Err(err) => return Err(map_fs_safe_error(err, &self.db_path)),
                }
                platform::harden_confined_file(
                    self.workspace_handle(),
                    &self.db_rel_path,
                    &self.db_path,
                )?;
            }
            Err(err) => return Err(map_fs_safe_error(err, &self.db_path)),
        }
        Ok(())
    }
}

/// Error returned by confined SQLite directory bootstrap or snapshot save operations.
pub(crate) enum SaveSnapshotError {
    BudgetExceeded {
        written_bytes: u64,
        limit_bytes: u64,
    },
    Path(SqlitePathCheckError),
}

struct FileLockCleanup {
    workspace_handle: Arc<ConfinedRoot>,
    lock_rel_path: String,
}

impl Drop for FileLockCleanup {
    fn drop(&mut self) {
        let _ignored = self.workspace_handle.remove_file(&self.lock_rel_path);
    }
}

fn open_fresh_in_memory_connection(read_only: bool) -> Result<Connection, SqlitePathCheckError> {
    let conn = Connection::open_in_memory().map_err(|err| map_sqlite_err(&err))?;
    configure_in_memory_pragmas(&conn, read_only)?;
    Ok(conn)
}

fn configure_in_memory_pragmas(
    conn: &Connection,
    read_only: bool,
) -> Result<(), SqlitePathCheckError> {
    if read_only {
        conn.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(|err| map_sqlite_err(&err))?;
    } else {
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(|err| map_sqlite_err(&err))?;
    }
    Ok(())
}

fn is_stale_lock(workspace_handle: &ConfinedRoot, lock_rel_path: &str, now_ms: u64) -> bool {
    let Ok(bounded) = workspace_handle.read_file_bounded(lock_rel_path, 128) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bounded.bytes) else {
        return true;
    };
    let Some(lock_ms) = text.trim().parse::<u64>().ok() else {
        return true;
    };
    now_ms.saturating_sub(lock_ms) >= STALE_LOCK_MS
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn create_rel_dir_confined(
    workspace_handle: &ConfinedRoot,
    rel_dir: &str,
    bootstrap_file: Option<(&str, &[u8])>,
    mut budget: Option<&mut WriteBudgetMeter>,
) -> Result<(), SaveSnapshotError> {
    if let Some((file_name, content)) = bootstrap_file {
        let byte_len = u64::try_from(content.len()).unwrap_or(u64::MAX);
        if let Some(meter) = budget.as_deref_mut() {
            if let Err((written, limit)) = meter.check_additional(byte_len) {
                return Err(SaveSnapshotError::BudgetExceeded {
                    written_bytes: written,
                    limit_bytes: limit,
                });
            }
        }
        let rel_file = format!("{rel_dir}/{file_name}");
        match workspace_handle.write_file_atomic(&rel_file, content, true, false) {
            Ok(()) => {
                if let Some(meter) = budget {
                    if let Err((written, limit)) = meter.charge(byte_len) {
                        return Err(SaveSnapshotError::BudgetExceeded {
                            written_bytes: written,
                            limit_bytes: limit,
                        });
                    }
                }
                return Ok(());
            }
            Err(FsSafeError::AlreadyExists { .. }) => return Ok(()),
            Err(err) => {
                return Err(SaveSnapshotError::Path(map_fs_safe_error(
                    err,
                    Path::new(&rel_file),
                )));
            }
        }
    }

    let marker = format!("{rel_dir}/.dir-init");
    match workspace_handle.write_file_atomic(&marker, b"", true, false) {
        Ok(()) => {
            if let Err(err) = workspace_handle.remove_file(&marker) {
                if !matches!(err, FsSafeError::NotFound { .. }) {
                    return Err(SaveSnapshotError::Path(map_fs_safe_error(
                        err,
                        Path::new(&marker),
                    )));
                }
            }
            Ok(())
        }
        Err(FsSafeError::AlreadyExists { .. }) => Ok(()),
        Err(err) => Err(SaveSnapshotError::Path(map_fs_safe_error(
            err,
            Path::new(&marker),
        ))),
    }
}

fn verify_entry_confined(
    workspace_handle: &ConfinedRoot,
    rel_path: &str,
    abs_path: &Path,
    must_exist: bool,
    label: &str,
) -> Result<(), SqlitePathCheckError> {
    match workspace_handle.stat_entry(rel_path) {
        Ok(info) => {
            if info.kind == EntryKind::Symlink {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must not be a symlink",
                    abs_path.display()
                )));
            }
            if info.kind != EntryKind::File {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must be a regular {label}",
                    abs_path.display()
                )));
            }
            Ok(())
        }
        Err(FsSafeError::NotFound { .. }) => {
            if must_exist {
                Err(SqlitePathCheckError::NotFound)
            } else {
                Ok(())
            }
        }
        Err(err) => Err(map_fs_safe_error(err, abs_path)),
    }
}

fn validate_single_component(name: &str) -> Result<(), SqlitePathCheckError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(SqlitePathCheckError::Rejected(format!(
            "invalid confined SQLite path component `{name}`"
        )));
    }
    Ok(())
}

pub(super) fn map_fs_safe_error(err: FsSafeError, path: &Path) -> SqlitePathCheckError {
    match err {
        FsSafeError::NotFound { .. } => SqlitePathCheckError::NotFound,
        FsSafeError::SymlinkBlocked { .. }
        | FsSafeError::PathEscape { .. }
        | FsSafeError::PathTraversal { .. }
        | FsSafeError::AbsolutePathNotAllowed { .. }
        | FsSafeError::NotADirectory { .. }
        | FsSafeError::NotARegularFile { .. }
        | FsSafeError::UnsupportedEntryType { .. }
        | FsSafeError::ReservedMetadataPath { .. }
        | FsSafeError::InvalidPath { .. } => {
            SqlitePathCheckError::Rejected(format!("`{}` rejected: {err}", path.display()))
        }
        FsSafeError::Io { source, .. } => SqlitePathCheckError::Io(source),
        other => SqlitePathCheckError::Io(io::Error::other(other.to_string())),
    }
}

fn map_sqlite_err(err: &rusqlite::Error) -> SqlitePathCheckError {
    SqlitePathCheckError::Io(io::Error::other(err.to_string()))
}
