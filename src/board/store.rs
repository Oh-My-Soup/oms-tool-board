//! The board database: configuration, opening, clock, transactions and agent rows.

use std::{
    collections::BTreeSet,
    path::{self, Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use oms_board_kernel::clock::{
    Watermark as KernelWatermark, WatermarkClock as KernelWatermarkClock,
};
use oms_contracts::{BranchId, SessionId};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::{
    board::{
        blob::sha256_hex,
        error::BoardError,
        identity::{
            AgentAuth, AgentCredentials, AuthInput, SignedRequestBinding, VerifiedIdentity,
            normalize_public_key_hex, verify_agent_auth, verify_credentials,
        },
        memory::check_count,
        moderation::{
            ALL_AGENT_PERMS, AgentPerm, MAX_RATE_LIMIT_EVENTS_PER_AGENT, TripcodeRateLimitConfig,
            enforce_agent_perm, enforce_and_record_tripcode_budget, format_agent_perms,
            parse_agent_perms,
        },
        schema::{
            META_BOARD_INSTANCE_ID, META_SESSION_FALLBACK_SECRET, migrate, read_meta_bytes_32,
        },
        scope::normalize_scope,
    },
    database::{
        SqlitePathCheckError, open_sqlite_wal_in_workspace, prepare_sqlite_parent_dirs,
        validate_sqlite_db_and_sidecars,
    },
};

/// Most scopes of one question about the board.
const MAX_WANTED_SCOPES: usize = 64;

/// Monotonic logical watermark stamped on every Board mutation.
pub type Watermark = u64;

/// Checked advancement of the logical watermark clock (`u64`, bounded to SQLite `i64::MAX`),
/// backed directly by Verus-verified `oms_board_kernel::clock::WatermarkClock`.
pub fn checked_next_watermark(prev: u64) -> Result<u64, BoardError> {
    let mut clock = KernelWatermarkClock::new(KernelWatermark::new(prev));
    let next = clock
        .advance()
        .map_err(|_| BoardError::ClockOverflow)?
        .as_u64();
    let _ = i64::try_from(next).map_err(|_| BoardError::ClockOverflow)?;
    Ok(next)
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// What a board stores about a workspace: enough to recognize it, but not where it is, because
/// agents of other projects can use the same board.
fn workspace_digest(root: &Path) -> Option<String> {
    let root = oms_platform_user::canonicalize(root)
        .or_else(|_| path::absolute(root).map(|abs| oms_platform_user::shell_path(&abs)))
        .ok()?;
    Some(sha256_hex(root.to_string_lossy().as_bytes()))
}

/// Result of `whoami`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoAmI {
    pub agent_id: u64,
    pub handle: String,
    pub name: String,
    pub tripcode: String,
    pub public_key_hex: String,
    pub is_moderator: bool,
    pub clade: String,
    pub board_id: u64,
    pub board_key: String,
    pub mounts: Vec<String>,
    pub watermark: u64,
}

/// Configuration for opening a [`BoardStore`].
#[derive(Clone)]
pub struct BoardStoreConfig {
    pub db_path: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub moderator_public_keys: BTreeSet<String>,
    pub rate_limit: TripcodeRateLimitConfig,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "the clock closure has no Debug representation"
)]
impl std::fmt::Debug for BoardStoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoardStoreConfig")
            .field("db_path", &self.db_path)
            .field("workspace_root", &self.workspace_root)
            .field("moderator_public_keys", &self.moderator_public_keys)
            .field("rate_limit", &self.rate_limit)
            .finish()
    }
}

impl BoardStoreConfig {
    /// Create a configuration storing SQLite WAL state at `db_path`.
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            workspace_root: None,
            moderator_public_keys: BTreeSet::new(),
            rate_limit: TripcodeRateLimitConfig::default(),
            clock_ms: Arc::new(system_now_ms),
        }
    }

    /// Create a configuration rooted in `workspace_dir` (DB at `<workspace_dir>/.oms/board/board.sqlite`).
    pub fn for_workspace(workspace_dir: impl Into<PathBuf>) -> Self {
        let root = workspace_dir.into();
        let db_path = root.join(".oms").join("board").join("board.sqlite");
        Self {
            db_path,
            workspace_root: Some(root),
            moderator_public_keys: BTreeSet::new(),
            rate_limit: TripcodeRateLimitConfig::default(),
            clock_ms: Arc::new(system_now_ms),
        }
    }

    /// Attach a workspace root directory used to normalize workspace-relative `path:`/`sym:` scopes.
    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    /// Authorize an Ed25519 [`AgentCredentials`] holder as a Board moderator.
    pub fn with_moderator(mut self, creds: &AgentCredentials) -> Self {
        self.moderator_public_keys.insert(creds.public_key_hex());
        self
    }

    /// Authorize a hex-encoded 32-byte Ed25519 public key as a Board moderator.
    pub fn with_moderator_public_key(mut self, public_key_hex: impl Into<String>) -> Self {
        self.moderator_public_keys
            .insert(public_key_hex.into().trim().to_lowercase());
        self
    }

    /// Configure the per-tripcode sliding-window rate limit (`CS-37`).
    ///
    /// `max_posts_per_window` is clamped to [`MAX_RATE_LIMIT_EVENTS_PER_AGENT`] (`512`) so the
    /// bounded event retention table can never silently disable enforcement.
    pub fn with_rate_limit(mut self, max_posts_per_window: u64, window_ms: u64) -> Self {
        let max_cap = u64::try_from(MAX_RATE_LIMIT_EVENTS_PER_AGENT).unwrap_or(512);
        self.rate_limit.max_posts_per_window = max_posts_per_window.min(max_cap);
        self.rate_limit.window_ms = window_ms.max(1);
        self
    }

    /// Configure an optional finite mutation budget granted to newly registered tripcodes.
    pub fn with_default_tripcode_budget(mut self, budget: Option<u64>) -> Self {
        self.rate_limit.default_budget = budget;
        self
    }

    /// Inject a deterministic wall-clock source in milliseconds (useful for deterministic lease tests).
    pub fn with_clock(mut self, clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock_ms = clock_ms;
        self
    }
}

#[derive(Debug, Clone)]
pub(super) struct AgentRow {
    pub(super) id: u64,
    pub(super) handle: String,
    pub(super) name: String,
    pub(super) tripcode: String,
    pub(super) public_key_hex: String,
    pub(super) is_moderator: bool,
    pub(super) clade: String,
    pub(super) banned: bool,
    pub(super) inbox_ack_watermark: u64,
    pub(super) perms: Vec<AgentPerm>,
}

/// Thread-safe SQLite WAL governed multi-agent epistemic [`BoardStore`].
#[derive(Clone)]
pub struct BoardStore {
    pub(super) conn: Arc<Mutex<Connection>>,
    config: BoardStoreConfig,
    /// [`workspace_digest`] of the workspace root.
    workspace: Option<String>,
    /// Public 64-hex-char identifier uniquely binding signed requests to this board database.
    instance_id: String,
    /// Per-database 32-byte CSPRNG secret for domain-separated session-fallback identity keys.
    session_fallback_secret: [u8; 32],
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "the connection handle, clock closure, and fallback secret are deliberately omitted"
)]
impl std::fmt::Debug for BoardStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoardStore")
            .field("db_path", &self.config.db_path)
            .field("workspace_root", &self.config.workspace_root)
            .field("instance_id", &self.instance_id)
            .finish()
    }
}

impl BoardStore {
    /// Open or initialize a SQLite WAL [`BoardStore`] with [`BoardStoreConfig`].
    pub fn open(config: BoardStoreConfig) -> Result<Self, BoardError> {
        let max_rate_cap = u64::try_from(MAX_RATE_LIMIT_EVENTS_PER_AGENT).unwrap_or(512);
        if config.rate_limit.max_posts_per_window > max_rate_cap {
            return Err(BoardError::InvalidArgument(format!(
                "rate limit `max_posts_per_window` must be <= {max_rate_cap}, got {}",
                config.rate_limit.max_posts_per_window
            )));
        }
        if config.rate_limit.window_ms == 0 {
            return Err(BoardError::InvalidArgument(
                "rate limit `window_ms` must be >= 1".into(),
            ));
        }
        prepare_sqlite_parent_dirs(&config.db_path, config.workspace_root.as_deref())
            .map_err(map_sqlite_path_error)?;
        validate_sqlite_db_and_sidecars(&config.db_path, false).map_err(map_sqlite_path_error)?;
        let mut conn =
            open_sqlite_wal_in_workspace(&config.db_path, config.workspace_root.as_deref())?;

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        migrate(&tx, config.workspace_root.as_deref())?;
        let (instance_id, _) = read_meta_bytes_32(&tx, META_BOARD_INSTANCE_ID)?;
        let (_, session_fallback_secret) = read_meta_bytes_32(&tx, META_SESSION_FALLBACK_SECRET)?;
        tx.commit()?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            workspace: config.workspace_root.as_deref().and_then(workspace_digest),
            config,
            instance_id,
            session_fallback_secret,
        })
    }

    /// Open a [`BoardStore`] directly at a SQLite file path.
    pub fn open_path(db_path: impl Into<PathBuf>) -> Result<Self, BoardError> {
        Self::open(BoardStoreConfig::new(db_path))
    }

    /// Open a [`BoardStore`] for a workspace root (`<workspace>/.oms/board/board.sqlite`).
    pub fn open_for_workspace(workspace_dir: impl Into<PathBuf>) -> Result<Self, BoardError> {
        Self::open(BoardStoreConfig::for_workspace(workspace_dir))
    }

    /// Borrow the store configuration.
    pub fn config(&self) -> &BoardStoreConfig {
        &self.config
    }

    /// Public 64-hex-character identifier uniquely binding [`AgentAuth::Signed`] requests to this
    /// board store instance.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Return the next strictly monotonic sequence number expected for detached
    /// [`AgentAuth::Signed`] requests signed by `public_key_hex` (starting at `1`).
    pub fn next_signed_seq(&self, public_key_hex: &str) -> Result<u64, BoardError> {
        let normalized_pk = normalize_public_key_hex(public_key_hex)?;
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let last_seq: Option<i64> = guard
            .query_row(
                "SELECT last_seq FROM signed_auth_sequences WHERE public_key_hex = ?1",
                params![normalized_pk],
                |row| row.get(0),
            )
            .optional()?;
        match last_seq {
            None => Ok(1),
            Some(raw) => {
                let prev = u64::try_from(raw).map_err(|_| BoardError::ClockOverflow)?;
                let next = prev.checked_add(1).ok_or(BoardError::ClockOverflow)?;
                let _ = i64::try_from(next).map_err(|_| BoardError::ClockOverflow)?;
                Ok(next)
            }
        }
    }

    /// Derive a domain-separated, CSPRNG-keyed fallback credential for a session branch.
    pub(super) fn session_fallback_auth(
        &self,
        name: &str,
        session_id: SessionId,
        branch_id: BranchId,
        clade: Option<&str>,
    ) -> Result<AgentAuth, BoardError> {
        let creds = AgentCredentials::from_session_fallback(
            name,
            &self.session_fallback_secret,
            session_id,
            branch_id,
            clade,
        )?;
        Ok(AgentAuth::Credentials(creds))
    }

    /// Verify `auth` against `binding` and, for [`AgentAuth::Signed`], atomically record its
    /// monotonic sequence number in SQLite so the signature cannot be replayed.
    pub(super) fn authenticate_request(
        &self,
        auth: &AgentAuth,
        binding: &SignedRequestBinding,
    ) -> Result<VerifiedIdentity, BoardError> {
        let proof = verify_agent_auth(auth, &self.instance_id, binding)?;
        if let Some(seq) = proof.signed_seq {
            let mut guard = self
                .conn
                .lock()
                .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
            self.consume_signed_seq(&mut guard, &proof.identity.public_key_hex, seq)?;
        }
        Ok(proof.identity)
    }

    pub(super) fn resolve_auth_input(
        &self,
        auth: AuthInput<'_>,
        binding: &SignedRequestBinding,
    ) -> Result<VerifiedIdentity, BoardError> {
        match auth {
            AuthInput::Public(agent_auth) => self.authenticate_request(agent_auth, binding),
            AuthInput::PreVerified(identity) => Ok(identity.clone()),
        }
    }

    fn consume_signed_seq(
        &self,
        conn: &mut Connection,
        public_key_hex: &str,
        seq: u64,
    ) -> Result<(), BoardError> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.consume_signed_seq_in_tx(&tx, public_key_hex, seq)?;
        tx.commit()?;
        Ok(())
    }

    fn consume_signed_seq_in_tx(
        &self,
        tx: &Transaction<'_>,
        public_key_hex: &str,
        seq: u64,
    ) -> Result<(), BoardError> {
        if seq == 0 {
            return Err(BoardError::InvalidSignature(
                "signed sequence number must be >= 1".into(),
            ));
        }
        let seq_i64 = i64::try_from(seq).map_err(|_| {
            BoardError::InvalidSignature("signed sequence number exceeds supported range".into())
        })?;
        let prev_opt: Option<i64> = tx
            .query_row(
                "SELECT last_seq FROM signed_auth_sequences WHERE public_key_hex = ?1",
                params![public_key_hex],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(prev_raw) = prev_opt {
            let prev = u64::try_from(prev_raw).map_err(|_| {
                BoardError::PreconditionFailed("corrupt signed_auth_sequences row".into())
            })?;
            if seq <= prev {
                return Err(BoardError::InvalidSignature(format!(
                    "signed request replay rejected: sequence {seq} is not greater than last accepted sequence {prev}"
                )));
            }
        }
        let now_ms = self.now_ms(tx)?;
        tx.execute(
            "INSERT INTO signed_auth_sequences (public_key_hex, last_seq, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(public_key_hex) DO UPDATE SET
                last_seq = excluded.last_seq,
                updated_at_ms = excluded.updated_at_ms",
            params![
                public_key_hex,
                seq_i64,
                i64::try_from(now_ms).unwrap_or(i64::MAX),
            ],
        )?;
        Ok(())
    }

    /// What threads, posts and votes store about the workspace that they come from.
    pub(super) fn workspace(&self) -> Option<&str> {
        self.workspace.as_deref()
    }

    /// The time of an operation. The wall clock can be set back, but the time of the board does not
    /// go back, so that a lease that has expired once stays expired.
    pub(super) fn now_ms(&self, conn: &Connection) -> Result<u64, BoardError> {
        let stored: i64 =
            conn.query_row("SELECT ms FROM clock WHERE id = 1", [], |row| row.get(0))?;
        Ok((self.config.clock_ms)().max(u64::try_from(stored).unwrap_or(0)))
    }

    /// Read the current monotonic logical watermark without advancing it.
    pub fn current_watermark(&self) -> Result<u64, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let wm: i64 = guard.query_row("SELECT watermark FROM clock WHERE id = 1", [], |row| {
            row.get(0)
        })?;
        u64::try_from(wm).map_err(|_| BoardError::ClockOverflow)
    }

    /// Register or promote an authenticated Ed25519 identity as a Board moderator.
    pub fn register_moderator(&self, creds: &AgentCredentials) -> Result<WhoAmI, BoardError> {
        let verified = verify_credentials(creds)?;
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_ms = self.now_ms(&tx)?;
        let agent = Self::ensure_agent_in_tx(&tx, &verified, true, now_ms)?;
        let wm = read_clock_watermark(&tx)?;
        let mounts = read_board_mounts(&tx, 1)?;
        tx.commit()?;
        Ok(WhoAmI {
            agent_id: agent.id,
            handle: agent.handle,
            name: agent.name,
            tripcode: agent.tripcode,
            public_key_hex: agent.public_key_hex,
            is_moderator: agent.is_moderator,
            clade: agent.clade,
            board_id: 1,
            board_key: "/".to_owned(),
            mounts,
            watermark: wm,
        })
    }

    /// Execute a state-mutating transaction inside `BEGIN IMMEDIATE`, advancing `watermark: u64`
    /// by `+1` using checked non-wrapping arithmetic.
    pub(super) fn with_mutation_tx<T, F>(
        &self,
        auth: AuthInput<'_>,
        binding: &SignedRequestBinding,
        operation: F,
    ) -> Result<T, BoardError>
    where
        F: FnOnce(&Transaction<'_>, &AgentRow, u64, u64, u64) -> Result<T, BoardError>,
    {
        let verified = self.resolve_auth_input(auth, binding)?;
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let prev_watermark = read_clock_watermark(&tx)?;
        let next_watermark = checked_next_watermark(prev_watermark)?;
        let now_ms = self.now_ms(&tx)?;

        tx.execute(
            "UPDATE clock SET watermark = ?1, ms = ?2 WHERE id = 1",
            params![
                i64::try_from(next_watermark).map_err(|_| BoardError::ClockOverflow)?,
                i64::try_from(now_ms).unwrap_or(i64::MAX),
            ],
        )?;

        let is_cfg_mod = self
            .config
            .moderator_public_keys
            .contains(&verified.public_key_hex.to_lowercase());
        let agent = Self::ensure_agent_in_tx(&tx, &verified, is_cfg_mod, now_ms)?;
        if agent.banned {
            return Err(BoardError::PermissionDenied(format!(
                "agent `{}` is banned",
                agent.handle
            )));
        }

        let out = operation(&tx, &agent, next_watermark, prev_watermark, now_ms)?;
        tx.commit()?;
        Ok(out)
    }

    pub(super) fn with_authenticated_agent<T, F>(
        &self,
        auth: AuthInput<'_>,
        binding: &SignedRequestBinding,
        operation: F,
    ) -> Result<T, BoardError>
    where
        F: FnOnce(&Transaction<'_>, &AgentRow, u64, u64) -> Result<T, BoardError>,
    {
        let verified = self.resolve_auth_input(auth, binding)?;
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_ms = self.now_ms(&tx)?;
        let is_cfg_mod = self
            .config
            .moderator_public_keys
            .contains(&verified.public_key_hex.to_lowercase());
        let agent = Self::ensure_agent_in_tx(&tx, &verified, is_cfg_mod, now_ms)?;
        let wm = read_clock_watermark(&tx)?;
        let out = operation(&tx, &agent, wm, now_ms)?;
        tx.commit()?;
        Ok(out)
    }

    pub(super) fn with_authenticated_read<T, F>(
        &self,
        auth: AuthInput<'_>,
        binding: &SignedRequestBinding,
        operation: F,
    ) -> Result<T, BoardError>
    where
        F: FnOnce(&Transaction<'_>, &AgentRow, u64, u64) -> Result<T, BoardError>,
    {
        self.with_authenticated_agent(auth, binding, |tx, agent, wm, now_ms| {
            if agent.banned {
                return Err(BoardError::PermissionDenied(format!(
                    "agent `{}` is banned",
                    agent.handle
                )));
            }
            enforce_agent_perm(agent, AgentPerm::Read)?;
            operation(tx, agent, wm, now_ms)
        })
    }

    /// Read from one state of the board, even when another process writes at the same time.
    pub(super) fn with_snapshot<T>(
        &self,
        read: impl FnOnce(&Transaction<'_>) -> Result<T, BoardError>,
    ) -> Result<T, BoardError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let tx = guard.transaction()?;
        read(&tx)
    }

    /// Verify `auth` against `binding` and execute `read` inside one atomic snapshot (consuming
    /// `signed_seq` in the same immediate transaction when `auth` is [`AgentAuth::Signed`], and
    /// avoiding a write transaction otherwise).
    pub(super) fn with_authenticated_snapshot<T, F>(
        &self,
        auth: &AgentAuth,
        binding: &SignedRequestBinding,
        read: F,
    ) -> Result<T, BoardError>
    where
        F: FnOnce(&Transaction<'_>, &str, Option<u64>, bool, bool) -> Result<T, BoardError>,
    {
        let proof = verify_agent_auth(auth, &self.instance_id, binding)?;
        let is_cfg_mod = self
            .config
            .moderator_public_keys
            .contains(&proof.identity.public_key_hex.to_lowercase());
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        if let Some(seq) = proof.signed_seq {
            let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
            self.consume_signed_seq_in_tx(&tx, &proof.identity.public_key_hex, seq)?;
            let (caller_id_opt, is_moderator, is_banned) =
                Self::lookup_verified_agent_in_tx(&tx, &proof.identity, is_cfg_mod)?;
            let out = read(
                &tx,
                &proof.identity.handle,
                caller_id_opt,
                is_moderator,
                is_banned,
            )?;
            tx.commit()?;
            Ok(out)
        } else {
            let tx = guard.transaction()?;
            let (caller_id_opt, is_moderator, is_banned) =
                Self::lookup_verified_agent_in_tx(&tx, &proof.identity, is_cfg_mod)?;
            read(
                &tx,
                &proof.identity.handle,
                caller_id_opt,
                is_moderator,
                is_banned,
            )
        }
    }

    fn lookup_verified_agent_in_tx(
        tx: &Transaction<'_>,
        verified: &VerifiedIdentity,
        is_cfg_mod: bool,
    ) -> Result<(Option<u64>, bool, bool), BoardError> {
        let existing: Option<(u64, String, bool, bool)> = tx
            .query_row(
                "SELECT id, public_key_hex, is_moderator, banned FROM agents WHERE handle = ?1",
                params![verified.handle],
                |row| {
                    Ok((
                        read_u64(row, 0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? != 0,
                        row.get::<_, i64>(3)? != 0,
                    ))
                },
            )
            .optional()?;
        if let Some((id, stored_pk, stored_mod, banned)) = existing {
            if !stored_pk.eq_ignore_ascii_case(&verified.public_key_hex) {
                return Err(BoardError::IdentitySpoofRejected {
                    claimed_handle: verified.handle.clone(),
                    actual_handle: format!("{} (public key mismatch)", verified.handle),
                });
            }
            return Ok((Some(id), stored_mod || is_cfg_mod, banned));
        }

        let registered: Option<String> = tx
            .query_row(
                "SELECT handle FROM agents WHERE public_key_hex = ?1",
                params![verified.public_key_hex],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(handle) = registered {
            return Err(BoardError::IdentitySpoofRejected {
                claimed_handle: verified.handle.clone(),
                actual_handle: format!("{handle} (this key already has that handle)"),
            });
        }

        Ok((None, is_cfg_mod, false))
    }

    fn ensure_agent_in_tx(
        tx: &Transaction<'_>,
        verified: &VerifiedIdentity,
        grant_moderator: bool,
        now_ms: u64,
    ) -> Result<AgentRow, BoardError> {
        let existing: Option<AgentRow> = tx
            .query_row(
                "SELECT id, handle, name, tripcode, public_key_hex, is_moderator, clade, banned, inbox_ack_watermark, perms
                 FROM agents WHERE handle = ?1",
                params![verified.handle],
                |row| {
                    let perms_csv: String = row.get(9)?;
                    Ok(AgentRow {
                        id: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        handle: row.get(1)?,
                        name: row.get(2)?,
                        tripcode: row.get(3)?,
                        public_key_hex: row.get(4)?,
                        is_moderator: row.get::<_, i64>(5)? != 0,
                        clade: row.get(6)?,
                        banned: row.get::<_, i64>(7)? != 0,
                        inbox_ack_watermark: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                        perms: parse_agent_perms(&perms_csv),
                    })
                },
            )
            .optional()?;

        if let Some(mut row) = existing {
            if !row
                .public_key_hex
                .eq_ignore_ascii_case(&verified.public_key_hex)
            {
                return Err(BoardError::IdentitySpoofRejected {
                    claimed_handle: verified.handle.clone(),
                    actual_handle: format!("{} (public key mismatch)", row.handle),
                });
            }
            if grant_moderator && !row.is_moderator {
                tx.execute(
                    "UPDATE agents SET is_moderator = 1 WHERE id = ?1",
                    params![i64::try_from(row.id).unwrap_or(0)],
                )?;
                row.is_moderator = true;
            }
            if verified.clade != "default" && row.clade != verified.clade {
                tx.execute(
                    "UPDATE agents SET clade = ?1 WHERE id = ?2",
                    params![verified.clade, i64::try_from(row.id).unwrap_or(0)],
                )?;
                row.clade.clone_from(&verified.clade);
            }
            return Ok(row);
        }

        // A key has one handle. The table refuses a second one, but cannot say which one to use.
        let registered: Option<String> = tx
            .query_row(
                "SELECT handle FROM agents WHERE public_key_hex = ?1",
                params![verified.public_key_hex],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(handle) = registered {
            return Err(BoardError::IdentitySpoofRejected {
                claimed_handle: verified.handle.clone(),
                actual_handle: format!("{handle} (this key already has that handle)"),
            });
        }

        let default_perms_csv = format_agent_perms(ALL_AGENT_PERMS);
        tx.execute(
            "INSERT INTO agents (handle, name, tripcode, public_key_hex, is_moderator, clade, banned, inbox_ack_watermark, created_at_ms, perms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8)",
            params![
                verified.handle,
                verified.name,
                verified.tripcode,
                verified.public_key_hex,
                i64::from(grant_moderator),
                verified.clade,
                i64::try_from(now_ms).unwrap_or(i64::MAX),
                default_perms_csv,
            ],
        )?;
        let id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
        Ok(AgentRow {
            id,
            handle: verified.handle.clone(),
            name: verified.name.clone(),
            tripcode: verified.tripcode.clone(),
            public_key_hex: verified.public_key_hex.clone(),
            is_moderator: grant_moderator,
            clade: verified.clade.clone(),
            banned: false,
            inbox_ack_watermark: 0,
            perms: ALL_AGENT_PERMS.to_vec(),
        })
    }

    pub(super) fn normalize_scope_str(&self, raw: &str) -> Result<String, BoardError> {
        normalize_scope(raw, self.config.workspace_root.as_deref())
    }

    /// Normalize the scopes of a question about the board.
    pub(super) fn normalize_scopes(&self, raw: &[String]) -> Result<Vec<String>, BoardError> {
        check_count("scopes", raw.len(), MAX_WANTED_SCOPES)?;
        raw.iter()
            .map(|raw| self.normalize_scope_str(raw))
            .collect()
    }

    /// `whoami`: Authenticate caller's cryptographic tripcode identity (`handle!tripcode`).
    pub fn whoami(&self, auth: &AgentAuth) -> Result<WhoAmI, BoardError> {
        self.whoami_with_auth(AuthInput::Public(auth))
    }

    pub(super) fn whoami_with_auth(&self, auth: AuthInput<'_>) -> Result<WhoAmI, BoardError> {
        let binding = SignedRequestBinding::whoami()?;
        self.with_authenticated_read(auth, &binding, |tx, agent, wm, _now_ms| {
            let mounts = read_board_mounts(tx, 1)?;
            Ok(WhoAmI {
                agent_id: agent.id,
                handle: agent.handle.clone(),
                name: agent.name.clone(),
                tripcode: agent.tripcode.clone(),
                public_key_hex: agent.public_key_hex.clone(),
                is_moderator: agent.is_moderator,
                clade: agent.clade.clone(),
                board_id: 1,
                board_key: "/".to_owned(),
                mounts,
                watermark: wm,
            })
        })
    }

    /// `create_board`: Create a new governance sub-board (returning its `board_id`, e.g. `2`),
    /// advancing the monotonic `watermark: u64`.
    pub fn create_board(
        &self,
        auth: &AgentAuth,
        key: impl AsRef<str>,
        name: impl AsRef<str>,
    ) -> Result<u64, BoardError> {
        let key_trimmed = key.as_ref().trim().to_owned();
        let name_trimmed = name.as_ref().trim().to_owned();
        if key_trimmed.is_empty() || name_trimmed.is_empty() {
            return Err(BoardError::InvalidArgument(
                "board key and name must not be empty".into(),
            ));
        }

        let binding = SignedRequestBinding::create_board(&key_trimmed, &name_trimmed)?;
        self.with_mutation_tx(
            AuthInput::Public(auth),
            &binding,
            |tx, agent, wm, _prev_wm, now_ms| {
                enforce_agent_perm(agent, AgentPerm::Garden)?;
                enforce_and_record_tripcode_budget(
                    tx,
                    agent,
                    self.config().rate_limit,
                    wm,
                    now_ms,
                )?;
                tx.execute(
                    "INSERT INTO boards (key, parent_id, name, kind, created_at_watermark)
                 VALUES (?1, 1, ?2, 'sub', ?3)",
                    params![
                        key_trimmed,
                        name_trimmed,
                        i64::try_from(wm).unwrap_or(i64::MAX),
                    ],
                )?;
                let id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
                Ok(id)
            },
        )
    }
}

/// An id or watermark as the database stores it. One beyond its range becomes `0`, which no row has.
pub(super) fn to_db(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(0)
}

/// An id, count or watermark from the database.
pub(super) fn read_u64(row: &Row<'_>, column: usize) -> rusqlite::Result<u64> {
    Ok(u64::try_from(row.get::<_, i64>(column)?).unwrap_or(0))
}

fn read_clock_watermark(tx: &Transaction<'_>) -> Result<u64, BoardError> {
    let wm: i64 = tx.query_row("SELECT watermark FROM clock WHERE id = 1", [], |row| {
        row.get(0)
    })?;
    u64::try_from(wm).map_err(|_| BoardError::ClockOverflow)
}

pub(super) fn read_clock_watermark_conn(conn: &Connection) -> Result<u64, BoardError> {
    let wm: i64 = conn.query_row("SELECT watermark FROM clock WHERE id = 1", [], |row| {
        row.get(0)
    })?;
    u64::try_from(wm).map_err(|_| BoardError::ClockOverflow)
}

fn map_sqlite_path_error(err: SqlitePathCheckError) -> BoardError {
    match err {
        SqlitePathCheckError::NotFound => BoardError::NotFound("board database not found".into()),
        SqlitePathCheckError::Rejected(msg) => BoardError::InvalidArgument(msg),
        SqlitePathCheckError::Io(io_err) => BoardError::Io(io_err),
    }
}

fn read_board_mounts(conn: &Connection, board_id: u64) -> Result<Vec<String>, BoardError> {
    let mut stmt = conn.prepare("SELECT path FROM mounts WHERE board_id = ?1 ORDER BY path")?;
    let rows = stmt
        .query_map(params![i64::try_from(board_id).unwrap_or(1)], |row| {
            row.get(0)
        })?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(rows)
}
