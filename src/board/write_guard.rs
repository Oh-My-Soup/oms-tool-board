//! Pre-mutation write guard (`BoardWriteGuard`) enforcing active `DIBS` turf claims, `CONCERN`
//! advisories/holds, persisted RFC `grants`, and `HALT` hard stops before filesystem mutations.

use std::path::{Component, Path};

use oms_board_kernel::{
    clock::AgentId as KernelAgentId,
    turf::{TurfScope as KernelTurfScope, WriteGateDecision as KernelWriteGateDecision},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    hierarchy::{
        MAX_BOARD_TREE_DEPTH, find_mount_in_conn, normalize_mount_key, path_is_same_or_under,
        relative_path_scope_in_conn, resolve_dir,
    },
    identity::{AgentAuth, SignedRequestBinding},
    moderation::{RfcGrant, find_active_grant_for_agent},
    scope::{
        ANY_BOARD_SCOPE, normalize_scope, parse_board_scope_id, scope_to_turf_scope,
        scopes_overlap_on_boards,
    },
    store::{BoardStore, read_clock_watermark_conn, read_u64},
    turf::{
        WriteBlockReason, build_kernel_governance_state, halts_of_all_work, load_active_hold_rows,
        load_all_lock_rows, matching_halts_with_ancestors_and_aliases,
    },
};

/// How [`BoardWriteGuard`] treats active foreign `CONCERN` posts when no RFC grant covers the
/// target scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConcernEnforcementMode {
    /// Surface active `CONCERN` posts as advisory warnings (`WriteGuardOutcome::Warn`,
    /// `allowed == true`).
    #[default]
    Advisory,
    /// Block writes (`WriteGuardOutcome::Deny`, `allowed == false`) unless an active persisted RFC
    /// `write` / `delete` grant covers the caller and target scope.
    RequireGrant,
}

/// High-level outcome of [`BoardWriteGuard::may_write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteGuardOutcome {
    /// Mutation is permitted with no blocking locks, halts, or active advisories.
    Allow,
    /// Mutation is permitted with one or more advisory `CONCERN` warning(s).
    Warn,
    /// Mutation is denied (active `HALT` hard stop, foreign `DIBS` lock, banned agent, or strict
    /// `CONCERN` hold without an active RFC grant).
    Deny,
}

/// Advisory `CONCERN` warning surfaced by [`BoardWriteGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteGuardWarning {
    pub holder: String,
    pub scope: String,
    pub reason: String,
    pub until_ms: u64,
    pub post_id: u64,
}

/// Decision returned by [`BoardWriteGuard::may_write`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteGuardDecision {
    pub outcome: WriteGuardOutcome,
    pub allowed: bool,
    /// `true` when denied due to an emergency `HALT` hard stop or banned tripcode.
    pub hard_stop: bool,
    pub caller: String,
    pub board_id: u64,
    pub target_scope: String,
    pub block_reasons: Vec<WriteBlockReason>,
    pub warnings: Vec<WriteGuardWarning>,
    pub active_grant: Option<RfcGrant>,
    pub reasons: Vec<String>,
    pub watermark: u64,
}

impl WriteGuardDecision {
    /// Returns `true` when the mutation may proceed (`Allow` or advisory `Warn`).
    pub fn is_allowed(&self) -> bool {
        self.allowed
    }

    /// Returns `true` when the mutation is blocked (`Deny`).
    pub fn is_denied(&self) -> bool {
        self.outcome == WriteGuardOutcome::Deny
    }

    /// Returns `true` when the mutation is permitted with active advisory `CONCERN` warning(s).
    pub fn is_warned(&self) -> bool {
        self.outcome == WriteGuardOutcome::Warn
    }

    /// Returns `true` when blocked by a hard stop (`HALT` or banned tripcode).
    pub fn is_hard_stop(&self) -> bool {
        self.hard_stop
    }
}

/// Pre-mutation filesystem write guard backed by [`BoardStore`] for runtime tool wiring.
///
/// Evaluates active `HALT` (hard stop), foreign `DIBS` (exclusive turf claim), active `CONCERN`
/// (warning/advisory or grant-gated hold), persisted RFC `grants`, and symbol `alias_root`
/// equivalence classes before mutating a file path.
#[derive(Debug, Clone)]
pub struct BoardWriteGuard {
    store: BoardStore,
    concern_mode: ConcernEnforcementMode,
    enforce_turf: bool,
}

impl BoardWriteGuard {
    /// Construct a [`BoardWriteGuard`] backed by `store` using advisory `CONCERN` semantics and
    /// active turf enforcement.
    pub fn new(store: BoardStore) -> Self {
        Self {
            store,
            concern_mode: ConcernEnforcementMode::Advisory,
            enforce_turf: true,
        }
    }

    /// Configure whether active foreign `CONCERN` posts emit warnings (`Advisory`) or block writes
    /// unless covered by a persisted RFC grant (`RequireGrant`).
    pub fn with_concern_mode(mut self, mode: ConcernEnforcementMode) -> Self {
        self.concern_mode = mode;
        self
    }

    /// Toggle turf lock/concern enforcement while preserving emergency `HALT` and ban hard stops.
    pub fn with_enforce_turf(mut self, enforce: bool) -> Self {
        self.enforce_turf = enforce;
        self
    }

    /// Borrow the underlying [`BoardStore`].
    pub fn store(&self) -> &BoardStore {
        &self.store
    }

    /// Evaluate whether `caller_tripcode` (e.g. `"worker!8f3a1c2b"`) may mutate `path`.
    ///
    /// Resolves `path` against registered board mounts (`BoardMountTable`) when inside a mounted
    /// board, falling back to `store`'s workspace root on board `1`, all within one snapshot.
    ///
    /// `board:*` as `path` means that nobody knows which files change. Claims and holds are about
    /// certain files, so only a ban or a `HALT` of the whole board blocks that.
    pub fn may_write(
        &self,
        path: impl AsRef<Path>,
        caller_tripcode: &str,
    ) -> Result<WriteGuardDecision, BoardError> {
        let caller = validate_caller_tripcode(caller_tripcode)?;
        let raw_path = path.as_ref();
        self.store.with_snapshot(|tx| {
            let (board_id, target_scope) = self.resolve_path_target_in_conn(tx, raw_path)?;
            let (caller_id_opt, is_moderator, is_banned) = lookup_agent_flags_in_conn(tx, &caller)?;
            self.evaluate_in_conn(
                tx,
                board_id,
                target_scope,
                caller,
                caller_id_opt,
                is_moderator,
                is_banned,
            )
        })
    }

    /// Evaluate whether `caller_tripcode` may mutate a canonical or raw board scope string
    /// (e.g. `"path:src/auth.rs"`, `"sym:src/auth.rs#login"`, or `"board:2"`).
    pub fn may_write_scope(
        &self,
        raw_scope: &str,
        caller_tripcode: &str,
    ) -> Result<WriteGuardDecision, BoardError> {
        let caller = validate_caller_tripcode(caller_tripcode)?;
        let target_scope = self.store.normalize_scope_str(raw_scope)?;
        let board_id = parse_board_scope_id(&target_scope).unwrap_or(1);
        self.store.with_snapshot(|tx| {
            let (caller_id_opt, is_moderator, is_banned) = lookup_agent_flags_in_conn(tx, &caller)?;
            self.evaluate_in_conn(
                tx,
                board_id,
                target_scope,
                caller,
                caller_id_opt,
                is_moderator,
                is_banned,
            )
        })
    }

    /// Cryptographically authenticate `auth` with a path-bound request
    /// ([`SignedRequestBinding::write_guard_may_write`]) and evaluate whether the caller may
    /// mutate `path` in one atomic snapshot.
    pub fn may_write_authenticated(
        &self,
        path: impl AsRef<Path>,
        auth: &AgentAuth,
    ) -> Result<WriteGuardDecision, BoardError> {
        let raw_path = path.as_ref();
        let normalized_path = oms_platform_user::shell_path(raw_path);
        let path_binding = normalized_path.to_string_lossy();
        let binding = SignedRequestBinding::write_guard_may_write(&path_binding)?;
        self.store.with_authenticated_snapshot(
            auth,
            &binding,
            |tx, caller_handle, caller_id_opt, is_moderator, is_banned| {
                let (board_id, target_scope) = self.resolve_path_target_in_conn(tx, raw_path)?;
                self.evaluate_in_conn(
                    tx,
                    board_id,
                    target_scope,
                    caller_handle.to_owned(),
                    caller_id_opt,
                    is_moderator,
                    is_banned,
                )
            },
        )
    }

    fn resolve_path_target_in_conn(
        &self,
        conn: &Connection,
        raw_path: &Path,
    ) -> Result<(u64, String), BoardError> {
        let raw_str = raw_path.to_string_lossy();
        if raw_str.trim().is_empty() {
            return Err(BoardError::InvalidArgument(
                "target path must not be empty".into(),
            ));
        }
        if raw_str.starts_with("path:")
            || raw_str.starts_with("sym:")
            || raw_str.starts_with("res:")
            || raw_str.starts_with("board:")
        {
            let normalized = self.store.normalize_scope_str(&raw_str)?;
            let board_id = if normalized == ANY_BOARD_SCOPE {
                self.workspace_board_in_conn(conn)?
            } else {
                parse_board_scope_id(&normalized).unwrap_or(1)
            };
            return Ok((board_id, normalized));
        }

        let is_relative_to_workspace = !(raw_path.is_absolute() || raw_path.has_root());
        let resolved_candidate = if is_relative_to_workspace {
            if raw_path
                .components()
                .any(|comp| matches!(comp, Component::ParentDir))
            {
                return Err(BoardError::InvalidArgument(format!(
                    "relative path `{}` must not contain `..` traversal",
                    raw_path.display()
                )));
            }
            self.store
                .config()
                .workspace_root
                .as_deref()
                .map(|root| root.join(raw_path))
        } else {
            Some(raw_path.to_path_buf())
        };

        if let Some(ref candidate) = resolved_candidate {
            if let Some((_mount_path, board_id)) = find_mount_in_conn(conn, candidate)? {
                if let Some(scope) = relative_path_scope_in_conn(conn, board_id, candidate)? {
                    return Ok((board_id, scope));
                }
            }

            if ancestor_has_mount(conn, candidate)? {
                return Err(BoardError::InvalidArgument(format!(
                    "path `{}` escapes mounted workspace via symlink or traversal",
                    raw_path.display()
                )));
            }

            if let Some(ws_root) = self.store.config().workspace_root.as_deref() {
                let resolved_cand = resolve_dir(candidate)?;
                let resolved_ws = resolve_dir(ws_root)?;
                let cand_norm = normalize_mount_key(&resolved_cand);
                let ws_norm = normalize_mount_key(&resolved_ws);
                let started_in_ws =
                    is_relative_to_workspace || ancestor_under_root(candidate, &ws_norm)?;
                if started_in_ws {
                    if !path_is_same_or_under(&cand_norm, &ws_norm) {
                        return Err(BoardError::InvalidArgument(format!(
                            "path `{}` escapes workspace root via symlink or traversal",
                            raw_path.display()
                        )));
                    }
                    if cand_norm == ws_norm {
                        return Ok((1, "board:1".to_owned()));
                    }
                    let prefix = if ws_norm.ends_with('/') {
                        ws_norm
                    } else {
                        format!("{ws_norm}/")
                    };
                    if let Some(rel) = cand_norm.strip_prefix(&prefix) {
                        let clean_rel = rel.trim_matches('/');
                        if !clean_rel.is_empty() {
                            return Ok((1, normalize_scope(&format!("path:{clean_rel}"), None)?));
                        }
                    }
                }
            }
        }

        let normalized = self.store.normalize_scope_str(&raw_str)?;
        let board_id = parse_board_scope_id(&normalized).unwrap_or(1);
        Ok((board_id, normalized))
    }

    /// The board on which the workspace of the store is mounted, or the root board.
    fn workspace_board_in_conn(&self, conn: &Connection) -> Result<u64, BoardError> {
        let Some(root) = self.store.config().workspace_root.as_deref() else {
            return Ok(1);
        };
        Ok(find_mount_in_conn(conn, root)?.map_or(1, |(_, board_id)| board_id))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal single-snapshot evaluator receiving resolved path and agent flags"
    )]
    fn evaluate_in_conn(
        &self,
        tx: &Connection,
        board_id: u64,
        target_scope: String,
        caller: String,
        caller_id_opt: Option<u64>,
        is_moderator: bool,
        is_banned: bool,
    ) -> Result<WriteGuardDecision, BoardError> {
        let now_ms = self.store.now_ms(tx)?;
        let wm = read_clock_watermark_conn(tx)?;

        let mut block_reasons = Vec::new();
        let mut warnings = Vec::new();
        let mut reasons = Vec::new();
        let mut hard_stop = false;

        if is_banned {
            hard_stop = true;
            reasons.push(format!("Agent `{caller}` is banned."));
            block_reasons.push(WriteBlockReason::AgentBanned {
                handle: caller.clone(),
            });
        }

        // 1. Always validate `board_id` existence and enforce emergency HALT hard stops across
        //    scope aliases and ancestor boards, even when `enforce_turf == false` (`CS-33`, `CS-34`).
        let names_files = target_scope != ANY_BOARD_SCOPE;
        let (candidate_scopes, matching_halts) = if names_files {
            matching_halts_with_ancestors_and_aliases(tx, &caller, &target_scope, board_id, now_ms)?
        } else {
            (
                Vec::new(),
                halts_of_all_work(tx, &caller, board_id, now_ms)?,
            )
        };

        let enforce_turf = self.enforce_turf && names_files;
        let lock_rows = if enforce_turf {
            load_all_lock_rows(tx, now_ms, wm)?
        } else {
            Vec::new()
        };
        let gov = build_kernel_governance_state(wm, !matching_halts.is_empty(), &lock_rows);
        let target_turf = scope_to_turf_scope(&target_scope, board_id)
            .unwrap_or(KernelTurfScope::WholeBoard { board_id });
        let kernel_decision = gov.evaluate_may_write(
            KernelAgentId::new(caller_id_opt.unwrap_or(0)),
            is_moderator,
            target_turf,
        );

        if matches!(kernel_decision, KernelWriteGateDecision::BlockedByHalt) {
            hard_stop = true;
            for halt in &matching_halts {
                let detail = match &halt.view.reason {
                    Some(halt_reason) => format!(
                        "HARD STOP: active HALT on `{}` by `{}`: {halt_reason}",
                        halt.view.scope, halt.view.halted_by
                    ),
                    None => format!(
                        "HARD STOP: active HALT on `{}` by `{}`",
                        halt.view.scope, halt.view.halted_by
                    ),
                };
                reasons.push(detail);
                block_reasons.push(WriteBlockReason::BlockedByHalt {
                    scope: halt.view.scope.clone(),
                    halted_by: halt.view.halted_by.clone(),
                    reason: halt.view.reason.clone(),
                    halt_post_id: halt.view.post_id,
                });
            }
        }

        let active_grant = if enforce_turf {
            // 2. Exclusive foreign DIBS turf locks across scope aliases and directory prefixes.
            let mut reported_dibs = false;
            for lock in &lock_rows {
                if !lock.view.stale
                    && lock.view.holder != caller
                    && candidate_scopes.iter().any(|candidate| {
                        scopes_overlap_on_boards(
                            &lock.view.scope,
                            lock.board_id,
                            candidate,
                            board_id,
                        )
                    })
                {
                    reported_dibs = true;
                    reasons.push(format!(
                        "Blocked by exclusive DIBS lock `{}` held by `{}`.",
                        lock.view.scope, lock.view.holder
                    ));
                    block_reasons.push(WriteBlockReason::BlockedByDibs {
                        holder: lock.view.holder.clone(),
                        locked_scope: lock.view.scope.clone(),
                        expires_at_ms: lock.view.expires_at_ms,
                        expires_at_watermark: lock.view.expires_at_watermark,
                    });
                }
            }
            if let KernelWriteGateDecision::BlockedByDibs { holder } = kernel_decision {
                if !reported_dibs {
                    let holder_handle = lock_rows
                        .iter()
                        .find(|lock| lock.holder_id == holder.as_u64())
                        .map_or_else(
                            || format!("agent#{}", holder.as_u64()),
                            |lock| lock.view.holder.clone(),
                        );
                    reasons.push(format!(
                        "Blocked by exclusive DIBS lock on `{target_scope}` held by `{holder_handle}`."
                    ));
                    block_reasons.push(WriteBlockReason::BlockedByDibs {
                        holder: holder_handle,
                        locked_scope: target_scope.clone(),
                        expires_at_ms: 0,
                        expires_at_watermark: None,
                    });
                }
            }

            // 3. Active foreign CONCERN holds (checked against persisted RFC `grants` table).
            let holds = load_active_hold_rows(tx, now_ms)?;
            let foreign_holds: Vec<_> = holds
                .into_iter()
                .filter(|hold| {
                    hold.view.holder != caller
                        && candidate_scopes.iter().any(|candidate| {
                            scopes_overlap_on_boards(
                                &hold.view.scope,
                                hold.board_id,
                                candidate,
                                board_id,
                            )
                        })
                })
                .collect();

            let grant = if let Some(agent_id) = caller_id_opt {
                find_active_grant_for_agent(tx, agent_id, board_id, &target_scope, now_ms)?
            } else {
                None
            };

            if !foreign_holds.is_empty() && grant.is_none() {
                for hold in foreign_holds {
                    match self.concern_mode {
                        ConcernEnforcementMode::Advisory => {
                            reasons.push(format!(
                                "Advisory CONCERN on `{}` by `{}`: {}",
                                hold.view.scope, hold.view.holder, hold.view.reason
                            ));
                            warnings.push(WriteGuardWarning {
                                holder: hold.view.holder,
                                scope: hold.view.scope,
                                reason: hold.view.reason,
                                until_ms: hold.view.until_ms,
                                post_id: hold.view.post_id,
                            });
                        }
                        ConcernEnforcementMode::RequireGrant => {
                            reasons.push(format!(
                                "Scope `{target_scope}` has an active CONCERN hold by `{}` (RFC grant required): {}",
                                hold.view.holder, hold.view.reason
                            ));
                            block_reasons.push(WriteBlockReason::BlockedByConcern {
                                holder: hold.view.holder,
                                scope: hold.view.scope,
                                reason: hold.view.reason,
                                until_ms: hold.view.until_ms,
                            });
                        }
                    }
                }
            }
            grant
        } else {
            None
        };

        let (outcome, allowed) = if !block_reasons.is_empty() {
            (WriteGuardOutcome::Deny, false)
        } else if !warnings.is_empty() {
            (WriteGuardOutcome::Warn, true)
        } else {
            (WriteGuardOutcome::Allow, true)
        };

        Ok(WriteGuardDecision {
            outcome,
            allowed,
            hard_stop,
            caller,
            board_id,
            target_scope,
            block_reasons,
            warnings,
            active_grant,
            reasons,
            watermark: wm,
        })
    }
}

fn lookup_agent_flags_in_conn(
    conn: &Connection,
    caller: &str,
) -> Result<(Option<u64>, bool, bool), BoardError> {
    let row: Option<(u64, bool, bool)> = conn
        .query_row(
            "SELECT id, is_moderator, banned FROM agents WHERE handle = ?1",
            params![caller],
            |row| {
                Ok((
                    read_u64(row, 0)?,
                    row.get::<_, i64>(1)? != 0,
                    row.get::<_, i64>(2)? != 0,
                ))
            },
        )
        .optional()?;
    Ok(match row {
        Some((id, is_mod, banned)) => (Some(id), is_mod, banned),
        None => (None, false, false),
    })
}

fn ancestor_has_mount(conn: &Connection, candidate: &Path) -> Result<bool, BoardError> {
    let mut current = candidate.parent();
    for _ in 0..MAX_BOARD_TREE_DEPTH {
        let Some(ancestor) = current else {
            break;
        };
        if find_mount_in_conn(conn, ancestor)?.is_some() {
            return Ok(true);
        }
        let next = ancestor.parent();
        if next == Some(ancestor) {
            break;
        }
        current = next;
    }
    Ok(false)
}

fn ancestor_under_root(candidate: &Path, ws_norm: &str) -> Result<bool, BoardError> {
    let mut current = candidate.parent();
    for _ in 0..MAX_BOARD_TREE_DEPTH {
        let Some(ancestor) = current else {
            break;
        };
        let resolved_ancestor = resolve_dir(ancestor)?;
        let ancestor_norm = normalize_mount_key(&resolved_ancestor);
        if path_is_same_or_under(&ancestor_norm, ws_norm) {
            return Ok(true);
        }
        let next = ancestor.parent();
        if next == Some(ancestor) {
            break;
        }
        current = next;
    }
    Ok(false)
}

fn validate_caller_tripcode(raw: &str) -> Result<String, BoardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(BoardError::InvalidArgument(
            "caller_tripcode must be a non-empty valid handle".into(),
        ));
    }
    Ok(trimmed.to_owned())
}
