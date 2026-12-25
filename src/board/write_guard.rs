//! Pre-mutation write guard (`BoardWriteGuard`) enforcing active `DIBS` turf claims, `CONCERN`
//! advisories/holds, persisted RFC `grants`, and `HALT` hard stops before filesystem mutations.

use std::path::Path;

use oms_board_kernel::{
    clock::AgentId as KernelAgentId,
    turf::{TurfScope as KernelTurfScope, WriteGateDecision as KernelWriteGateDecision},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    hierarchy::{
        board_ancestors_conn, find_mount_in_conn, load_alias_class_scopes,
        relative_path_scope_in_conn,
    },
    identity::AgentAuth,
    moderation::{RfcGrant, find_active_grant_for_agent},
    scope::{parse_board_scope_id, scope_to_turf_scope, scopes_overlap_on_boards},
    store::{BoardStore, read_clock_watermark_conn, read_u64},
    turf::{
        WriteBlockReason, build_kernel_governance_state, load_active_halt_rows,
        load_active_hold_rows, load_all_lock_rows, matching_halts_for_target,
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

/// Pre-mutation filesystem write guard backed by [`BoardStore`], ready for Wave 2C runtime wiring.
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

    /// Toggle turf enforcement (`false` mirrors upstream `board.enforceTurf = false`).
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
    /// board, falling back to `store`'s workspace root on board `1`.
    pub fn may_write(
        &self,
        path: impl AsRef<Path>,
        caller_tripcode: &str,
    ) -> Result<WriteGuardDecision, BoardError> {
        let caller = validate_caller_tripcode(caller_tripcode)?;
        let raw_path = path.as_ref();
        let (board_id, target_scope) = self.resolve_path_target(raw_path)?;
        self.evaluate(board_id, target_scope, caller)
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
        self.evaluate(board_id, target_scope, caller)
    }

    /// Cryptographically authenticate `auth` and evaluate whether the caller may mutate `path`.
    pub fn may_write_authenticated(
        &self,
        path: impl AsRef<Path>,
        auth: &AgentAuth,
    ) -> Result<WriteGuardDecision, BoardError> {
        let who = self.store.whoami(auth)?;
        self.may_write(path, &who.handle)
    }

    fn resolve_path_target(&self, raw_path: &Path) -> Result<(u64, String), BoardError> {
        let raw_str = raw_path.to_string_lossy();
        if raw_str.starts_with("path:")
            || raw_str.starts_with("sym:")
            || raw_str.starts_with("res:")
            || raw_str.starts_with("board:")
        {
            let normalized = self.store.normalize_scope_str(&raw_str)?;
            let board_id = parse_board_scope_id(&normalized).unwrap_or(1);
            return Ok((board_id, normalized));
        }

        let mounted = self.store.with_snapshot(|tx| {
            let Some((_mount_path, board_id)) = find_mount_in_conn(tx, raw_path)? else {
                return Ok(None);
            };
            let rel_scope = relative_path_scope_in_conn(tx, board_id, raw_path)?;
            Ok(rel_scope.map(|scope| (board_id, scope)))
        })?;
        if let Some((board_id, scope)) = mounted {
            return Ok((board_id, scope));
        }

        let normalized = self.store.normalize_scope_str(&raw_str)?;
        let board_id = parse_board_scope_id(&normalized).unwrap_or(1);
        Ok((board_id, normalized))
    }

    fn evaluate(
        &self,
        board_id: u64,
        target_scope: String,
        caller: String,
    ) -> Result<WriteGuardDecision, BoardError> {
        self.store.with_snapshot(|tx| {
            let now_ms = self.store.now_ms(tx)?;
            let wm = read_clock_watermark_conn(tx)?;

            let caller_row: Option<(u64, bool, bool)> = tx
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

            let (caller_id_opt, is_moderator, is_banned) = match caller_row {
                Some((id, is_mod, banned)) => (Some(id), is_mod, banned),
                None => (None, false, false),
            };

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

            if !self.enforce_turf && !is_banned {
                return Ok(WriteGuardDecision {
                    outcome: WriteGuardOutcome::Allow,
                    allowed: true,
                    hard_stop: false,
                    caller,
                    board_id,
                    target_scope,
                    block_reasons,
                    warnings,
                    active_grant: None,
                    reasons,
                    watermark: wm,
                });
            }

            let candidate_scopes = load_alias_class_scopes(tx, &target_scope)?;
            let ancestor_boards = board_ancestors_conn(tx, board_id).unwrap_or_else(|_| vec![board_id]);

            // 1. Emergency HALT hard-stop check across scope aliases and ancestor boards.
            let active_halts = load_active_halt_rows(tx)?;
            let mut matching_halts = Vec::new();
            for candidate in &candidate_scopes {
                for halt in matching_halts_for_target(&active_halts, &caller, candidate, board_id) {
                    if !matching_halts
                        .iter()
                        .any(|existing: &crate::board::turf::HaltRow| existing.view.id == halt.view.id)
                    {
                        matching_halts.push(halt);
                    }
                }
            }
            for &anc_board_id in &ancestor_boards {
                let board_scope = format!("board:{anc_board_id}");
                for halt in
                    matching_halts_for_target(&active_halts, &caller, &board_scope, anc_board_id)
                {
                    if !matching_halts
                        .iter()
                        .any(|existing: &crate::board::turf::HaltRow| existing.view.id == halt.view.id)
                    {
                        matching_halts.push(halt);
                    }
                }
            }

            let lock_rows = load_all_lock_rows(tx, now_ms, wm)?;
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

            // 2. Exclusive foreign DIBS turf locks across scope aliases and directory prefixes.
            let mut reported_dibs = false;
            for lock in &lock_rows {
                if !lock.view.stale
                    && lock.view.holder != caller
                    && candidate_scopes.iter().any(|candidate| {
                        scopes_overlap_on_boards(&lock.view.scope, lock.board_id, candidate, board_id)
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

            let active_grant = if let Some(agent_id) = caller_id_opt {
                find_active_grant_for_agent(tx, agent_id, board_id, &target_scope, now_ms)?
            } else {
                None
            };

            if !foreign_holds.is_empty() && active_grant.is_none() {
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
        })
    }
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
