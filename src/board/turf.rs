//! Turf control: `DIBS` leases, `CONCERN` holds, `HALT`, RFC state and the write gate.

use oms_board_kernel::{
    clock::{AgentId as KernelAgentId, Watermark as KernelWatermark},
    turf::{
        BoardGovernanceState as KernelBoardGovernanceState, DibsLease as KernelDibsLease,
        TurfScope as KernelTurfScope, WriteGateDecision as KernelWriteGateDecision,
    },
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    hierarchy::{board_ancestors_conn, load_alias_class_scopes},
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    moderation::{AgentPerm, enforce_agent_perm, find_active_grant_for_agent},
    scope::{
        ANY_BOARD_SCOPE, parse_board_scope_id, scope_covers_on_boards, scope_to_turf_scope,
        scopes_overlap_on_boards,
    },
    store::{AgentRow, BoardStore, read_clock_watermark_conn},
};

/// Default `DIBS` lease TTL in milliseconds when not explicitly specified (5 minutes).
pub const DEFAULT_DIBS_TTL_MS: u64 = 300_000;

/// Hard upper bound on `DIBS` or `CONCERN` TTL in milliseconds (24 hours).
pub const MAX_TURF_TTL_MS: u64 = 86_400_000;

/// How long the `HALT` of an agent that is not a moderator lasts when it sets no limit (1 hour).
pub const DEFAULT_HALT_TTL_MS: u64 = 3_600_000;

/// Active or stale `DIBS` turf lock entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DibsLockView {
    pub scope: String,
    pub holder: String,
    pub thread_id: u64,
    pub post_id: u64,
    pub expires_at_ms: u64,
    pub expires_at_watermark: Option<u64>,
    pub stale: bool,
    pub watermark: u64,
}

/// Active `CONCERN` consultation hold entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcernHoldView {
    pub id: u64,
    pub scope: String,
    pub holder: String,
    pub thread_id: u64,
    pub post_id: u64,
    pub reason: String,
    pub until_ms: u64,
    pub watermark: u64,
}

/// Active emergency `HALT` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltView {
    pub id: u64,
    pub scope: String,
    pub halted_by: String,
    pub post_id: u64,
    pub reason: Option<String>,
    pub active: bool,
    pub halted_watermark: u64,
    /// When the stop ends by itself. Only a stop by a moderator can go on until somebody lifts it.
    pub expires_at_ms: Option<u64>,
}

/// Governance `RFC` summary view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RfcView {
    pub id: u64,
    pub post_id: u64,
    pub thread_id: u64,
    pub proposer: String,
    pub scope: String,
    pub action: String,
    pub window_ms: u64,
    pub irreversible: bool,
    pub phase: String,
    pub lgtm_by: Vec<String>,
    pub nack_by: Vec<String>,
    pub watermark: u64,
}

/// Combined turf governance view returned by `turf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurfView {
    pub locks: Vec<DibsLockView>,
    pub holds: Vec<ConcernHoldView>,
    pub halts: Vec<HaltView>,
    pub rfcs: Vec<RfcView>,
    pub watermark: u64,
}

/// Structured machine-checkable write-denial reasons returned by [`BoardStore::may_write`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum WriteBlockReason {
    BlockedByHalt {
        scope: String,
        halted_by: String,
        reason: Option<String>,
        halt_post_id: u64,
    },
    BlockedByDibs {
        holder: String,
        locked_scope: String,
        expires_at_ms: u64,
        expires_at_watermark: Option<u64>,
    },
    BlockedByConcern {
        holder: String,
        scope: String,
        reason: String,
        until_ms: u64,
    },
    AgentBanned {
        handle: String,
    },
}

/// Outcome of `may_write(agent, target_scope)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MayWriteDecision {
    pub allowed: bool,
    pub agent: String,
    pub target_scope: String,
    pub block_reasons: Vec<WriteBlockReason>,
    pub reasons: Vec<String>,
    pub watermark: u64,
}

impl BoardStore {
    /// `may_write`: Evaluate whether `auth` is permitted to mutate `raw_scope` right now
    /// (defaulting non-`board:` scopes to board `1`, while explicit `board:<id>` scopes target `<id>`).
    ///
    /// Backed directly by Verus-verified `oms_board_kernel::turf::BoardGovernanceState::evaluate_may_write`:
    /// 1. Active board-/scope-scoped `HALT` freeze -> `Allowed = false` (`BlockedByHalt`) for all
    ///    non-moderator writers (moderators remain permitted to perform emergency remediation).
    /// 2. Exclusive `DIBS` turf locks -> `Allowed = false` (`BlockedByDibs { holder }`) for
    ///    every agent other than the active lease holder until `DROP-DIBS` or TTL/watermark expiry.
    /// 3. Active `CONCERN` consultation holds -> `Allowed = false` (`BlockedByConcern`) for
    ///    other agents until hold expiry.
    pub fn may_write(
        &self,
        auth: &AgentAuth,
        raw_scope: impl AsRef<str>,
    ) -> Result<MayWriteDecision, BoardError> {
        self.may_write_on_board_with_auth(AuthInput::Public(auth), 1, raw_scope)
    }

    pub(super) fn may_write_with_auth(
        &self,
        auth: AuthInput<'_>,
        raw_scope: impl AsRef<str>,
    ) -> Result<MayWriteDecision, BoardError> {
        self.may_write_on_board_with_auth(auth, 1, raw_scope)
    }

    /// `may_write_on_board`: Evaluate write permission for `auth` targeting `raw_scope` on `board_id`.
    pub fn may_write_on_board(
        &self,
        auth: &AgentAuth,
        board_id: u64,
        raw_scope: impl AsRef<str>,
    ) -> Result<MayWriteDecision, BoardError> {
        self.may_write_on_board_with_auth(AuthInput::Public(auth), board_id, raw_scope)
    }

    fn may_write_on_board_with_auth(
        &self,
        auth: AuthInput<'_>,
        board_id: u64,
        raw_scope: impl AsRef<str>,
    ) -> Result<MayWriteDecision, BoardError> {
        let binding = SignedRequestBinding::may_write_on_board(board_id, raw_scope.as_ref())?;
        let target_scope = self.normalize_scope_str(raw_scope.as_ref())?;
        let effective_board_id = parse_board_scope_id(&target_scope).unwrap_or(board_id);
        self.with_authenticated_agent(auth, &binding, |tx, agent, wm, now_ms| {
            let mut block_reasons = Vec::new();
            let mut reasons = Vec::new();

            if agent.banned {
                return Ok(MayWriteDecision {
                    allowed: false,
                    agent: agent.handle.clone(),
                    target_scope,
                    block_reasons: vec![WriteBlockReason::AgentBanned {
                        handle: agent.handle.clone(),
                    }],
                    reasons: vec![format!("Agent `{}` is banned.", agent.handle)],
                    watermark: wm,
                });
            }
            enforce_agent_perm(agent, AgentPerm::Read)?;

            // 1. Evaluate Verus-verified `BoardGovernanceState::evaluate_may_write` (Theorems 1 & 2),
            //    honoring symbol `alias_root` equivalence classes and ancestor-board HALTs.
            let (candidate_scopes, matching_halts) = matching_halts_with_ancestors_and_aliases(
                tx,
                &agent.handle,
                &target_scope,
                effective_board_id,
                now_ms,
            )?;
            let lock_rows = load_all_lock_rows(tx, now_ms, wm)?;
            let gov = build_kernel_governance_state(wm, !matching_halts.is_empty(), &lock_rows);
            let target_turf = scope_to_turf_scope(&target_scope, effective_board_id).unwrap_or(
                KernelTurfScope::WholeBoard {
                    board_id: effective_board_id,
                },
            );

            let kernel_decision = gov.evaluate_may_write(
                KernelAgentId::new(agent.id),
                agent.is_moderator,
                target_turf,
            );

            if matches!(kernel_decision, KernelWriteGateDecision::BlockedByHalt) {
                for halt in &matching_halts {
                    let detail = match &halt.view.reason {
                        Some(halt_reason) => format!(
                            "Blocked by active HALT on `{}` by `{}`: {halt_reason}",
                            halt.view.scope, halt.view.halted_by
                        ),
                        None => format!(
                            "Blocked by active HALT on `{}` by `{}`",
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

            // 2. Collect overlapping live foreign DIBS locks (honoring kernel BlockedByDibs,
            //    directory prefixes, and `alias_root` symbol classes).
            let mut reported_dibs = false;
            for lock in &lock_rows {
                if !lock.view.stale
                    && lock.view.holder != agent.handle
                    && candidate_scopes.iter().any(|candidate| {
                        scopes_overlap_on_boards(
                            &lock.view.scope,
                            lock.board_id,
                            candidate,
                            effective_board_id,
                        )
                    })
                {
                    reported_dibs = true;
                    reasons.push(format!(
                        "Scope `{target_scope}` is locked via DIBS (`{}`) by `{}`.",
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
                        "Scope `{target_scope}` is locked via DIBS by `{holder_handle}`."
                    ));
                    block_reasons.push(WriteBlockReason::BlockedByDibs {
                        holder: holder_handle,
                        locked_scope: target_scope.clone(),
                        expires_at_ms: 0,
                        expires_at_watermark: None,
                    });
                }
            }

            // 3. Check active CONCERN holds overlapping `target_scope` (unless cleared by a
            //    persisted RFC `write`/`delete` grant in `grants`).
            let active_grant = find_active_grant_for_agent(
                tx,
                agent.id,
                effective_board_id,
                &target_scope,
                now_ms,
            )?;
            if active_grant.is_none() {
                let holds = load_active_hold_rows(tx, now_ms)?;
                for hold in holds {
                    if hold.view.holder != agent.handle
                        && candidate_scopes.iter().any(|candidate| {
                            scopes_overlap_on_boards(
                                &hold.view.scope,
                                hold.board_id,
                                candidate,
                                effective_board_id,
                            )
                        })
                    {
                        reasons.push(format!(
                            "Scope `{target_scope}` has an active CONCERN hold by `{}`: {}",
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

            Ok(MayWriteDecision {
                allowed: block_reasons.is_empty(),
                agent: agent.handle.clone(),
                target_scope,
                block_reasons,
                reasons,
                watermark: wm,
            })
        })
    }

    /// `turf`: Inspect active/stale `DIBS` locks, `CONCERN` holds, active `HALT`s, and `RFC`s.
    pub fn turf(&self, filter_scopes: Option<&[String]>) -> Result<TurfView, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        self.turf_with_conn(&guard, filter_scopes)
    }

    pub(super) fn turf_with_conn(
        &self,
        conn: &Connection,
        filter_scopes: Option<&[String]>,
    ) -> Result<TurfView, BoardError> {
        let mut normalized_filters = Vec::new();
        if let Some(raw_list) = filter_scopes {
            for raw in raw_list {
                normalized_filters.push(self.normalize_scope_str(raw)?);
            }
        }
        let now_ms = self.now_ms(conn)?;
        let wm = read_clock_watermark_conn(conn)?;
        let matches_filter = |scope: &str, item_board_id: u64| -> bool {
            normalized_filters.is_empty()
                || normalized_filters.iter().any(|filter| {
                    filter == "board:*" || scopes_overlap_on_boards(filter, 1, scope, item_board_id)
                })
        };

        let locks = load_all_lock_rows(conn, now_ms, wm)?
            .into_iter()
            .filter(|lock| matches_filter(&lock.view.scope, lock.board_id))
            .map(|lock| lock.view)
            .collect();
        let holds = load_active_hold_rows(conn, now_ms)?
            .into_iter()
            .filter(|hold| matches_filter(&hold.view.scope, hold.board_id))
            .map(|hold| hold.view)
            .collect();
        let halts = load_active_halt_rows(conn, now_ms)?
            .into_iter()
            .filter(|halt| matches_filter(&halt.view.scope, halt.board_id))
            .map(|halt| halt.view)
            .collect();
        let rfcs = load_rfc_rows(conn)?
            .into_iter()
            .filter(|(rfc_board_id, rfc)| matches_filter(&rfc.scope, *rfc_board_id))
            .map(|(_, rfc)| rfc)
            .collect();

        Ok(TurfView {
            locks,
            holds,
            halts,
            rfcs,
            watermark: wm,
        })
    }
}

#[derive(Debug, Clone)]
pub(super) struct LockRow {
    pub(super) board_id: u64,
    pub(super) holder_id: u64,
    pub(super) view: DibsLockView,
}

impl LockRow {
    fn to_kernel_lease(&self) -> Option<KernelDibsLease> {
        let scope = scope_to_turf_scope(&self.view.scope, self.board_id)?;
        let expires_wm = if self.view.stale {
            KernelWatermark::new(0)
        } else {
            match self.view.expires_at_watermark {
                Some(ewm) => KernelWatermark::new(ewm),
                None => KernelWatermark::new(u64::MAX),
            }
        };
        Some(KernelDibsLease::new(
            KernelAgentId::new(self.holder_id),
            scope,
            expires_wm,
        ))
    }
}

#[derive(Debug, Clone)]
pub(super) struct HoldRow {
    pub(super) board_id: u64,
    pub(super) view: ConcernHoldView,
}

#[derive(Debug, Clone)]
pub(super) struct HaltRow {
    pub(super) board_id: u64,
    pub(super) view: HaltView,
}

impl HaltRow {
    fn stops_all_work_of(&self, agent_handle: &str, boards: &[u64]) -> bool {
        let scope = self.view.scope.as_str();
        scope == ANY_BOARD_SCOPE
            || scope.strip_prefix("agent:") == Some(agent_handle)
            || parse_board_scope_id(scope).is_some_and(|board_id| boards.contains(&board_id))
    }
}

/// Collect `alias_root` candidate scopes and all active `HALT` rows covering `target_scope` on
/// `board_id`, including aliased scopes, global/agent HALTs, and ancestor whole-board HALTs.
///
/// Fails closed with [`BoardError::NotFound`] if `board_id` does not exist.
pub(super) fn matching_halts_with_ancestors_and_aliases(
    conn: &Connection,
    agent_handle: &str,
    target_scope: &str,
    board_id: u64,
    now_ms: u64,
) -> Result<(Vec<String>, Vec<HaltRow>), BoardError> {
    let ancestor_boards = board_ancestors_conn(conn, board_id)?;
    let candidate_scopes = load_alias_class_scopes(conn, target_scope)?;
    let mut matching_halts = load_active_halt_rows(conn, now_ms)?;
    matching_halts.retain(|halt| {
        halt.stops_all_work_of(agent_handle, &ancestor_boards)
            || candidate_scopes.iter().any(|candidate| {
                scopes_overlap_on_boards(&halt.view.scope, halt.board_id, candidate, board_id)
            })
    });
    Ok((candidate_scopes, matching_halts))
}

/// The active stops that hold for `agent_handle` on `board_id` whatever it works on, so without
/// those of single files, directories and symbols.
pub(super) fn halts_of_all_work(
    conn: &Connection,
    agent_handle: &str,
    board_id: u64,
    now_ms: u64,
) -> Result<Vec<HaltRow>, BoardError> {
    let ancestor_boards = board_ancestors_conn(conn, board_id)?;
    let mut halts = load_active_halt_rows(conn, now_ms)?;
    halts.retain(|halt| halt.stops_all_work_of(agent_handle, &ancestor_boards));
    Ok(halts)
}

/// The active stops that an `UNHALT` of `scope` by this agent lifts. A moderator lifts all of them,
/// any other agent only its own.
pub(super) fn halts_that_unhalt_lifts(
    conn: &Connection,
    agent: &AgentRow,
    scope: &str,
    board_id: u64,
    now_ms: u64,
) -> Result<Vec<HaltRow>, BoardError> {
    let whole_board = parse_board_scope_id(scope);
    let mut halts = load_active_halt_rows(conn, now_ms)?;
    halts.retain(|halt| {
        let is_in_scope = match whole_board {
            _ if scope == ANY_BOARD_SCOPE => true,
            Some(lifted_board) => {
                scope_covers_on_boards(scope, lifted_board, &halt.view.scope, halt.board_id)
            }
            None => halt.board_id == board_id && halt.view.scope == scope,
        };
        is_in_scope && (agent.is_moderator || halt.view.halted_by == agent.handle)
    });
    Ok(halts)
}

pub(super) fn build_kernel_governance_state(
    eval_watermark: u64,
    halted: bool,
    lock_rows: &[LockRow],
) -> KernelBoardGovernanceState {
    let mut state = KernelBoardGovernanceState::new(KernelWatermark::new(eval_watermark));
    state.halted = halted;
    for row in lock_rows {
        if let Some(lease) = row.to_kernel_lease() {
            state.active_dibs.push(lease);
        }
    }
    state
}

pub(super) fn load_all_lock_rows(
    conn: &Connection,
    now_ms: u64,
    current_watermark: u64,
) -> Result<Vec<LockRow>, BoardError> {
    let mut stmt = conn.prepare(
        "SELECT scope, board_id, holder_id, holder_handle, thread_id, post_id, expires_at_ms, expires_at_watermark, watermark
         FROM dibs_locks ORDER BY scope",
    )?;
    let rows = stmt
        .query_map([], |row| {
            let expires_at_ms = u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0);
            let expires_at_watermark = row
                .get::<_, Option<i64>>(7)?
                .and_then(|value| u64::try_from(value).ok());
            let expired_by_time = now_ms >= expires_at_ms;
            let expired_by_wm = expires_at_watermark.is_some_and(|ewm| current_watermark >= ewm);
            Ok(LockRow {
                board_id: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                holder_id: u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                view: DibsLockView {
                    scope: row.get(0)?,
                    holder: row.get(3)?,
                    thread_id: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    post_id: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                    expires_at_ms,
                    expires_at_watermark,
                    stale: expired_by_time || expired_by_wm,
                    watermark: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                },
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub(super) fn load_active_hold_rows(
    conn: &Connection,
    now_ms: u64,
) -> Result<Vec<HoldRow>, BoardError> {
    let mut stmt = conn.prepare(
        "SELECT id, board_id, scope, holder_handle, thread_id, post_id, reason, until_ms, watermark
         FROM concern_holds WHERE until_ms > ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![i64::try_from(now_ms).unwrap_or(0)], |row| {
            Ok(HoldRow {
                board_id: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                view: ConcernHoldView {
                    id: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    scope: row.get(2)?,
                    holder: row.get(3)?,
                    thread_id: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    post_id: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                    reason: row.get(6)?,
                    until_ms: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                    watermark: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                },
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub(super) fn load_active_halt_rows(
    conn: &Connection,
    now_ms: u64,
) -> Result<Vec<HaltRow>, BoardError> {
    let mut stmt = conn.prepare(
        "SELECT h.id, h.board_id, h.scope, h.halted_by_handle, h.post_id, h.reason, h.active,
                h.halted_watermark, p.created_at_ms, p.ttl_ms, a.is_moderator
         FROM halts h
         JOIN posts p ON p.id = h.post_id
         JOIN agents a ON a.id = p.author_id
         WHERE h.active = 1 ORDER BY h.id",
    )?;
    let mut rows = stmt
        .query_map([], |row| {
            let created_at_ms = u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0);
            let limit_ms = row
                .get::<_, Option<i64>>(9)?
                .and_then(|value| u64::try_from(value).ok());
            // Boards of earlier versions have stops without a limit from agents that could not lift
            // them again.
            let by_moderator = row.get::<_, i64>(10)? != 0;
            let limit_ms = limit_ms.or((!by_moderator).then_some(DEFAULT_HALT_TTL_MS));
            Ok(HaltRow {
                board_id: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                view: HaltView {
                    id: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    scope: row.get(2)?,
                    halted_by: row.get(3)?,
                    post_id: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    reason: row.get(5)?,
                    active: row.get::<_, i64>(6)? != 0,
                    halted_watermark: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                    expires_at_ms: limit_ms.map(|limit| created_at_ms.saturating_add(limit)),
                },
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.retain(|halt| halt.view.expires_at_ms.is_none_or(|end| now_ms < end));
    Ok(rows)
}

fn load_rfc_rows(conn: &Connection) -> Result<Vec<(u64, RfcView)>, BoardError> {
    let mut stmt = conn.prepare(
        "SELECT id, board_id, post_id, thread_id, proposer_handle, scope, action, window_ms, irreversible, phase, watermark
         FROM rfcs ORDER BY id",
    )?;
    let base_rows = stmt
        .query_map([], |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                row.get::<_, i64>(8)? != 0,
                row.get::<_, String>(9)?,
                u64::try_from(row.get::<_, i64>(10)?).unwrap_or(0),
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut out = Vec::with_capacity(base_rows.len());
    for (
        id,
        board_id,
        post_id,
        thread_id,
        proposer,
        scope,
        action,
        window_ms,
        irreversible,
        phase,
        wm,
    ) in base_rows
    {
        let mut ack_stmt = conn.prepare(
            "SELECT agent_handle, kind FROM rfc_acks WHERE rfc_id = ?1 ORDER BY watermark",
        )?;
        let acks = ack_stmt
            .query_map(params![i64::try_from(id).unwrap_or(0)], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut lgtm_by = Vec::new();
        let mut nack_by = Vec::new();
        for (handle, kind) in acks {
            if kind == "lgtm" {
                lgtm_by.push(handle);
            } else if kind == "nack" {
                nack_by.push(handle);
            }
        }
        out.push((
            board_id,
            RfcView {
                id,
                post_id,
                thread_id,
                proposer,
                scope,
                action,
                window_ms,
                irreversible,
                phase,
                lgtm_by,
                nack_by,
                watermark: wm,
            },
        ));
    }
    Ok(out)
}
