//! RFC action validation, Verus-backed commit governance, and persisted `grants` lookup.

use oms_board_kernel::clock::{AgentId as KernelAgentId, BoardKernelError};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    hierarchy::load_alias_class_scopes,
    moderation::{resolve_target_agent, verify_moderator_authority},
    scope::{
        is_lockable_scope, scope_covers_on_boards, scope_to_turf_scope, scopes_overlap_on_boards,
    },
    store::{AgentRow, BoardStore, read_u64, to_db},
    turf::{
        DEFAULT_DIBS_TTL_MS, build_kernel_governance_state, load_all_lock_rows,
        matching_halts_with_ancestors_and_aliases,
    },
};

/// Default validity window of a persisted RFC `write` / `delete` grant (4 hours).
pub const DEFAULT_GRANT_VALIDITY_MS: u64 = 4 * 3_600_000;

/// Persisted RFC write/delete grant stored in the SQLite `grants` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RfcGrant {
    pub id: u64,
    pub agent_id: u64,
    pub agent_handle: String,
    pub board_id: u64,
    pub scope: String,
    /// `"write"` or `"delete"`.
    pub kind: String,
    pub from_ms: u64,
    pub until_ms: u64,
    pub rfc_id: u64,
    pub granted_by: String,
    pub watermark: u64,
}

/// Inputs for committing an open RFC inside an active mutation transaction.
pub(in crate::board) struct RfcCommitContext<'a> {
    pub(in crate::board) rfc_id: u64,
    pub(in crate::board) fallback_board_id: u64,
    pub(in crate::board) committer: &'a AgentRow,
    pub(in crate::board) via_signoff: bool,
    pub(in crate::board) beneficiary: Option<(u64, String)>,
    pub(in crate::board) ack_post_id: u64,
    pub(in crate::board) wm: u64,
    pub(in crate::board) prev_wm: u64,
    pub(in crate::board) now_ms: u64,
}

/// Validate that an RFC `action` matches one of the supported governed action forms.
pub(in crate::board) fn validate_rfc_action(action: &str) -> Result<(), BoardError> {
    let valid = matches!(action, "write" | "delete" | "release")
        || action
            .strip_prefix("transfer:")
            .is_some_and(|target| !target.trim().is_empty())
        || action
            .strip_prefix("custom:")
            .is_some_and(|label| !label.trim().is_empty());
    if !valid {
        return Err(BoardError::InvalidArgument(format!(
            "unsupported RFC action `{action}` (expected `write`, `delete`, `release`, `transfer:<handle>`, or `custom:<text>`)"
        )));
    }
    Ok(())
}

/// Whether committing this RFC requires an explicit signed moderator `SIGNOFF` post.
pub(in crate::board) fn rfc_requires_moderator_signoff(action: &str, irreversible: bool) -> bool {
    irreversible || matches!(action, "delete" | "release") || action.starts_with("transfer:")
}

/// Commit an open RFC inside the active transaction, enforcing authority, active `HALT`s, and
/// Verus kernel `DIBS` ownership invariants before recording its `rulings` row, updating turf
/// locks (`release` / `transfer`), or persisting an RFC grant (`write` / `delete`).
pub(in crate::board) fn commit_rfc_in_tx(
    tx: &Transaction<'_>,
    ctx: &RfcCommitContext<'_>,
) -> Result<(), BoardError> {
    let (
        phase,
        proposer_id,
        proposer_handle,
        rfc_board_id,
        thread_id,
        rfc_scope,
        rfc_action,
        irreversible,
    ): (String, u64, String, u64, u64, String, String, bool) = tx
        .query_row(
            "SELECT phase, proposer_id, proposer_handle, board_id, thread_id, scope, action, irreversible
             FROM rfcs WHERE id = ?1",
            params![to_db(ctx.rfc_id)],
            |row| {
                Ok((
                    row.get(0)?,
                    read_u64(row, 1)?,
                    row.get(2)?,
                    read_u64(row, 3)?,
                    read_u64(row, 4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get::<_, i64>(7)? != 0,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| BoardError::NotFound(format!("RFC {} not found", ctx.rfc_id)))?;

    if phase != "open" {
        return Err(BoardError::PreconditionFailed(format!(
            "RFC {} is `{phase}`, not open",
            ctx.rfc_id
        )));
    }

    if rfc_requires_moderator_signoff(&rfc_action, irreversible) {
        if !ctx.via_signoff {
            return Err(BoardError::PermissionDenied(format!(
                "RFC {} (`{rfc_action}`, irreversible={irreversible}) requires signed moderator SIGNOFF",
                ctx.rfc_id
            )));
        }
        verify_moderator_authority(ctx.committer, "RFC SIGNOFF")?;
    } else if rfc_action == "write" {
        verify_moderator_authority(ctx.committer, "RFC write grant commit")?;
    } else if !ctx.via_signoff && proposer_id == ctx.committer.id {
        return Err(BoardError::PermissionDenied(
            "RFC proposer cannot self-LGTM their own RFC".into(),
        ));
    }

    let effective_board_id = if rfc_board_id > 0 {
        rfc_board_id
    } else {
        ctx.fallback_board_id
    };

    let (candidate_scopes, matching_halts) = matching_halts_with_ancestors_and_aliases(
        tx,
        &ctx.committer.handle,
        &rfc_scope,
        effective_board_id,
    )?;
    if !matching_halts.is_empty() && !ctx.committer.is_moderator {
        return Err(BoardError::PermissionDenied(format!(
            "cannot commit RFC {} on `{rfc_scope}`: board/scope is frozen by active HALT",
            ctx.rfc_id
        )));
    }

    let lock_rows = load_all_lock_rows(tx, ctx.now_ms, ctx.prev_wm)?;
    let mut gov =
        build_kernel_governance_state(ctx.prev_wm, !matching_halts.is_empty(), &lock_rows);

    match rfc_action.as_str() {
        "write" | "delete" => {
            let (grant_agent_id, grant_agent_handle) = match &ctx.beneficiary {
                Some((ben_id, ben_handle)) => (*ben_id, ben_handle.clone()),
                None => (proposer_id, proposer_handle),
            };
            let until_ms = ctx.now_ms.saturating_add(DEFAULT_GRANT_VALIDITY_MS);
            tx.execute(
                "INSERT INTO grants (agent_id, agent_handle, board_id, scope, kind, from_ms, until_ms, rfc_id, granted_by_handle, watermark)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    to_db(grant_agent_id),
                    grant_agent_handle,
                    to_db(effective_board_id),
                    rfc_scope,
                    rfc_action,
                    to_db(ctx.now_ms),
                    to_db(until_ms),
                    to_db(ctx.rfc_id),
                    ctx.committer.handle,
                    to_db(ctx.wm),
                ],
            )?;
        }
        "release" => {
            if !is_lockable_scope(&rfc_scope) {
                return Err(BoardError::PreconditionFailed(format!(
                    "RFC release scope `{rfc_scope}` is not lockable"
                )));
            }
            let lock_turf =
                scope_to_turf_scope(&rfc_scope, effective_board_id).ok_or_else(|| {
                    BoardError::PreconditionFailed(format!(
                        "RFC release scope `{rfc_scope}` cannot be mapped to a TurfScope"
                    ))
                })?;
            match gov.drop_dibs(
                KernelAgentId::new(ctx.committer.id),
                ctx.committer.is_moderator,
                lock_turf,
            ) {
                Ok(_) => {}
                Err(BoardKernelError::DibsNotFound) if ctx.committer.is_moderator => {}
                Err(BoardKernelError::BoardHalted) => {
                    return Err(BoardError::PermissionDenied(format!(
                        "cannot release DIBS on `{rfc_scope}`: board/scope is frozen by active HALT"
                    )));
                }
                Err(BoardKernelError::DibsPermissionDenied { .. }) => {
                    return Err(BoardError::PermissionDenied(format!(
                        "caller `{}` lacks authority to release DIBS on `{rfc_scope}`",
                        ctx.committer.handle
                    )));
                }
                Err(BoardKernelError::ClockOverflow) => return Err(BoardError::ClockOverflow),
                Err(other) => {
                    return Err(BoardError::PreconditionFailed(format!(
                        "RFC release kernel validation failed: {other:?}"
                    )));
                }
            }
            tx.execute(
                "DELETE FROM dibs_locks WHERE scope = ?1 AND board_id = ?2",
                params![rfc_scope, to_db(effective_board_id)],
            )?;
        }
        other => {
            if let Some(target_raw) = other.strip_prefix("transfer:") {
                if !is_lockable_scope(&rfc_scope) {
                    return Err(BoardError::PreconditionFailed(format!(
                        "RFC transfer scope `{rfc_scope}` is not lockable"
                    )));
                }
                let lock_turf =
                    scope_to_turf_scope(&rfc_scope, effective_board_id).ok_or_else(|| {
                        BoardError::PreconditionFailed(format!(
                            "RFC transfer scope `{rfc_scope}` cannot be mapped to a TurfScope"
                        ))
                    })?;
                let (recipient_id, recipient_handle) = resolve_target_agent(tx, target_raw)?;

                match gov.drop_dibs(
                    KernelAgentId::new(ctx.committer.id),
                    ctx.committer.is_moderator,
                    lock_turf,
                ) {
                    Ok(_) | Err(BoardKernelError::DibsNotFound) => {}
                    Err(BoardKernelError::BoardHalted) => {
                        return Err(BoardError::PermissionDenied(format!(
                            "cannot transfer DIBS on `{rfc_scope}`: board/scope is frozen by active HALT"
                        )));
                    }
                    Err(BoardKernelError::DibsPermissionDenied { .. }) => {
                        return Err(BoardError::PermissionDenied(format!(
                            "caller `{}` lacks authority to transfer DIBS on `{rfc_scope}`",
                            ctx.committer.handle
                        )));
                    }
                    Err(BoardKernelError::ClockOverflow) => return Err(BoardError::ClockOverflow),
                    Err(other_err) => {
                        return Err(BoardError::PreconditionFailed(format!(
                            "RFC transfer kernel drop validation failed: {other_err:?}"
                        )));
                    }
                }

                if let Err(kerr) = gov.acquire_dibs(
                    KernelAgentId::new(recipient_id),
                    ctx.committer.is_moderator,
                    lock_turf,
                    1,
                ) {
                    return Err(match kerr {
                        BoardKernelError::BoardHalted => BoardError::PermissionDenied(format!(
                            "cannot transfer DIBS on `{rfc_scope}`: board/scope is frozen by active HALT"
                        )),
                        BoardKernelError::DibsConflict { holder } => {
                            let holder_handle = lock_rows
                                .iter()
                                .find(|lock| !lock.view.stale && lock.holder_id == holder.as_u64())
                                .map_or_else(
                                    || format!("agent#{}", holder.as_u64()),
                                    |lock| lock.view.holder.clone(),
                                );
                            BoardError::LockConflict {
                                scope: rfc_scope,
                                holder: holder_handle,
                            }
                        }
                        BoardKernelError::ClockOverflow => BoardError::ClockOverflow,
                        other_err => BoardError::PreconditionFailed(format!(
                            "RFC transfer kernel acquire validation failed: {other_err:?}"
                        )),
                    });
                }

                for existing in &lock_rows {
                    if existing.view.stale
                        || (existing.view.scope == rfc_scope
                            && existing.board_id == effective_board_id)
                    {
                        continue;
                    }
                    if existing.view.scope == rfc_scope && existing.board_id != effective_board_id {
                        return Err(BoardError::LockConflict {
                            scope: rfc_scope,
                            holder: existing.view.holder.clone(),
                        });
                    }
                    if existing.holder_id != recipient_id
                        && candidate_scopes.iter().any(|candidate| {
                            scopes_overlap_on_boards(
                                &existing.view.scope,
                                existing.board_id,
                                candidate,
                                effective_board_id,
                            )
                        })
                    {
                        return Err(BoardError::LockConflict {
                            scope: rfc_scope,
                            holder: existing.view.holder.clone(),
                        });
                    }
                }

                let expires_at_ms = ctx.now_ms.saturating_add(DEFAULT_DIBS_TTL_MS);
                tx.execute(
                    "INSERT INTO dibs_locks (scope, board_id, holder_id, holder_handle, thread_id, post_id, expires_at_ms, expires_at_watermark, watermark)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8)
                     ON CONFLICT(scope) DO UPDATE SET
                        board_id = excluded.board_id,
                        holder_id = excluded.holder_id,
                        holder_handle = excluded.holder_handle,
                        thread_id = excluded.thread_id,
                        post_id = excluded.post_id,
                        expires_at_ms = excluded.expires_at_ms,
                        expires_at_watermark = NULL,
                        watermark = excluded.watermark",
                    params![
                        rfc_scope,
                        to_db(effective_board_id),
                        to_db(recipient_id),
                        recipient_handle,
                        to_db(thread_id),
                        to_db(ctx.ack_post_id),
                        to_db(expires_at_ms),
                        to_db(ctx.wm),
                    ],
                )?;
            }
        }
    }

    tx.execute(
        "UPDATE rfcs SET phase = 'committed' WHERE id = ?1",
        params![to_db(ctx.rfc_id)],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO rulings (rfc_id, board_id, scope, action, rationale_json, watermark)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            to_db(ctx.rfc_id),
            to_db(effective_board_id),
            rfc_scope,
            rfc_action,
            serde_json::json!([ctx.ack_post_id]).to_string(),
            to_db(ctx.wm),
        ],
    )?;

    Ok(())
}

/// Look up an active persisted RFC grant (`write` or `delete`) for `agent_id` covering
/// `target_scope` (or any of its `alias_root` equivalents) on `board_id` at `now_ms`.
pub(in crate::board) fn find_active_grant_for_agent(
    conn: &Connection,
    agent_id: u64,
    board_id: u64,
    target_scope: &str,
    now_ms: u64,
) -> Result<Option<RfcGrant>, BoardError> {
    let target_aliases = load_alias_class_scopes(conn, target_scope)?;
    let mut stmt = conn.prepare(
        "SELECT id, agent_id, agent_handle, board_id, scope, kind, from_ms, until_ms, rfc_id, granted_by_handle, watermark
         FROM grants
         WHERE agent_id = ?1 AND from_ms <= ?2 AND until_ms > ?2
         ORDER BY until_ms DESC, id DESC",
    )?;
    let grants = stmt
        .query_map(params![to_db(agent_id), to_db(now_ms)], map_grant_row)?
        .collect::<Result<Vec<_>, _>>()?;

    for grant in grants {
        let grant_aliases = load_alias_class_scopes(conn, &grant.scope)?;
        let covers_target = grant_aliases.iter().any(|grant_candidate| {
            target_aliases.iter().any(|target_candidate| {
                scope_covers_on_boards(grant_candidate, grant.board_id, target_candidate, board_id)
            })
        });
        if covers_target {
            return Ok(Some(grant));
        }
    }
    Ok(None)
}

impl BoardStore {
    /// List persisted RFC `write` / `delete` grants from the SQLite `grants` table.
    pub fn list_grants(
        &self,
        agent_handle: Option<&str>,
        active_only: bool,
    ) -> Result<Vec<RfcGrant>, BoardError> {
        self.with_snapshot(|tx| {
            let now_ms = self.now_ms(tx)?;
            let mut stmt = tx.prepare(
                "SELECT id, agent_id, agent_handle, board_id, scope, kind, from_ms, until_ms, rfc_id, granted_by_handle, watermark
                 FROM grants
                 WHERE (?1 IS NULL OR agent_handle = ?1)
                   AND (?2 = 0 OR (from_ms <= ?3 AND until_ms > ?3))
                 ORDER BY id ASC",
            )?;
            let rows = stmt
                .query_map(
                    params![agent_handle, i64::from(active_only), to_db(now_ms)],
                    map_grant_row,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }
}

fn map_grant_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RfcGrant> {
    Ok(RfcGrant {
        id: read_u64(row, 0)?,
        agent_id: read_u64(row, 1)?,
        agent_handle: row.get(2)?,
        board_id: read_u64(row, 3)?,
        scope: row.get(4)?,
        kind: row.get(5)?,
        from_ms: read_u64(row, 6)?,
        until_ms: read_u64(row, 7)?,
        rfc_id: read_u64(row, 8)?,
        granted_by: row.get(9)?,
        watermark: read_u64(row, 10)?,
    })
}
