//! Pre-write validation for exclusive `DIBS` / `EXTEND-DIBS` / `DROP-DIBS` turf posts.

use oms_board_kernel::clock::{AgentId as KernelAgentId, BoardKernelError};
use rusqlite::Transaction;

use crate::board::{
    error::BoardError,
    hierarchy::load_alias_class_scopes,
    post::{PostRequest, draft::PostSite},
    post_type::PostType,
    scope::{is_lockable_scope, scope_to_turf_scope, scopes_overlap_on_boards},
    store::{AgentRow, BoardStore},
    turf::{
        DEFAULT_DIBS_TTL_MS, MAX_TURF_TTL_MS, build_kernel_governance_state, load_active_halt_rows,
        load_all_lock_rows, matching_halts_for_target,
    },
};

pub(super) struct TurfDibsDraft {
    pub(super) lock_scope: String,
    pub(super) ttl_ms: Option<u64>,
}

pub(super) fn draft_dibs_or_extend(
    store: &BoardStore,
    tx: &Transaction<'_>,
    agent: &AgentRow,
    req: &PostRequest,
    site: &PostSite,
) -> Result<TurfDibsDraft, BoardError> {
    let raw_sym = req
        .symbol
        .as_deref()
        .or_else(|| req.scope.first().map(String::as_str))
        .ok_or_else(|| {
            BoardError::InvalidArgument(format!(
                "{} requires `symbol` (e.g. `path:src/kernel.rs` or `sym:src/kernel.rs#step`)",
                req.post_type.as_str()
            ))
        })?;
    let lock_scope = store.normalize_scope_str(raw_sym)?;
    if !is_lockable_scope(&lock_scope) {
        return Err(BoardError::PreconditionFailed(format!(
            "scope `{lock_scope}` is not lockable (use `path:`, `sym:`, or `res:`)"
        )));
    }
    let ttl = req.ttl_ms.unwrap_or(DEFAULT_DIBS_TTL_MS);
    if ttl == 0 || ttl > MAX_TURF_TTL_MS {
        return Err(BoardError::InvalidArgument(format!(
            "DIBS ttl_ms must be in 1..={MAX_TURF_TTL_MS}, got {ttl}"
        )));
    }

    let candidate_scopes = load_alias_class_scopes(tx, &lock_scope)?;
    let active_halts = load_active_halt_rows(tx)?;
    let matching_halts =
        matching_halts_for_target(&active_halts, &agent.handle, &lock_scope, site.board_id);
    let lock_rows = load_all_lock_rows(tx, site.now_ms, site.prev_wm)?;
    let lock_turf = scope_to_turf_scope(&lock_scope, site.board_id).ok_or_else(|| {
        BoardError::PreconditionFailed(format!(
            "scope `{lock_scope}` cannot be mapped to a lockable TurfScope"
        ))
    })?;
    let mut gov =
        build_kernel_governance_state(site.prev_wm, !matching_halts.is_empty(), &lock_rows);
    let kernel_ttl_wm = req.lease_watermarks.unwrap_or(1);
    if let Err(kerr) = gov.acquire_dibs(
        KernelAgentId::new(agent.id),
        agent.is_moderator,
        lock_turf,
        kernel_ttl_wm,
    ) {
        return Err(match kerr {
            BoardKernelError::BoardHalted => BoardError::PermissionDenied(format!(
                "cannot {} on `{lock_scope}`: board/scope is frozen by active HALT",
                req.post_type.as_str()
            )),
            BoardKernelError::InvalidDibsTtl => {
                BoardError::InvalidArgument("DIBS lease_watermarks must be >= 1".into())
            }
            BoardKernelError::DibsConflict { holder } => {
                let holder_handle = lock_rows
                    .iter()
                    .find(|lock| !lock.view.stale && lock.holder_id == holder.as_u64())
                    .map_or_else(
                        || format!("agent#{}", holder.as_u64()),
                        |lock| lock.view.holder.clone(),
                    );
                BoardError::LockConflict {
                    scope: lock_scope,
                    holder: holder_handle,
                }
            }
            BoardKernelError::ClockOverflow => BoardError::ClockOverflow,
            other => {
                BoardError::PreconditionFailed(format!("DIBS kernel validation failed: {other:?}"))
            }
        });
    }

    if let Some(existing) = lock_rows.iter().find(|lock| {
        !lock.view.stale && lock.board_id != site.board_id && lock.view.scope == lock_scope
    }) {
        return Err(BoardError::LockConflict {
            scope: lock_scope,
            holder: existing.view.holder.clone(),
        });
    }

    for existing in &lock_rows {
        if !existing.view.stale
            && existing.view.holder != agent.handle
            && candidate_scopes.iter().any(|candidate| {
                scopes_overlap_on_boards(
                    &existing.view.scope,
                    existing.board_id,
                    candidate,
                    site.board_id,
                )
            })
        {
            return Err(BoardError::LockConflict {
                scope: lock_scope,
                holder: existing.view.holder.clone(),
            });
        }
    }

    if req.post_type == PostType::ExtendDibs {
        match lock_rows
            .iter()
            .find(|lock| lock.view.scope == lock_scope && lock.board_id == site.board_id)
        {
            None => {
                return Err(BoardError::PermissionDenied(format!(
                    "agent `{}` does not hold DIBS on `{lock_scope}`",
                    agent.handle
                )));
            }
            Some(lock) if lock.view.holder != agent.handle => {
                return Err(BoardError::PermissionDenied(format!(
                    "agent `{}` does not hold DIBS on `{lock_scope}` (held by `{}`)",
                    agent.handle, lock.view.holder
                )));
            }
            Some(lock) if lock.view.stale => {
                return Err(BoardError::PreconditionFailed(format!(
                    "cannot EXTEND-DIBS on `{lock_scope}`: existing lease is stale/expired; acquire a fresh DIBS"
                )));
            }
            Some(_) => {}
        }
    }

    Ok(TurfDibsDraft {
        lock_scope,
        ttl_ms: Some(ttl),
    })
}

pub(super) fn draft_drop_dibs(
    store: &BoardStore,
    tx: &Transaction<'_>,
    agent: &AgentRow,
    req: &PostRequest,
    site: &PostSite,
) -> Result<String, BoardError> {
    let raw_sym = req
        .symbol
        .as_deref()
        .or_else(|| req.scope.first().map(String::as_str))
        .ok_or_else(|| {
            BoardError::InvalidArgument(
                "DROP-DIBS requires `symbol` (e.g. `path:src/kernel.rs`)".into(),
            )
        })?;
    let lock_scope = store.normalize_scope_str(raw_sym)?;
    let lock_turf = scope_to_turf_scope(&lock_scope, site.board_id).ok_or_else(|| {
        BoardError::PreconditionFailed(format!(
            "scope `{lock_scope}` cannot be mapped to a lockable TurfScope"
        ))
    })?;

    let active_halts = load_active_halt_rows(tx)?;
    let matching_halts =
        matching_halts_for_target(&active_halts, &agent.handle, &lock_scope, site.board_id);
    let lock_rows = load_all_lock_rows(tx, site.now_ms, site.prev_wm)?;
    let mut gov =
        build_kernel_governance_state(site.prev_wm, !matching_halts.is_empty(), &lock_rows);

    match gov.drop_dibs(KernelAgentId::new(agent.id), agent.is_moderator, lock_turf) {
        Ok(_) => {}
        Err(BoardKernelError::BoardHalted) => {
            return Err(BoardError::PermissionDenied(format!(
                "cannot DROP-DIBS on `{lock_scope}`: board/scope is frozen by active HALT"
            )));
        }
        Err(BoardKernelError::DibsPermissionDenied { holder }) => {
            let holder_handle = lock_rows
                .iter()
                .find(|lock| lock.holder_id == holder.as_u64() && lock.view.scope == lock_scope)
                .map_or_else(
                    || format!("agent#{}", holder.as_u64()),
                    |lock| lock.view.holder.clone(),
                );
            return Err(BoardError::PermissionDenied(format!(
                "only DIBS holder `{holder_handle}` or a moderator may DROP-DIBS on `{lock_scope}` (caller is `{}`)",
                agent.handle
            )));
        }
        Err(BoardKernelError::DibsNotFound) => {
            match lock_rows
                .iter()
                .find(|lock| lock.view.scope == lock_scope && lock.board_id == site.board_id)
            {
                None => {
                    return Err(BoardError::PreconditionFailed(format!(
                        "no DIBS lock exists on `{lock_scope}`"
                    )));
                }
                Some(row) if !agent.is_moderator && row.view.holder != agent.handle => {
                    return Err(BoardError::PermissionDenied(format!(
                        "only DIBS holder `{}` or a moderator may DROP-DIBS on `{lock_scope}` (caller is `{}`)",
                        row.view.holder, agent.handle
                    )));
                }
                Some(_) => {}
            }
        }
        Err(BoardKernelError::ClockOverflow) => return Err(BoardError::ClockOverflow),
        Err(other) => {
            return Err(BoardError::PreconditionFailed(format!(
                "DROP-DIBS kernel validation failed: {other:?}"
            )));
        }
    }

    Ok(lock_scope)
}
