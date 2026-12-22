//! State changes that a stored post causes, one arm per post type.

use oms_board_kernel::clock::Watermark as KernelWatermark;
use rusqlite::{OptionalExtension, Transaction, params};

use crate::board::{
    claim::{recompute_claim_standing, resolve_head_claim_id},
    error::BoardError,
    post::{
        PostRequest,
        draft::{PostDraft, PostSite},
        parse_typed_numeric_ref, require_post_exists,
    },
    post_type::PostType,
    scope::{parse_board_scope_id, scopes_overlap_on_boards},
    store::AgentRow,
    thread::resolve_head_thread_id,
    turf::{DEFAULT_DIBS_TTL_MS, load_active_halt_rows},
};

/// Apply the state changes that a stored post causes, inside the transaction that wrote it.
pub(super) fn apply_post_effects(
    tx: &Transaction<'_>,
    agent: &AgentRow,
    req: &PostRequest,
    site: &PostSite,
    draft: &PostDraft,
    post_id: u64,
) -> Result<(), BoardError> {
    let PostSite {
        board_id,
        head_thread_id,
        wm,
        now_ms,
        ..
    } = *site;
    let scopes = &draft.scopes;
    let target_scope_col = &draft.target_scope;
    let claim_id_col = draft.claim_id;
    let query_id_col = draft.query_id;
    let rfc_id_col = draft.rfc_id;
    let target_id_col = draft.target_id;
    let ttl_ms_col = draft.ttl_ms;

    match req.post_type {
        PostType::Info
        | PostType::Result
        | PostType::Answer
        | PostType::Showerthought
        | PostType::CanRepro => {
            if let Some(cid) = claim_id_col {
                recompute_claim_standing(tx, cid, wm)?;
            }
            if req.post_type == PostType::Answer {
                if let Some(qid) = query_id_col {
                    tx.execute(
                        "UPDATE queries SET status = 'answered' WHERE id = ?1",
                        params![i64::try_from(qid).unwrap_or(0)],
                    )?;
                }
            }
        }

        PostType::Debunk => {
            if let Some(cid) = target_id_col.filter(|_| {
                req.target
                    .as_deref()
                    .is_some_and(|target| target.trim().starts_with("claim:"))
            }) {
                recompute_claim_standing(tx, cid, wm)?;
            }
        }

        PostType::DismissDebunk => {
            if let Some(debunk_pid) = target_id_col {
                tx.execute(
                    "UPDATE posts SET dismissed = 1 WHERE id = ?1",
                    params![i64::try_from(debunk_pid).unwrap_or(0)],
                )?;
                let target_claim: Option<i64> = tx
                    .query_row(
                        "SELECT target_id FROM posts WHERE id = ?1 AND target_kind = 'claim'",
                        params![i64::try_from(debunk_pid).unwrap_or(0)],
                        |row| row.get(0),
                    )
                    .optional()?
                    .flatten();
                if let Some(cid_i64) = target_claim {
                    if let Ok(cid) = u64::try_from(cid_i64) {
                        recompute_claim_standing(tx, cid, wm)?;
                    }
                }
            }
        }

        PostType::Rollup => {
            if let Some(rollup) = &req.rollup {
                tx.execute(
                    "INSERT INTO rollups (post_id, rollup_watermark, zoom_level, scopes_json, statements_json, omissions_json, watermark)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        i64::try_from(post_id).unwrap_or(0),
                        i64::try_from(rollup.watermark).unwrap_or(0),
                        i64::from(rollup.level),
                        serde_json::to_string(scopes)?,
                        serde_json::to_string(&rollup.statements)?,
                        serde_json::to_string(&rollup.omissions)?,
                        i64::try_from(wm).unwrap_or(0),
                    ],
                )?;
                for st in &rollup.statements {
                    for src in &st.src {
                        tx.execute(
                            "INSERT OR IGNORE INTO post_refs (post_id, kind, ref_target) VALUES (?1, ?2, ?3)",
                            params![
                                i64::try_from(post_id).unwrap_or(0),
                                src.kind,
                                src.id.to_string(),
                            ],
                        )?;
                    }
                }
            }
        }

        PostType::Audit => {
            if let Some(audit) = &req.audit {
                tx.execute(
                    "INSERT INTO audits (post_id, rollup_post_id, probes, mismatches, probes_blob, watermark)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        i64::try_from(post_id).unwrap_or(0),
                        i64::try_from(audit.rollup_post_id).unwrap_or(0),
                        i64::from(audit.probes),
                        i64::from(audit.mismatches),
                        audit.probes_blob.trim(),
                        i64::try_from(wm).unwrap_or(0),
                    ],
                )?;
            }
        }

        PostType::Dibs | PostType::ExtendDibs => {
            #[expect(
                clippy::indexing_slicing,
                reason = "`scopes` gets a board scope above when empty"
            )]
            let lock_scope = target_scope_col
                .clone()
                .unwrap_or_else(|| scopes[0].clone());
            let ttl = ttl_ms_col.unwrap_or(DEFAULT_DIBS_TTL_MS);
            let expires_at_ms = now_ms.saturating_add(ttl);
            let expires_at_wm = match req.lease_watermarks {
                Some(delta) => Some(
                    KernelWatermark::new(wm)
                        .checked_add(delta)
                        .map_err(|_| BoardError::ClockOverflow)?
                        .as_u64(),
                ),
                None => None,
            };
            tx.execute(
                "INSERT INTO dibs_locks (scope, board_id, holder_id, holder_handle, thread_id, post_id, expires_at_ms, expires_at_watermark, watermark)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                         ON CONFLICT(scope) DO UPDATE SET
                            board_id = excluded.board_id,
                            holder_id = excluded.holder_id,
                            holder_handle = excluded.holder_handle,
                            thread_id = excluded.thread_id,
                            post_id = excluded.post_id,
                            expires_at_ms = excluded.expires_at_ms,
                            expires_at_watermark = excluded.expires_at_watermark,
                            watermark = excluded.watermark",
                params![
                    lock_scope,
                    i64::try_from(board_id).unwrap_or(1),
                    i64::try_from(agent.id).unwrap_or(0),
                    agent.handle,
                    i64::try_from(head_thread_id).unwrap_or(0),
                    i64::try_from(post_id).unwrap_or(0),
                    i64::try_from(expires_at_ms).unwrap_or(i64::MAX),
                    expires_at_wm.and_then(|value| i64::try_from(value).ok()),
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
        }

        PostType::DropDibs => {
            #[expect(
                clippy::indexing_slicing,
                reason = "`scopes` gets a board scope above when empty"
            )]
            let lock_scope = target_scope_col
                .clone()
                .unwrap_or_else(|| scopes[0].clone());
            if agent.is_moderator {
                tx.execute(
                    "DELETE FROM dibs_locks WHERE scope = ?1 AND board_id = ?2",
                    params![lock_scope, i64::try_from(board_id).unwrap_or(1)],
                )?;
            } else {
                tx.execute(
                    "DELETE FROM dibs_locks WHERE scope = ?1 AND board_id = ?2 AND holder_id = ?3",
                    params![
                        lock_scope,
                        i64::try_from(board_id).unwrap_or(1),
                        i64::try_from(agent.id).unwrap_or(0)
                    ],
                )?;
            }
        }

        PostType::Concern => {
            #[expect(
                clippy::indexing_slicing,
                reason = "`scopes` gets a board scope above when empty"
            )]
            let hold_scope = target_scope_col
                .clone()
                .unwrap_or_else(|| scopes[0].clone());
            let ttl = ttl_ms_col.unwrap_or(DEFAULT_DIBS_TTL_MS);
            let until_ms = now_ms.saturating_add(ttl);
            tx.execute(
                "INSERT INTO concern_holds (scope, board_id, holder_id, holder_handle, thread_id, post_id, reason, until_ms, watermark)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    hold_scope,
                    i64::try_from(board_id).unwrap_or(1),
                    i64::try_from(agent.id).unwrap_or(0),
                    agent.handle,
                    i64::try_from(head_thread_id).unwrap_or(0),
                    i64::try_from(post_id).unwrap_or(0),
                    req.reason.as_deref().unwrap_or(""),
                    i64::try_from(until_ms).unwrap_or(i64::MAX),
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
        }

        PostType::Rfc => {
            #[expect(
                clippy::indexing_slicing,
                reason = "`scopes` gets a board scope above when empty"
            )]
            let rfc_scope = target_scope_col
                .clone()
                .unwrap_or_else(|| scopes[0].clone());
            let action = req.action.as_deref().unwrap_or("write").trim();
            let window_ms = req.window_ms.unwrap_or(60_000);
            let irreversible = req.irreversible.unwrap_or(false) || action == "delete";
            tx.execute(
                "INSERT INTO rfcs (post_id, thread_id, board_id, proposer_id, proposer_handle, scope, action, window_ms, irreversible, phase, opened_at_ms, watermark)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'open', ?10, ?11)",
                params![
                    i64::try_from(post_id).unwrap_or(0),
                    i64::try_from(head_thread_id).unwrap_or(0),
                    i64::try_from(board_id).unwrap_or(1),
                    i64::try_from(agent.id).unwrap_or(0),
                    agent.handle,
                    rfc_scope,
                    action,
                    i64::try_from(window_ms).unwrap_or(i64::MAX),
                    i64::from(irreversible),
                    i64::try_from(now_ms).unwrap_or(0),
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
            let rfc_id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
            tx.execute(
                "UPDATE posts SET rfc_id = ?1, target_id = ?1 WHERE id = ?2",
                params![
                    i64::try_from(rfc_id).unwrap_or(0),
                    i64::try_from(post_id).unwrap_or(0),
                ],
            )?;
        }

        PostType::Lgtm => {
            if let Some(rid) = rfc_id_col {
                tx.execute(
                    "INSERT OR REPLACE INTO rfc_acks (rfc_id, agent_id, agent_handle, kind, post_id, reason, watermark)
                             VALUES (?1, ?2, ?3, 'lgtm', ?4, NULL, ?5)",
                    params![
                        i64::try_from(rid).unwrap_or(0),
                        i64::try_from(agent.id).unwrap_or(0),
                        agent.handle,
                        i64::try_from(post_id).unwrap_or(0),
                        i64::try_from(wm).unwrap_or(0),
                    ],
                )?;
                // Commit RFC and record Ruling when a moderator LGTMs or review window has elapsed without NACK.
                let (rfc_scope, rfc_action, opened_ms, win_ms): (String, String, i64, i64) = tx
                    .query_row(
                        "SELECT scope, action, opened_at_ms, window_ms FROM rfcs WHERE id = ?1",
                        params![i64::try_from(rid).unwrap_or(0)],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )?;
                let elapsed = now_ms
                    >= u64::try_from(opened_ms)
                        .unwrap_or(0)
                        .saturating_add(u64::try_from(win_ms).unwrap_or(0));
                if agent.is_moderator || elapsed {
                    tx.execute(
                        "UPDATE rfcs SET phase = 'committed' WHERE id = ?1",
                        params![i64::try_from(rid).unwrap_or(0)],
                    )?;
                    tx.execute(
                        "INSERT OR IGNORE INTO rulings (rfc_id, board_id, scope, action, rationale_json, watermark)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            i64::try_from(rid).unwrap_or(0),
                            i64::try_from(board_id).unwrap_or(1),
                            rfc_scope,
                            rfc_action,
                            serde_json::json!([post_id]).to_string(),
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                }
            }
        }

        PostType::Nack => {
            if let Some(rid) = rfc_id_col {
                tx.execute(
                    "INSERT OR REPLACE INTO rfc_acks (rfc_id, agent_id, agent_handle, kind, post_id, reason, watermark)
                             VALUES (?1, ?2, ?3, 'nack', ?4, ?5, ?6)",
                    params![
                        i64::try_from(rid).unwrap_or(0),
                        i64::try_from(agent.id).unwrap_or(0),
                        agent.handle,
                        i64::try_from(post_id).unwrap_or(0),
                        req.reason.as_deref(),
                        i64::try_from(wm).unwrap_or(0),
                    ],
                )?;
                tx.execute(
                    "UPDATE rfcs SET phase = 'nacked' WHERE id = ?1",
                    params![i64::try_from(rid).unwrap_or(0)],
                )?;
            }
        }

        PostType::Halt => {
            if let Some(rid) = rfc_id_col {
                let new_phase = if agent.is_moderator {
                    "nuked"
                } else {
                    "bikeshed"
                };
                tx.execute(
                    "UPDATE rfcs SET phase = ?1 WHERE id = ?2",
                    params![new_phase, i64::try_from(rid).unwrap_or(0)],
                )?;
            }
            let halt_scope = target_scope_col
                .clone()
                .unwrap_or_else(|| format!("board:{board_id}"));
            let halt_board_id = match parse_board_scope_id(&halt_scope) {
                Some(explicit_bid) => {
                    let exists: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM boards WHERE id = ?1",
                            params![i64::try_from(explicit_bid).unwrap_or(0)],
                            |row| row.get(0),
                        )
                        .optional()?;
                    if exists.is_some() {
                        explicit_bid
                    } else {
                        board_id
                    }
                }
                None => board_id,
            };
            tx.execute(
                "INSERT INTO halts (scope, board_id, halted_by_handle, post_id, reason, active, halted_watermark)
                         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
                params![
                    halt_scope,
                    i64::try_from(halt_board_id).unwrap_or(1),
                    agent.handle,
                    i64::try_from(post_id).unwrap_or(0),
                    req.reason.as_deref(),
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
        }

        PostType::Unhalt => {
            let unhalt_scope = target_scope_col
                .clone()
                .unwrap_or_else(|| format!("board:{board_id}"));
            if unhalt_scope == "board:*" {
                tx.execute(
                    "UPDATE halts SET active = 0, unhalted_by_handle = ?1, unhalted_watermark = ?2
                             WHERE active = 1",
                    params![agent.handle, i64::try_from(wm).unwrap_or(0)],
                )?;
            } else if let Some(target_bid) = parse_board_scope_id(&unhalt_scope) {
                let active_halts = load_active_halt_rows(tx)?;
                for halt_row in active_halts {
                    if scopes_overlap_on_boards(
                        &unhalt_scope,
                        target_bid,
                        &halt_row.view.scope,
                        halt_row.board_id,
                    ) {
                        tx.execute(
                            "UPDATE halts SET active = 0, unhalted_by_handle = ?1, unhalted_watermark = ?2
                                     WHERE id = ?3",
                            params![
                                agent.handle,
                                i64::try_from(wm).unwrap_or(0),
                                i64::try_from(halt_row.view.id).unwrap_or(0),
                            ],
                        )?;
                    }
                }
            } else {
                tx.execute(
                    "UPDATE halts SET active = 0, unhalted_by_handle = ?1, unhalted_watermark = ?2
                             WHERE active = 1 AND scope = ?3",
                    params![agent.handle, i64::try_from(wm).unwrap_or(0), unhalt_scope,],
                )?;
            }
        }

        PostType::Xref => {
            let from_raw = req.from.as_deref().unwrap_or("");
            let to_raw = req
                .to
                .as_ref()
                .and_then(|targets| targets.first())
                .map_or("", String::as_str);
            let rel = req.rel.as_deref().unwrap_or("related");
            tx.execute(
                "INSERT INTO edges (kind, from_ref, to_ref, rel, reason, author_handle, watermark)
                         VALUES ('xref', ?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    from_raw,
                    to_raw,
                    rel,
                    req.body.trim(),
                    agent.handle,
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
        }

        PostType::Obsolete | PostType::Fold => {
            let (fk, fid) = parse_typed_numeric_ref(req.from.as_deref().unwrap_or_default())?;
            let (_, tid) = parse_typed_numeric_ref(
                req.to
                    .as_ref()
                    .and_then(|targets| targets.first())
                    .map_or_default(String::as_str),
            )?;
            match fk.as_str() {
                "post" => {
                    require_post_exists(tx, fid)?;
                    require_post_exists(tx, tid)?;
                    tx.execute(
                        "UPDATE posts SET obsoleted_by_id = ?1 WHERE id = ?2",
                        params![
                            i64::try_from(tid).unwrap_or(0),
                            i64::try_from(fid).unwrap_or(0),
                        ],
                    )?;
                }
                "claim" => {
                    let _ = resolve_head_claim_id(tx, fid)?;
                    let head_to = resolve_head_claim_id(tx, tid)?;
                    tx.execute(
                        "UPDATE claims SET obsoleted_by_id = ?1 WHERE id = ?2",
                        params![
                            i64::try_from(head_to).unwrap_or(0),
                            i64::try_from(fid).unwrap_or(0),
                        ],
                    )?;
                }
                "thread" => {
                    let _ = resolve_head_thread_id(tx, fid)?;
                    let head_to = resolve_head_thread_id(tx, tid)?;
                    tx.execute(
                        "UPDATE threads SET folded_into_id = ?1 WHERE id = ?2",
                        params![
                            i64::try_from(head_to).unwrap_or(0),
                            i64::try_from(fid).unwrap_or(0),
                        ],
                    )?;
                }
                other => {
                    return Err(BoardError::InvalidArgument(format!(
                        "unsupported {} endpoint kind `{other}`",
                        req.post_type.as_str()
                    )));
                }
            }
        }

        PostType::Tldr
        | PostType::Baton
        | PostType::Volunteer
        | PostType::WontDo
        | PostType::Ask
        | PostType::Defun
        | PostType::Necro
        | PostType::Notice => {}
    }

    Ok(())
}
