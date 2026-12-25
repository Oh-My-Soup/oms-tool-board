//! State changes that a stored post causes, one arm per post type.

use oms_board_kernel::clock::Watermark as KernelWatermark;
use rusqlite::{OptionalExtension, Transaction, params};

use crate::board::{
    claim::recompute_claim_standing,
    error::BoardError,
    hierarchy::merge_alias_classes_in_tx,
    moderation::{
        RfcCommitContext, apply_moderation_effects, commit_rfc_in_tx,
        rfc_requires_moderator_signoff,
    },
    post::{
        PostRequest,
        draft::{PostDraft, PostSite},
        load_post_from_conn, parse_typed_numeric_ref,
    },
    post_type::PostType,
    scope::{parse_board_scope_id, scope_covers_on_boards},
    store::{AgentRow, read_u64, to_db},
    supersession::{Supersedable, supersede},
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
        | PostType::Lesson
        | PostType::Pitfall
        | PostType::Solution
        | PostType::Postmortem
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
            if let Some(cid) =
                target_id_col.filter(|_| draft.target_kind.as_deref() == Some("claim"))
            {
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
                        to_db(rid),
                        to_db(agent.id),
                        agent.handle,
                        to_db(post_id),
                        to_db(wm),
                    ],
                )?;
                // Privileged/irreversible RFC actions (`delete`, `release`, `transfer:*`, or
                // `irreversible = true`) ALWAYS require explicit signed moderator `SIGNOFF`.
                // Reversible `write` RFCs require moderator authority (`SIGNOFF` or moderator
                // `LGTM`). Reversible `custom:*` RFCs may commit on moderator `LGTM` or after the
                // review window elapses with a non-proposer `LGTM`.
                let (proposer_id, action, irreversible, opened_ms, win_ms): (
                    u64,
                    String,
                    bool,
                    u64,
                    u64,
                ) = tx.query_row(
                    "SELECT proposer_id, action, irreversible, opened_at_ms, window_ms FROM rfcs WHERE id = ?1",
                    params![to_db(rid)],
                    |row| {
                        Ok((
                            read_u64(row, 0)?,
                            row.get(1)?,
                            row.get::<_, i64>(2)? != 0,
                            read_u64(row, 3)?,
                            read_u64(row, 4)?,
                        ))
                    },
                )?;
                let elapsed = now_ms >= opened_ms.saturating_add(win_ms);
                let should_commit = if rfc_requires_moderator_signoff(&action, irreversible) {
                    false
                } else if action == "write" {
                    agent.is_moderator
                } else {
                    agent.is_moderator || (elapsed && agent.id != proposer_id)
                };
                if should_commit {
                    commit_rfc_in_tx(
                        tx,
                        &RfcCommitContext {
                            rfc_id: rid,
                            fallback_board_id: board_id,
                            committer: agent,
                            via_signoff: false,
                            beneficiary: None,
                            ack_post_id: post_id,
                            wm,
                            prev_wm: site.prev_wm,
                            now_ms,
                        },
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
                    if scope_covers_on_boards(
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
                             WHERE active = 1 AND board_id = ?3 AND scope = ?4",
                    params![
                        agent.handle,
                        i64::try_from(wm).unwrap_or(0),
                        to_db(board_id),
                        unhalt_scope,
                    ],
                )?;
            }
        }

        PostType::Xref => {
            let from_raw = draft
                .extra_json
                .get("from")
                .and_then(serde_json::Value::as_str)
                .or(req.from.as_deref())
                .unwrap_or("");
            let to_raw = draft
                .extra_json
                .get("to")
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    req.to
                        .as_ref()
                        .and_then(|targets| targets.first())
                        .map(String::as_str)
                })
                .unwrap_or("");
            let rel = req.rel.as_deref().unwrap_or("related");
            if rel == "alias" {
                let _ = merge_alias_classes_in_tx(
                    tx,
                    board_id,
                    from_raw,
                    to_raw,
                    &agent.handle,
                    wm,
                    site.prev_wm,
                    now_ms,
                )?;
            }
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
            let kind = Supersedable::parse(&fk).ok_or_else(|| {
                BoardError::InvalidArgument(format!(
                    "unsupported {} endpoint kind `{fk}`",
                    req.post_type.as_str()
                ))
            })?;
            supersede(tx, kind, fid, tid)?;
            if kind == Supersedable::Post {
                // The standing of a claim counts only the posts that nothing replaces.
                let replaced = load_post_from_conn(tx, fid)?;
                let contested_claim = replaced
                    .target_id
                    .filter(|_| replaced.target_kind.as_deref() == Some("claim"));
                for claim_id in replaced.claim_id.into_iter().chain(contested_claim) {
                    recompute_claim_standing(tx, claim_id, wm)?;
                }
            }
        }

        PostType::Purge
        | PostType::SageLock
        | PostType::Sticky
        | PostType::Unsticky
        | PostType::Ban
        | PostType::Chmod
        | PostType::Signoff => {
            apply_moderation_effects(tx, agent, req, site, draft, post_id)?;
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
