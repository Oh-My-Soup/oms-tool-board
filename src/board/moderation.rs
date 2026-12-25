//! Maintainer moderation post types (`PURGE`, `SAGE-LOCK`, `STICKY`, `UNSTICKY`, `BAN`, `CHMOD`,
//! `SIGNOFF`), persisted RFC `grants` table, agent permissions, and per-tripcode rate/budget
//! enforcement (`CS-37`).

mod budget;

use std::collections::BTreeSet;

use ed25519_dalek::VerifyingKey;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

pub(super) use self::budget::enforce_and_record_tripcode_budget;
pub use self::budget::{
    DEFAULT_RATE_LIMIT_MAX_POSTS, DEFAULT_RATE_LIMIT_WINDOW_MS, MAX_RATE_LIMIT_EVENTS_PER_AGENT,
    TripcodeBudget, TripcodeRateLimitConfig,
};
use crate::board::{
    claim::recompute_claim_standing,
    error::BoardError,
    hierarchy::load_alias_class_scopes,
    identity::derive_tripcode_handle,
    post::{
        PostRequest,
        draft::{PostDraft, PostSite},
        load_post_from_conn, parse_typed_numeric_ref,
    },
    post_type::PostType,
    scope::scopes_overlap_on_boards,
    store::{AgentRow, BoardStore, read_u64, to_db},
    supersession::{Supersedable, resolve_head},
    turf::DEFAULT_DIBS_TTL_MS,
};

/// Default validity window of a persisted RFC `write` / `delete` grant (4 hours, docs/board.md §1.15).
pub const DEFAULT_GRANT_VALIDITY_MS: u64 = 4 * 3_600_000;

/// Capability flags governed by maintainer `CHMOD` posts (docs/board.md §1.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentPerm {
    Read,
    Post,
    Vote,
    Turf,
    Garden,
    Rollup,
    Audit,
}

/// Complete default permission set granted to newly registered tripcodes.
pub const ALL_AGENT_PERMS: &[AgentPerm] = &[
    AgentPerm::Read,
    AgentPerm::Post,
    AgentPerm::Vote,
    AgentPerm::Turf,
    AgentPerm::Garden,
    AgentPerm::Rollup,
    AgentPerm::Audit,
];

impl AgentPerm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Post => "post",
            Self::Vote => "vote",
            Self::Turf => "turf",
            Self::Garden => "garden",
            Self::Rollup => "rollup",
            Self::Audit => "audit",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "post" => Ok(Self::Post),
            "vote" => Ok(Self::Vote),
            "turf" => Ok(Self::Turf),
            "garden" => Ok(Self::Garden),
            "rollup" => Ok(Self::Rollup),
            "audit" => Ok(Self::Audit),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown board permission `{other}` (expected read, post, vote, turf, garden, rollup, or audit)"
            ))),
        }
    }
}

/// Format a permission slice as a canonical deduplicated comma-separated CSV string.
pub fn format_agent_perms(perms: &[AgentPerm]) -> String {
    let unique: BTreeSet<AgentPerm> = perms.iter().copied().collect();
    unique
        .into_iter()
        .map(AgentPerm::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

/// Parse a stored comma-separated permission CSV string into typed [`AgentPerm`] values.
pub fn parse_agent_perms(csv: &str) -> Vec<AgentPerm> {
    let mut out = BTreeSet::new();
    for token in csv.split(',') {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            if let Ok(perm) = AgentPerm::parse(trimmed) {
                out.insert(perm);
            }
        }
    }
    out.into_iter().collect()
}

/// Persisted RFC write/delete grant stored in the SQLite `grants` table (docs/board.md §1.10, §4.1).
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

/// Verify that `agent` holds registered moderator authority backed by a valid Ed25519 tripcode.
fn verify_moderator_authority(agent: &AgentRow, op_label: &str) -> Result<(), BoardError> {
    if !agent.is_moderator {
        return Err(BoardError::PermissionDenied(format!(
            "{op_label} requires signed Ed25519 moderator authority (caller `{}` is not a moderator)",
            agent.handle
        )));
    }
    if agent.public_key_hex.len() != 64 {
        return Err(BoardError::PermissionDenied(format!(
            "{op_label} rejected: moderator `{}` lacks a valid Ed25519 public key",
            agent.handle
        )));
    }
    let mut pk_bytes = [0_u8; 32];
    hex::decode_to_slice(&agent.public_key_hex, &mut pk_bytes).map_err(|_| {
        BoardError::PermissionDenied(format!(
            "{op_label} rejected: moderator `{}` has corrupt Ed25519 key material",
            agent.handle
        ))
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
        BoardError::PermissionDenied(format!(
            "{op_label} rejected: moderator `{}` has invalid Ed25519 verifying key",
            agent.handle
        ))
    })?;
    let derived_handle = derive_tripcode_handle(&agent.name, &verifying_key)?;
    if derived_handle != agent.handle {
        return Err(BoardError::IdentitySpoofRejected {
            claimed_handle: agent.handle.clone(),
            actual_handle: derived_handle,
        });
    }
    Ok(())
}

/// Check that `agent` holds `required` capability.
pub(super) fn enforce_agent_perm(agent: &AgentRow, required: AgentPerm) -> Result<(), BoardError> {
    if !agent.perms.contains(&required) {
        return Err(BoardError::PermissionDenied(format!(
            "agent `{}` lacks `{}` permission",
            agent.handle,
            required.as_str()
        )));
    }
    Ok(())
}

/// Enforce the capability required for posting `post_type`.
pub(super) fn enforce_post_permission(
    agent: &AgentRow,
    post_type: PostType,
) -> Result<(), BoardError> {
    if post_type.is_moderation() {
        return verify_moderator_authority(agent, post_type.as_str());
    }
    let required = match post_type {
        PostType::Dibs
        | PostType::ExtendDibs
        | PostType::DropDibs
        | PostType::Concern
        | PostType::Rfc
        | PostType::Nack
        | PostType::Halt => AgentPerm::Turf,
        PostType::Xref
        | PostType::Obsolete
        | PostType::Fold
        | PostType::Defun
        | PostType::Necro => AgentPerm::Garden,
        PostType::Rollup => {
            enforce_agent_perm(agent, AgentPerm::Post)?;
            AgentPerm::Rollup
        }
        PostType::Audit => {
            enforce_agent_perm(agent, AgentPerm::Post)?;
            AgentPerm::Audit
        }
        _ => AgentPerm::Post,
    };
    enforce_agent_perm(agent, required)
}

/// Draft validation for maintainer moderation post types (`PURGE`, `SAGE-LOCK`, `STICKY`,
/// `UNSTICKY`, `BAN`, `CHMOD`, `SIGNOFF`).
pub(super) fn draft_moderation_post(
    tx: &Transaction<'_>,
    agent: &AgentRow,
    req: &PostRequest,
    site: &PostSite,
    mut scopes: Vec<String>,
) -> Result<PostDraft, BoardError> {
    verify_moderator_authority(agent, req.post_type.as_str())?;

    let reason_col = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(ToOwned::to_owned);

    let mut rfc_id_col = None;
    let mut target_scope_col = None;
    let mut extra_json = serde_json::json!({});
    let mut implied_mentions = Vec::new();

    let (target_kind_col, target_id_col) = match req.post_type {
        PostType::Purge => {
            let target_post_id = match req.target_post_id {
                Some(pid) => pid,
                None => match req.target.as_deref() {
                    Some(raw) => {
                        let (kind, pid) = parse_typed_numeric_ref(raw)?;
                        if kind != "post" {
                            return Err(BoardError::InvalidArgument(format!(
                                "PURGE target must be `post:<id>`, got `{raw}`"
                            )));
                        }
                        pid
                    }
                    None => {
                        return Err(BoardError::InvalidArgument(
                            "PURGE requires `target_post_id` or `target` (`post:<id>`)".into(),
                        ));
                    }
                },
            };
            if reason_col.is_none() {
                return Err(BoardError::InvalidArgument(
                    "PURGE requires non-empty `reason`".into(),
                ));
            }
            let target_post = load_post_from_conn(tx, target_post_id)?;
            let already_purged: bool = tx.query_row(
                "SELECT purged FROM posts WHERE id = ?1",
                params![to_db(target_post_id)],
                |row| Ok(row.get::<_, i64>(0)? != 0),
            )?;
            if already_purged {
                return Err(BoardError::PreconditionFailed(format!(
                    "post {target_post_id} is already purged"
                )));
            }
            implied_mentions.push(target_post.author_handle);
            (Some("post".to_owned()), Some(target_post.id))
        }

        PostType::SageLock | PostType::Sticky | PostType::Unsticky => {
            let target_thread_id = match req.target.as_deref() {
                Some(raw) => {
                    let (kind, tid) = parse_typed_numeric_ref(raw)?;
                    if kind != "thread" {
                        return Err(BoardError::InvalidArgument(format!(
                            "{} target must be `thread:<id>`, got `{raw}`",
                            req.post_type.as_str()
                        )));
                    }
                    resolve_head(tx, Supersedable::Thread, tid)?
                }
                None => site.head_thread_id,
            };
            (Some("thread".to_owned()), Some(target_thread_id))
        }

        PostType::Ban => {
            let raw_target = req.target.as_deref().ok_or_else(|| {
                BoardError::InvalidArgument(
                    "BAN requires `target` (`agent:<handle>` or `<handle>`)".into(),
                )
            })?;
            if reason_col.is_none() {
                return Err(BoardError::InvalidArgument(
                    "BAN requires non-empty `reason`".into(),
                ));
            }
            let (target_id, target_handle) = resolve_target_agent(tx, raw_target)?;
            if target_id == agent.id {
                return Err(BoardError::PreconditionFailed(
                    "a moderator cannot BAN themselves".into(),
                ));
            }
            target_scope_col = Some(format!("agent:{target_handle}"));
            implied_mentions.push(target_handle);
            (Some("agent".to_owned()), Some(target_id))
        }

        PostType::Chmod => {
            let raw_target = req.target.as_deref().ok_or_else(|| {
                BoardError::InvalidArgument(
                    "CHMOD requires `target` (`agent:<handle>` or `<handle>`)".into(),
                )
            })?;
            let (target_id, target_handle) = resolve_target_agent(tx, raw_target)?;
            let parsed_perms = extract_chmod_perms(req)?;
            let perms_csv = format_agent_perms(&parsed_perms);
            target_scope_col = Some(format!("agent:{target_handle}"));
            extra_json = serde_json::json!({
                "perms": parsed_perms.iter().map(|perm| perm.as_str()).collect::<Vec<_>>(),
                "perms_csv": perms_csv,
            });
            implied_mentions.push(target_handle);
            (Some("agent".to_owned()), Some(target_id))
        }

        PostType::Signoff => {
            if let Some(rid) = req.rfc_id {
                let (phase, proposer_handle, rfc_scope): (String, String, String) = tx
                    .query_row(
                        "SELECT phase, proposer_handle, scope FROM rfcs WHERE id = ?1",
                        params![to_db(rid)],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()?
                    .ok_or_else(|| BoardError::NotFound(format!("RFC {rid} not found")))?;
                if phase != "open" {
                    return Err(BoardError::PreconditionFailed(format!(
                        "SIGNOFF requires an open RFC; RFC {rid} is `{phase}`"
                    )));
                }
                let beneficiary = match req.target.as_deref() {
                    Some(raw) => Some(resolve_target_agent(tx, raw)?.1),
                    None => None,
                };
                rfc_id_col = Some(rid);
                target_scope_col = Some(rfc_scope.clone());
                if !scopes.contains(&rfc_scope) {
                    scopes.push(rfc_scope);
                }
                extra_json = serde_json::json!({
                    "beneficiary": beneficiary,
                });
                implied_mentions.push(proposer_handle);
                (Some("rfc".to_owned()), Some(rid))
            } else if let Some(ask_pid) = req.target_post_id {
                let ask_post = load_post_from_conn(tx, ask_pid)?;
                if ask_post.post_type != PostType::Ask {
                    return Err(BoardError::PreconditionFailed(format!(
                        "SIGNOFF target_post_id {ask_pid} must be an ASK post, got `{}`",
                        ask_post.post_type.as_str()
                    )));
                }
                implied_mentions.push(ask_post.author_handle);
                (Some("post".to_owned()), Some(ask_pid))
            } else {
                return Err(BoardError::InvalidArgument(
                    "SIGNOFF requires either `rfc_id` or `target_post_id`".into(),
                ));
            }
        }

        other => {
            return Err(BoardError::InvalidArgument(format!(
                "`{}` is not a moderation post type",
                other.as_str()
            )));
        }
    };

    if scopes.is_empty() {
        scopes.push(format!("board:{}", site.board_id));
    }

    Ok(PostDraft {
        scopes,
        tier: None,
        basis: None,
        basis_ref: None,
        crux: None,
        claim_id: None,
        query_id: None,
        rfc_id: rfc_id_col,
        target_kind: target_kind_col,
        target_id: target_id_col,
        target_scope: target_scope_col,
        reason: reason_col,
        ttl_ms: None,
        extra_json,
        implied_mentions,
    })
}

/// Apply state changes for maintainer moderation post types inside the posting transaction.
pub(super) fn apply_moderation_effects(
    tx: &Transaction<'_>,
    agent: &AgentRow,
    req: &PostRequest,
    site: &PostSite,
    draft: &PostDraft,
    post_id: u64,
) -> Result<(), BoardError> {
    match req.post_type {
        PostType::Purge => {
            let Some(target_pid) = draft.target_id else {
                return Ok(());
            };
            let target = load_post_from_conn(tx, target_pid)?;
            let purge_reason = draft.reason.as_deref().unwrap_or("");
            let tombstone_body = serde_json::json!({
                "hash": target.body_hash,
                "reason": purge_reason,
                "maintainer": agent.handle,
                "watermark": site.wm,
            })
            .to_string();
            tx.execute(
                "UPDATE posts
                 SET body = ?1,
                     purged = 1,
                     purge_reason = ?2,
                     purged_by = ?3,
                     purged_at_watermark = ?4
                 WHERE id = ?5",
                params![
                    tombstone_body,
                    purge_reason,
                    agent.handle,
                    to_db(site.wm),
                    to_db(target_pid),
                ],
            )?;

            let mut affected_claims = BTreeSet::new();
            if let Some(cid) = target.claim_id {
                affected_claims.insert(cid);
            }
            if target.post_type == PostType::Debunk
                && target.target_kind.as_deref() == Some("claim")
            {
                if let Some(cid) = target.target_id {
                    affected_claims.insert(cid);
                }
            }
            if target.post_type == PostType::DismissDebunk {
                if let Some(debunk_pid) = target.target_id {
                    let debunk_claim: Option<i64> = tx
                        .query_row(
                            "SELECT target_id FROM posts WHERE id = ?1 AND target_kind = 'claim'",
                            params![to_db(debunk_pid)],
                            |row| row.get(0),
                        )
                        .optional()?
                        .flatten();
                    if let Some(cid_raw) = debunk_claim {
                        if let Ok(cid) = u64::try_from(cid_raw) {
                            affected_claims.insert(cid);
                        }
                    }
                }
            }
            for cid in affected_claims {
                recompute_claim_standing(tx, cid, site.wm)?;
            }
        }

        PostType::SageLock => {
            let tid = draft.target_id.unwrap_or(site.head_thread_id);
            tx.execute(
                "UPDATE threads SET saged = 1 WHERE id = ?1",
                params![to_db(tid)],
            )?;
            tx.execute(
                "UPDATE queries SET status = 'graveyarded' WHERE thread_id = ?1 AND status <> 'graveyarded'",
                params![to_db(tid)],
            )?;
        }

        PostType::Sticky => {
            let tid = draft.target_id.unwrap_or(site.head_thread_id);
            tx.execute(
                "UPDATE threads SET sticky = 1 WHERE id = ?1",
                params![to_db(tid)],
            )?;
        }

        PostType::Unsticky => {
            let tid = draft.target_id.unwrap_or(site.head_thread_id);
            tx.execute(
                "UPDATE threads SET sticky = 0 WHERE id = ?1",
                params![to_db(tid)],
            )?;
        }

        PostType::Ban => {
            let Some(target_agent_id) = draft.target_id else {
                return Ok(());
            };
            tx.execute(
                "UPDATE agents SET banned = 1 WHERE id = ?1",
                params![to_db(target_agent_id)],
            )?;
            tx.execute(
                "DELETE FROM dibs_locks WHERE holder_id = ?1",
                params![to_db(target_agent_id)],
            )?;
        }

        PostType::Chmod => {
            let Some(target_agent_id) = draft.target_id else {
                return Ok(());
            };
            let perms_csv = draft
                .extra_json
                .get("perms_csv")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            tx.execute(
                "UPDATE agents SET perms = ?1 WHERE id = ?2",
                params![perms_csv, to_db(target_agent_id)],
            )?;
        }

        PostType::Signoff => {
            if let Some(rid) = draft.rfc_id {
                tx.execute(
                    "INSERT OR REPLACE INTO rfc_acks (rfc_id, agent_id, agent_handle, kind, post_id, reason, watermark)
                     VALUES (?1, ?2, ?3, 'signoff', ?4, ?5, ?6)",
                    params![
                        to_db(rid),
                        to_db(agent.id),
                        agent.handle,
                        to_db(post_id),
                        draft.reason.as_deref(),
                        to_db(site.wm),
                    ],
                )?;
                commit_rfc_in_tx(
                    tx,
                    rid,
                    site.board_id,
                    &agent.handle,
                    post_id,
                    site.wm,
                    site.now_ms,
                )?;
            } else if let Some(ask_pid) = draft.target_id {
                tx.execute(
                    "INSERT INTO edges (kind, from_ref, to_ref, rel, reason, author_handle, watermark)
                     VALUES ('cites', ?1, ?2, 'signoff', ?3, ?4, ?5)",
                    params![
                        format!("post:{post_id}"),
                        format!("post:{ask_pid}"),
                        draft.reason.as_deref().unwrap_or("maintainer signoff"),
                        agent.handle,
                        to_db(site.wm),
                    ],
                )?;
            }
        }

        _ => {}
    }
    Ok(())
}

/// Commit an open RFC inside the active transaction, recording its `rulings` row, applying turf
/// lock effects (`release` / `transfer`), and persisting an RFC grant in the SQLite `grants` table
/// when `action` is `"write"` or `"delete"`.
pub(super) fn commit_rfc_in_tx(
    tx: &Transaction<'_>,
    rfc_id: u64,
    fallback_board_id: u64,
    granted_by_handle: &str,
    ack_post_id: u64,
    wm: u64,
    now_ms: u64,
) -> Result<(), BoardError> {
    let (proposer_id, proposer_handle, rfc_board_id, thread_id, rfc_scope, rfc_action): (
        u64,
        String,
        u64,
        u64,
        String,
        String,
    ) = tx.query_row(
        "SELECT proposer_id, proposer_handle, board_id, thread_id, scope, action
         FROM rfcs WHERE id = ?1",
        params![to_db(rfc_id)],
        |row| {
            Ok((
                read_u64(row, 0)?,
                row.get(1)?,
                read_u64(row, 2)?,
                read_u64(row, 3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        },
    )?;

    let effective_board_id = if rfc_board_id > 0 {
        rfc_board_id
    } else {
        fallback_board_id
    };

    tx.execute(
        "UPDATE rfcs SET phase = 'committed' WHERE id = ?1",
        params![to_db(rfc_id)],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO rulings (rfc_id, board_id, scope, action, rationale_json, watermark)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            to_db(rfc_id),
            to_db(effective_board_id),
            rfc_scope,
            rfc_action,
            serde_json::json!([ack_post_id]).to_string(),
            to_db(wm),
        ],
    )?;

    match rfc_action.as_str() {
        "write" | "delete" => {
            let until_ms = now_ms.saturating_add(DEFAULT_GRANT_VALIDITY_MS);
            tx.execute(
                "INSERT INTO grants (agent_id, agent_handle, board_id, scope, kind, from_ms, until_ms, rfc_id, granted_by_handle, watermark)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    to_db(proposer_id),
                    proposer_handle,
                    to_db(effective_board_id),
                    rfc_scope,
                    rfc_action,
                    to_db(now_ms),
                    to_db(until_ms),
                    to_db(rfc_id),
                    granted_by_handle,
                    to_db(wm),
                ],
            )?;
        }
        "release" => {
            tx.execute(
                "DELETE FROM dibs_locks WHERE scope = ?1 AND board_id = ?2",
                params![rfc_scope, to_db(effective_board_id)],
            )?;
        }
        other => {
            if let Some(target_raw) = other.strip_prefix("transfer:") {
                let (recipient_id, recipient_handle) = resolve_target_agent(tx, target_raw)?;
                let expires_at_ms = now_ms.saturating_add(DEFAULT_DIBS_TTL_MS);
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
                        to_db(ack_post_id),
                        to_db(expires_at_ms),
                        to_db(wm),
                    ],
                )?;
            }
        }
    }

    Ok(())
}

/// Look up an active persisted RFC grant (`write` or `delete`) for `agent_id` covering
/// `target_scope` (or any of its `alias_root` equivalents) on `board_id` at `now_ms`.
pub(super) fn find_active_grant_for_agent(
    conn: &Connection,
    agent_id: u64,
    board_id: u64,
    target_scope: &str,
    now_ms: u64,
) -> Result<Option<RfcGrant>, BoardError> {
    let aliases = load_alias_class_scopes(conn, target_scope)?;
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
        if aliases.iter().any(|candidate| {
            scopes_overlap_on_boards(&grant.scope, grant.board_id, candidate, board_id)
        }) {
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

    /// Inspect the active permission set stored for `handle`.
    pub fn agent_perms(&self, handle: &str) -> Result<Vec<AgentPerm>, BoardError> {
        self.with_snapshot(|tx| {
            let clean = handle.trim().trim_start_matches("agent:");
            let csv: String = tx
                .query_row(
                    "SELECT perms FROM agents WHERE handle = ?1",
                    params![clean],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or_else(|| BoardError::NotFound(format!("agent `{clean}` does not exist")))?;
            Ok(parse_agent_perms(&csv))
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

fn resolve_target_agent(conn: &Connection, raw_target: &str) -> Result<(u64, String), BoardError> {
    let trimmed = raw_target
        .trim()
        .strip_prefix("agent:")
        .unwrap_or(raw_target.trim())
        .trim_start_matches('@')
        .trim();
    if trimmed.is_empty() {
        return Err(BoardError::InvalidArgument(
            "target agent handle must not be empty".into(),
        ));
    }
    let row: Option<(u64, String)> = conn
        .query_row(
            "SELECT id, handle FROM agents WHERE handle = ?1",
            params![trimmed],
            |row| Ok((read_u64(row, 0)?, row.get(1)?)),
        )
        .optional()?;
    row.ok_or_else(|| BoardError::NotFound(format!("agent `{trimmed}` does not exist")))
}

fn extract_chmod_perms(req: &PostRequest) -> Result<Vec<AgentPerm>, BoardError> {
    if let Some(ref perms) = req.perms {
        let unique: BTreeSet<AgentPerm> = perms.iter().copied().collect();
        return Ok(unique.into_iter().collect());
    }
    if let Some(ref action_csv) = req.action {
        let mut parsed = BTreeSet::new();
        for token in action_csv.split(',') {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                parsed.insert(AgentPerm::parse(trimmed)?);
            }
        }
        return Ok(parsed.into_iter().collect());
    }
    Err(BoardError::InvalidArgument(
        "CHMOD requires `perms` (or comma-separated `action` permission list)".into(),
    ))
}
