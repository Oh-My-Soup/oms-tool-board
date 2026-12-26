//! Maintainer moderation post types (`PURGE`, `SAGE-LOCK`, `STICKY`, `UNSTICKY`, `BAN`, `CHMOD`,
//! `SIGNOFF`), persisted RFC `grants` table, agent permissions, and per-tripcode rate/budget
//! enforcement (`CS-37`).

mod budget;
mod rfc;

use std::collections::BTreeSet;

use ed25519_dalek::VerifyingKey;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

pub(super) use self::rfc::{
    RfcCommitContext, commit_rfc_in_tx, find_active_grant_for_agent,
    rfc_requires_moderator_signoff, validate_rfc_action,
};
pub use self::{
    budget::{
        DEFAULT_RATE_LIMIT_MAX_POSTS, DEFAULT_RATE_LIMIT_WINDOW_MS,
        MAX_RATE_LIMIT_EVENTS_PER_AGENT, TripcodeBudget, TripcodeRateLimitConfig,
    },
    rfc::{DEFAULT_GRANT_VALIDITY_MS, RfcGrant},
};
use crate::board::{
    claim::recompute_claim_standing,
    error::BoardError,
    identity::derive_tripcode_handle,
    memory::purge_post_memory,
    post::{
        PostRequest,
        draft::{PostDraft, PostSite},
        load_post_from_conn, parse_typed_numeric_ref,
    },
    post_type::PostType,
    scope::is_lockable_scope,
    store::{AgentRow, BoardStore, read_u64, to_db},
    supersession::{Supersedable, resolve_head},
};

/// Capability flags governed by maintainer `CHMOD` posts.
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

/// Enforce sliding-window rate limits and optional finite budget for `agent` inside a mutation
/// transaction (`CS-37`).
pub(super) fn enforce_and_record_tripcode_budget(
    tx: &Transaction<'_>,
    agent: &AgentRow,
    defaults: TripcodeRateLimitConfig,
    wm: u64,
    now_ms: u64,
) -> Result<(), BoardError> {
    budget::enforce_and_record_tripcode_budget(tx, agent, defaults, wm, now_ms)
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
    let lifts_as_moderator = post_type == PostType::Unhalt && agent.is_moderator;
    if post_type.is_moderation() || lifts_as_moderator {
        return verify_moderator_authority(agent, post_type.as_str());
    }
    let required = match post_type {
        PostType::Dibs
        | PostType::ExtendDibs
        | PostType::DropDibs
        | PostType::Concern
        | PostType::Rfc
        | PostType::Lgtm
        | PostType::Nack
        | PostType::Halt
        | PostType::Unhalt => AgentPerm::Turf,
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
            let already_purged: bool = tx
                .query_row(
                    "SELECT purged FROM posts WHERE id = ?1",
                    params![to_db(target_post_id)],
                    |row| Ok(row.get::<_, i64>(0)? != 0),
                )
                .optional()?
                .ok_or_else(|| {
                    BoardError::NotFound(format!("post {target_post_id} does not exist"))
                })?;
            if already_purged {
                return Err(BoardError::PreconditionFailed(format!(
                    "post {target_post_id} is already purged"
                )));
            }
            let target_post = load_post_from_conn(tx, target_post_id)?;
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
                let (phase, proposer_handle, rfc_scope, rfc_action): (
                    String,
                    String,
                    String,
                    String,
                ) = tx
                    .query_row(
                        "SELECT phase, proposer_handle, scope, action FROM rfcs WHERE id = ?1",
                        params![to_db(rid)],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()?
                    .ok_or_else(|| BoardError::NotFound(format!("RFC {rid} not found")))?;
                if phase != "open" {
                    return Err(BoardError::PreconditionFailed(format!(
                        "SIGNOFF requires an open RFC; RFC {rid} is `{phase}`"
                    )));
                }
                if let Some(transfer_target) = rfc_action.strip_prefix("transfer:") {
                    if !is_lockable_scope(&rfc_scope) {
                        return Err(BoardError::PreconditionFailed(format!(
                            "RFC transfer scope `{rfc_scope}` is not lockable"
                        )));
                    }
                    let _ = resolve_target_agent(tx, transfer_target)?;
                }
                let beneficiary = match req.target.as_deref() {
                    Some(raw) => Some(resolve_target_agent(tx, raw)?),
                    None => None,
                };
                rfc_id_col = Some(rid);
                target_scope_col = Some(rfc_scope.clone());
                if !scopes.contains(&rfc_scope) {
                    scopes.push(rfc_scope);
                }
                extra_json = match &beneficiary {
                    Some((ben_id, ben_handle)) => {
                        implied_mentions.push(ben_handle.clone());
                        serde_json::json!({
                            "beneficiary_id": ben_id,
                            "beneficiary": ben_handle,
                        })
                    }
                    None => serde_json::json!({
                        "beneficiary": serde_json::Value::Null,
                    }),
                };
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
            purge_post_memory(tx, target_pid)?;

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
                    let active_dismissals: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM posts
                         WHERE post_type = 'DISMISS-DEBUNK'
                           AND target_kind = 'post'
                           AND target_id = ?1
                           AND purged = 0
                           AND obsoleted_by_id IS NULL",
                        params![to_db(debunk_pid)],
                        |row| row.get(0),
                    )?;
                    if active_dismissals == 0 {
                        tx.execute(
                            "UPDATE posts SET dismissed = 0 WHERE id = ?1",
                            params![to_db(debunk_pid)],
                        )?;
                    }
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
                let beneficiary = match (
                    draft
                        .extra_json
                        .get("beneficiary_id")
                        .and_then(serde_json::Value::as_u64),
                    draft
                        .extra_json
                        .get("beneficiary")
                        .and_then(serde_json::Value::as_str),
                ) {
                    (Some(ben_id), Some(ben_handle)) => Some((ben_id, ben_handle.to_owned())),
                    (None, Some(ben_handle)) => Some(resolve_target_agent(tx, ben_handle)?),
                    _ => None,
                };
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
                    &RfcCommitContext {
                        rfc_id: rid,
                        fallback_board_id: site.board_id,
                        committer: agent,
                        via_signoff: true,
                        beneficiary,
                        ack_post_id: post_id,
                        wm: site.wm,
                        prev_wm: site.prev_wm,
                        now_ms: site.now_ms,
                    },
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

impl BoardStore {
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
