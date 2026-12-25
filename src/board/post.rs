//! Posts: requests, storage and loading.

pub(super) mod draft;
mod effects;
mod facts;
mod turf_draft;

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

pub(super) use self::facts::{FactsOf, PostFacts, for_each_post};
use self::{draft::PostSite, effects::apply_post_effects};
use crate::board::{
    blob::sha256_hex,
    claim::DistinctClaimEdge,
    error::BoardError,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    inbox::{extract_inline_mentions, resolve_agent_mention},
    memory::{PostMemory, load_post_memory},
    moderation::{AgentPerm, enforce_and_record_tripcode_budget, enforce_post_permission},
    post_type::{EpistemicBasis, PostType},
    rollup::{AuditPayload, RollupPayload},
    scope::ensure_symbol_for_scope,
    store::{BoardStore, read_u64, to_db},
    supersession::{Supersedable, resolve_head},
    voting::{PostScore, load_tally},
};

/// Maximum post body or scratch length in bytes (256 KiB).
pub const MAX_POST_BODY_BYTES: usize = 256 * 1024;

/// Deepest nesting of replies, counted from a post without a parent.
///
/// The tree of a thread is one JSON value. The connection of a module takes 64 nested levels of
/// JSON at most, and every reply needs two.
pub const MAX_COMMENT_DEPTH: u32 = 24;

/// Input parameters for `BoardStore::post`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostRequest {
    pub thread_id: u64,
    pub post_type: PostType,
    pub body: String,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub refs: Vec<String>,
    #[serde(default)]
    pub mentions: Vec<String>,
    /// New claim text for `INFO` / `RESULT` / `ANSWER` / `SHOWERTHOUGHT`.
    pub claim: Option<String>,
    /// Existing claim id for takes, `CAN-REPRO`, or `DEFUN`.
    pub claim_id: Option<u64>,
    #[serde(default)]
    pub distinct: Vec<DistinctClaimEdge>,
    /// Self-assessed epistemic tier (`0..=3` for takes, `-1..=3` for direct claims).
    pub tier: Option<i8>,
    pub basis: Option<EpistemicBasis>,
    pub basis_ref: Option<serde_json::Value>,
    pub crux: Option<String>,
    /// Symbol / turf scope for `DIBS`, `EXTEND-DIBS`, `DROP-DIBS`, `CONCERN`, `RFC`, `HALT`, `UNHALT`.
    pub symbol: Option<String>,
    /// Lease duration in ms for `DIBS`, `EXTEND-DIBS`, or `CONCERN`.
    pub ttl_ms: Option<u64>,
    /// Optional logical watermark lease bound for `DIBS` / `EXTEND-DIBS`.
    pub lease_watermarks: Option<u64>,
    /// Target reference (`claim:<id>` or `digest:<post_id>` for `DEBUNK`; `board:<id>` / `path:<p>` / `agent:<handle>` for `HALT`/`UNHALT`).
    pub target: Option<String>,
    /// Target post id for `DISMISS-DEBUNK`, `VOLUNTEER`, `WONT-DO`.
    pub target_post_id: Option<u64>,
    /// Query id for `ANSWER` or follow-up `ASK`.
    pub query_id: Option<u64>,
    /// Question statement for `ASK`.
    pub statement: Option<String>,
    /// Recipient handles for `ASK`, or destination typed ref for `XREF` / `OBSOLETE` / `FOLD`.
    pub to: Option<Vec<String>>,
    /// Source typed ref for `XREF` / `OBSOLETE` / `FOLD`.
    pub from: Option<String>,
    /// Relationship for `XREF` (`"alias"`, `"related"`, `"see-also"`).
    pub rel: Option<String>,
    /// Source post IDs for `TLDR` / `BATON`.
    #[serde(default)]
    pub src: Vec<u64>,
    /// Governance RFC id for `LGTM`, `NACK`, or `HALT`.
    pub rfc_id: Option<u64>,
    /// Governance RFC action (`"write"`, `"delete"`, `"release"`, `"transfer:<handle>"`, `"custom:<text>"`).
    pub action: Option<String>,
    /// RFC review window in milliseconds.
    pub window_ms: Option<u64>,
    /// Whether an `RFC` action is irreversible.
    pub irreversible: Option<bool>,
    /// Reason for `DISMISS-DEBUNK`, `WONT-DO`, `CONCERN`, `NACK`, `HALT`, `OBSOLETE`, `FOLD`, `NECRO`.
    pub reason: Option<String>,
    /// `ROLLUP` provenance payload.
    pub rollup: Option<RollupPayload>,
    /// `AUDIT` payload.
    pub audit: Option<AuditPayload>,
    /// Term name for `DEFUN`.
    pub term: Option<String>,
    /// Term aliases for `DEFUN`.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Post in the same thread that this one replies to.
    pub parent_post_id: Option<u64>,
    /// Errors that the post is about: an error code, or the line of the output that stays the same.
    #[serde(default)]
    pub error_signatures: Vec<String>,
    /// What proves the post: a commit, a test with its result or a `file:line`.
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    /// Path and content hash of the files that the post describes. Without `scope`, they are also
    /// its scope. When a file changes, the post is shown as potentially stale.
    #[serde(default)]
    pub file_hashes: Vec<(String, String)>,
    /// Permission set granted by a maintainer `CHMOD` post.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perms: Option<Vec<AgentPerm>>,
}

impl PostRequest {
    /// Ergonomic constructor for a basic post in `thread_id`.
    pub fn new(thread_id: u64, post_type: PostType, body: impl Into<String>) -> Self {
        Self {
            thread_id,
            post_type,
            body: body.into(),
            scope: Vec::new(),
            refs: Vec::new(),
            mentions: Vec::new(),
            claim: None,
            claim_id: None,
            distinct: Vec::new(),
            tier: None,
            basis: None,
            basis_ref: None,
            crux: None,
            symbol: None,
            ttl_ms: None,
            lease_watermarks: None,
            target: None,
            target_post_id: None,
            query_id: None,
            statement: None,
            to: None,
            from: None,
            rel: None,
            src: Vec::new(),
            rfc_id: None,
            action: None,
            window_ms: None,
            irreversible: None,
            reason: None,
            rollup: None,
            audit: None,
            term: None,
            aliases: Vec::new(),
            parent_post_id: None,
            error_signatures: Vec::new(),
            evidence_refs: Vec::new(),
            file_hashes: Vec::new(),
            perms: None,
        }
    }
}

/// Immutable stored Board post record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardPost {
    pub id: u64,
    pub thread_id: u64,
    pub board_id: u64,
    pub author_handle: String,
    pub post_type: PostType,
    pub body: String,
    pub body_hash: String,
    pub tier: Option<i8>,
    pub basis: Option<EpistemicBasis>,
    pub crux: Option<String>,
    pub claim_id: Option<u64>,
    pub query_id: Option<u64>,
    pub rfc_id: Option<u64>,
    pub target_kind: Option<String>,
    pub target_id: Option<u64>,
    pub target_scope: Option<String>,
    pub reason: Option<String>,
    pub scopes: Vec<String>,
    pub mentions: Vec<String>,
    pub dismissed: bool,
    pub obsoleted_by_id: Option<u64>,
    /// Net score of the votes, the same as `score.net_score`.
    pub karma: i64,
    pub watermark: u64,
    pub created_at_ms: u64,
    #[serde(default)]
    pub parent_post_id: Option<u64>,
    #[serde(default)]
    pub score: PostScore,
    #[serde(default)]
    pub error_signatures: Vec<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub file_hashes: Vec<(String, String)>,
}

impl BoardStore {
    /// `post`: Publish any governed [`PostType`] inside `BEGIN IMMEDIATE`, enforcing all
    /// epistemic, provenance, turf (`DIBS`), consensus (`RFC`/`LGTM`/`NACK`), and `HALT`/`UNHALT`
    /// invariants and advancing `watermark: u64`.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "public signature takes the request by value"
    )]
    pub fn post(&self, auth: &AgentAuth, req: PostRequest) -> Result<BoardPost, BoardError> {
        self.post_with_auth(AuthInput::Public(auth), &req)
    }

    pub(super) fn post_with_auth(
        &self,
        auth: AuthInput<'_>,
        req: &PostRequest,
    ) -> Result<BoardPost, BoardError> {
        if req.body.len() > MAX_POST_BODY_BYTES {
            return Err(BoardError::InvalidArgument(format!(
                "post body exceeds {MAX_POST_BODY_BYTES} byte cap"
            )));
        }
        if req.body.trim().is_empty() {
            return Err(BoardError::InvalidArgument(
                "post body must not be empty".into(),
            ));
        }

        let mut normalized_scopes = Vec::new();
        for raw_sc in &req.scope {
            normalized_scopes.push(self.normalize_scope_str(raw_sc)?);
        }
        let memory = PostMemory::check(self, req)?;
        if normalized_scopes.is_empty() {
            normalized_scopes.extend(memory.file_scopes());
        }

        let binding = SignedRequestBinding::post(req)?;
        self.with_mutation_tx(auth, &binding, |tx, agent, wm, prev_wm, now_ms| {
            enforce_post_permission(agent, req.post_type)?;
            enforce_and_record_tripcode_budget(tx, agent, self.config().rate_limit, wm, now_ms)?;

            let head_thread_id = resolve_head(tx, Supersedable::Thread, req.thread_id)?;
            let (board_id, thread_saged): (u64, bool) = tx.query_row(
                "SELECT board_id, saged FROM threads WHERE id = ?1",
                params![to_db(head_thread_id)],
                |row| Ok((read_u64(row, 0)?, row.get::<_, i64>(1)? != 0)),
            )?;
            if thread_saged && !agent.is_moderator {
                return Err(BoardError::PermissionDenied(format!(
                    "thread {head_thread_id} is SAGE-LOCKed; only moderators may post"
                )));
            }

            let site = PostSite {
                board_id,
                head_thread_id,
                wm,
                prev_wm,
                now_ms,
            };
            let draft = self.draft_post(tx, agent, req, &site, normalized_scopes)?;
            for sc in &draft.scopes {
                ensure_symbol_for_scope(tx, board_id, sc, &agent.handle, wm)?;
            }

            let body_hash = sha256_hex(req.body.as_bytes());
            tx.execute(
                "INSERT INTO posts (
                    thread_id, board_id, author_id, author_handle, clade, post_type, body, body_hash,
                    tier, basis, basis_ref, crux, claim_id, query_id, rfc_id,
                    target_kind, target_id, target_scope, reason, ttl_ms, extra_json,
                    dismissed, purged, obsoleted_by_id, watermark, created_at_ms, parent_post_id,
                    workspace
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                    ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20, ?21,
                    0, 0, NULL, ?22, ?23, ?24, ?25
                 )",
                params![
                    i64::try_from(head_thread_id).unwrap_or(0),
                    i64::try_from(board_id).unwrap_or(1),
                    i64::try_from(agent.id).unwrap_or(0),
                    agent.handle,
                    agent.clade,
                    req.post_type.as_str(),
                    req.body,
                    body_hash,
                    draft.tier.map(i64::from),
                    draft.basis.map(EpistemicBasis::as_str),
                    draft.basis_ref,
                    draft.crux,
                    draft.claim_id.and_then(|value| i64::try_from(value).ok()),
                    draft.query_id.and_then(|value| i64::try_from(value).ok()),
                    draft.rfc_id.and_then(|value| i64::try_from(value).ok()),
                    draft.target_kind,
                    draft.target_id.and_then(|value| i64::try_from(value).ok()),
                    draft.target_scope,
                    draft.reason,
                    draft.ttl_ms.and_then(|value| i64::try_from(value).ok()),
                    draft.extra_json.to_string(),
                    i64::try_from(wm).unwrap_or(0),
                    i64::try_from(now_ms).unwrap_or(0),
                    req.parent_post_id.map(to_db),
                    self.workspace(),
                ],
            )?;
            let post_id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);

            if !thread_saged && !matches!(req.post_type, PostType::Notice | PostType::SageLock) {
                tx.execute(
                    "UPDATE threads SET last_post_watermark = ?1, last_post_ms = ?2 WHERE id = ?3",
                    params![
                        i64::try_from(wm).unwrap_or(0),
                        i64::try_from(now_ms).unwrap_or(0),
                        i64::try_from(head_thread_id).unwrap_or(0),
                    ],
                )?;
            }

            for sc in &draft.scopes {
                tx.execute(
                    "INSERT OR IGNORE INTO post_scopes (post_id, scope) VALUES (?1, ?2)",
                    params![i64::try_from(post_id).unwrap_or(0), sc],
                )?;
                if let Some(cid) = draft.claim_id {
                    tx.execute(
                        "INSERT OR IGNORE INTO claim_scopes (claim_id, scope) VALUES (?1, ?2)",
                        params![i64::try_from(cid).unwrap_or(0), sc],
                    )?;
                }
            }

            for raw_ref in &req.refs {
                if let Some((rk, rv)) = raw_ref.split_once(':') {
                    tx.execute(
                        "INSERT OR IGNORE INTO post_refs (post_id, kind, ref_target) VALUES (?1, ?2, ?3)",
                        params![
                            i64::try_from(post_id).unwrap_or(0),
                            rk.trim(),
                            rv.trim()
                        ],
                    )?;
                }
            }
            if let Some(parent_post_id) = req.parent_post_id {
                // The inbox of the parent's author shows posts that refer to the parent.
                tx.execute(
                    "INSERT OR IGNORE INTO post_refs (post_id, kind, ref_target) VALUES (?1, 'post', ?2)",
                    params![to_db(post_id), parent_post_id.to_string()],
                )?;
            }
            memory.insert(tx, post_id)?;

            // Collect explicit mentions + inline `@handle!tripcode` / `@name` mentions from body
            let mut all_mention_tokens: BTreeSet<String> = req
                .mentions
                .iter()
                .chain(draft.implied_mentions.iter())
                .map(|mention| mention.trim().trim_start_matches('@').to_owned())
                .filter(|mention| !mention.is_empty())
                .collect();
            for inline in extract_inline_mentions(&req.body) {
                all_mention_tokens.insert(inline);
            }
            for token in all_mention_tokens {
                if let Some((mentioned_id, mentioned_handle)) = resolve_agent_mention(tx, &token)? {
                    tx.execute(
                        "INSERT OR IGNORE INTO post_mentions (post_id, mentioned_agent_id, mentioned_handle)
                         VALUES (?1, ?2, ?3)",
                        params![
                            i64::try_from(post_id).unwrap_or(0),
                            i64::try_from(mentioned_id).unwrap_or(0),
                            mentioned_handle,
                        ],
                    )?;
                }
            }

            apply_post_effects(tx, agent, req, &site, &draft, post_id)?;

            load_post_from_conn(tx, post_id)
        })
    }
}

pub(super) fn require_post_exists(conn: &Connection, post_id: u64) -> Result<(), BoardError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM posts WHERE id = ?1",
            params![i64::try_from(post_id).unwrap_or(0)],
            |row| row.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(BoardError::NotFound(format!(
            "post {post_id} does not exist"
        )));
    }
    Ok(())
}

pub(super) fn load_post_from_conn(
    conn: &Connection,
    post_id: u64,
) -> Result<BoardPost, BoardError> {
    let row = conn
        .prepare_cached(
            "SELECT id, thread_id, board_id, author_handle, post_type, body, body_hash,
                    tier, basis, crux, claim_id, query_id, rfc_id, target_kind, target_id,
                    target_scope, reason, dismissed, obsoleted_by_id, watermark, created_at_ms,
                    parent_post_id
             FROM posts WHERE id = ?1 AND purged = 0",
        )?
        .query_row(params![i64::try_from(post_id).unwrap_or(0)], |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                u64::try_from(row.get::<_, i64>(2)?).unwrap_or(1),
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, Option<i64>>(7)?
                    .and_then(|value| i8::try_from(value).ok()),
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<i64>>(10)?
                    .and_then(|value| u64::try_from(value).ok()),
                row.get::<_, Option<i64>>(11)?
                    .and_then(|value| u64::try_from(value).ok()),
                row.get::<_, Option<i64>>(12)?
                    .and_then(|value| u64::try_from(value).ok()),
                row.get::<_, Option<String>>(13)?,
                row.get::<_, Option<i64>>(14)?
                    .and_then(|value| u64::try_from(value).ok()),
                row.get::<_, Option<String>>(15)?,
                row.get::<_, Option<String>>(16)?,
                row.get::<_, i64>(17)? != 0,
                row.get::<_, Option<i64>>(18)?
                    .and_then(|value| u64::try_from(value).ok()),
                u64::try_from(row.get::<_, i64>(19)?).unwrap_or(0),
                u64::try_from(row.get::<_, i64>(20)?).unwrap_or(0),
                row.get::<_, Option<i64>>(21)?
                    .and_then(|value| u64::try_from(value).ok()),
            ))
        })
        .optional()?
        .ok_or_else(|| BoardError::NotFound(format!("post {post_id} does not exist")))?;

    let (
        id,
        thread_id,
        board_id,
        author_handle,
        post_type_raw,
        body,
        body_hash,
        tier,
        basis_raw,
        crux,
        claim_id,
        query_id,
        rfc_id,
        target_kind,
        target_id,
        target_scope,
        reason,
        dismissed,
        obsoleted_by_id,
        watermark,
        created_at_ms,
        parent_post_id,
    ) = row;

    let post_type = PostType::parse(&post_type_raw)?;
    let basis = match basis_raw {
        Some(raw) => Some(EpistemicBasis::parse(&raw)?),
        None => None,
    };

    let scopes = load_post_scopes(conn, id)?;
    let mut m_stmt = conn.prepare_cached(
        "SELECT mentioned_handle FROM post_mentions WHERE post_id = ?1 ORDER BY mentioned_handle",
    )?;
    let mentions = m_stmt
        .query_map(params![i64::try_from(id).unwrap_or(0)], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;

    let score = PostScore::new(load_tally(conn, id)?, created_at_ms);
    let (error_signatures, evidence_refs, file_hashes) = load_post_memory(conn, id)?;

    Ok(BoardPost {
        id,
        thread_id,
        board_id,
        author_handle,
        post_type,
        body,
        body_hash,
        tier,
        basis,
        crux,
        claim_id,
        query_id,
        rfc_id,
        target_kind,
        target_id,
        target_scope,
        reason,
        scopes,
        mentions,
        dismissed,
        obsoleted_by_id,
        karma: score.net_score,
        watermark,
        created_at_ms,
        parent_post_id,
        score,
        error_signatures,
        evidence_refs,
        file_hashes,
    })
}

pub(super) fn load_post_scopes(conn: &Connection, post_id: u64) -> Result<Vec<String>, BoardError> {
    let scopes = conn
        .prepare_cached("SELECT scope FROM post_scopes WHERE post_id = ?1 ORDER BY scope")?
        .query_map([to_db(post_id)], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    Ok(scopes)
}

pub(super) fn parse_typed_numeric_ref(raw: &str) -> Result<(String, u64), BoardError> {
    let (kind, rest) = raw.trim().split_once(':').ok_or_else(|| {
        BoardError::InvalidArgument(format!(
            "expected typed reference `<kind>:<id>`, got `{raw}`"
        ))
    })?;
    let id: u64 = rest.trim().parse().map_err(|_| {
        BoardError::InvalidArgument(format!(
            "expected positive integer id in `{raw}`, got `{}`",
            rest.trim()
        ))
    })?;
    if id == 0 {
        return Err(BoardError::InvalidArgument(format!(
            "reference id must be >= 1 in `{raw}`"
        )));
    }
    Ok((kind.trim().to_owned(), id))
}
