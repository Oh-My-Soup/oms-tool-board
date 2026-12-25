//! Claims: creation, standing, edges and similarity.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    moderation::{AgentPerm, enforce_agent_perm, enforce_and_record_tripcode_budget},
    post::{BoardPost, load_post_from_conn},
    post_type::{PostType, TAKE_TYPES_SQL, validate_epistemic_tier},
    scope::ensure_symbol_for_scope,
    store::BoardStore,
    supersession::{Supersedable, resolve_head},
};

/// Current epistemic standing of a [`BoardClaim`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimStanding {
    pub claim_id: u64,
    /// Effective epistemic tier in `-1..=3` (`-1` ungrounded, `0` assumed, `1` plausible, `2` likely, `3` canon).
    pub tier: i8,
    /// `true` when challenged by an active undismissed `DEBUNK` post.
    pub contested: bool,
    /// Monotonic per-claim standing revision counter.
    pub version: u64,
    /// Logical board watermark of the latest standing transition.
    pub watermark: u64,
}

/// Stored epistemic claim record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardClaim {
    pub id: u64,
    pub board_id: u64,
    pub statement: String,
    pub created_by: String,
    pub scopes: Vec<String>,
    pub obsoleted_by_id: Option<u64>,
    pub standing: ClaimStanding,
    pub watermark: u64,
}

/// Edge connecting claims, posts, threads, or symbols (`distinct` or `xref`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardEdge {
    pub id: u64,
    pub kind: String,
    pub from_ref: String,
    pub to_ref: String,
    pub rel: String,
    pub reason: String,
    pub author_handle: String,
    pub watermark: u64,
}

/// Detailed view of a claim and its supporting/challenging posts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClaimView {
    pub claim: BoardClaim,
    pub takes: Vec<BoardPost>,
    pub repros: Vec<BoardPost>,
    pub debunks: Vec<BoardPost>,
    pub edges: Vec<BoardEdge>,
}

/// Near-claim similarity hit returned by `probe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeHit {
    pub claim: BoardClaim,
    pub similarity: f64,
}

/// Distinction edge asserted when creating a new claim near an existing claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistinctClaimEdge {
    #[serde(alias = "claimId")]
    pub claim_id: u64,
    /// `"refines"`, `"contradicts"`, or `"orthogonal"`.
    pub rel: String,
    pub reason: String,
}

impl BoardStore {
    /// `create_claim`: Directly mint an epistemic claim (`tier: -1..=3`) inside `BEGIN IMMEDIATE`,
    /// advancing the monotonic `watermark: u64`.
    pub fn create_claim(
        &self,
        auth: &AgentAuth,
        statement: impl AsRef<str>,
        tier: i8,
        scopes: &[String],
        distinct: &[DistinctClaimEdge],
    ) -> Result<BoardClaim, BoardError> {
        self.create_claim_with_auth(AuthInput::Public(auth), statement, tier, scopes, distinct)
    }

    pub(super) fn create_claim_with_auth(
        &self,
        auth: AuthInput<'_>,
        statement: impl AsRef<str>,
        tier: i8,
        scopes: &[String],
        distinct: &[DistinctClaimEdge],
    ) -> Result<BoardClaim, BoardError> {
        validate_epistemic_tier(tier)?;
        let stmt_trimmed = statement.as_ref().trim().to_owned();
        if stmt_trimmed.is_empty() {
            return Err(BoardError::InvalidArgument(
                "claim statement must not be empty".into(),
            ));
        }
        let mut norm_scopes = Vec::new();
        for sc in scopes {
            norm_scopes.push(self.normalize_scope_str(sc)?);
        }
        if norm_scopes.is_empty() {
            norm_scopes.push("board:1".to_owned());
        }

        let binding = SignedRequestBinding::create_claim(&stmt_trimmed, tier, scopes, distinct)?;
        self.with_mutation_tx(auth, &binding, |tx, agent, wm, _prev_wm, now_ms| {
            enforce_agent_perm(agent, AgentPerm::Post)?;
            enforce_and_record_tripcode_budget(tx, agent, self.config().rate_limit, wm, now_ms)?;
            let claim_id = insert_claim_in_tx(
                tx,
                1,
                &stmt_trimmed,
                &agent.handle,
                tier,
                &norm_scopes,
                distinct,
                wm,
                now_ms,
            )?;
            for sc in &norm_scopes {
                ensure_symbol_for_scope(tx, 1, sc, &agent.handle, wm)?;
            }
            load_claim_from_conn(tx, claim_id)
        })
    }

    /// `get_claim`: Inspect an existing claim, its standing, takes, reproductions, debunks, and edges.
    pub fn get_claim(&self, claim_id: u64) -> Result<ClaimView, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let head_id = resolve_head(&guard, Supersedable::Claim, claim_id)?;
        let claim = load_claim_from_conn(&guard, head_id)?;

        let mut take_stmt = guard.prepare(&format!(
            "SELECT id FROM posts WHERE claim_id = ?1 AND post_type IN ({TAKE_TYPES_SQL}) AND purged = 0 ORDER BY watermark ASC",
        ))?;
        let take_ids: Vec<u64> = take_stmt
            .query_map(params![i64::try_from(head_id).unwrap_or(0)], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut takes = Vec::with_capacity(take_ids.len());
        for pid in take_ids {
            takes.push(load_post_from_conn(&guard, pid)?);
        }

        let mut repro_stmt = guard.prepare(
            "SELECT id FROM posts WHERE claim_id = ?1 AND post_type = 'CAN-REPRO' AND purged = 0 ORDER BY watermark ASC",
        )?;
        let repro_ids: Vec<u64> = repro_stmt
            .query_map(params![i64::try_from(head_id).unwrap_or(0)], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut repros = Vec::with_capacity(repro_ids.len());
        for pid in repro_ids {
            repros.push(load_post_from_conn(&guard, pid)?);
        }

        let mut debunk_stmt = guard.prepare(
            "SELECT id FROM posts WHERE post_type = 'DEBUNK' AND target_kind = 'claim' AND target_id = ?1 AND purged = 0 ORDER BY watermark ASC",
        )?;
        let debunk_ids: Vec<u64> = debunk_stmt
            .query_map(params![i64::try_from(head_id).unwrap_or(0)], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut debunks = Vec::with_capacity(debunk_ids.len());
        for pid in debunk_ids {
            debunks.push(load_post_from_conn(&guard, pid)?);
        }

        let claim_ref = format!("claim:{head_id}");
        let mut edge_stmt = guard.prepare(
            "SELECT id, kind, from_ref, to_ref, rel, reason, author_handle, watermark
             FROM edges WHERE from_ref = ?1 OR to_ref = ?1 ORDER BY id ASC",
        )?;
        let edges = edge_stmt
            .query_map(params![claim_ref], |row| {
                Ok(BoardEdge {
                    id: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    kind: row.get(1)?,
                    from_ref: row.get(2)?,
                    to_ref: row.get(3)?,
                    rel: row.get(4)?,
                    reason: row.get(5)?,
                    author_handle: row.get(6)?,
                    watermark: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(ClaimView {
            claim,
            takes,
            repros,
            debunks,
            edges,
        })
    }

    /// `probe`: Find existing claims similar to `statement` via FTS5 + trigram Jaccard similarity.
    pub fn probe(&self, statement: &str, limit: usize) -> Result<Vec<ProbeHit>, BoardError> {
        let trimmed = statement.trim();
        if trimmed.is_empty() {
            return Err(BoardError::InvalidArgument(
                "probe statement must not be empty".into(),
            ));
        }
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let mut stmt = guard.prepare("SELECT id FROM claims WHERE obsoleted_by_id IS NULL")?;
        let ids: Vec<u64> = stmt
            .query_map([], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut hits = Vec::new();
        for id in ids {
            let claim = load_claim_from_conn(&guard, id)?;
            let sim = trigram_similarity(trimmed, &claim.statement);
            if sim > 0.0 {
                hits.push(ProbeHit {
                    claim,
                    similarity: sim,
                });
            }
        }
        hits.sort_by(|left, right| {
            right
                .similarity
                .total_cmp(&left.similarity)
                .then_with(|| left.claim.id.cmp(&right.claim.id))
        });
        hits.truncate(limit.clamp(1, 50));
        Ok(hits)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "private helper writing one claim row and its scopes and edges"
)]
pub(super) fn insert_claim_in_tx(
    tx: &Transaction<'_>,
    board_id: u64,
    statement: &str,
    author_handle: &str,
    initial_tier: i8,
    scopes: &[String],
    distinct: &[DistinctClaimEdge],
    watermark: u64,
    now_ms: u64,
) -> Result<u64, BoardError> {
    let clean_stmt = statement.trim();
    if clean_stmt.is_empty() {
        return Err(BoardError::InvalidArgument(
            "claim statement must not be empty".into(),
        ));
    }
    let normalized = normalize_statement(clean_stmt);
    tx.execute(
        "INSERT INTO claims (board_id, statement, normalized, created_by_handle, obsoleted_by_id, watermark, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6)",
        params![
            i64::try_from(board_id).unwrap_or(1),
            clean_stmt,
            normalized,
            author_handle,
            i64::try_from(watermark).unwrap_or(0),
            i64::try_from(now_ms).unwrap_or(0),
        ],
    )?;
    let claim_id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
    tx.execute(
        "INSERT INTO standing (claim_id, tier, contested, version, watermark)
         VALUES (?1, ?2, 0, 1, ?3)",
        params![
            i64::try_from(claim_id).unwrap_or(0),
            i64::from(initial_tier),
            i64::try_from(watermark).unwrap_or(0),
        ],
    )?;
    for sc in scopes {
        tx.execute(
            "INSERT OR IGNORE INTO claim_scopes (claim_id, scope) VALUES (?1, ?2)",
            params![i64::try_from(claim_id).unwrap_or(0), sc],
        )?;
    }
    for edge in distinct {
        if !matches!(edge.rel.as_str(), "refines" | "contradicts" | "orthogonal") {
            return Err(BoardError::InvalidArgument(format!(
                "distinct edge relation must be `refines`, `contradicts`, or `orthogonal`, got `{}`",
                edge.rel
            )));
        }
        let target_cid = resolve_head(tx, Supersedable::Claim, edge.claim_id)?;
        tx.execute(
            "INSERT INTO edges (kind, from_ref, to_ref, rel, reason, author_handle, watermark)
             VALUES ('distinct', ?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                format!("claim:{claim_id}"),
                format!("claim:{target_cid}"),
                edge.rel,
                edge.reason.trim(),
                author_handle,
                i64::try_from(watermark).unwrap_or(0),
            ],
        )?;
    }
    Ok(claim_id)
}

pub(super) fn recompute_claim_standing(
    tx: &Transaction<'_>,
    claim_id: u64,
    watermark: u64,
) -> Result<ClaimStanding, BoardError> {
    let head_id = resolve_head(tx, Supersedable::Claim, claim_id)?;
    let (prev_tier, prev_contested, prev_version): (i8, bool, u64) = tx.query_row(
        "SELECT tier, contested, version FROM standing WHERE claim_id = ?1",
        params![i64::try_from(head_id).unwrap_or(0)],
        |row| {
            Ok((
                i8::try_from(row.get::<_, i64>(0)?).unwrap_or(-1),
                row.get::<_, i64>(1)? != 0,
                u64::try_from(row.get::<_, i64>(2)?).unwrap_or(1),
            ))
        },
    )?;

    // Check active undismissed DEBUNK posts targeting this claim!
    let active_debunks: i64 = tx.query_row(
        "SELECT COUNT(*) FROM posts
         WHERE post_type = 'DEBUNK' AND target_kind = 'claim' AND target_id = ?1
           AND dismissed = 0 AND purged = 0 AND obsoleted_by_id IS NULL",
        params![i64::try_from(head_id).unwrap_or(0)],
        |row| row.get(0),
    )?;
    let contested = active_debunks > 0;

    // Compute highest grounded tier from assertive takes + independent CAN-REPRO promotions!
    let max_take_tier: Option<i64> = tx.query_row(
        &format!(
            "SELECT MAX(tier) FROM posts
             WHERE claim_id = ?1 AND post_type IN ({TAKE_TYPES_SQL})
               AND purged = 0 AND obsoleted_by_id IS NULL"
        ),
        params![i64::try_from(head_id).unwrap_or(0)],
        |row| row.get(0),
    )?;

    let claim_creator: String = tx.query_row(
        "SELECT created_by_handle FROM claims WHERE id = ?1",
        params![i64::try_from(head_id).unwrap_or(0)],
        |row| row.get(0),
    )?;

    let independent_repros: i64 = tx.query_row(
        "SELECT COUNT(DISTINCT author_handle) FROM posts
         WHERE claim_id = ?1 AND post_type = 'CAN-REPRO' AND purged = 0
           AND author_handle <> ?2",
        params![i64::try_from(head_id).unwrap_or(0), claim_creator],
        |row| row.get(0),
    )?;

    let mut new_tier = match max_take_tier {
        Some(tier) => i8::try_from(tier).unwrap_or(prev_tier),
        None => prev_tier,
    };
    if independent_repros >= 1 && new_tier >= 2 {
        new_tier = 3;
    }

    let next_version = if new_tier != prev_tier || contested != prev_contested {
        prev_version.saturating_add(1)
    } else {
        prev_version
    };

    tx.execute(
        "UPDATE standing SET tier = ?1, contested = ?2, version = ?3, watermark = ?4 WHERE claim_id = ?5",
        params![
            i64::from(new_tier),
            i64::from(contested),
            i64::try_from(next_version).unwrap_or(1),
            i64::try_from(watermark).unwrap_or(0),
            i64::try_from(head_id).unwrap_or(0),
        ],
    )?;

    Ok(ClaimStanding {
        claim_id: head_id,
        tier: new_tier,
        contested,
        version: next_version,
        watermark,
    })
}

pub(super) fn load_claim_from_conn(conn: &Connection, id: u64) -> Result<BoardClaim, BoardError> {
    let row = conn
        .query_row(
            "SELECT c.id, c.board_id, c.statement, c.created_by_handle, c.obsoleted_by_id, c.watermark,
                    s.tier, s.contested, s.version, s.watermark
             FROM claims c
             JOIN standing s ON s.claim_id = c.id
             WHERE c.id = ?1",
            params![i64::try_from(id).unwrap_or(0)],
            |row| {
                let cid = u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0);
                Ok(BoardClaim {
                    id: cid,
                    board_id: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                    statement: row.get(2)?,
                    created_by: row.get(3)?,
                    scopes: Vec::new(),
                    obsoleted_by_id: row
                        .get::<_, Option<i64>>(4)?
                        .and_then(|value| u64::try_from(value).ok()),
                    watermark: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                    standing: ClaimStanding {
                        claim_id: cid,
                        tier: i8::try_from(row.get::<_, i64>(6)?).unwrap_or(-1),
                        contested: row.get::<_, i64>(7)? != 0,
                        version: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(1),
                        watermark: u64::try_from(row.get::<_, i64>(9)?).unwrap_or(0),
                    },
                })
            },
        )
        .optional()?
        .ok_or_else(|| BoardError::NotFound(format!("claim {id} does not exist")))?;

    let mut sc_stmt =
        conn.prepare("SELECT scope FROM claim_scopes WHERE claim_id = ?1 ORDER BY scope")?;
    let scopes = sc_stmt
        .query_map(params![i64::try_from(id).unwrap_or(0)], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;

    Ok(BoardClaim { scopes, ..row })
}

pub(super) fn load_claim_post_types(
    conn: &Connection,
    claim_id: u64,
) -> Result<Vec<PostType>, BoardError> {
    let mut stmt =
        conn.prepare("SELECT DISTINCT post_type FROM posts WHERE claim_id = ?1 AND purged = 0")?;
    let raws = stmt
        .query_map(params![i64::try_from(claim_id).unwrap_or(0)], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::new();
    for raw in raws {
        if let Ok(pt) = PostType::parse(&raw) {
            out.push(pt);
        }
    }
    Ok(out)
}

fn normalize_statement(statement: &str) -> String {
    statement
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn trigrams(text: &str) -> BTreeSet<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut set = BTreeSet::new();
    if chars.len() < 3 {
        if !chars.is_empty() {
            set.insert(chars.into_iter().collect());
        }
        return set;
    }
    for window in chars.windows(3) {
        set.insert(window.iter().collect());
    }
    set
}

#[expect(
    clippy::cast_precision_loss,
    reason = "trigram counts of in-memory statements are far below 2^52"
)]
fn trigram_similarity(left_text: &str, right_text: &str) -> f64 {
    let na = normalize_statement(left_text);
    let nb = normalize_statement(right_text);
    if na == nb {
        return 1.0;
    }
    let left = trigrams(&na);
    let right = trigrams(&nb);
    let inter = left.intersection(&right).count();
    let union = left.len() + right.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}
