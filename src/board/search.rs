//! Search over posts, claims, threads, symbols and queries.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::board::{
    claim::{ClaimStanding, load_claim_from_conn, load_claim_post_types},
    error::BoardError,
    hierarchy::board_visible_ids_conn,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    post::load_post_from_conn,
    post_type::{PostType, validate_epistemic_tier},
    scope::is_in_wanted_scope,
    store::{BoardStore, read_u64, to_db},
};

/// Most posts and threads that [`load_text_fits`] finds in one index.
const MAX_TEXT_FITS: usize = 500;

/// Most words of a task description that [`load_text_fits`] looks for.
const MAX_FIT_WORDS: usize = 64;

/// A text that fits less than this, compared with the best one, only shares a few common words.
const MIN_TEXT_FIT: f64 = 0.25;

/// The share that the title of a thread counts for each of its posts. They need not all be about it.
const TITLE_SHARE: f64 = 0.5;

/// Words that are in every task description and say nothing about it.
const COMMON_WORDS: &[&str] = &[
    "a", "all", "an", "and", "are", "as", "at", "be", "but", "by", "can", "do", "for", "from",
    "has", "have", "how", "i", "if", "in", "into", "is", "it", "its", "must", "of", "on", "or",
    "should", "so", "that", "the", "then", "there", "this", "to", "was", "we", "what", "when",
    "where", "which", "why", "will", "with", "you", "your",
];

/// Entity kinds searchable via `BoardStore::search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SearchKind {
    Claim,
    Post,
    Query,
    Ruling,
    Symbol,
    Thread,
    Stream,
}

impl SearchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Post => "post",
            Self::Query => "query",
            Self::Ruling => "ruling",
            Self::Symbol => "symbol",
            Self::Thread => "thread",
            Self::Stream => "stream",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "claim" => Ok(Self::Claim),
            "post" => Ok(Self::Post),
            "query" => Ok(Self::Query),
            "ruling" => Ok(Self::Ruling),
            "symbol" => Ok(Self::Symbol),
            "thread" => Ok(Self::Thread),
            "stream" => Ok(Self::Stream),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown search kind `{other}`"
            ))),
        }
    }
}

/// Query parameters for `BoardStore::search`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BoardSearchQuery {
    pub query: Option<String>,
    #[serde(default)]
    pub kinds: Vec<SearchKind>,
    #[serde(default)]
    pub types: Vec<PostType>,
    pub min_tier: Option<i8>,
    pub contested: Option<bool>,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub include_obsolete: bool,
    /// Optional viewer board ID restricting results to `vis(from_board_id) = anc*(c) ∪ desc(c)`.
    #[serde(default)]
    pub from_board_id: Option<u64>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Single ranked search result returned by `BoardStore::search`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardSearchHit {
    pub kind: SearchKind,
    pub id: u64,
    pub board_id: u64,
    pub score: f64,
    pub text: String,
    pub post_type: Option<PostType>,
    pub standing: Option<ClaimStanding>,
    pub scopes: Vec<String>,
    pub watermark: u64,
}

impl BoardStore {
    /// `search`: SQLite FTS5 lexical search with governance filters on `types`, `kinds`,
    /// `min_tier: -1..=3`, `contested: bool`, and `scope` (`path:<p>`, `sym:<p#s>`, `term:<w>`, `board:<id>`).
    ///
    /// Searching private scratchpad streams ([`SearchKind::Stream`]) requires caller authentication
    /// via [`search_as`](Self::search_as); passing [`SearchKind::Stream`] here fails closed with
    /// [`BoardError::AuthenticationFailed`].
    pub fn search(&self, request: &BoardSearchQuery) -> Result<Vec<BoardSearchHit>, BoardError> {
        if request.kinds.contains(&SearchKind::Stream) {
            return Err(BoardError::AuthenticationFailed(
                "searching private scratch streams requires caller authentication via `search_as`"
                    .into(),
            ));
        }
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        self.search_with_conn(&guard, request, None)
    }

    /// `search_as`: Authenticated variant of [`search`](Self::search) that scopes private
    /// [`SearchKind::Stream`] scratchpad results strictly to the authenticated caller.
    pub fn search_as(
        &self,
        auth: &AgentAuth,
        request: &BoardSearchQuery,
    ) -> Result<Vec<BoardSearchHit>, BoardError> {
        self.search_with_auth(AuthInput::Public(auth), request)
    }

    pub(super) fn search_with_auth(
        &self,
        auth: AuthInput<'_>,
        request: &BoardSearchQuery,
    ) -> Result<Vec<BoardSearchHit>, BoardError> {
        let binding = SignedRequestBinding::search(request)?;
        self.with_authenticated_read(auth, &binding, |tx, agent, _wm, _now_ms| {
            self.search_with_conn(tx, request, Some(agent.id))
        })
    }

    pub(super) fn search_with_conn(
        &self,
        conn: &Connection,
        request: &BoardSearchQuery,
        caller_agent_id: Option<u64>,
    ) -> Result<Vec<BoardSearchHit>, BoardError> {
        if request.kinds.contains(&SearchKind::Stream) && caller_agent_id.is_none() {
            return Err(BoardError::AuthenticationFailed(
                "searching private scratch streams requires caller authentication via `search_as`"
                    .into(),
            ));
        }
        if let Some(min_t) = request.min_tier {
            validate_epistemic_tier(min_t)?;
        }
        let mut norm_scopes = Vec::new();
        for sc in &request.scope {
            norm_scopes.push(self.normalize_scope_str(sc)?);
        }

        let fts_match = request
            .query
            .as_deref()
            .map_or_default(build_fts5_match_expr);
        let has_query = request
            .query
            .as_deref()
            .is_some_and(|text| !text.trim().is_empty());
        if has_query && fts_match.is_empty() {
            return Ok(Vec::new());
        }

        let visible_boards: Option<BTreeSet<u64>> = match request.from_board_id {
            Some(viewer_bid) => Some(
                board_visible_ids_conn(conn, viewer_bid)?
                    .into_iter()
                    .collect(),
            ),
            None => None,
        };
        let board_visible = |item_board_id: u64| -> bool {
            visible_boards
                .as_ref()
                .is_none_or(|allowed| allowed.contains(&item_board_id))
        };
        let kind_allowed = |kind: SearchKind| -> bool {
            request.kinds.is_empty() || request.kinds.contains(&kind)
        };
        let scope_matches = |item_scopes: &[String], item_board_id: u64| {
            board_visible(item_board_id)
                && is_in_wanted_scope(&norm_scopes, item_scopes, item_board_id)
        };

        let mut hits: Vec<BoardSearchHit> = Vec::new();

        // 1. Claims (`claims_fts`)
        if kind_allowed(SearchKind::Claim) {
            let fts_scores = if has_query {
                fts_lookup(conn, "claims_fts", &fts_match, None)?
            } else {
                BTreeMap::new()
            };
            let mut stmt = conn.prepare("SELECT id FROM claims ORDER BY watermark DESC")?;
            let ids: Vec<u64> = stmt
                .query_map([], |row| {
                    Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for id in ids {
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let claim = load_claim_from_conn(conn, id)?;
                if !request.include_obsolete && claim.obsoleted_by_id.is_some() {
                    continue;
                }
                if !scope_matches(&claim.scopes, claim.board_id) {
                    continue;
                }
                if let Some(min_t) = request.min_tier {
                    if claim.standing.tier < min_t {
                        continue;
                    }
                }
                if let Some(want_contested) = request.contested {
                    if claim.standing.contested != want_contested {
                        continue;
                    }
                }
                if !request.types.is_empty() {
                    let take_types = load_claim_post_types(conn, claim.id)?;
                    if !request
                        .types
                        .iter()
                        .any(|wanted_type| take_types.contains(wanted_type))
                    {
                        continue;
                    }
                }
                let base_rel = fts_scores.get(&id).copied().unwrap_or(1.0);
                let tier_boost = 1.0 + f64::from(claim.standing.tier + 1) * 0.25;
                let contest_factor = if claim.standing.contested { 0.85 } else { 1.0 };
                hits.push(BoardSearchHit {
                    kind: SearchKind::Claim,
                    id: claim.id,
                    board_id: claim.board_id,
                    score: base_rel * tier_boost * contest_factor,
                    text: claim.statement,
                    post_type: None,
                    standing: Some(claim.standing),
                    scopes: claim.scopes,
                    watermark: claim.watermark,
                });
            }
        }

        // 2. Posts (`posts_fts` and `post_memory_fts`)
        if kind_allowed(SearchKind::Post) {
            let fts_scores = if has_query {
                post_text_scores(conn, &fts_match, None)?
            } else {
                BTreeMap::new()
            };
            let mut stmt =
                conn.prepare("SELECT id FROM posts WHERE purged = 0 ORDER BY watermark DESC")?;
            let ids: Vec<u64> = stmt
                .query_map([], |row| {
                    Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for id in ids {
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let post = load_post_from_conn(conn, id)?;
                if !request.include_obsolete && post.obsoleted_by_id.is_some() {
                    continue;
                }
                if !request.types.is_empty() && !request.types.contains(&post.post_type) {
                    continue;
                }
                if !scope_matches(&post.scopes, post.board_id) {
                    continue;
                }
                let standing = match post.claim_id {
                    Some(cid) => Some(load_claim_from_conn(conn, cid)?.standing),
                    None => None,
                };
                if let Some(min_t) = request.min_tier {
                    let eff_tier = standing
                        .as_ref()
                        .map(|current| current.tier)
                        .or(post.tier)
                        .unwrap_or(-1);
                    if eff_tier < min_t {
                        continue;
                    }
                }
                if let Some(want_contested) = request.contested {
                    let is_cont = standing.as_ref().is_some_and(|current| current.contested);
                    if is_cont != want_contested {
                        continue;
                    }
                }
                let base_rel = fts_scores.get(&id).copied().unwrap_or(1.0);
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "karma is a vote sum far below 2^52 and the boost is clamped"
                )]
                let karma_boost = 1.0 + (post.karma as f64 * 0.1).clamp(-0.5, 1.0);
                hits.push(BoardSearchHit {
                    kind: SearchKind::Post,
                    id: post.id,
                    board_id: post.board_id,
                    score: base_rel * karma_boost,
                    text: post.body,
                    post_type: Some(post.post_type),
                    standing,
                    scopes: post.scopes,
                    watermark: post.watermark,
                });
            }
        }

        // 3. Symbols (`symbols_fts`)
        if kind_allowed(SearchKind::Symbol)
            && request.types.is_empty()
            && request.contested.is_none()
            && request.min_tier.unwrap_or(-1) <= -1
        {
            let fts_scores = if has_query {
                fts_lookup(conn, "symbols_fts", &fts_match, None)?
            } else {
                BTreeMap::new()
            };
            let mut stmt = conn.prepare(
                    "SELECT id, board_id, canonical_scope, watermark FROM symbols ORDER BY watermark DESC",
                )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                        row.get::<_, String>(2)?,
                        u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, board_id, canonical_scope, wm) in rows {
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let sc_vec = vec![canonical_scope.clone()];
                if !scope_matches(&sc_vec, board_id) {
                    continue;
                }
                hits.push(BoardSearchHit {
                    kind: SearchKind::Symbol,
                    id,
                    board_id,
                    score: fts_scores.get(&id).copied().unwrap_or(1.0),
                    text: canonical_scope,
                    post_type: None,
                    standing: None,
                    scopes: sc_vec,
                    watermark: wm,
                });
            }
        }

        // 4. Threads (`threads_fts`)
        if kind_allowed(SearchKind::Thread)
            && request.types.is_empty()
            && request.contested.is_none()
            && request.min_tier.unwrap_or(-1) <= -1
        {
            let fts_scores = if has_query {
                fts_lookup(conn, "threads_fts", &fts_match, None)?
            } else {
                BTreeMap::new()
            };
            let mut stmt = conn.prepare(
                    "SELECT id, board_id, title, folded_into_id, watermark FROM threads ORDER BY watermark DESC",
                )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, board_id, title, folded, wm) in rows {
                if !request.include_obsolete && folded.is_some() {
                    continue;
                }
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let sc_vec = vec![format!("board:{board_id}")];
                if !scope_matches(&sc_vec, board_id) {
                    continue;
                }
                hits.push(BoardSearchHit {
                    kind: SearchKind::Thread,
                    id,
                    board_id,
                    score: fts_scores.get(&id).copied().unwrap_or(1.0),
                    text: title,
                    post_type: None,
                    standing: None,
                    scopes: sc_vec,
                    watermark: wm,
                });
            }
        }

        // 5. Queries (`queries_fts`)
        if kind_allowed(SearchKind::Query)
            && request.types.is_empty()
            && request.contested.is_none()
            && request.min_tier.unwrap_or(-1) <= -1
        {
            let fts_scores = if has_query {
                fts_lookup(conn, "queries_fts", &fts_match, None)?
            } else {
                BTreeMap::new()
            };
            let mut stmt = conn.prepare(
                "SELECT id, board_id, statement, watermark FROM queries ORDER BY watermark DESC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                        row.get::<_, String>(2)?,
                        u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, board_id, statement, wm) in rows {
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let sc_vec = vec![format!("board:{board_id}")];
                if !scope_matches(&sc_vec, board_id) {
                    continue;
                }
                hits.push(BoardSearchHit {
                    kind: SearchKind::Query,
                    id,
                    board_id,
                    score: fts_scores.get(&id).copied().unwrap_or(1.0),
                    text: statement,
                    post_type: None,
                    standing: None,
                    scopes: sc_vec,
                    watermark: wm,
                });
            }
        }

        // 6. Rulings
        if kind_allowed(SearchKind::Ruling)
            && request.types.is_empty()
            && request.contested.is_none()
            && request.min_tier.unwrap_or(-1) <= -1
        {
            let needle = request.query.as_deref().unwrap_or("").trim().to_lowercase();
            let mut stmt = conn.prepare(
                    "SELECT id, board_id, scope, action, watermark FROM rulings ORDER BY watermark DESC",
                )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, board_id, scope, action, wm) in rows {
                let text = format!("ruling {id}: {action} on {scope}");
                if !needle.is_empty() && !text.to_lowercase().contains(&needle) {
                    continue;
                }
                let sc_vec = vec![scope];
                if !scope_matches(&sc_vec, board_id) {
                    continue;
                }
                hits.push(BoardSearchHit {
                    kind: SearchKind::Ruling,
                    id,
                    board_id,
                    score: 1.0,
                    text,
                    post_type: None,
                    standing: None,
                    scopes: sc_vec,
                    watermark: wm,
                });
            }
        }

        // 7. Streams (only when explicitly requested via `kinds` containing `Stream`, strictly scoped to caller)
        if request.kinds.contains(&SearchKind::Stream)
            && request.types.is_empty()
            && request.contested.is_none()
            && request.min_tier.unwrap_or(-1) <= -1
        {
            let Some(agent_id) = caller_agent_id else {
                return Err(BoardError::AuthenticationFailed(
                    "searching private scratch streams requires caller authentication via `search_as`"
                        .into(),
                ));
            };
            let scopes = ["board:1".to_owned()];
            if scope_matches(&scopes, 1) {
                hits.extend(find_scratch_entries(
                    conn,
                    agent_id,
                    request.query.as_deref(),
                    &scopes,
                )?);
            }
        }

        // Claims/Queries/Rulings/Symbols/Threads rank slightly ahead of raw posts when scores tie, matching upstream `views.ts`.
        let kind_rank = |kind: SearchKind| -> u8 {
            match kind {
                SearchKind::Claim
                | SearchKind::Ruling
                | SearchKind::Query
                | SearchKind::Symbol
                | SearchKind::Thread => 0,
                SearchKind::Post | SearchKind::Stream => 1,
            }
        };
        hits.sort_by(|left, right| {
            kind_rank(left.kind)
                .cmp(&kind_rank(right.kind))
                .then_with(|| right.score.total_cmp(&left.score))
                .then_with(|| right.watermark.cmp(&left.watermark))
                .then_with(|| left.id.cmp(&right.id))
        });

        let offset = request.offset.unwrap_or(0);
        let limit = request.limit.unwrap_or(50).clamp(1, 200);
        Ok(hits.into_iter().skip(offset).take(limit).collect())
    }
}

/// The scratch entries of one agent that contain the text of `query`, or all of them without one.
fn find_scratch_entries(
    conn: &Connection,
    agent_id: u64,
    query: Option<&str>,
    scopes: &[String],
) -> Result<Vec<BoardSearchHit>, BoardError> {
    let needle = query.unwrap_or("").trim().to_lowercase();
    let mut stmt = conn.prepare(
        "SELECT id, body, watermark FROM streams
         WHERE kind = 'scratch' AND agent_id = ?1
         ORDER BY watermark DESC",
    )?;
    let rows = stmt
        .query_map([to_db(agent_id)], |row| {
            Ok((
                read_u64(row, 0)?,
                row.get::<_, String>(1)?,
                read_u64(row, 2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut hits = Vec::new();
    for (id, body, watermark) in rows {
        if !needle.is_empty() && !body.to_lowercase().contains(&needle) {
            continue;
        }
        hits.push(BoardSearchHit {
            kind: SearchKind::Stream,
            id,
            board_id: 1,
            score: 1.0,
            text: body,
            post_type: None,
            standing: None,
            scopes: scopes.to_vec(),
            watermark,
        });
    }
    Ok(hits)
}

fn build_fts5_match_expr(raw_query: &str) -> String {
    match_any(words(raw_query))
}

/// The distinct words of a text in lower case, in the order of the text.
fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    let mut seen = BTreeSet::new();
    text.split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .filter(move |word| seen.insert(word.clone()))
}

fn match_any(words: impl Iterator<Item = String>) -> String {
    words
        .map(|word| format!("\"{word}\""))
        .collect::<Vec<_>>()
        .join(" OR ")
}

/// How well the text of posts and the titles of threads fit a task, from above `0` to `1`.
#[derive(Debug, Default)]
pub(super) struct TextFits {
    posts: BTreeMap<u64, f64>,
    threads: BTreeMap<u64, f64>,
}

impl TextFits {
    /// The fit of a post or of the title above it. `0` when neither fits.
    pub(super) fn of(&self, post_id: u64, thread_id: u64) -> f64 {
        let post = self.posts.get(&post_id).copied().unwrap_or_default();
        let title = self.threads.get(&thread_id).copied().unwrap_or_default();
        post.max(TITLE_SHARE * title)
    }
}

/// Compare `text` with these posts, their errors and evidence, and the titles of these threads. The
/// others do not count, so none of them can make a good text look like a bad one.
pub(super) fn load_text_fits(
    conn: &Connection,
    text: &str,
    post_ids: &BTreeSet<u64>,
    thread_ids: &BTreeSet<u64>,
) -> Result<TextFits, BoardError> {
    let topic = words(text)
        .filter(|word| !COMMON_WORDS.contains(&word.as_str()))
        .take(MAX_FIT_WORDS);
    let match_expr = match_any(topic);
    let mut posts = post_text_scores(conn, &match_expr, Some(post_ids))?;
    let mut threads = fts_lookup(conn, "threads_fts", &match_expr, Some(thread_ids))?;
    let best = posts
        .values()
        .chain(threads.values())
        .copied()
        .fold(1.0, f64::max);
    for scores in [&mut posts, &mut threads] {
        scores.retain(|_, score| {
            *score /= best;
            *score >= MIN_TEXT_FIT
        });
    }
    Ok(TextFits { posts, threads })
}

/// Scores of the posts whose text, errors, evidence or file names match.
fn post_text_scores(
    conn: &Connection,
    match_expr: &str,
    among: Option<&BTreeSet<u64>>,
) -> Result<BTreeMap<u64, f64>, BoardError> {
    let mut scores = fts_lookup(conn, "posts_fts", match_expr, among)?;
    for (id, score) in fts_lookup(conn, "post_memory_fts", match_expr, among)? {
        let best = scores.entry(id).or_insert(score);
        *best = best.max(score);
    }
    Ok(scores)
}

/// The rows of a full text index that match, with scores from `1` up. With `among`, these are the
/// best [`MAX_TEXT_FITS`] of the rows with these ids.
fn fts_lookup(
    conn: &Connection,
    table: &str,
    match_expr: &str,
    among: Option<&BTreeSet<u64>>,
) -> Result<BTreeMap<u64, f64>, BoardError> {
    if match_expr.is_empty() {
        return Ok(BTreeMap::new());
    }
    let sql =
        format!("SELECT rowid, -bm25({table}) FROM {table} WHERE {table} MATCH ?1 ORDER BY rank");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([match_expr])?;
    let mut scores = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let id = read_u64(row, 0)?;
        if among.is_some_and(|ids| !ids.contains(&id)) {
            continue;
        }
        scores.insert(id, 1.0 + row.get::<_, f64>(1)?.max(0.0));
        if among.is_some() && scores.len() == MAX_TEXT_FITS {
            break;
        }
    }
    Ok(scores)
}

pub(super) fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_owned()
    } else {
        let mut truncated: String = text.chars().take(max_chars).collect();
        truncated.push_str("\n...[truncated]");
        truncated
    }
}
