//! What the board remembers for an agent that starts a task: fixes that worked, and mistakes that
//! others already made.

mod prompt;

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

pub(super) use self::prompt::one_line;
use self::prompt::render;
use crate::board::{
    best_of::{BestOf, Rank},
    error::BoardError,
    forum::{STALE_SHARE, normalize_board_channel},
    memory::{
        check_count, check_error_signature, check_file_hashes, load_signature_fits,
        load_stale_posts,
    },
    post::{BoardPost, FactsOf, PostFacts, for_each_post, load_post_from_conn, load_post_scopes},
    post_type::PostType,
    scope::{ScopeFit, closest_scope_fit},
    search::{TextFits, load_text_fits},
    store::{BoardStore, read_clock_watermark_conn, to_db},
    thread::load_thread_place,
    voting::{is_rejected, pitfall_alert_score},
};

/// Entries in each list of a recall when the caller names no limit.
pub const DEFAULT_RECALL_LIMIT: usize = 10;

/// Most entries in each list of a recall.
pub const MAX_RECALL_LIMIT: usize = 50;

const MAX_QUERY_BYTES: usize = 16 * 1024;
const MAX_SEEN_SIGNATURES: usize = 32;
const MAX_REASON_CHARS: usize = 500;

/// Weight of the error that the agent ran into. It is the most precise thing to look for.
const ERROR_WEIGHT: f64 = 4.0;

/// Weight of the words that the task and the post share.
const TEXT_WEIGHT: f64 = 1.0;

/// Votes can make a post three times as important as one without votes.
const VOTES_WEIGHT: f64 = 2.0;

/// Input of [`BoardStore::recall_subagent_memory`]. A post has to fit one of `query`, `scopes` and
/// `error_signatures`. Without any of them, the best posts of the board are recalled.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRecallQuery {
    /// Description of the task, or some words about it.
    pub query: Option<String>,
    /// Files, directories or symbols that the agent is about to change.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Errors that the agent ran into, as they were printed.
    #[serde(default)]
    pub error_signatures: Vec<String>,
    /// Only posts of this sub-board.
    pub board_channel: Option<String>,
    /// Path and content hash of files as they are now. Posts about another version rank lower.
    #[serde(default)]
    pub current_file_hashes: Vec<(String, String)>,
    /// Entries in each list, at most [`MAX_RECALL_LIMIT`].
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    DEFAULT_RECALL_LIMIT
}

impl Default for MemoryRecallQuery {
    fn default() -> Self {
        Self {
            query: None,
            scopes: Vec::new(),
            error_signatures: Vec::new(),
            board_channel: None,
            current_file_hashes: Vec::new(),
            limit: DEFAULT_RECALL_LIMIT,
        }
    }
}

/// A post that fits the task.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecalledMemory {
    /// How to read the post: its type, or `AVOID — downvoted (-N) / debunked` for advice that other
    /// agents reject.
    pub label: String,
    pub post: BoardPost,
    pub board_channel: String,
    pub thread_title: String,
    /// How well the post fits the task. It has no upper limit and only compares posts of one recall.
    pub relevance: f64,
    /// A `DEBUNK` against the post or its claim is active.
    pub debunked: bool,
    /// A file that the post describes has another content now.
    pub potentially_stale: bool,
    /// What speaks against rejected advice: the debunk, the best reply or the evidence of a downvote.
    pub reason: Option<String>,
}

/// Outcome of [`BoardStore::recall_subagent_memory`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubagentMemoryRecall {
    /// `SOLUTION`, `LESSON`, `RESULT` and `ANSWER` posts that nobody replaced and that the votes do
    /// not reject.
    pub recommended_solutions: Vec<RecalledMemory>,
    /// `PITFALL` and `POSTMORTEM` posts, and advice that other agents reject.
    pub pitfall_warnings: Vec<RecalledMemory>,
    /// Both lists as short Markdown for the prompt of a subagent, or an empty text when both are
    /// empty.
    pub compact_prompt_block: String,
    pub watermark: u64,
}

/// Which list of a recall a post belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Solution,
    Warning,
}

impl Role {
    fn of(facts: &PostFacts) -> Option<Self> {
        if facts.obsolete || !facts.post_type.is_take() {
            return None;
        }
        if facts.post_type.is_warning() {
            // A debunked warning is about something that works. A downvoted one only ranks lower,
            // because a missing warning costs more than a needless one.
            return (!facts.debunked).then_some(Self::Warning);
        }
        if is_rejected(facts.debunked, facts.tally) {
            return Some(Self::Warning);
        }
        matches!(
            facts.post_type,
            PostType::Solution | PostType::Lesson | PostType::Result | PostType::Answer
        )
        .then_some(Self::Solution)
    }
}

/// What a post is compared with.
struct Wanted {
    scopes: Vec<String>,
    errors: BTreeMap<u64, f64>,
    texts: TextFits,
    /// The caller asked for nothing in particular.
    is_open: bool,
}

impl Wanted {
    /// How well a post fits, or `None` when it does not.
    fn relevance(&self, conn: &Connection, facts: &PostFacts) -> Result<Option<f64>, BoardError> {
        if self.is_open {
            return Ok(Some(1.0));
        }
        let scope = if self.scopes.is_empty() {
            None
        } else {
            let scopes = load_post_scopes(conn, facts.id)?;
            closest_scope_fit(&self.scopes, &scopes, facts.board_id)
        };
        let scope = match scope {
            Some(ScopeFit::Same) => 2.0,
            Some(ScopeFit::Part) => 1.5,
            Some(ScopeFit::Board) => 0.5,
            None => 0.0,
        };
        let error = self.errors.get(&facts.id).copied().unwrap_or_default();
        let text = self.texts.of(facts.id, facts.thread_id);
        let relevance = ERROR_WEIGHT * error + scope + TEXT_WEIGHT * text;
        Ok((relevance > 0.0).then_some(relevance))
    }
}

impl BoardStore {
    /// `recall_memory`: What the board knows about a task before an agent starts with it.
    ///
    /// Posts are ordered by how well they fit the task and by their votes, where votes with verified
    /// evidence count more. Reading does not change the board.
    pub fn recall_subagent_memory(
        &self,
        query: &MemoryRecallQuery,
    ) -> Result<SubagentMemoryRecall, BoardError> {
        let text = query.query.as_deref().unwrap_or_default().trim();
        if text.len() > MAX_QUERY_BYTES {
            return Err(BoardError::InvalidArgument(format!(
                "recall query exceeds {MAX_QUERY_BYTES} bytes"
            )));
        }
        check_count(
            "error_signatures",
            query.error_signatures.len(),
            MAX_SEEN_SIGNATURES,
        )?;
        let seen_errors = query
            .error_signatures
            .iter()
            .map(|raw| check_error_signature(raw, MAX_QUERY_BYTES))
            .collect::<Result<Vec<_>, _>>()?;
        let scopes = self.normalize_scopes(&query.scopes)?;
        let channel = query
            .board_channel
            .as_deref()
            .map(normalize_board_channel)
            .transpose()?;
        let current = check_file_hashes(self, &query.current_file_hashes)?;
        let limit = query.limit.clamp(1, MAX_RECALL_LIMIT);

        self.with_snapshot(|tx| {
            // An error that is stored in other words still shares its code and most of its words.
            let topic = [&[text.to_owned()], seen_errors.as_slice()]
                .concat()
                .join(" ");
            let wanted = Wanted {
                is_open: text.is_empty() && seen_errors.is_empty() && scopes.is_empty(),
                errors: load_signature_fits(tx, &seen_errors)?,
                texts: load_text_fits(tx, &topic)?,
                scopes,
            };
            let stale = load_stale_posts(tx, &current)?;
            let mut solutions = BestOf::new(limit);
            let mut warnings = BestOf::new(limit);
            let posts = channel
                .as_deref()
                .map_or(FactsOf::EveryPost, FactsOf::Channel);
            for_each_post(tx, posts, |facts| {
                let Some(role) = Role::of(&facts) else {
                    return Ok(());
                };
                let Some(relevance) = wanted.relevance(tx, &facts)? else {
                    return Ok(());
                };
                let (list, votes) = match role {
                    Role::Solution => (&mut solutions, facts.tally.confidence()),
                    Role::Warning => {
                        let is_warning = facts.post_type.is_warning();
                        let alert = pitfall_alert_score(is_warning, facts.debunked, facts.tally);
                        (&mut warnings, alert)
                    }
                };
                let is_stale = stale.contains(&facts.id);
                let share = if is_stale { STALE_SHARE } else { 1.0 };
                let score = share * relevance * (1.0 + VOTES_WEIGHT * votes);
                let rank = Rank {
                    fresh: !is_stale,
                    ..Rank::by_votes(score, facts.tally, facts.id)
                };
                list.offer(rank, (facts, relevance));
                Ok(())
            })?;

            let load = |list: BestOf<(PostFacts, f64)>| {
                list.into_sorted()
                    .map(|(_, (facts, relevance))| {
                        load_memory(tx, &facts, relevance, stale.contains(&facts.id))
                    })
                    .collect::<Result<Vec<_>, _>>()
            };
            let recommended_solutions = load(solutions)?;
            let pitfall_warnings = load(warnings)?;
            Ok(SubagentMemoryRecall {
                compact_prompt_block: render(&pitfall_warnings, &recommended_solutions),
                recommended_solutions,
                pitfall_warnings,
                watermark: read_clock_watermark_conn(tx)?,
            })
        })
    }
}

fn load_memory(
    conn: &Connection,
    facts: &PostFacts,
    relevance: f64,
    potentially_stale: bool,
) -> Result<RecalledMemory, BoardError> {
    let post = load_post_from_conn(conn, facts.id)?;
    let (thread_title, board_channel) = load_thread_place(conn, facts.thread_id)?;
    let is_bad_advice = !facts.post_type.is_warning() && is_rejected(facts.debunked, facts.tally);
    Ok(RecalledMemory {
        label: label(facts, is_bad_advice),
        reason: if is_bad_advice {
            load_objection(conn, facts, post.claim_id)?
        } else {
            None
        },
        post,
        board_channel,
        thread_title,
        relevance,
        debunked: facts.debunked,
        potentially_stale,
    })
}

fn label(facts: &PostFacts, is_bad_advice: bool) -> String {
    let tally = facts.tally;
    let downvotes = tally.is_negative().then(|| {
        if tally.net_score() < 0 {
            tally.net_score().to_string()
        } else {
            format!("{} verified", tally.verified_score())
        }
    });
    let post_type = facts.post_type.as_str();
    match (is_bad_advice, downvotes) {
        (false, None) => post_type.to_owned(),
        (false, Some(downvotes)) => format!("{post_type} — disputed ({downvotes})"),
        (true, Some(downvotes)) if facts.debunked => {
            format!("AVOID — downvoted ({downvotes}) / debunked")
        }
        (true, Some(downvotes)) => format!("AVOID — downvoted ({downvotes})"),
        (true, None) => "AVOID — debunked".to_owned(),
    }
}

/// What speaks against a post: the newest debunk, or else the best reply of another agent, or else
/// the evidence of a downvote.
fn load_objection(
    conn: &Connection,
    facts: &PostFacts,
    claim_id: Option<u64>,
) -> Result<Option<String>, BoardError> {
    let describe = |what: &str, author: &str, text: &str| {
        format!("{what} by {author}: {}", one_line(text, MAX_REASON_CHARS))
    };
    let debunk = conn
        .query_row(
            "SELECT d.id, d.author_handle, d.body FROM posts d
             WHERE d.post_type = 'DEBUNK' AND d.dismissed = 0 AND d.purged = 0
               AND d.obsoleted_by_id IS NULL
               AND ((d.target_kind IN ('post', 'digest') AND d.target_id = ?1)
                    OR (d.target_kind = 'claim' AND d.target_id = ?2))
             ORDER BY d.id DESC LIMIT 1",
            params![to_db(facts.id), claim_id.map(to_db)],
            |row| {
                let (id, author, body): (i64, String, String) =
                    (row.get(0)?, row.get(1)?, row.get(2)?);
                Ok(describe(&format!("debunk {id}"), &author, &body))
            },
        )
        .optional()?;
    if debunk.is_some() {
        return Ok(debunk);
    }
    let reply = conn
        .query_row(
            "SELECT r.id, r.author_handle, r.body, COALESCE(SUM(v.direction), 0) AS net_score
             FROM posts r LEFT JOIN board_votes v ON v.post_id = r.id
             WHERE r.parent_post_id = ?1 AND r.author_id <> ?2 AND r.purged = 0
               AND r.obsoleted_by_id IS NULL
             GROUP BY r.id HAVING net_score >= 0
             ORDER BY net_score DESC, r.id DESC LIMIT 1",
            params![to_db(facts.id), to_db(facts.author_id)],
            |row| {
                let (id, author, body): (i64, String, String) =
                    (row.get(0)?, row.get(1)?, row.get(2)?);
                Ok(describe(&format!("reply {id}"), &author, &body))
            },
        )
        .optional()?;
    if reply.is_some() {
        return Ok(reply);
    }
    let evidence = conn
        .query_row(
            "SELECT a.handle, v.evidence_ref
             FROM board_votes v JOIN agents a ON a.id = v.voter_id
             WHERE v.post_id = ?1 AND v.direction = -1 AND v.evidence_ref IS NOT NULL
             ORDER BY v.verified DESC, v.watermark DESC LIMIT 1",
            [to_db(facts.id)],
            |row| {
                let (voter, evidence): (String, String) = (row.get(0)?, row.get(1)?);
                Ok(describe("downvote", &voter, &evidence))
            },
        )
        .optional()?;
    Ok(evidence)
}
