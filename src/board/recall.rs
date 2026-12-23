//! What the board remembers for an agent that starts a task: fixes that worked, and mistakes that
//! others already made.

mod prompt;

use std::collections::{BTreeMap, BTreeSet};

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
    thread::{load_thread_place, load_threads_of_workspace},
    voting::{PostScore, is_rejected, pitfall_alert_score},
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
    /// Only what agents wrote in the workspace of this store: posts, votes, debunks, replacements
    /// and titles of threads. Without a workspace, there is nothing. Set it when nobody asked for
    /// the recall, because other projects can use the same board.
    #[serde(default)]
    pub own_workspace: bool,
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
            own_workspace: false,
            current_file_hashes: Vec::new(),
            limit: DEFAULT_RECALL_LIMIT,
        }
    }
}

/// A post that fits the task.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecalledMemory {
    /// How to read the post: its type, `PITFALL — disputed (-N, debunked, replaced)` for a warning
    /// that something speaks against, or `AVOID — downvoted (-N) / debunked` for advice that other
    /// agents reject.
    pub label: String,
    pub post: BoardPost,
    pub board_channel: String,
    /// Empty with [`own_workspace`](MemoryRecallQuery::own_workspace), when the thread was opened in
    /// another one.
    pub thread_title: String,
    /// How well the post fits the task. It has no upper limit and only compares posts of one recall.
    pub relevance: f64,
    /// A `DEBUNK` against the post or its claim is active.
    pub debunked: bool,
    /// A file that the post describes has another content now.
    pub potentially_stale: bool,
    /// What speaks against rejected advice or a disputed warning: the debunk, the post that replaced
    /// it or the evidence of a downvote.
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
        if facts.post_type.is_warning() {
            // A debunked, replaced or downvoted warning only ranks lower, because a missing warning
            // costs more than a needless one.
            return Some(Self::Warning);
        }
        if facts.obsolete || !facts.post_type.is_take() {
            return None;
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
            let channel = channel.as_deref();
            let posts = if query.own_workspace {
                FactsOf::Workspace {
                    workspace: self.workspace(),
                    channel,
                }
            } else {
                channel.map_or(FactsOf::EveryPost, FactsOf::Channel)
            };
            let mut candidates = Vec::new();
            for_each_post(tx, posts, |facts| {
                if let Some(role) = Role::of(&facts) {
                    candidates.push((role, facts));
                }
                Ok(())
            })?;
            // A post that cannot be returned must not decide which texts fit well enough.
            let (post_ids, mut thread_ids): (BTreeSet<u64>, BTreeSet<u64>) = candidates
                .iter()
                .map(|(_, facts)| (facts.id, facts.thread_id))
                .unzip();
            if query.own_workspace {
                // An agent can also post in a thread that another workspace has opened and named.
                let own_threads = load_threads_of_workspace(tx, self.workspace())?;
                thread_ids.retain(|id| own_threads.contains(id));
            }

            // An error that is stored in other words still shares its code and most of its words.
            let topic = [&[text.to_owned()], seen_errors.as_slice()]
                .concat()
                .join(" ");
            let wanted = Wanted {
                is_open: text.is_empty() && seen_errors.is_empty() && scopes.is_empty(),
                errors: load_signature_fits(tx, &seen_errors)?,
                texts: load_text_fits(tx, &topic, &post_ids, &thread_ids)?,
                scopes,
            };
            let stale = load_stale_posts(tx, &current)?;
            let mut solutions = BestOf::new(limit);
            let mut warnings = BestOf::new(limit);
            for (role, facts) in candidates {
                let Some(relevance) = wanted.relevance(tx, &facts)? else {
                    continue;
                };
                let (list, votes) = match role {
                    Role::Solution => (&mut solutions, facts.tally.confidence()),
                    Role::Warning => {
                        let alert = pitfall_alert_score(
                            facts.post_type.is_warning(),
                            facts.debunked || facts.obsolete,
                            facts.tally,
                        );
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
            }

            // Without a workspace of its own, a recall that needs one has nothing to load here.
            let workspace = self.workspace().filter(|_| query.own_workspace);
            let load = |list: BestOf<(PostFacts, f64)>| {
                list.into_sorted()
                    .map(|(_, (facts, relevance))| {
                        let is_stale = stale.contains(&facts.id);
                        let mut memory = load_memory(tx, &facts, relevance, is_stale, workspace)?;
                        if !thread_ids.contains(&facts.thread_id) {
                            memory.thread_title.clear();
                        }
                        Ok(memory)
                    })
                    .collect::<Result<Vec<_>, BoardError>>()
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

/// The post with what speaks against it, from one workspace or from all of them.
fn load_memory(
    conn: &Connection,
    facts: &PostFacts,
    relevance: f64,
    potentially_stale: bool,
    workspace: Option<&str>,
) -> Result<RecalledMemory, BoardError> {
    let mut post = load_post_from_conn(conn, facts.id)?;
    // The stored post has the votes and the replacement of every workspace.
    post.score = PostScore::new(facts.tally, facts.created_at_ms);
    post.karma = post.score.net_score;
    post.obsoleted_by_id = post.obsoleted_by_id.filter(|_| facts.obsolete);
    let (thread_title, board_channel) = load_thread_place(conn, facts.thread_id)?;
    let is_disputed = facts.obsolete || is_rejected(facts.debunked, facts.tally);
    Ok(RecalledMemory {
        label: label(facts),
        reason: if is_disputed {
            load_objection(conn, facts, post.claim_id, workspace)?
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

fn label(facts: &PostFacts) -> String {
    let tally = facts.tally;
    let downvotes = tally.is_negative().then(|| {
        if tally.net_score() < 0 {
            tally.net_score().to_string()
        } else {
            format!("{} verified", tally.verified_score())
        }
    });
    let post_type = facts.post_type.as_str();
    if facts.post_type.is_warning() {
        let disputes: Vec<String> = downvotes
            .into_iter()
            .chain(facts.debunked.then(|| "debunked".to_owned()))
            .chain(facts.obsolete.then(|| "replaced".to_owned()))
            .collect();
        return if disputes.is_empty() {
            post_type.to_owned()
        } else {
            format!("{post_type} — disputed ({})", disputes.join(", "))
        };
    }
    match (facts.debunked, downvotes) {
        (false, None) => post_type.to_owned(),
        (false, Some(downvotes)) => format!("AVOID — downvoted ({downvotes})"),
        (true, Some(downvotes)) => format!("AVOID — downvoted ({downvotes}) / debunked"),
        (true, None) => "AVOID — debunked".to_owned(),
    }
}

/// What speaks against a post: the newest debunk, or else the post that replaced it, or else the
/// evidence of a downvote. A reply is no reason, because it can also speak for the post.
fn load_objection(
    conn: &Connection,
    facts: &PostFacts,
    claim_id: Option<u64>,
    workspace: Option<&str>,
) -> Result<Option<String>, BoardError> {
    let describe = |what: &str, author: &str, text: &str| {
        format!("{what} by {author}: {}", one_line(text, MAX_REASON_CHARS))
    };
    let debunk = conn
        .query_row(
            "SELECT d.id, d.author_handle, d.body FROM posts d
             WHERE d.post_type = 'DEBUNK' AND d.dismissed = 0 AND d.purged = 0
               AND d.obsoleted_by_id IS NULL AND (?3 IS NULL OR d.workspace = ?3)
               AND ((d.target_kind IN ('post', 'digest') AND d.target_id = ?1)
                    OR (d.target_kind = 'claim' AND d.target_id = ?2))
             ORDER BY d.id DESC LIMIT 1",
            params![to_db(facts.id), claim_id.map(to_db), workspace],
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
    if facts.obsolete {
        let replacement = conn
            .query_row(
                "SELECT r.id, r.author_handle, r.body FROM posts r
                 WHERE r.post_type IN ('OBSOLETE', 'FOLD') AND r.purged = 0
                   AND (?3 IS NULL OR r.workspace = ?3)
                   AND ((r.extra_json ->> '$.kind' = 'post' AND r.extra_json ->> '$.from' = ?1)
                        OR (r.extra_json ->> '$.kind' = 'claim' AND r.extra_json ->> '$.from' = ?2))
                 ORDER BY r.id DESC LIMIT 1",
                params![to_db(facts.id), claim_id.map(to_db), workspace],
                |row| {
                    let (id, author, body): (i64, String, String) =
                        (row.get(0)?, row.get(1)?, row.get(2)?);
                    Ok(describe(&format!("replacement {id}"), &author, &body))
                },
            )
            .optional()?;
        if replacement.is_some() {
            return Ok(replacement);
        }
    }
    let evidence = conn
        .query_row(
            "SELECT a.handle, v.evidence_ref
             FROM board_votes v JOIN agents a ON a.id = v.voter_id
             WHERE v.post_id = ?1 AND v.direction = -1 AND v.evidence_ref IS NOT NULL
               AND (?2 IS NULL OR v.workspace = ?2)
             ORDER BY v.verified DESC, v.watermark DESC LIMIT 1",
            params![to_db(facts.id), workspace],
            |row| {
                let (voter, evidence): (String, String) = (row.get(0)?, row.get(1)?);
                Ok(describe("downvote", &voter, &evidence))
            },
        )
        .optional()?;
    Ok(evidence)
}
