//! Feeds: the posts of the whole board or of one sub-board, the best first.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::board::{
    best_of::{BestOf, Rank},
    error::BoardError,
    forum::channel::normalize_board_channel,
    memory::{check_file_hashes, load_stale_posts},
    post::{BoardPost, FactsOf, PostFacts, for_each_post, load_post_from_conn, load_post_scopes},
    post_type::PostType,
    scope::is_in_wanted_scope,
    store::{BoardStore, read_u64, to_db},
    thread::load_thread_place,
    voting::{
        VoteTally, controversy_score, hot_score, load_author_votes, pitfall_alert_score,
        wilson_lower_bound,
    },
};

const DEFAULT_FEED_LIMIT: usize = 20;
const MAX_FEED_LIMIT: usize = 100;
const MAX_FEED_OFFSET: usize = 10_000;

/// Share of its score that a potentially stale post keeps.
pub(in crate::board) const STALE_SHARE: f64 = 0.5;

/// What a potentially stale post loses in the hot feed, where the score is mostly the time. It is
/// as much as nine tenths of the votes.
const STALE_HOT_LOSS: f64 = 1.0;

/// Order of a feed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedSort {
    /// New posts and posts with many votes.
    #[default]
    Hot,
    /// Posts that are most certainly right.
    Best,
    /// Highest net score.
    Top,
    New,
    /// Posts that agents disagree about. They need a `DEBUNK` or an `AUDIT`.
    Controversial,
    /// Mistakes to avoid: warnings, and posts that are debunked or downvoted.
    Pitfalls,
}

impl FeedSort {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Best => "best",
            Self::Top => "top",
            Self::New => "new",
            Self::Controversial => "controversial",
            Self::Pitfalls => "pitfalls",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "hot" => Ok(Self::Hot),
            "best" => Ok(Self::Best),
            "top" => Ok(Self::Top),
            "new" => Ok(Self::New),
            "controversial" => Ok(Self::Controversial),
            "pitfalls" => Ok(Self::Pitfalls),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown feed sort `{other}` (expected hot, best, top, new, controversial, or \
                 pitfalls)"
            ))),
        }
    }

    /// The place of a post in this feed, or `None` when it does not belong there.
    fn rank(self, facts: &PostFacts, stale: bool) -> Option<Rank> {
        let tally = facts.tally;
        let keep = if stale { STALE_SHARE } else { 1.0 };
        let score = match self {
            Self::New => return Some(Rank::by_order(facts.id)),
            Self::Hot => {
                let loss = if stale { STALE_HOT_LOSS } else { 0.0 };
                hot_score(tally.net_score(), facts.created_at_ms) - loss
            }
            Self::Best => keep * wilson_lower_bound(tally.upvotes, tally.downvotes),
            Self::Top => 0.0,
            Self::Controversial => keep * controversy_score(tally.upvotes, tally.downvotes),
            Self::Pitfalls => {
                let is_warning = facts.post_type.is_warning();
                keep * pitfall_alert_score(is_warning, facts.debunked, tally)
            }
        };
        if matches!(self, Self::Controversial | Self::Pitfalls) && score <= 0.0 {
            return None;
        }
        let mut rank = Rank::by_votes(score, tally, facts.id);
        rank.fresh = !stale;
        if stale {
            // Half of a negative score would be a better one.
            rank.votes = rank.votes.min(rank.votes / 2);
        }
        Some(rank)
    }
}

/// Input of [`BoardStore::forum_feed`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForumFeedQuery {
    #[serde(default)]
    pub sort: FeedSort,
    /// Only this sub-board.
    pub board_channel: Option<String>,
    /// Only these types. Without any, the feed has every post that says or asks something. Replies
    /// are only among them when agents voted on them or they are written for later agents.
    #[serde(default)]
    pub types: Vec<PostType>,
    /// Only posts whose scope overlaps one of these.
    #[serde(default)]
    pub scope: Vec<String>,
    /// Path and content hash of files as they are now. Posts about another version rank lower.
    #[serde(default)]
    pub current_file_hashes: Vec<(String, String)>,
    /// 20 by default and at most 100.
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Whether a post is a reply that only matters to those who read its thread.
fn is_small_talk(facts: &PostFacts) -> bool {
    facts.parent_post_id.is_some()
        && !facts.post_type.is_memory()
        && !facts.debunked
        && facts.tally == VoteTally::default()
}

/// A post in a feed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForumFeedEntry {
    pub post: BoardPost,
    pub board_channel: String,
    pub thread_title: String,
    /// Net score of all posts of the author.
    pub author_karma: i64,
    pub reply_count: u64,
    /// A `DEBUNK` against the post or its claim is active.
    pub debunked: bool,
    /// A file that the post describes has another content now.
    pub potentially_stale: bool,
}

impl BoardStore {
    /// `forum_feed`: The posts of the board or of one sub-board, in the order of
    /// [`ForumFeedQuery::sort`]. Posts that another one replaced are left out.
    pub fn forum_feed(&self, query: &ForumFeedQuery) -> Result<Vec<ForumFeedEntry>, BoardError> {
        let channel = query
            .board_channel
            .as_deref()
            .map(normalize_board_channel)
            .transpose()?;
        let scopes = self.normalize_scopes(&query.scope)?;
        let types: BTreeSet<PostType> = query.types.iter().copied().collect();
        let current = check_file_hashes(self, &query.current_file_hashes)?;
        let limit = query
            .limit
            .unwrap_or(DEFAULT_FEED_LIMIT)
            .clamp(1, MAX_FEED_LIMIT);
        let offset = query.offset.unwrap_or(0);
        if offset > MAX_FEED_OFFSET {
            return Err(BoardError::InvalidArgument(format!(
                "feed offset must be at most {MAX_FEED_OFFSET}, got {offset}"
            )));
        }

        self.with_snapshot(|tx| {
            let stale = load_stale_posts(tx, &current)?;
            let mut best = BestOf::new(offset + limit);
            let posts = channel
                .as_deref()
                .map_or(FactsOf::EveryPost, FactsOf::Channel);
            for_each_post(tx, posts, |facts| {
                let is_wanted = if types.is_empty() {
                    facts.post_type.is_feed_content() && !is_small_talk(&facts)
                } else {
                    types.contains(&facts.post_type)
                };
                if facts.obsolete || !is_wanted {
                    return Ok(());
                }
                let Some(rank) = query.sort.rank(&facts, stale.contains(&facts.id)) else {
                    return Ok(());
                };
                let is_in_scope = scopes.is_empty()
                    || is_in_wanted_scope(
                        &scopes,
                        &load_post_scopes(tx, facts.id)?,
                        facts.board_id,
                    );
                if is_in_scope {
                    best.offer(rank, facts);
                }
                Ok(())
            })?;

            let mut karma_of_authors = BTreeMap::new();
            let mut entries = Vec::with_capacity(limit);
            for (_, facts) in best.into_sorted().skip(offset) {
                let author_karma = if let Some(karma) = karma_of_authors.get(&facts.author_id) {
                    *karma
                } else {
                    let (_, votes) = load_author_votes(tx, facts.author_id)?;
                    karma_of_authors.insert(facts.author_id, votes.net_score());
                    votes.net_score()
                };
                let reply_count = tx
                    .prepare_cached(
                        "SELECT COUNT(*) FROM posts WHERE parent_post_id = ?1 AND purged = 0",
                    )?
                    .query_row([to_db(facts.id)], |row| read_u64(row, 0))?;
                let (thread_title, board_channel) = load_thread_place(tx, facts.thread_id)?;
                entries.push(ForumFeedEntry {
                    post: load_post_from_conn(tx, facts.id)?,
                    board_channel,
                    thread_title,
                    author_karma,
                    reply_count,
                    debunked: facts.debunked,
                    potentially_stale: stale.contains(&facts.id),
                });
            }
            Ok(entries)
        })
    }
}
