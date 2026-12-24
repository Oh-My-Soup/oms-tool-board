//! Trees of replies.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::board::{
    best_of::Rank,
    error::BoardError,
    post::{BoardPost, FactsOf, MAX_COMMENT_DEPTH, PostFacts, for_each_post, load_post_from_conn},
    store::BoardStore,
    supersession::{Supersedable, resolve_head},
    thread::{BoardThread, load_thread_from_conn},
    voting::{controversy_score, wilson_lower_bound},
};

const DEFAULT_TREE_LIMIT: usize = 50;
const MAX_TREE_LIMIT: usize = 200;

/// Order of the replies to one post.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommentSort {
    /// Replies that are most certainly right.
    #[default]
    Best,
    /// Highest net score.
    Top,
    New,
    /// Replies that agents disagree about.
    Controversial,
}

impl CommentSort {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Best => "best",
            Self::Top => "top",
            Self::New => "new",
            Self::Controversial => "controversial",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "best" => Ok(Self::Best),
            "top" => Ok(Self::Top),
            "new" => Ok(Self::New),
            "controversial" => Ok(Self::Controversial),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown comment sort `{other}` (expected best, top, new, or controversial)"
            ))),
        }
    }

    /// Replies with equal votes stay in the order of the discussion.
    fn rank(self, facts: &PostFacts) -> Rank {
        let tally = facts.tally;
        let oldest_first = u64::MAX - facts.id;
        match self {
            Self::New => Rank::by_order(facts.id),
            Self::Top => Rank::by_votes(0.0, tally, oldest_first),
            Self::Best => {
                let score = wilson_lower_bound(tally.upvotes, tally.downvotes);
                Rank::by_votes(score, tally, oldest_first)
            }
            Self::Controversial => {
                let score = controversy_score(tally.upvotes, tally.downvotes);
                Rank::by_votes(score, tally, oldest_first)
            }
        }
    }
}

/// Input of [`BoardStore::thread_tree`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreadTreeQuery {
    #[serde(default)]
    pub sort: CommentSort,
    /// Show only this post and the replies below it.
    pub root_post_id: Option<u64>,
    /// Levels to show, [`MAX_COMMENT_DEPTH`] by default and at most.
    pub max_depth: Option<u32>,
    /// Posts to show, 50 by default and at most 200. The best ones are shown.
    pub limit: Option<usize>,
}

/// A thread as a tree of replies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadTree {
    pub thread: BoardThread,
    pub sort: CommentSort,
    /// The posts without a parent, or the one that was asked for.
    pub comments: Vec<CommentNode>,
    /// Posts that are missing from `comments`, together with the replies to them.
    pub hidden_comments: u64,
    /// Posts of the tree, shown or not.
    pub total_posts: u64,
    pub shown_posts: u64,
}

/// A post with the replies to it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommentNode {
    pub post: BoardPost,
    /// A `DEBUNK` against the post or its claim is active.
    pub debunked: bool,
    pub replies: Vec<CommentNode>,
    /// Posts that are missing from `replies`, together with the replies to them. To see them, ask
    /// for the tree of this post.
    pub hidden_replies: u64,
}

impl BoardStore {
    /// `thread_tree`: The posts of a thread and of the threads folded into it, as a tree of
    /// replies.
    ///
    /// When the thread has more posts than wanted, the best ones are shown together with every post
    /// above them.
    pub fn thread_tree(
        &self,
        thread_id: u64,
        query: &ThreadTreeQuery,
    ) -> Result<ThreadTree, BoardError> {
        let limit = query
            .limit
            .unwrap_or(DEFAULT_TREE_LIMIT)
            .clamp(1, MAX_TREE_LIMIT);
        let max_depth = query
            .max_depth
            .unwrap_or(MAX_COMMENT_DEPTH)
            .clamp(1, MAX_COMMENT_DEPTH);

        self.with_snapshot(|tx| {
            let head_id = resolve_head(tx, Supersedable::Thread, thread_id)?;
            let thread = load_thread_from_conn(tx, head_id, self.now_ms(tx)?)?;
            let mut posts = Vec::new();
            for_each_post(tx, FactsOf::Thread(head_id), |facts| {
                posts.push(facts);
                Ok(())
            })?;
            let replies = Replies::new(posts, query.sort);
            let roots = match query.root_post_id {
                None => replies.to(None).to_vec(),
                Some(root) => vec![replies.place_of(root).ok_or_else(|| {
                    BoardError::NotFound(format!("post {root} is not in thread {head_id}"))
                })?],
            };

            let total_posts = replies.count(&roots);
            let shown = replies.choose(&roots, limit, max_depth);
            let (comments, hidden_comments) = replies.build(tx, &roots, &shown)?;
            Ok(ThreadTree {
                thread,
                sort: query.sort,
                comments,
                hidden_comments,
                total_posts,
                shown_posts: u64::try_from(shown.len()).unwrap_or(u64::MAX),
            })
        })
    }
}

/// The posts of a thread, and which of them reply to which.
struct Replies {
    /// The best post first. The index of a post is its place.
    posts: Vec<PostFacts>,
    /// Places of the replies to a post, the best one first. `None` has the posts without a parent.
    places: BTreeMap<Option<u64>, Vec<usize>>,
}

impl Replies {
    fn new(posts: Vec<PostFacts>, sort: CommentSort) -> Self {
        let ids: BTreeSet<u64> = posts.iter().map(|post| post.id).collect();
        let mut ranked: Vec<(Rank, PostFacts)> = posts
            .into_iter()
            .map(|post| (sort.rank(&post), post))
            .collect();
        ranked.sort_by(|(left, _), (right, _)| right.compare(left));
        let posts: Vec<PostFacts> = ranked.into_iter().map(|(_, post)| post).collect();

        let mut places: BTreeMap<Option<u64>, Vec<usize>> = BTreeMap::new();
        for (place, post) in posts.iter().enumerate() {
            // The parent can be purged. In a damaged database, it can also be a newer post, and
            // following only older ones cannot go round in circles.
            let parent = post
                .parent_post_id
                .filter(|parent| *parent < post.id && ids.contains(parent));
            places.entry(parent).or_default().push(place);
        }
        Self { posts, places }
    }

    fn to(&self, parent: Option<u64>) -> &[usize] {
        self.places.get(&parent).map_or(&[], Vec::as_slice)
    }

    fn below(&self, place: usize) -> &[usize] {
        self.posts
            .get(place)
            .map_or(&[], |post| self.to(Some(post.id)))
    }

    fn place_of(&self, post_id: u64) -> Option<usize> {
        self.posts.iter().position(|post| post.id == post_id)
    }

    /// The number of posts at these places and below them.
    fn count(&self, places: &[usize]) -> u64 {
        let mut open = places.to_vec();
        let mut count = 0_u64;
        while let Some(place) = open.pop() {
            count = count.saturating_add(1);
            open.extend(self.below(place));
        }
        count
    }

    /// The places of the best posts. A reply is only chosen after its parent.
    fn choose(&self, roots: &[usize], limit: usize, max_depth: u32) -> BTreeSet<usize> {
        let mut open: BinaryHeap<Reverse<(usize, u32)>> =
            roots.iter().map(|place| Reverse((*place, 1))).collect();
        let mut chosen = BTreeSet::new();
        while chosen.len() < limit {
            let Some(Reverse((place, depth))) = open.pop() else {
                break;
            };
            chosen.insert(place);
            if depth < max_depth {
                let below = self.below(place).iter();
                open.extend(below.map(|place| Reverse((*place, depth + 1))));
            }
        }
        chosen
    }

    /// The shown posts at these places, and the number of posts that are hidden here.
    fn build(
        &self,
        conn: &Connection,
        places: &[usize],
        shown: &BTreeSet<usize>,
    ) -> Result<(Vec<CommentNode>, u64), BoardError> {
        let mut nodes = Vec::new();
        let mut hidden = 0_u64;
        for place in places {
            let Some(facts) = self.posts.get(*place).filter(|_| shown.contains(place)) else {
                hidden = hidden.saturating_add(self.count(&[*place]));
                continue;
            };
            let (replies, hidden_replies) = self.build(conn, self.to(Some(facts.id)), shown)?;
            nodes.push(CommentNode {
                post: load_post_from_conn(conn, facts.id)?,
                debunked: facts.debunked,
                replies,
                hidden_replies,
            });
        }
        Ok((nodes, hidden))
    }
}
