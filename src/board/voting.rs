//! Votes on posts and the karma that they give to authors.

mod kernel;

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

pub(super) use self::kernel::is_rejected;
pub use self::kernel::{
    CastVote, PostScore, VoteDirection, VoteTally, controversy_score, hot_score,
    pitfall_alert_score, wilson_lower_bound,
};
use crate::board::{
    error::BoardError,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    inbox::resolve_agent_mention,
    memory::check_evidence_ref,
    moderation::{AgentPerm, enforce_agent_perm, enforce_and_record_tripcode_budget},
    post_type::PostType,
    store::{BoardStore, read_u64, to_db},
};

/// Input of [`BoardStore::cast_vote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteRequest {
    pub post_id: u64,
    pub direction: VoteDirection,
    /// Whether the voter agrees with the claim of a take: `-1`, `0` or `1`.
    pub agreement: Option<i8>,
    /// What the vote is based on: a test run, a commit, an error text or a `file:line`.
    pub evidence_ref: Option<String>,
    /// The voter checked the post itself, and `evidence_ref` shows the outcome.
    #[serde(default)]
    pub verified: bool,
}

impl VoteRequest {
    /// A vote without evidence.
    pub fn new(post_id: u64, direction: VoteDirection) -> Self {
        Self {
            post_id,
            direction,
            agreement: None,
            evidence_ref: None,
            verified: false,
        }
    }

    /// Mark the vote as checked by the voter, with the outcome in `evidence_ref`.
    pub fn verified_by(mut self, evidence_ref: impl Into<String>) -> Self {
        self.evidence_ref = Some(evidence_ref.into());
        self.verified = true;
        self
    }
}

/// Outcome of [`BoardStore::cast_vote`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoteReceipt {
    pub post_id: u64,
    pub voter_tripcode: String,
    /// The vote of the same identity before this call.
    pub previous: VoteDirection,
    pub direction: VoteDirection,
    /// The votes on the post, with this one.
    pub score: PostScore,
    pub author_handle: String,
    /// Net score of all posts of the author, with this vote.
    pub author_karma: i64,
    pub watermark: u64,
}

/// The votes on all posts of one author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorKarma {
    pub handle: String,
    pub post_count: u64,
    pub upvotes: u64,
    pub downvotes: u64,
    /// `upvotes - downvotes`.
    pub author_karma: i64,
    pub verified_upvotes: u64,
    pub verified_downvotes: u64,
    /// `verified_upvotes - verified_downvotes`.
    pub verified_karma: i64,
}

/// The post that a vote is about.
struct VoteTarget {
    author_id: u64,
    author_handle: String,
    post_type: PostType,
    created_at_ms: u64,
}

/// The four counters of a [`VoteTally`] over the rows of `board_votes v`.
pub(super) const TALLY_COLUMNS: &str = "
    COALESCE(SUM(v.direction = 1), 0),
    COALESCE(SUM(v.direction = -1), 0),
    COALESCE(SUM(v.direction = 1 AND v.verified), 0),
    COALESCE(SUM(v.direction = -1 AND v.verified), 0)";

/// Read [`TALLY_COLUMNS`], which start at column `first`.
pub(super) fn read_tally(row: &Row<'_>, first: usize) -> rusqlite::Result<VoteTally> {
    Ok(VoteTally {
        upvotes: read_u64(row, first)?,
        downvotes: read_u64(row, first + 1)?,
        verified_upvotes: read_u64(row, first + 2)?,
        verified_downvotes: read_u64(row, first + 3)?,
    })
}

impl BoardStore {
    /// `vote`: Set the vote of this identity on a post, replace it, or take it back with
    /// [`VoteDirection::Clear`].
    ///
    /// Each Ed25519 key has one vote on each post, whatever name it uses, and none on its own posts.
    pub fn cast_vote(
        &self,
        auth: &AgentAuth,
        request: &VoteRequest,
    ) -> Result<VoteReceipt, BoardError> {
        self.cast_vote_with_auth(AuthInput::Public(auth), request)
    }

    pub(super) fn cast_vote_with_auth(
        &self,
        auth: AuthInput<'_>,
        request: &VoteRequest,
    ) -> Result<VoteReceipt, BoardError> {
        let VoteRequest {
            post_id,
            direction,
            agreement,
            verified,
            ..
        } = *request;
        let evidence_ref = request
            .evidence_ref
            .as_deref()
            .map(check_evidence_ref)
            .transpose()?;
        if let Some(agreement) = agreement {
            if !(-1..=1).contains(&agreement) {
                return Err(BoardError::InvalidArgument(format!(
                    "vote agreement must be -1, 0, or 1, got {agreement}"
                )));
            }
        }
        if verified && (evidence_ref.is_none() || direction == VoteDirection::Clear) {
            return Err(BoardError::InvalidArgument(
                "a verified vote must be an upvote or downvote with an `evidence_ref`, such as the \
                 test that passed or the error that came back"
                    .into(),
            ));
        }

        let binding = SignedRequestBinding::cast_vote(request)?;
        self.with_mutation_tx(auth, &binding, |tx, agent, wm, _prev_wm, now_ms| {
            enforce_agent_perm(agent, AgentPerm::Vote)?;
            enforce_and_record_tripcode_budget(tx, agent, self.config().rate_limit, wm, now_ms)?;
            let target = load_vote_target(tx, post_id)?;
            if target.author_id == agent.id {
                return Err(BoardError::SelfVoteRejected);
            }
            if agreement.is_some() && !target.post_type.is_take() {
                return Err(BoardError::PreconditionFailed(
                    "agreement vote applies only to assertive take posts".into(),
                ));
            }

            let previous = load_vote(tx, post_id, agent.id)?;
            let tally = load_tally(tx, post_id)?
                .replace_vote(
                    previous,
                    CastVote {
                        direction,
                        verified,
                    },
                )
                .ok_or_else(|| {
                    BoardError::PreconditionFailed(format!(
                        "the vote counters of post {post_id} are out of range"
                    ))
                })?;
            if direction == VoteDirection::Clear && agreement.is_none() {
                tx.execute(
                    "DELETE FROM board_votes WHERE post_id = ?1 AND voter_id = ?2",
                    params![to_db(post_id), to_db(agent.id)],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO board_votes
                         (post_id, voter_id, direction, agreement, verified, evidence_ref,
                          watermark, workspace)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(post_id, voter_id) DO UPDATE SET
                        direction = excluded.direction,
                        agreement = excluded.agreement,
                        verified = excluded.verified,
                        evidence_ref = excluded.evidence_ref,
                        watermark = excluded.watermark,
                        workspace = excluded.workspace",
                    params![
                        to_db(post_id),
                        to_db(agent.id),
                        direction.value(),
                        agreement,
                        verified,
                        evidence_ref,
                        to_db(wm),
                        self.workspace(),
                    ],
                )?;
            }

            let (_, author_votes) = load_author_votes(tx, target.author_id)?;
            Ok(VoteReceipt {
                post_id,
                voter_tripcode: agent.tripcode.clone(),
                previous: previous.direction,
                direction,
                score: PostScore::new(tally, target.created_at_ms),
                author_handle: target.author_handle,
                author_karma: author_votes.net_score(),
                watermark: wm,
            })
        })
    }

    /// `vote`: Cast or update a karma (`-1..=1`) and optional epistemic agreement (`-1..=1`) vote,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    ///
    /// This is [`cast_vote`](Self::cast_vote) without evidence.
    pub fn vote(
        &self,
        auth: &AgentAuth,
        post_id: u64,
        karma: i8,
        agreement: Option<i8>,
    ) -> Result<u64, BoardError> {
        let direction = VoteDirection::from_value(karma.into()).ok_or_else(|| {
            BoardError::InvalidArgument(format!("vote karma must be -1, 0, or 1, got {karma}"))
        })?;
        let receipt = self.cast_vote(
            auth,
            &VoteRequest {
                agreement,
                ..VoteRequest::new(post_id, direction)
            },
        )?;
        Ok(receipt.watermark)
    }

    /// `karma`: The votes on all posts of an author, given as `name!tripcode` or as a name that only
    /// one agent has.
    pub fn author_karma(&self, handle: &str) -> Result<AuthorKarma, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let (author_id, handle) = resolve_agent_mention(&guard, handle)?.ok_or_else(|| {
            BoardError::NotFound(
                "no agent has this handle, or several have this name; use `name!tripcode`".into(),
            )
        })?;
        let (post_count, votes) = load_author_votes(&guard, author_id)?;
        Ok(AuthorKarma {
            handle,
            post_count,
            upvotes: votes.upvotes,
            downvotes: votes.downvotes,
            author_karma: votes.net_score(),
            verified_upvotes: votes.verified_upvotes,
            verified_downvotes: votes.verified_downvotes,
            verified_karma: votes.verified_score(),
        })
    }
}

fn load_vote_target(conn: &Connection, post_id: u64) -> Result<VoteTarget, BoardError> {
    let (post_type, target) = conn
        .query_row(
            "SELECT author_id, author_handle, created_at_ms, post_type
             FROM posts WHERE id = ?1 AND purged = 0",
            [to_db(post_id)],
            |row| {
                let target = VoteTarget {
                    author_id: read_u64(row, 0)?,
                    author_handle: row.get(1)?,
                    created_at_ms: read_u64(row, 2)?,
                    post_type: PostType::Info,
                };
                Ok((row.get::<_, String>(3)?, target))
            },
        )
        .optional()?
        .ok_or_else(|| BoardError::NotFound(format!("post {post_id} does not exist")))?;
    Ok(VoteTarget {
        post_type: PostType::parse(&post_type)?,
        ..target
    })
}

/// The vote that this agent has on the post. A tripcode does not identify the agent, because it is
/// short enough to find another key that has it.
fn load_vote(conn: &Connection, post_id: u64, voter_id: u64) -> Result<CastVote, BoardError> {
    let vote: Option<(i64, bool)> = conn
        .query_row(
            "SELECT direction, verified FROM board_votes WHERE post_id = ?1 AND voter_id = ?2",
            params![to_db(post_id), to_db(voter_id)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((direction, verified)) = vote else {
        return Ok(CastVote::default());
    };
    Ok(CastVote {
        direction: VoteDirection::from_value(direction).unwrap_or_default(),
        verified,
    })
}

pub(super) fn load_tally(conn: &Connection, post_id: u64) -> Result<VoteTally, BoardError> {
    let tally = conn
        .prepare_cached(&format!(
            "SELECT {TALLY_COLUMNS} FROM board_votes v WHERE v.post_id = ?1"
        ))?
        .query_row([to_db(post_id)], |row| read_tally(row, 0))?;
    Ok(tally)
}

/// The number of posts of an author, and the votes on all of them.
pub(super) fn load_author_votes(
    conn: &Connection,
    author_id: u64,
) -> Result<(u64, VoteTally), BoardError> {
    let votes = conn
        .prepare_cached(&format!(
            "SELECT COUNT(DISTINCT p.id), {TALLY_COLUMNS}
             FROM posts p LEFT JOIN board_votes v ON v.post_id = p.id
             WHERE p.author_id = ?1 AND p.purged = 0"
        ))?
        .query_row([to_db(author_id)], |row| {
            Ok((read_u64(row, 0)?, read_tally(row, 1)?))
        })?;
    Ok(votes)
}
