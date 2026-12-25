//! The briefing that an agent reads before it starts work.

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::board::{
    claim::{BoardClaim, load_claim_from_conn},
    error::BoardError,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    inbox::load_inbox_for_agent,
    post::{BoardPost, load_post_from_conn},
    post_type::PostType,
    scope::is_in_wanted_scope,
    search::{BoardSearchHit, BoardSearchQuery, SearchKind},
    store::BoardStore,
    turf::{ConcernHoldView, DibsLockView, HaltView, RfcView},
};

/// Governance briefing summary returned by `brief`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardBriefing {
    pub scope: Vec<String>,
    pub active_halts: Vec<HaltView>,
    pub active_locks: Vec<DibsLockView>,
    pub active_holds: Vec<ConcernHoldView>,
    pub open_rfcs: Vec<RfcView>,
    pub contested_claims: Vec<BoardClaim>,
    pub latest_rollup: Option<BoardPost>,
    pub top_hits: Vec<BoardSearchHit>,
    pub unread_inbox_count: usize,
    pub watermark: u64,
}

/// The newest rollup in one of `scopes`. A search is no help here, because it sorts by votes.
fn load_latest_rollup(
    conn: &Connection,
    scopes: &[String],
) -> Result<Option<BoardPost>, BoardError> {
    let mut statement = conn.prepare(
        "SELECT id FROM posts
         WHERE post_type = ?1 AND purged = 0 AND obsoleted_by_id IS NULL
         ORDER BY watermark DESC, id DESC",
    )?;
    let mut rows = statement.query([PostType::Rollup.as_str()])?;
    while let Some(row) = rows.next()? {
        let id = u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0);
        let post = load_post_from_conn(conn, id)?;
        if is_in_wanted_scope(scopes, &post.scopes, post.board_id) {
            return Ok(Some(post));
        }
    }
    Ok(None)
}

impl BoardStore {
    /// `brief`: Assemble a must-know governance & epistemic briefing for `auth` over `raw_scopes`.
    pub fn brief(
        &self,
        auth: &AgentAuth,
        raw_scopes: &[String],
    ) -> Result<BoardBriefing, BoardError> {
        self.brief_with_auth(AuthInput::Public(auth), raw_scopes)
    }

    pub(super) fn brief_with_auth(
        &self,
        auth: AuthInput<'_>,
        raw_scopes: &[String],
    ) -> Result<BoardBriefing, BoardError> {
        let binding = SignedRequestBinding::brief(raw_scopes)?;
        self.with_authenticated_read(auth, &binding, |tx, agent, wm, _now_ms| {
            let mut scopes = Vec::new();
            for sc in raw_scopes {
                scopes.push(self.normalize_scope_str(sc)?);
            }
            if scopes.is_empty() {
                scopes.push("board:1".to_owned());
            }

            let turf = self.turf_with_conn(tx, Some(&scopes))?;
            let contested_hits = self.search_with_conn(
                tx,
                &BoardSearchQuery {
                    kinds: vec![SearchKind::Claim],
                    contested: Some(true),
                    scope: scopes.clone(),
                    limit: Some(20),
                    ..Default::default()
                },
                Some(agent.id),
            )?;
            let top_hits = self.search_with_conn(
                tx,
                &BoardSearchQuery {
                    scope: scopes.clone(),
                    limit: Some(10),
                    ..Default::default()
                },
                Some(agent.id),
            )?;
            let unread = load_inbox_for_agent(tx, agent, None, usize::MAX / 2, 0)?.len();
            let contested_claims = contested_hits
                .iter()
                .map(|hit| load_claim_from_conn(tx, hit.id))
                .collect::<Result<_, _>>()?;
            let latest_rollup = load_latest_rollup(tx, &scopes)?;
            Ok(BoardBriefing {
                scope: scopes,
                active_halts: turf.halts,
                active_locks: turf.locks.into_iter().filter(|lock| !lock.stale).collect(),
                active_holds: turf.holds,
                open_rfcs: turf
                    .rfcs
                    .into_iter()
                    .filter(|rfc| rfc.phase == "open")
                    .collect(),
                contested_claims,
                latest_rollup,
                top_hits,
                unread_inbox_count: unread,
                watermark: wm,
            })
        })
    }
}
