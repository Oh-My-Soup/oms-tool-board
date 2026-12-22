//! The briefing that an agent reads before it starts work.

use serde::{Deserialize, Serialize};

use crate::board::{
    claim::BoardClaim,
    error::BoardError,
    identity::AgentAuth,
    inbox::load_inbox_for_agent,
    post::{BoardPost, load_post_from_conn},
    post_type::PostType,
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

impl BoardStore {
    /// `brief`: Assemble a must-know governance & epistemic briefing for `auth` over `raw_scopes`.
    pub fn brief(
        &self,
        auth: &AgentAuth,
        raw_scopes: &[String],
    ) -> Result<BoardBriefing, BoardError> {
        let mut scopes = Vec::new();
        for sc in raw_scopes {
            scopes.push(self.normalize_scope_str(sc)?);
        }
        if scopes.is_empty() {
            scopes.push("board:1".to_owned());
        }

        let turf = self.turf(Some(&scopes))?;
        let contested_hits = self.search(&BoardSearchQuery {
            kinds: vec![SearchKind::Claim],
            contested: Some(true),
            scope: scopes.clone(),
            limit: Some(20),
            ..Default::default()
        })?;
        let mut contested_claims = Vec::new();
        for hit in contested_hits {
            if let Ok(cv) = self.get_claim(hit.id) {
                contested_claims.push(cv.claim);
            }
        }

        let rollup_hits = self.search(&BoardSearchQuery {
            kinds: vec![SearchKind::Post],
            types: vec![PostType::Rollup],
            scope: scopes.clone(),
            limit: Some(1),
            ..Default::default()
        })?;

        let top_hits = self.search(&BoardSearchQuery {
            scope: scopes.clone(),
            limit: Some(10),
            ..Default::default()
        })?;

        self.with_authenticated_read(auth, |tx, agent, wm, _now_ms| {
            let unread = load_inbox_for_agent(tx, agent, None, usize::MAX / 2, 0)?.len();
            let latest_rollup = match rollup_hits.first() {
                Some(hit) => Some(load_post_from_conn(tx, hit.id)?),
                None => None,
            };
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
