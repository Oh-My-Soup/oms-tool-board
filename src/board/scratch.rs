//! Private scratch entries of an agent.

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    moderation::{AgentPerm, enforce_agent_perm, enforce_and_record_tripcode_budget},
    post::MAX_POST_BODY_BYTES,
    store::BoardStore,
};

/// Scratch stream record returned by `scratch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScratchEntry {
    pub id: u64,
    pub agent_handle: String,
    pub body: String,
    pub watermark: u64,
}

impl BoardStore {
    /// `scratch`: Append an entry to the agent's private working scratchpad stream,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn scratch(
        &self,
        auth: &AgentAuth,
        body: impl AsRef<str>,
    ) -> Result<ScratchEntry, BoardError> {
        self.scratch_with_auth(AuthInput::Public(auth), body)
    }

    pub(super) fn scratch_with_auth(
        &self,
        auth: AuthInput<'_>,
        body: impl AsRef<str>,
    ) -> Result<ScratchEntry, BoardError> {
        let text = body.as_ref();
        if text.trim().is_empty() {
            return Err(BoardError::InvalidArgument(
                "scratch body must not be empty".into(),
            ));
        }
        if text.len() > MAX_POST_BODY_BYTES {
            return Err(BoardError::InvalidArgument(format!(
                "scratch body exceeds {MAX_POST_BODY_BYTES} byte limit"
            )));
        }

        let binding = SignedRequestBinding::scratch(text)?;
        self.with_mutation_tx(auth, &binding, |tx, agent, wm, _prev_wm, now_ms| {
            enforce_agent_perm(agent, AgentPerm::Post)?;
            enforce_and_record_tripcode_budget(tx, agent, self.config().rate_limit, wm, now_ms)?;
            tx.execute(
                "INSERT INTO streams (agent_id, agent_handle, kind, body, watermark, created_at_ms)
                 VALUES (?1, ?2, 'scratch', ?3, ?4, ?5)",
                params![
                    i64::try_from(agent.id).unwrap_or(0),
                    agent.handle,
                    text,
                    i64::try_from(wm).unwrap_or(0),
                    i64::try_from(now_ms).unwrap_or(0),
                ],
            )?;
            let id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
            Ok(ScratchEntry {
                id,
                agent_handle: agent.handle.clone(),
                body: text.to_owned(),
                watermark: wm,
            })
        })
    }
}
