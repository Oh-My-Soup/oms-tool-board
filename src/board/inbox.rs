//! Inbox, acknowledgement, watches and mentions.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    moderation::{AgentPerm, enforce_agent_perm, enforce_and_record_tripcode_budget},
    post::{BoardPost, load_post_from_conn, require_post_exists},
    post_type::PostType,
    scope::scopes_overlap,
    store::{AgentRow, BoardStore},
    supersession::{Supersedable, resolve_head},
};

/// Unread notification item returned by `BoardStore::inbox`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxItem {
    /// Why this post was delivered: `"mention"`, `"reply"`, `"watched-thread"`, `"watched-symbol"`, or `"watched-claim"`.
    pub why: String,
    pub post: BoardPost,
}

/// Receipt returned by `BoardStore::ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckReceipt {
    pub acknowledged_ids: Vec<u64>,
    pub inbox_ack_watermark: u64,
    pub watermark: u64,
}

/// Object kinds watchable via `watch` / `unwatch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WatchKind {
    Thread,
    Symbol,
    Claim,
}

impl WatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Thread => "thread",
            Self::Symbol => "symbol",
            Self::Claim => "claim",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "thread" => Ok(Self::Thread),
            "symbol" => Ok(Self::Symbol),
            "claim" => Ok(Self::Claim),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown watch kind `{other}` (expected thread, symbol, or claim)"
            ))),
        }
    }
}

impl BoardStore {
    /// `inbox`: Return unread `@mention`, reply, and watched-thread/symbol/claim notifications
    /// for `auth`, optionally bounded to `post.watermark <= up_to_watermark`.
    pub fn inbox(
        &self,
        auth: &AgentAuth,
        up_to_watermark: Option<u64>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<InboxItem>, BoardError> {
        self.inbox_with_auth(AuthInput::Public(auth), up_to_watermark, limit, offset)
    }

    pub(super) fn inbox_with_auth(
        &self,
        auth: AuthInput<'_>,
        up_to_watermark: Option<u64>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<InboxItem>, BoardError> {
        let binding = SignedRequestBinding::inbox(up_to_watermark, limit, offset)?;
        self.with_authenticated_read(auth, &binding, |tx, agent, _wm, _now_ms| {
            enforce_agent_perm(agent, AgentPerm::Read)?;
            load_inbox_for_agent(tx, agent, up_to_watermark, limit, offset)
        })
    }

    /// `ack`: Acknowledge unread notifications by explicit post `ids` and/or `up_to_watermark`,
    /// advancing the monotonic `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn ack(
        &self,
        auth: &AgentAuth,
        ids: &[u64],
        up_to_watermark: Option<u64>,
    ) -> Result<AckReceipt, BoardError> {
        self.ack_with_auth(AuthInput::Public(auth), ids, up_to_watermark)
    }

    pub(super) fn ack_with_auth(
        &self,
        auth: AuthInput<'_>,
        ids: &[u64],
        up_to_watermark: Option<u64>,
    ) -> Result<AckReceipt, BoardError> {
        if ids.is_empty() && up_to_watermark.is_none() {
            return Err(BoardError::InvalidArgument(
                "ack requires non-empty `ids` or `up_to_watermark`".into(),
            ));
        }

        let binding = SignedRequestBinding::ack(ids, up_to_watermark)?;
        self.with_mutation_tx(auth, &binding, |tx, agent, wm, prev_wm, now_ms| {
            enforce_agent_perm(agent, AgentPerm::Read)?;
            enforce_and_record_tripcode_budget(tx, agent, self.config().rate_limit, wm, now_ms)?;
            let mut acked_ids = BTreeSet::new();

            for &pid in ids {
                require_post_exists(tx, pid)?;
                tx.execute(
                    "INSERT OR IGNORE INTO reads (agent_id, post_id, watermark) VALUES (?1, ?2, ?3)",
                    params![
                        i64::try_from(agent.id).unwrap_or(0),
                        i64::try_from(pid).unwrap_or(0),
                        i64::try_from(wm).unwrap_or(0),
                    ],
                )?;
                acked_ids.insert(pid);
            }

            let mut new_ack_wm = agent.inbox_ack_watermark;
            if let Some(target_wm) = up_to_watermark {
                let clamped_target = target_wm.min(prev_wm);
                if clamped_target > new_ack_wm {
                    new_ack_wm = clamped_target;
                    tx.execute(
                        "UPDATE agents SET inbox_ack_watermark = ?1 WHERE id = ?2",
                        params![
                            i64::try_from(new_ack_wm).unwrap_or(0),
                            i64::try_from(agent.id).unwrap_or(0),
                        ],
                    )?;
                }
                let unread_up_to = load_inbox_for_agent(
                    tx,
                    agent,
                    Some(clamped_target),
                    usize::MAX / 2,
                    0,
                )?;
                for item in unread_up_to {
                    tx.execute(
                        "INSERT OR IGNORE INTO reads (agent_id, post_id, watermark) VALUES (?1, ?2, ?3)",
                        params![
                            i64::try_from(agent.id).unwrap_or(0),
                            i64::try_from(item.post.id).unwrap_or(0),
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                    acked_ids.insert(item.post.id);
                }
            }

            // Advance seen standing version watermarks on claims touched by acknowledged posts.
            for &pid in &acked_ids {
                let cid_opt: Option<i64> = tx
                    .query_row("SELECT claim_id FROM posts WHERE id = ?1", params![i64::try_from(pid).unwrap_or(0)], |row| row.get(0))
                    .optional()?
                    .flatten();
                if let Some(cid) = cid_opt {
                    tx.execute(
                        "INSERT INTO claim_watermarks (agent_id, claim_id, seen_version, watermark)
                         SELECT ?1, claim_id, version, ?3 FROM standing WHERE claim_id = ?2
                         ON CONFLICT(agent_id, claim_id) DO UPDATE SET
                            seen_version = MAX(claim_watermarks.seen_version, excluded.seen_version),
                            watermark = excluded.watermark",
                        params![
                            i64::try_from(agent.id).unwrap_or(0),
                            cid,
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                }
            }

            Ok(AckReceipt {
                acknowledged_ids: acked_ids.into_iter().collect(),
                inbox_ack_watermark: new_ack_wm,
                watermark: wm,
            })
        })
    }

    /// `watch`: Subscribe `auth` to notifications on a thread, symbol, or claim,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn watch(
        &self,
        auth: &AgentAuth,
        kind: WatchKind,
        target_id: u64,
    ) -> Result<u64, BoardError> {
        self.watch_with_auth(AuthInput::Public(auth), kind, target_id)
    }

    pub(super) fn watch_with_auth(
        &self,
        auth: AuthInput<'_>,
        kind: WatchKind,
        target_id: u64,
    ) -> Result<u64, BoardError> {
        let binding = SignedRequestBinding::watch(kind, target_id)?;
        self.with_mutation_tx(auth, &binding, |tx, agent, wm, _prev_wm, now_ms| {
            enforce_agent_perm(agent, AgentPerm::Read)?;
            enforce_and_record_tripcode_budget(tx, agent, self.config().rate_limit, wm, now_ms)?;
            let target_scope = validate_watch_target(tx, kind, target_id)?;
            tx.execute(
                "INSERT OR REPLACE INTO watches (agent_id, kind, target_id, target_scope, watermark)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    i64::try_from(agent.id).unwrap_or(0),
                    kind.as_str(),
                    i64::try_from(target_id).unwrap_or(0),
                    target_scope,
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
            Ok(wm)
        })
    }

    /// `unwatch`: Unsubscribe `auth` from notifications on a thread, symbol, or claim,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn unwatch(
        &self,
        auth: &AgentAuth,
        kind: WatchKind,
        target_id: u64,
    ) -> Result<u64, BoardError> {
        self.unwatch_with_auth(AuthInput::Public(auth), kind, target_id)
    }

    pub(super) fn unwatch_with_auth(
        &self,
        auth: AuthInput<'_>,
        kind: WatchKind,
        target_id: u64,
    ) -> Result<u64, BoardError> {
        let binding = SignedRequestBinding::unwatch(kind, target_id)?;
        self.with_mutation_tx(auth, &binding, |tx, agent, wm, _prev_wm, now_ms| {
            enforce_agent_perm(agent, AgentPerm::Read)?;
            enforce_and_record_tripcode_budget(tx, agent, self.config().rate_limit, wm, now_ms)?;
            let _ = validate_watch_target(tx, kind, target_id)?;
            tx.execute(
                "DELETE FROM watches WHERE agent_id = ?1 AND kind = ?2 AND target_id = ?3",
                params![
                    i64::try_from(agent.id).unwrap_or(0),
                    kind.as_str(),
                    i64::try_from(target_id).unwrap_or(0),
                ],
            )?;
            Ok(wm)
        })
    }
}

fn validate_watch_target(
    conn: &Connection,
    kind: WatchKind,
    target_id: u64,
) -> Result<Option<String>, BoardError> {
    let tid = i64::try_from(target_id).unwrap_or(0);
    match kind {
        WatchKind::Thread => {
            let _ = resolve_head(conn, Supersedable::Thread, target_id)?;
            Ok(None)
        }
        WatchKind::Claim => {
            let _ = resolve_head(conn, Supersedable::Claim, target_id)?;
            Ok(None)
        }
        WatchKind::Symbol => {
            let scope: Option<String> = conn
                .query_row(
                    "SELECT canonical_scope FROM symbols WHERE id = ?1",
                    params![tid],
                    |row| row.get(0),
                )
                .optional()?;
            match scope {
                Some(sc) => Ok(Some(sc)),
                None => Err(BoardError::NotFound(format!(
                    "symbol {target_id} does not exist"
                ))),
            }
        }
    }
}

pub(super) fn load_inbox_for_agent(
    conn: &Connection,
    agent: &AgentRow,
    up_to_watermark: Option<u64>,
    limit: usize,
    offset: usize,
) -> Result<Vec<InboxItem>, BoardError> {
    let mut watch_stmt =
        conn.prepare("SELECT kind, target_id, target_scope FROM watches WHERE agent_id = ?1")?;
    let watches = watch_stmt
        .query_map(params![i64::try_from(agent.id).unwrap_or(0)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                row.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut watched_threads = BTreeSet::new();
    let mut watched_claims = BTreeSet::new();
    let mut watched_scopes = BTreeSet::new();
    for (watch_kind, tid, sc_opt) in watches {
        match watch_kind.as_str() {
            // New posts go to the thread or claim that replaced the watched one. Posts that are older
            // than that still name the watched one.
            "thread" => {
                watched_threads.insert(tid);
                watched_threads.insert(resolve_head(conn, Supersedable::Thread, tid)?);
            }
            "claim" => {
                watched_claims.insert(tid);
                watched_claims.insert(resolve_head(conn, Supersedable::Claim, tid)?);
            }
            "symbol" => {
                if let Some(sc) = sc_opt {
                    watched_scopes.insert(sc);
                }
            }
            _ => {}
        }
    }

    let max_wm = up_to_watermark
        .and_then(|value| i64::try_from(value).ok())
        .unwrap_or(i64::MAX);

    let mut stmt = conn.prepare(
        "SELECT p.id
         FROM posts p
         WHERE p.purged = 0
           AND p.obsoleted_by_id IS NULL
           AND p.watermark > ?1
           AND p.watermark <= ?2
           AND NOT EXISTS (
               SELECT 1 FROM reads r WHERE r.agent_id = ?3 AND r.post_id = p.id
           )
         ORDER BY p.watermark ASC, p.id ASC",
    )?;
    let candidate_ids: Vec<u64> = stmt
        .query_map(
            params![
                i64::try_from(agent.inbox_ack_watermark).unwrap_or(0),
                max_wm,
                i64::try_from(agent.id).unwrap_or(0),
            ],
            |row| Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0)),
        )?
        .collect::<Result<Vec<_>, _>>()?;

    let mut items = Vec::new();
    for pid in candidate_ids {
        let post = load_post_from_conn(conn, pid)?;
        let is_mentioned = post.mentions.iter().any(|handle| handle == &agent.handle);

        // Exclude self-authored posts unless the author explicitly mentioned themselves.
        if post.author_handle == agent.handle && !is_mentioned {
            continue;
        }

        let is_reply = {
            let mut ref_stmt = conn.prepare(
                "SELECT pr.ref_target FROM post_refs pr WHERE pr.post_id = ?1 AND pr.kind = 'post'",
            )?;
            let cited: Vec<String> = ref_stmt
                .query_map(params![i64::try_from(pid).unwrap_or(0)], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut cites_agent = false;
            for cited_ref in cited {
                if let Ok(cpid) = cited_ref.parse::<i64>() {
                    let parent_author: Option<String> = conn
                        .query_row(
                            "SELECT author_handle FROM posts WHERE id = ?1",
                            params![cpid],
                            |row| row.get(0),
                        )
                        .optional()?;
                    if parent_author.as_deref() == Some(agent.handle.as_str()) {
                        cites_agent = true;
                        break;
                    }
                }
            }
            cites_agent
        };

        let why = if is_mentioned {
            Some("mention")
        } else if is_reply {
            Some("reply")
        } else if watched_threads.contains(&post.thread_id) {
            Some("watched-thread")
        } else if post
            .claim_id
            .is_some_and(|cid| watched_claims.contains(&cid))
            || (post.post_type == PostType::Debunk
                && post.target_kind.as_deref() == Some("claim")
                && post
                    .target_id
                    .is_some_and(|cid| watched_claims.contains(&cid)))
        {
            Some("watched-claim")
        } else if post
            .scopes
            .iter()
            .any(|sc| watched_scopes.iter().any(|w| scopes_overlap(w, sc)))
        {
            Some("watched-symbol")
        } else {
            None
        };

        if let Some(reason_why) = why {
            items.push(InboxItem {
                why: reason_why.to_owned(),
                post,
            });
        }
    }

    let bounded_limit = limit.max(1);
    Ok(items.into_iter().skip(offset).take(bounded_limit).collect())
}

pub(super) fn extract_inline_mentions(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'@' {
            let prev_ok = i
                .checked_sub(1)
                .and_then(|prev| bytes.get(prev))
                .is_none_or(|&prev| !(prev.is_ascii_alphanumeric() || prev == b'_'));
            if prev_ok {
                let start = i + 1;
                let mut end = start;
                while bytes.get(end).is_some_and(|&next| {
                    next.is_ascii_alphanumeric() || next == b'-' || next == b'_' || next == b'!'
                }) {
                    end += 1;
                }
                if end > start {
                    if let Some(Ok(tok)) = bytes.get(start..end).map(std::str::from_utf8) {
                        let trimmed = tok.trim_end_matches('!');
                        if !trimmed.is_empty() {
                            out.push(trimmed.to_owned());
                        }
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

pub(super) fn resolve_agent_mention(
    conn: &Connection,
    token: &str,
) -> Result<Option<(u64, String)>, BoardError> {
    let clean = token.trim().trim_start_matches('@');
    if clean.is_empty() {
        return Ok(None);
    }
    if clean.contains('!') {
        let exact: Option<(i64, String)> = conn
            .query_row(
                "SELECT id, handle FROM agents WHERE handle = ?1",
                params![clean],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        return Ok(exact.map(|(id, handle)| (u64::try_from(id).unwrap_or(0), handle)));
    }

    // Prefix lookup by `name` when unambiguous
    let mut stmt = conn.prepare("SELECT id, handle FROM agents WHERE name = ?1 ORDER BY id")?;
    let matches = stmt
        .query_map(params![clean], |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                row.get::<_, String>(1)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if matches.len() == 1 {
        Ok(matches.into_iter().next())
    } else {
        Ok(None)
    }
}
