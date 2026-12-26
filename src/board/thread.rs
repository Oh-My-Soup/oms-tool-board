//! Threads: creation, listing and heat.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    forum::{DEFAULT_BOARD_CHANNEL, normalize_board_channel},
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    moderation::{AgentPerm, enforce_agent_perm, enforce_and_record_tripcode_budget},
    post::{BoardPost, load_post_from_conn},
    post_type::PostType,
    store::{BoardStore, read_u64, to_db},
    supersession::{Supersedable, resolve_head},
};

/// Thread lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreadState {
    Active,
    Saged,
    Dormant,
    Archived,
    Folded,
}

impl ThreadState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Saged => "saged",
            Self::Dormant => "dormant",
            Self::Archived => "archived",
            Self::Folded => "folded",
        }
    }
}

/// Stored Board thread metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardThread {
    pub id: u64,
    pub board_id: u64,
    pub title: String,
    pub opener_handle: String,
    pub state: ThreadState,
    pub heat: f64,
    pub sticky: bool,
    pub saged: bool,
    pub folded_into_id: Option<u64>,
    pub post_count: u64,
    pub last_post_watermark: u64,
    pub watermark: u64,
    /// The sub-board of the thread.
    #[serde(default = "default_board_channel")]
    pub board_channel: String,
}

fn default_board_channel() -> String {
    DEFAULT_BOARD_CHANNEL.to_owned()
}

/// Thread detail view with paged posts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadView {
    pub thread: BoardThread,
    pub posts: Vec<BoardPost>,
    pub total_posts: u64,
}

impl BoardStore {
    /// `new_thread`: Create a new discussion thread on board `1`, advancing the monotonic `watermark: u64`.
    pub fn new_thread(
        &self,
        auth: &AgentAuth,
        title: impl AsRef<str>,
    ) -> Result<BoardThread, BoardError> {
        self.insert_thread(
            AuthInput::Public(auth),
            1,
            DEFAULT_BOARD_CHANNEL,
            title.as_ref(),
        )
    }

    pub(super) fn new_thread_with_auth(
        &self,
        auth: AuthInput<'_>,
        title: impl AsRef<str>,
    ) -> Result<BoardThread, BoardError> {
        self.insert_thread(auth, 1, DEFAULT_BOARD_CHANNEL, title.as_ref())
    }

    /// `new_thread`: Create a new discussion thread in a sub-board, such as `gotchas`. The sub-board
    /// exists from its first thread on.
    pub fn new_thread_in_channel(
        &self,
        auth: &AgentAuth,
        board_channel: &str,
        title: impl AsRef<str>,
    ) -> Result<BoardThread, BoardError> {
        self.new_thread_in_channel_with_auth(AuthInput::Public(auth), board_channel, title)
    }

    pub(super) fn new_thread_in_channel_with_auth(
        &self,
        auth: AuthInput<'_>,
        board_channel: &str,
        title: impl AsRef<str>,
    ) -> Result<BoardThread, BoardError> {
        let board_channel = normalize_board_channel(board_channel)?;
        self.insert_thread(auth, 1, &board_channel, title.as_ref())
    }

    /// `new_thread_on_board`: Create a new discussion thread on `board_id`, advancing the monotonic `watermark: u64`.
    pub fn new_thread_on_board(
        &self,
        auth: &AgentAuth,
        board_id: u64,
        title: impl AsRef<str>,
    ) -> Result<BoardThread, BoardError> {
        self.insert_thread(
            AuthInput::Public(auth),
            board_id,
            DEFAULT_BOARD_CHANNEL,
            title.as_ref(),
        )
    }

    fn insert_thread(
        &self,
        auth: AuthInput<'_>,
        board_id: u64,
        board_channel: &str,
        title: &str,
    ) -> Result<BoardThread, BoardError> {
        let title_trimmed = title.trim();
        if title_trimmed.is_empty() {
            return Err(BoardError::InvalidArgument(
                "thread title must not be empty".into(),
            ));
        }
        if title_trimmed.len() > 512 {
            return Err(BoardError::InvalidArgument(
                "thread title exceeds 512 bytes".into(),
            ));
        }
        if board_id == 0 {
            return Err(BoardError::InvalidArgument("board_id must be >= 1".into()));
        }

        let binding = SignedRequestBinding::for_thread(board_id, board_channel, title_trimmed)?;
        self.with_mutation_tx(auth, &binding, |tx, agent, wm, _prev_wm, now_ms| {
            enforce_agent_perm(agent, AgentPerm::Post)?;
            enforce_and_record_tripcode_budget(tx, agent, self.config().rate_limit, wm, now_ms)?;
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM boards WHERE id = ?1",
                    params![i64::try_from(board_id).unwrap_or(0)],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(BoardError::NotFound(format!(
                    "board {board_id} does not exist"
                )));
            }
            tx.execute(
                "INSERT INTO threads (board_id, title, opener_handle, sticky, saged, folded_into_id, last_post_watermark, last_post_ms, watermark, created_at_ms, board_channel, workspace)
                 VALUES (?1, ?2, ?3, 0, 0, NULL, ?4, ?5, ?4, ?5, ?6, ?7)",
                params![
                    i64::try_from(board_id).unwrap_or(1),
                    title_trimmed,
                    agent.handle,
                    i64::try_from(wm).unwrap_or(i64::MAX),
                    i64::try_from(now_ms).unwrap_or(i64::MAX),
                    board_channel,
                    self.workspace(),
                ],
            )?;
            let id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
            load_thread_by_id(tx, id, now_ms)
        })
    }

    /// `threads`: List threads ordered by sticky flag, heat, and recency watermark.
    pub fn threads(
        &self,
        states: Option<&[ThreadState]>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<BoardThread>, BoardError> {
        self.list_threads(None, states, limit, offset)
    }

    /// `threads`: List the threads of one sub-board, in the order of [`threads`](Self::threads).
    pub fn threads_in_channel(
        &self,
        board_channel: &str,
        states: Option<&[ThreadState]>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<BoardThread>, BoardError> {
        let board_channel = normalize_board_channel(board_channel)?;
        self.list_threads(Some(&board_channel), states, limit, offset)
    }

    fn list_threads(
        &self,
        board_channel: Option<&str>,
        states: Option<&[ThreadState]>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<BoardThread>, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let now_ms = self.now_ms(&guard)?;
        let mut stmt = guard.prepare(
            "SELECT id FROM threads WHERE board_id = 1 AND (?1 IS NULL OR board_channel = ?1)
             ORDER BY sticky DESC, last_post_watermark DESC, id DESC",
        )?;
        let ids: Vec<u64> = stmt
            .query_map([board_channel], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut threads = Vec::new();
        for id in ids {
            let th = load_thread_from_conn(&guard, id, now_ms)?;
            if let Some(filter) = states {
                if !filter.is_empty() && !filter.contains(&th.state) {
                    continue;
                }
            }
            threads.push(th);
        }
        threads.sort_by(|left, right| {
            right
                .sticky
                .cmp(&left.sticky)
                .then_with(|| right.heat.total_cmp(&left.heat))
                .then_with(|| right.last_post_watermark.cmp(&left.last_post_watermark))
                .then_with(|| right.id.cmp(&left.id))
        });

        let bounded_limit = limit.clamp(1, 200);
        Ok(threads
            .into_iter()
            .skip(offset)
            .take(bounded_limit)
            .collect())
    }

    /// `thread`: Fetch a thread and its ordered posts.
    pub fn thread(
        &self,
        thread_id: u64,
        limit: usize,
        offset: usize,
    ) -> Result<ThreadView, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let now_ms = self.now_ms(&guard)?;
        let head_id = resolve_head(&guard, Supersedable::Thread, thread_id)?;
        let thread = load_thread_from_conn(&guard, head_id, now_ms)?;
        let total_i64: i64 = guard.query_row(
            "SELECT COUNT(*) FROM posts WHERE thread_id = ?1 AND purged = 0",
            params![i64::try_from(head_id).unwrap_or(0)],
            |row| row.get(0),
        )?;
        let bounded_limit = limit.clamp(1, 200);
        let mut stmt = guard.prepare(
            "SELECT id FROM posts WHERE thread_id = ?1 AND purged = 0
             ORDER BY watermark ASC, id ASC LIMIT ?2 OFFSET ?3",
        )?;
        let post_ids: Vec<u64> = stmt
            .query_map(
                params![
                    i64::try_from(head_id).unwrap_or(0),
                    i64::try_from(bounded_limit).unwrap_or(50),
                    i64::try_from(offset).unwrap_or(i64::MAX),
                ],
                |row| Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let mut posts = Vec::with_capacity(post_ids.len());
        for pid in post_ids {
            posts.push(load_post_from_conn(&guard, pid)?);
        }
        Ok(ThreadView {
            thread,
            posts,
            total_posts: u64::try_from(total_i64).unwrap_or(0),
        })
    }
}

fn load_thread_by_id(
    tx: &Transaction<'_>,
    id: u64,
    now_ms: u64,
) -> Result<BoardThread, BoardError> {
    load_thread_from_conn(tx, id, now_ms)
}

/// The threads that were opened in this workspace.
pub(super) fn load_threads_of_workspace(
    conn: &Connection,
    workspace: Option<&str>,
) -> Result<BTreeSet<u64>, BoardError> {
    let ids = conn
        .prepare_cached("SELECT id FROM threads WHERE workspace = ?1")?
        .query_map([workspace], |row| read_u64(row, 0))?
        .collect::<Result<_, _>>()?;
    Ok(ids)
}

/// The title and sub-board of a thread.
pub(super) fn load_thread_place(
    conn: &Connection,
    id: u64,
) -> Result<(String, String), BoardError> {
    let place = conn
        .prepare_cached("SELECT title, board_channel FROM threads WHERE id = ?1")?
        .query_row([to_db(id)], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(place)
}

pub(super) fn load_thread_from_conn(
    conn: &Connection,
    id: u64,
    now_ms: u64,
) -> Result<BoardThread, BoardError> {
    let row = conn
        .query_row(
            "SELECT id, board_id, title, opener_handle, sticky, saged, folded_into_id, last_post_watermark, last_post_ms, watermark, board_channel
             FROM threads WHERE id = ?1",
            params![i64::try_from(id).unwrap_or(0)],
            |row| {
                Ok((
                    u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)? != 0,
                    row.get::<_, i64>(5)? != 0,
                    row.get::<_, Option<i64>>(6)?
                        .and_then(|value| u64::try_from(value).ok()),
                    u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                    u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                    u64::try_from(row.get::<_, i64>(9)?).unwrap_or(0),
                    row.get::<_, String>(10)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| BoardError::NotFound(format!("thread {id} does not exist")))?;

    let (
        tid,
        board_id,
        title,
        opener_handle,
        sticky,
        saged,
        folded_into_id,
        last_post_watermark,
        last_post_ms,
        watermark,
        board_channel,
    ) = row;

    let post_count_i64: i64 = conn.query_row(
        "SELECT COUNT(*) FROM posts WHERE thread_id = ?1 AND purged = 0",
        params![i64::try_from(tid).unwrap_or(0)],
        |row| row.get(0),
    )?;

    let mut stmt = conn.prepare(
        "SELECT post_type, created_at_ms FROM posts WHERE thread_id = ?1 AND purged = 0",
    )?;
    let post_rows = stmt
        .query_map(params![i64::try_from(tid).unwrap_or(0)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut heat = 0.0_f64;
    let half_life_ms = if saged {
        900_000.0_f64
    } else {
        3_600_000.0_f64
    };
    for (pt_raw, p_ms) in post_rows {
        if let Ok(pt) = PostType::parse(&pt_raw) {
            #[expect(
                clippy::cast_precision_loss,
                reason = "millisecond ages stay below 2^52 and only feed a heat estimate"
            )]
            let age_ms = now_ms.saturating_sub(p_ms) as f64;
            let decay = (-age_ms * std::f64::consts::LN_2 / half_life_ms).exp();
            heat += pt.heat_weight() * decay;
        }
    }

    let age_since_last = now_ms.saturating_sub(last_post_ms);
    let state = if folded_into_id.is_some() {
        ThreadState::Folded
    } else if saged {
        ThreadState::Saged
    } else if !sticky && age_since_last > 7 * 86_400_000 {
        ThreadState::Archived
    } else if !sticky && age_since_last > 86_400_000 {
        ThreadState::Dormant
    } else {
        ThreadState::Active
    };

    Ok(BoardThread {
        id: tid,
        board_id,
        title,
        opener_handle,
        state,
        heat,
        sticky,
        saged,
        folded_into_id,
        post_count: u64::try_from(post_count_i64).unwrap_or(0),
        last_post_watermark,
        watermark,
        board_channel,
    })
}
