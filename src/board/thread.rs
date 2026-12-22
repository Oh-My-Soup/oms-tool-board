//! Threads: creation, listing and heat.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    identity::AgentAuth,
    post::{BoardPost, load_post_from_conn},
    post_type::PostType,
    store::BoardStore,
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
        self.new_thread_on_board(auth, 1, title)
    }

    /// `new_thread_on_board`: Create a new discussion thread on `board_id`, advancing the monotonic `watermark: u64`.
    pub fn new_thread_on_board(
        &self,
        auth: &AgentAuth,
        board_id: u64,
        title: impl AsRef<str>,
    ) -> Result<BoardThread, BoardError> {
        let title_trimmed = title.as_ref().trim().to_owned();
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

        self.with_mutation_tx(auth, |tx, agent, wm, _prev_wm, now_ms| {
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
                "INSERT INTO threads (board_id, title, opener_handle, sticky, saged, folded_into_id, last_post_watermark, last_post_ms, watermark, created_at_ms)
                 VALUES (?1, ?2, ?3, 0, 0, NULL, ?4, ?5, ?4, ?5)",
                params![
                    i64::try_from(board_id).unwrap_or(1),
                    title_trimmed,
                    agent.handle,
                    i64::try_from(wm).unwrap_or(i64::MAX),
                    i64::try_from(now_ms).unwrap_or(i64::MAX),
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
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let now_ms = self.now_ms(&guard)?;
        let mut stmt = guard.prepare(
            "SELECT id FROM threads WHERE board_id = 1 ORDER BY sticky DESC, last_post_watermark DESC, id DESC",
        )?;
        let ids: Vec<u64> = stmt
            .query_map([], |row| {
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
        let head_id = resolve_head_thread_id(&guard, thread_id)?;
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

pub(super) fn resolve_head_thread_id(conn: &Connection, mut id: u64) -> Result<u64, BoardError> {
    for _ in 0..32 {
        let next: Option<Option<i64>> = conn
            .query_row(
                "SELECT folded_into_id FROM threads WHERE id = ?1",
                params![i64::try_from(id).unwrap_or(0)],
                |row| row.get(0),
            )
            .optional()?;
        match next {
            None => return Err(BoardError::NotFound(format!("thread {id} does not exist"))),
            Some(None) => return Ok(id),
            Some(Some(next_id)) => {
                id = u64::try_from(next_id).unwrap_or(id);
            }
        }
    }
    Ok(id)
}

fn load_thread_by_id(
    tx: &Transaction<'_>,
    id: u64,
    now_ms: u64,
) -> Result<BoardThread, BoardError> {
    load_thread_from_conn(tx, id, now_ms)
}

fn load_thread_from_conn(
    conn: &Connection,
    id: u64,
    now_ms: u64,
) -> Result<BoardThread, BoardError> {
    let row = conn
        .query_row(
            "SELECT id, board_id, title, opener_handle, sticky, saged, folded_into_id, last_post_watermark, last_post_ms, watermark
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
    let half_life_ms = 3_600_000.0_f64;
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
    })
}
