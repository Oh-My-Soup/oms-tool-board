//! What the rank of a post depends on, read for many posts at once and without their text.

use rusqlite::{Connection, Row};

use crate::board::{
    error::BoardError,
    post_type::PostType,
    store::{read_u64, to_db},
    voting::{TALLY_COLUMNS, VoteTally, read_tally},
};

/// The place, votes and standing of one post.
#[derive(Debug, Clone)]
pub(in crate::board) struct PostFacts {
    pub(in crate::board) id: u64,
    pub(in crate::board) thread_id: u64,
    pub(in crate::board) board_id: u64,
    pub(in crate::board) author_id: u64,
    pub(in crate::board) parent_post_id: Option<u64>,
    pub(in crate::board) post_type: PostType,
    pub(in crate::board) created_at_ms: u64,
    pub(in crate::board) tally: VoteTally,
    /// A `DEBUNK` against the post or its claim is active.
    pub(in crate::board) debunked: bool,
    /// Another post or claim replaced this one.
    pub(in crate::board) obsolete: bool,
}

/// Which posts to read.
#[derive(Debug, Clone, Copy)]
pub(in crate::board) enum FactsOf<'a> {
    EveryPost,
    Channel(&'a str),
    /// What was posted from one workspace, in one sub-board if there is one. Votes, debunks and
    /// replacements also count only from there. Posts that do not know their workspace belong to
    /// none, also not to `None`.
    Workspace {
        workspace: Option<&'a str>,
        channel: Option<&'a str>,
    },
    /// A thread and all threads that were folded into it.
    Thread(u64),
}

const REPLACED: &str = "p.obsoleted_by_id IS NOT NULL OR c.obsoleted_by_id IS NOT NULL";

/// Whether a post of the workspace `?1` replaced the post or its claim. `obsoleted_by_id` does not
/// tell where a replacement comes from.
const REPLACED_IN_WORKSPACE: &str = "
    COALESCE(p.id IN (
        SELECT r.extra_json ->> '$.from' FROM posts r
        WHERE r.post_type IN ('OBSOLETE', 'FOLD') AND r.purged = 0 AND r.workspace = ?1
          AND r.extra_json ->> '$.kind' = 'post'
    ), 0) OR COALESCE(p.claim_id IN (
        SELECT r.extra_json ->> '$.from' FROM posts r
        WHERE r.post_type IN ('OBSOLETE', 'FOLD') AND r.purged = 0 AND r.workspace = ?1
          AND r.extra_json ->> '$.kind' = 'claim'
    ), 0)";

/// Call `visit` for each post, from the oldest to the newest. Nothing is kept between two calls, so
/// the size of the board does not matter.
pub(in crate::board) fn for_each_post(
    conn: &Connection,
    of: FactsOf<'_>,
    mut visit: impl FnMut(PostFacts) -> Result<(), BoardError>,
) -> Result<(), BoardError> {
    let filter = match of {
        FactsOf::EveryPost => "",
        FactsOf::Channel(_) => {
            "AND p.thread_id IN (SELECT id FROM threads WHERE board_channel = ?1)"
        }
        // Nothing is equal to NULL in SQL, not even NULL.
        FactsOf::Workspace { .. } => {
            "AND p.workspace = ?1
             AND (?2 IS NULL OR p.thread_id IN (SELECT id FROM threads WHERE board_channel = ?2))"
        }
        FactsOf::Thread(_) => {
            "AND p.thread_id IN (
                 WITH RECURSIVE folded(id) AS (
                     SELECT ?1
                     UNION
                     SELECT t.id FROM threads t JOIN folded ON t.folded_into_id = folded.id
                 )
                 SELECT id FROM folded
             )"
        }
    };
    let (debunks_from, replaced, votes_from) = if matches!(of, FactsOf::Workspace { .. }) {
        (
            "AND d.workspace = ?1",
            REPLACED_IN_WORKSPACE,
            "AND v.workspace = ?1",
        )
    } else {
        ("", REPLACED, "")
    };
    let mut statement = conn.prepare(&format!(
        "WITH debunks(kind, id) AS (
             SELECT d.target_kind, d.target_id FROM posts d
             WHERE d.post_type = 'DEBUNK' AND d.dismissed = 0 AND d.purged = 0
               AND d.obsoleted_by_id IS NULL {debunks_from}
         )
         SELECT p.id, p.thread_id, p.board_id, p.author_id, p.parent_post_id, p.post_type,
                p.created_at_ms,
                COALESCE(p.id IN (SELECT id FROM debunks WHERE kind IN ('post', 'digest')), 0)
                    OR COALESCE(p.claim_id IN (SELECT id FROM debunks WHERE kind = 'claim'), 0),
                {replaced},
                {TALLY_COLUMNS}
         FROM posts p
         LEFT JOIN claims c ON c.id = p.claim_id
         LEFT JOIN board_votes v ON v.post_id = p.id {votes_from}
         WHERE p.purged = 0 {filter}
         GROUP BY p.id
         ORDER BY p.id"
    ))?;
    let mut rows = match of {
        FactsOf::EveryPost => statement.query([])?,
        FactsOf::Channel(channel) => statement.query([channel])?,
        FactsOf::Workspace { workspace, channel } => statement.query([workspace, channel])?,
        FactsOf::Thread(thread_id) => statement.query([to_db(thread_id)])?,
    };
    while let Some(row) = rows.next()? {
        visit(read_facts(row)?)?;
    }
    Ok(())
}

fn read_facts(row: &Row<'_>) -> Result<PostFacts, BoardError> {
    let post_type = row.get_ref(5)?.as_str().map_err(rusqlite::Error::from)?;
    Ok(PostFacts {
        id: read_u64(row, 0)?,
        thread_id: read_u64(row, 1)?,
        board_id: read_u64(row, 2)?,
        author_id: read_u64(row, 3)?,
        parent_post_id: row
            .get::<_, Option<i64>>(4)?
            .and_then(|parent| u64::try_from(parent).ok()),
        post_type: PostType::parse(post_type)?,
        created_at_ms: read_u64(row, 6)?,
        debunked: row.get(7)?,
        obsolete: row.get(8)?,
        tally: read_tally(row, 9)?,
    })
}
