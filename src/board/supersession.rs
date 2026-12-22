//! Replacement of a post, claim or thread by another one, and the way to the newest of a chain.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::board::error::BoardError;

/// What `OBSOLETE` and `FOLD` can replace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Supersedable {
    Post,
    Claim,
    Thread,
}

impl Supersedable {
    pub(super) fn parse(kind: &str) -> Option<Self> {
        match kind {
            "post" => Some(Self::Post),
            "claim" => Some(Self::Claim),
            "thread" => Some(Self::Thread),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Post => "post",
            Self::Claim => "claim",
            Self::Thread => "thread",
        }
    }

    fn select_replacement(self) -> &'static str {
        match self {
            Self::Post => "SELECT obsoleted_by_id FROM posts WHERE id = ?1",
            Self::Claim => "SELECT obsoleted_by_id FROM claims WHERE id = ?1",
            Self::Thread => "SELECT folded_into_id FROM threads WHERE id = ?1",
        }
    }

    fn update_replacement(self) -> &'static str {
        match self {
            Self::Post => "UPDATE posts SET obsoleted_by_id = ?1 WHERE id = ?2",
            Self::Claim => "UPDATE claims SET obsoleted_by_id = ?1 WHERE id = ?2",
            Self::Thread => "UPDATE threads SET folded_into_id = ?1 WHERE id = ?2",
        }
    }
}

/// The item that replaces `id` in the end, or `id` itself when nothing replaces it.
pub(super) fn resolve_head(
    conn: &Connection,
    kind: Supersedable,
    id: u64,
) -> Result<u64, BoardError> {
    let (head, _) = walk(conn, kind, id)?;
    Ok(head)
}

/// Record that `to` replaces `from`. The new link of a claim or thread leads to the newest item.
pub(super) fn supersede(
    tx: &Transaction<'_>,
    kind: Supersedable,
    from: u64,
    to: u64,
) -> Result<(), BoardError> {
    let _ = replacement_of(tx, kind, from)?;
    let (head, passed) = walk(tx, kind, to)?;
    if head == from || passed.contains(&from) {
        let name = kind.name();
        return Err(BoardError::PreconditionFailed(format!(
            "`{name}:{from}` already replaces `{name}:{to}`"
        )));
    }
    let target = if kind == Supersedable::Post { to } else { head };
    tx.execute(
        kind.update_replacement(),
        params![
            i64::try_from(target).unwrap_or(0),
            i64::try_from(from).unwrap_or(0)
        ],
    )?;
    Ok(())
}

/// The last item of the chain that starts at `id`, and the items before it.
fn walk(conn: &Connection, kind: Supersedable, id: u64) -> Result<(u64, Vec<u64>), BoardError> {
    let mut head = id;
    let mut passed = Vec::new();
    while let Some(next) = replacement_of(conn, kind, head)? {
        // A board file can contain an item that points back at itself.
        if next == head || passed.contains(&next) {
            break;
        }
        passed.push(head);
        head = next;
    }
    Ok((head, passed))
}

fn replacement_of(
    conn: &Connection,
    kind: Supersedable,
    id: u64,
) -> Result<Option<u64>, BoardError> {
    let next: Option<Option<i64>> = conn
        .query_row(
            kind.select_replacement(),
            params![i64::try_from(id).unwrap_or(0)],
            |row| row.get(0),
        )
        .optional()?;
    let next =
        next.ok_or_else(|| BoardError::NotFound(format!("{} {id} does not exist", kind.name())))?;
    Ok(next.and_then(|next| u64::try_from(next).ok()))
}
