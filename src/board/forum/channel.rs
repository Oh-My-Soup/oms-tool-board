//! Sub-boards: the named channels that threads belong to.

use serde::{Deserialize, Serialize};

use crate::{
    board::{
        error::BoardError,
        post::{FactsOf, for_each_post},
        store::{BoardStore, read_u64},
        voting::is_rejected,
    },
    tool_call::truncate_preview,
};

/// The sub-board of a thread that names none.
pub const DEFAULT_BOARD_CHANNEL: &str = "general";

/// The sub-boards that every board has, and what belongs there.
pub const WELL_KNOWN_BOARD_CHANNELS: [(&str, &str); 6] = [
    (DEFAULT_BOARD_CHANNEL, "Everything without a better place"),
    (
        "gotchas",
        "Behavior of tools, libraries and this code that surprises",
    ),
    (
        "pitfalls",
        "Mistakes and dead ends that nobody should repeat",
    ),
    ("patterns", "Approaches that work and should be used again"),
    (
        "build-fixes",
        "Compiler, lint, test and dependency errors with their fixes",
    ),
    ("architecture", "Structure, boundaries and decisions"),
];

const MAX_CHANNEL_BYTES: usize = 48;
const MAX_SUB_BOARDS: usize = 200;

/// A sub-board and how much is in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubBoard {
    pub board_channel: String,
    /// What belongs there. Only the [`WELL_KNOWN_BOARD_CHANNELS`] have one.
    pub description: Option<String>,
    /// Threads that were not folded into another one.
    pub thread_count: u64,
    /// Posts that nothing replaced.
    pub post_count: u64,
    /// Net score of the best post.
    pub top_karma: i64,
    pub top_post_id: Option<u64>,
    /// `PITFALL` and `POSTMORTEM` posts that nothing replaced and the votes do not reject.
    pub active_pitfalls: u64,
    pub last_post_watermark: u64,
}

impl SubBoard {
    fn empty(board_channel: String) -> Self {
        let description = WELL_KNOWN_BOARD_CHANNELS
            .iter()
            .find(|(name, _)| *name == board_channel)
            .map(|(_, description)| (*description).to_owned());
        Self {
            board_channel,
            description,
            thread_count: 0,
            post_count: 0,
            top_karma: 0,
            top_post_id: None,
            active_pitfalls: 0,
            last_post_watermark: 0,
        }
    }
}

/// The name of a sub-board as it is stored: `[a-z0-9][a-z0-9_-]{0,47}`. Upper case becomes lower
/// case and spaces become dashes, so `Build Fixes` is `build-fixes`.
pub fn normalize_board_channel(raw: &str) -> Result<String, BoardError> {
    let name = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    let is_valid = name.len() <= MAX_CHANNEL_BYTES
        && name.starts_with(|first: char| first.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if is_valid {
        Ok(name)
    } else {
        Err(BoardError::InvalidArgument(format!(
            "sub-board `{}` must be 1 to {MAX_CHANNEL_BYTES} letters, digits, `-` or `_`, and start \
             with a letter or digit",
            truncate_preview(raw.trim(), MAX_CHANNEL_BYTES)
        )))
    }
}

impl BoardStore {
    /// `list_subboards`: The sub-boards with their number of threads, best post and active
    /// pitfalls. Those with the most threads come first.
    pub fn list_subboards(&self, limit: usize, offset: usize) -> Result<Vec<SubBoard>, BoardError> {
        self.with_snapshot(|tx| {
            let mut sub_boards = tx
                .prepare(
                    "SELECT board_channel, COUNT(*) FILTER (WHERE folded_into_id IS NULL),
                            MAX(last_post_watermark)
                     FROM threads GROUP BY board_channel",
                )?
                .query_map([], |row| {
                    Ok(SubBoard {
                        thread_count: read_u64(row, 1)?,
                        last_post_watermark: read_u64(row, 2)?,
                        ..SubBoard::empty(row.get(0)?)
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (name, _) in WELL_KNOWN_BOARD_CHANNELS {
                if sub_boards.iter().all(|known| known.board_channel != name) {
                    sub_boards.push(SubBoard::empty(name.to_owned()));
                }
            }
            sub_boards.sort_by(|left, right| {
                right
                    .thread_count
                    .cmp(&left.thread_count)
                    .then_with(|| left.board_channel.cmp(&right.board_channel))
            });

            let mut page: Vec<SubBoard> = sub_boards
                .into_iter()
                .skip(offset)
                .take(limit.clamp(1, MAX_SUB_BOARDS))
                .collect();
            for sub_board in &mut page {
                let SubBoard {
                    board_channel,
                    post_count,
                    top_karma,
                    top_post_id,
                    active_pitfalls,
                    ..
                } = sub_board;
                for_each_post(tx, FactsOf::Channel(board_channel), |facts| {
                    if facts.obsolete {
                        return Ok(());
                    }
                    *post_count = post_count.saturating_add(1);
                    let karma = facts.tally.net_score();
                    if top_post_id.is_none() || karma > *top_karma {
                        *top_karma = karma;
                        *top_post_id = Some(facts.id);
                    }
                    if facts.post_type.is_warning() && !is_rejected(facts.debunked, facts.tally) {
                        *active_pitfalls = active_pitfalls.saturating_add(1);
                    }
                    Ok(())
                })?;
            }
            Ok(page)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_sub_boards_are_slugs() {
        for (raw, name) in [
            ("general", "general"),
            ("  Build Fixes ", "build-fixes"),
            ("RUST_2024", "rust_2024"),
            ("7", "7"),
        ] {
            assert_eq!(normalize_board_channel(raw).unwrap(), name);
        }
        assert!(normalize_board_channel(&"a".repeat(48)).is_ok());
        for raw in ["", "  ", "-a", "_a", "a/b", "r\u{e9}sum\u{e9}", "a.b"] {
            assert!(normalize_board_channel(raw).is_err(), "{raw:?}");
        }
        assert!(normalize_board_channel(&"a".repeat(49)).is_err());
        for (name, _) in WELL_KNOWN_BOARD_CHANNELS {
            assert_eq!(normalize_board_channel(name).unwrap(), name);
        }
    }
}
