//! `board://<board>/<thread>` URI parsing and resolution.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    hierarchy::{BoardNode, find_board_by_key_conn, load_board_node},
    post::{BoardPost, load_post_from_conn},
    scope::normalize_scope,
    store::{read_u64, to_db},
    thread::{BoardThread, load_thread_from_conn},
};

/// Maximum UTF-8 byte length accepted for a `board://` URI (`CS-37`).
pub const MAX_BOARD_URI_BYTES: usize = 2048;

/// Parsed `board://` URI reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BoardUri {
    /// Canonical `board://<board>/<thread>` (and optional `/<post>`).
    Thread {
        board: String,
        thread_id: u64,
        post_id: Option<u64>,
    },
    /// Board-level reference (`board://<board>` or `board://board/<id>`).
    Board { board: String },
    /// Direct post reference (`board://post/<id>`).
    Post { post_id: u64 },
    /// Direct claim reference (`board://claim/<id>`).
    Claim { claim_id: u64 },
    /// Direct blob reference (`board://blob/<hash>`).
    Blob { hash: String },
    /// Direct symbol reference (`board://symbol/<board_id>/<kind>/<name>`).
    Symbol {
        board_id: u64,
        symbol_kind: String,
        name: String,
    },
}

/// Result of resolving a `board://` URI against a [`BoardMountTable`](super::BoardMountTable).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedBoardUri {
    pub canonical_uri: String,
    pub parsed: BoardUri,
    pub board: BoardNode,
    pub thread: Option<BoardThread>,
    pub post: Option<BoardPost>,
    pub target_id: Option<u64>,
    pub target_scope: Option<String>,
}

/// Format a canonical `board://<board_id>/<thread_id>` URI.
pub fn format_board_thread_uri(board_id: u64, thread_id: u64) -> String {
    format!("board://{board_id}/{thread_id}")
}

/// Parse a `board://` URI into a typed [`BoardUri`].
pub fn parse_board_uri(raw: &str) -> Result<BoardUri, BoardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BOARD_URI_BYTES {
        return Err(BoardError::InvalidArgument(format!(
            "board URI must be 1..={MAX_BOARD_URI_BYTES} bytes"
        )));
    }
    let Some(rest) = trimmed.strip_prefix("board://") else {
        return Err(BoardError::InvalidArgument(format!(
            "board URI must start with `board://`, got `{trimmed}`"
        )));
    };
    let clean = rest.trim_matches('/');
    if clean.is_empty() {
        return Err(BoardError::InvalidArgument(
            "board URI must specify a board or resource target".into(),
        ));
    }

    let segments: Vec<&str> = clean.split('/').collect();
    match segments.as_slice() {
        ["board", board_selector] | [board_selector] => Ok(BoardUri::Board {
            board: percent_decode(board_selector)?,
        }),
        ["post", id_str] => Ok(BoardUri::Post {
            post_id: parse_positive_u64(id_str, "post id")?,
        }),
        ["claim", id_str] => Ok(BoardUri::Claim {
            claim_id: parse_positive_u64(id_str, "claim id")?,
        }),
        ["blob", hash] => {
            if hash.is_empty() || !hash.chars().all(|ch| ch.is_ascii_hexdigit()) {
                return Err(BoardError::InvalidArgument(format!(
                    "invalid blob hash `{hash}` in board URI"
                )));
            }
            Ok(BoardUri::Blob {
                hash: (*hash).to_ascii_lowercase(),
            })
        }
        ["symbol", board_str, kind, rest_name @ ..] if !rest_name.is_empty() => {
            let board_id = parse_positive_u64(board_str, "board id")?;
            let joined = rest_name.join("/");
            let decoded = percent_decode(&joined)?;
            Ok(BoardUri::Symbol {
                board_id,
                symbol_kind: (*kind).to_owned(),
                name: decoded,
            })
        }
        [board_selector, thread_str] => Ok(BoardUri::Thread {
            board: percent_decode(board_selector)?,
            thread_id: parse_positive_u64(thread_str, "thread id")?,
            post_id: None,
        }),
        [board_selector, thread_str, post_str] => Ok(BoardUri::Thread {
            board: percent_decode(board_selector)?,
            thread_id: parse_positive_u64(thread_str, "thread id")?,
            post_id: Some(parse_positive_u64(post_str, "post id")?),
        }),
        _ => Err(BoardError::InvalidArgument(format!(
            "unsupported board URI syntax `{trimmed}`"
        ))),
    }
}

pub(super) fn resolve_uri_in_conn(
    conn: &Connection,
    parsed: BoardUri,
    now_ms: u64,
) -> Result<ResolvedBoardUri, BoardError> {
    match parsed.clone() {
        BoardUri::Thread {
            board,
            thread_id,
            post_id,
        } => {
            let board_node = resolve_board_selector(conn, &board)?;
            let thread = load_thread_from_conn(conn, thread_id, now_ms)?;
            if thread.board_id != board_node.id {
                return Err(BoardError::NotFound(format!(
                    "thread {} belongs to board {}, not board {} (`{board}`)",
                    thread.id, thread.board_id, board_node.id
                )));
            }
            let post = match post_id {
                Some(pid) => {
                    let loaded = load_post_from_conn(conn, pid)?;
                    if loaded.thread_id != thread.id {
                        return Err(BoardError::NotFound(format!(
                            "post {pid} belongs to thread {}, not thread {}",
                            loaded.thread_id, thread.id
                        )));
                    }
                    Some(loaded)
                }
                None => None,
            };
            let canonical_uri = match post_id {
                Some(pid) => format!("board://{}/{}/{pid}", board_node.id, thread.id),
                None => format_board_thread_uri(board_node.id, thread.id),
            };
            Ok(ResolvedBoardUri {
                canonical_uri,
                parsed,
                board: board_node,
                thread: Some(thread),
                post,
                target_id: post_id.or(Some(thread_id)),
                target_scope: None,
            })
        }
        BoardUri::Board { board } => {
            let board_node = resolve_board_selector(conn, &board)?;
            let canonical_uri = format!("board://board/{}", board_node.id);
            let board_id = board_node.id;
            Ok(ResolvedBoardUri {
                canonical_uri,
                parsed,
                board: board_node,
                thread: None,
                post: None,
                target_id: Some(board_id),
                target_scope: Some(format!("board:{board_id}")),
            })
        }
        BoardUri::Post { post_id } => {
            let post = load_post_from_conn(conn, post_id)?;
            let board_node = load_board_node(conn, post.board_id)?;
            let thread = load_thread_from_conn(conn, post.thread_id, now_ms)?;
            let canonical_uri = format!("board://{}/{}/{}", board_node.id, thread.id, post.id);
            Ok(ResolvedBoardUri {
                canonical_uri,
                parsed,
                board: board_node,
                thread: Some(thread),
                post: Some(post),
                target_id: Some(post_id),
                target_scope: None,
            })
        }
        BoardUri::Claim { claim_id } => {
            let board_id: u64 = conn
                .query_row(
                    "SELECT board_id FROM claims WHERE id = ?1",
                    params![to_db(claim_id)],
                    |row| read_u64(row, 0),
                )
                .optional()?
                .ok_or_else(|| BoardError::NotFound(format!("claim {claim_id} does not exist")))?;
            let board_node = load_board_node(conn, board_id)?;
            Ok(ResolvedBoardUri {
                canonical_uri: format!("board://claim/{claim_id}"),
                parsed,
                board: board_node,
                thread: None,
                post: None,
                target_id: Some(claim_id),
                target_scope: None,
            })
        }
        BoardUri::Blob { hash } => {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM blobs WHERE hash = ?1",
                    params![hash],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(BoardError::NotFound(format!(
                    "blob `{hash}` does not exist"
                )));
            }
            let board_node = load_board_node(conn, 1)?;
            Ok(ResolvedBoardUri {
                canonical_uri: format!("board://blob/{hash}"),
                parsed,
                board: board_node,
                thread: None,
                post: None,
                target_id: None,
                target_scope: None,
            })
        }
        BoardUri::Symbol {
            board_id,
            symbol_kind,
            name,
        } => {
            let board_node = load_board_node(conn, board_id)?;
            let raw_scope = format!("{symbol_kind}:{name}");
            let canonical_scope = normalize_scope(&raw_scope, None)?;
            let symbol_id: Option<u64> = conn
                .query_row(
                    "SELECT id FROM symbols WHERE canonical_scope = ?1",
                    params![canonical_scope],
                    |row| read_u64(row, 0),
                )
                .optional()?;
            Ok(ResolvedBoardUri {
                canonical_uri: format!("board://symbol/{board_id}/{symbol_kind}/{name}"),
                parsed,
                board: board_node,
                thread: None,
                post: None,
                target_id: symbol_id,
                target_scope: Some(canonical_scope),
            })
        }
    }
}

fn resolve_board_selector(conn: &Connection, selector: &str) -> Result<BoardNode, BoardError> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(BoardError::InvalidArgument(
            "board selector must not be empty".into(),
        ));
    }
    if trimmed == "root" || trimmed == "/" {
        return load_board_node(conn, 1);
    }
    if let Ok(numeric_id) = trimmed.parse::<u64>() {
        if numeric_id >= 1 {
            return load_board_node(conn, numeric_id);
        }
    }
    if let Some(by_key) = find_board_by_key_conn(conn, trimmed)? {
        return Ok(by_key);
    }
    let mut stmt = conn.prepare("SELECT id FROM boards WHERE name = ?1 ORDER BY id ASC")?;
    let matching_ids: Vec<u64> = stmt
        .query_map(params![trimmed], |row| read_u64(row, 0))?
        .collect::<Result<Vec<_>, _>>()?;
    match matching_ids.as_slice() {
        [only_id] => load_board_node(conn, *only_id),
        [] => Err(BoardError::NotFound(format!(
            "board `{trimmed}` does not exist"
        ))),
        _ => Err(BoardError::InvalidArgument(format!(
            "board selector `{trimmed}` is ambiguous across multiple boards; use board id or key"
        ))),
    }
}

fn parse_positive_u64(raw: &str, label: &str) -> Result<u64, BoardError> {
    let val: u64 = raw.parse().map_err(|_| {
        BoardError::InvalidArgument(format!(
            "expected positive integer for {label}, got `{raw}`"
        ))
    })?;
    if val == 0 {
        return Err(BoardError::InvalidArgument(format!("{label} must be >= 1")));
    }
    Ok(val)
}

fn percent_decode(input: &str) -> Result<String, BoardError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while let Some(&byte) = bytes.get(idx) {
        if byte == b'%' {
            let hi = bytes.get(idx.saturating_add(1)).copied();
            let lo = bytes.get(idx.saturating_add(2)).copied();
            let (Some(hi_b), Some(lo_b)) = (hi, lo) else {
                return Err(BoardError::InvalidArgument(format!(
                    "truncated percent-encoding in `{input}`"
                )));
            };
            let pair = [hi_b, lo_b];
            let pair_str = std::str::from_utf8(&pair).map_err(|_| {
                BoardError::InvalidArgument(format!("invalid percent-encoding in `{input}`"))
            })?;
            let decoded = u8::from_str_radix(pair_str, 16).map_err(|_| {
                BoardError::InvalidArgument(format!(
                    "invalid hex escape `%{pair_str}` in `{input}`"
                ))
            })?;
            out.push(decoded);
            idx = idx.saturating_add(3);
        } else {
            out.push(byte);
            idx = idx.saturating_add(1);
        }
    }
    String::from_utf8(out).map_err(|_| {
        BoardError::InvalidArgument(format!(
            "decoded board URI component `{input}` is not UTF-8"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn board_uri_parser_accepts_canonical_forms_and_rejects_malformed_uris() {
        assert_eq!(
            parse_board_uri("board://2/17").unwrap(),
            BoardUri::Thread {
                board: "2".to_owned(),
                thread_id: 17,
                post_id: None,
            }
        );
        assert_eq!(
            parse_board_uri("board://payments/9/44").unwrap(),
            BoardUri::Thread {
                board: "payments".to_owned(),
                thread_id: 9,
                post_id: Some(44),
            }
        );
        assert_eq!(
            parse_board_uri("board://post/55").unwrap(),
            BoardUri::Post { post_id: 55 }
        );
        assert!(parse_board_uri("http://1/2").is_err());
        assert!(parse_board_uri("board://1/0").is_err());
        assert!(parse_board_uri("board://").is_err());
    }
}
