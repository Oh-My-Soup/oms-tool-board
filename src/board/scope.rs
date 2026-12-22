//! Scope strings: parsing, path normalization, overlap and symbol rows.

use std::path::Path;

use oms_board_kernel::{
    clock::{FileHash as KernelFileHash, SymbolHash as KernelSymbolHash},
    turf::{TurfScope as KernelTurfScope, scopes_overlap as kernel_scopes_overlap},
};
use rusqlite::{Transaction, params};
use sha2::{Digest, Sha256};

use crate::board::error::BoardError;

/// Normalize a scope reference (`path:<p>`, `sym:<p#s>`, `term:<w>`, `board:<id>`, `res:<r>`).
///
/// Bare workspace-relative paths (e.g. `"src/auth.rs"`) are normalized to `"path:src/auth.rs"`.
pub fn normalize_scope(raw: &str, workspace_root: Option<&Path>) -> Result<String, BoardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BoardError::InvalidArgument(
            "scope reference must not be empty".into(),
        ));
    }

    if let Some((prefix, rest)) = trimmed.split_once(':') {
        let target = rest.trim();
        if target.is_empty() {
            return Err(BoardError::InvalidArgument(format!(
                "scope `{trimmed}` has empty target"
            )));
        }
        match prefix {
            "board" => {
                if target == "*" {
                    return Ok("board:*".to_owned());
                }
                let id: u64 = target.parse().map_err(|_| {
                    BoardError::InvalidArgument(format!(
                        "board scope requires positive integer id: `{trimmed}`"
                    ))
                })?;
                if id == 0 {
                    return Err(BoardError::InvalidArgument(
                        "board scope id must be >= 1".into(),
                    ));
                }
                Ok(format!("board:{id}"))
            }
            "path" => {
                let norm = normalize_rel_path(target, workspace_root)?;
                Ok(format!("path:{norm}"))
            }
            "sym" => {
                let (file_part, sym_part) = target.rsplit_once('#').ok_or_else(|| {
                    BoardError::InvalidArgument(format!(
                        "sym scope `{trimmed}` must have format `sym:<path>#<symbol>`"
                    ))
                })?;
                let sym = sym_part.trim();
                if sym.is_empty() {
                    return Err(BoardError::InvalidArgument(format!(
                        "sym scope `{trimmed}` has empty symbol name"
                    )));
                }
                let norm_file = normalize_rel_path(file_part, workspace_root)?;
                Ok(format!("sym:{norm_file}#{sym}"))
            }
            "term" => Ok(format!("term:{}", target.to_lowercase())),
            "res" => Ok(format!("res:{target}")),
            "agent" => Ok(format!("agent:{target}")),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown scope kind `{other}` in `{trimmed}` (expected path, sym, term, board, or res)"
            ))),
        }
    } else if let Some((file_part, sym_part)) = trimmed.rsplit_once('#') {
        let sym = sym_part.trim();
        if sym.is_empty() {
            return Err(BoardError::InvalidArgument(format!(
                "symbol path `{trimmed}` has empty symbol after '#'"
            )));
        }
        let norm_file = normalize_rel_path(file_part, workspace_root)?;
        Ok(format!("sym:{norm_file}#{sym}"))
    } else {
        let norm = normalize_rel_path(trimmed, workspace_root)?;
        Ok(format!("path:{norm}"))
    }
}

fn normalize_rel_path(raw: &str, workspace_root: Option<&Path>) -> Result<String, BoardError> {
    let mut candidate = raw.trim().replace('\\', "/");
    if let Some(root) = workspace_root {
        let root_str = root.to_string_lossy().replace('\\', "/");
        let root_trimmed = root_str.trim_end_matches('/');
        if !root_trimmed.is_empty() {
            if let Some(stripped) = candidate.strip_prefix(root_trimmed) {
                if stripped.is_empty() {
                    ".".clone_into(&mut candidate);
                } else if let Some(rel) = stripped.strip_prefix('/') {
                    candidate = rel.to_owned();
                }
            }
        }
    }
    while let Some(stripped) = candidate.strip_prefix("./") {
        candidate = stripped.to_owned();
    }
    let trimmed = candidate.trim_matches('/');
    if trimmed.is_empty() {
        return Err(BoardError::InvalidArgument(
            "path scope must resolve to a non-empty relative path".into(),
        ));
    }
    let mut clean_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(BoardError::InvalidArgument(format!(
                "path scope `{raw}` must not contain `..` traversal"
            )));
        }
        clean_segments.push(seg);
    }
    if clean_segments.is_empty() {
        return Err(BoardError::InvalidArgument(format!(
            "path scope `{raw}` resolved to empty path"
        )));
    }
    Ok(clean_segments.join("/"))
}

pub(super) fn is_lockable_scope(scope: &str) -> bool {
    scope.starts_with("path:") || scope.starts_with("sym:") || scope.starts_with("res:")
}

fn sha256_u64(domain: &[u8], value: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(value.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = digest;
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

pub(super) fn parse_board_scope_id(scope: &str) -> Option<u64> {
    scope
        .strip_prefix("board:")
        .and_then(|rest| rest.parse::<u64>().ok())
        .filter(|&id| id >= 1)
}

/// Deterministically map a canonical scope string onto Verus-verified [`KernelTurfScope`]:
/// - `board:<id>` -> `TurfScope::WholeBoard { board_id: id }`
/// - `path:<p>` -> `TurfScope::FilePath { board_id, file_hash }`
/// - `sym:<p>#<s>` -> `TurfScope::FileSymbol { board_id, file_hash, sym_hash }`
/// - `res:<r>` / `term:<w>` -> domain-separated `TurfScope::FilePath`
/// - `board:*` and `agent:<h>` return `None` (handled explicitly as global wildcard / agent freeze).
pub(super) fn scope_to_turf_scope(scope: &str, default_board_id: u64) -> Option<KernelTurfScope> {
    if scope == "board:*" || scope.starts_with("agent:") {
        return None;
    }
    if let Some(board_id) = parse_board_scope_id(scope) {
        return Some(KernelTurfScope::WholeBoard { board_id });
    }
    if let Some(path) = scope.strip_prefix("path:") {
        return Some(KernelTurfScope::FilePath {
            board_id: default_board_id,
            file_hash: KernelFileHash::new(sha256_u64(b"oms-board-path-v1:", path)),
        });
    }
    if let Some(sym_spec) = scope.strip_prefix("sym:") {
        if let Some((file_part, sym_part)) = sym_spec.rsplit_once('#') {
            return Some(KernelTurfScope::FileSymbol {
                board_id: default_board_id,
                file_hash: KernelFileHash::new(sha256_u64(b"oms-board-path-v1:", file_part)),
                sym_hash: KernelSymbolHash::new(sha256_u64(b"oms-board-sym-v1:", sym_part)),
            });
        }
    }
    if let Some(res) = scope.strip_prefix("res:") {
        return Some(KernelTurfScope::FilePath {
            board_id: default_board_id,
            file_hash: KernelFileHash::new(sha256_u64(b"oms-board-res-v1:", res)),
        });
    }
    if let Some(term) = scope.strip_prefix("term:") {
        return Some(KernelTurfScope::FilePath {
            board_id: default_board_id,
            file_hash: KernelFileHash::new(sha256_u64(b"oms-board-term-v1:", term)),
        });
    }
    Some(KernelTurfScope::FilePath {
        board_id: default_board_id,
        file_hash: KernelFileHash::new(sha256_u64(b"oms-board-other-v1:", scope)),
    })
}

fn dir_prefix_overlap(held: &str, target: &str) -> bool {
    let held_file = held
        .strip_prefix("path:")
        .map(|path| (path, true))
        .or_else(|| {
            held.strip_prefix("sym:")
                .and_then(|spec| spec.rsplit_once('#').map(|(path, _)| (path, false)))
        });
    let target_file = target
        .strip_prefix("path:")
        .map(|path| (path, true))
        .or_else(|| {
            target
                .strip_prefix("sym:")
                .and_then(|spec| spec.rsplit_once('#').map(|(path, _)| (path, false)))
        });

    if let (Some((hp, held_is_whole_path)), Some((tp, target_is_whole_path))) =
        (held_file, target_file)
    {
        if held_is_whole_path && tp.starts_with(hp) && tp.as_bytes().get(hp.len()) == Some(&b'/') {
            return true;
        }
        if target_is_whole_path && hp.starts_with(tp) && hp.as_bytes().get(tp.len()) == Some(&b'/')
        {
            return true;
        }
    }
    false
}

pub(super) fn scopes_overlap_on_boards(
    held: &str,
    held_board_id: u64,
    target: &str,
    target_board_id: u64,
) -> bool {
    if held == "board:*" || target == "board:*" {
        return true;
    }
    if held.starts_with("agent:") || target.starts_with("agent:") {
        return held == target;
    }
    if let (Some(k_held), Some(k_target)) = (
        scope_to_turf_scope(held, held_board_id),
        scope_to_turf_scope(target, target_board_id),
    ) {
        if kernel_scopes_overlap(k_held, k_target) {
            return true;
        }
        if k_held.board_id() == k_target.board_id() && dir_prefix_overlap(held, target) {
            return true;
        }
        return false;
    }
    held == target
}

/// Check whether two normalized turf scopes overlap for single-writer `DIBS` / `CONCERN` / `HALT`,
/// backed directly by Verus-verified `oms_board_kernel::turf::scopes_overlap`.
pub fn scopes_overlap(held: &str, target: &str) -> bool {
    scopes_overlap_on_boards(held, 1, target, 1)
}

pub(super) fn ensure_symbol_for_scope(
    tx: &Transaction<'_>,
    board_id: u64,
    canonical_scope: &str,
    author_handle: &str,
    watermark: u64,
) -> Result<Option<u64>, BoardError> {
    let Some((kind, name)) = canonical_scope.split_once(':') else {
        return Ok(None);
    };
    if kind == "board" || kind == "agent" {
        return Ok(None);
    }
    tx.execute(
        "INSERT OR IGNORE INTO symbols (board_id, kind, name, canonical_scope, alias_root, created_by_handle, watermark)
         VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
        params![
            i64::try_from(board_id).unwrap_or(1),
            kind,
            name,
            canonical_scope,
            author_handle,
            i64::try_from(watermark).unwrap_or(0),
        ],
    )?;
    let id: i64 = tx.query_row(
        "SELECT id FROM symbols WHERE canonical_scope = ?1",
        params![canonical_scope],
        |row| row.get(0),
    )?;
    tx.execute(
        "UPDATE symbols SET alias_root = id WHERE id = ?1 AND alias_root = 0",
        params![id],
    )?;
    Ok(u64::try_from(id).ok())
}
