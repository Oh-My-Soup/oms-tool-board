//! Scope strings: parsing, path normalization, overlap and symbol rows.

use std::path::Path;

use oms_board_kernel::{
    clock::{FileHash as KernelFileHash, SymbolHash as KernelSymbolHash},
    turf::{TurfScope as KernelTurfScope, scopes_overlap as kernel_scopes_overlap},
};
use oms_platform_fs_safe::names::{is_portable_name, name_key};
use rusqlite::{Transaction, params};
use sha2::{Digest, Sha256};

use crate::board::error::BoardError;

/// Whether `src/Auth.rs` and `src/auth.rs` are normally one file on this system, so that they must
/// be one claim. Their scopes are then written in the form of [`name_key`].
const IGNORES_CASE: bool = cfg!(any(windows, target_os = "macos"));

/// Every board. As the target of a write, it stands for a tool that does not say which files it
/// changes.
pub(super) const ANY_BOARD_SCOPE: &str = "board:*";

/// Normalize a scope reference (`path:<p>`, `sym:<p#s>`, `term:<w>`, `board:<id>`, `res:<r>`).
///
/// Bare workspace-relative paths (e.g. `"src/auth.rs"`) are normalized to `"path:src/auth.rs"`.
/// On macOS and Windows, paths are lower case, so that every spelling of a path is one scope.
pub fn normalize_scope(raw: &str, workspace_root: Option<&Path>) -> Result<String, BoardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BoardError::InvalidArgument(
            "scope reference must not be empty".into(),
        ));
    }

    let kind_and_target = if starts_with_drive(trimmed) {
        None
    } else {
        trimmed.split_once(':')
    };
    if let Some((prefix, rest)) = kind_and_target {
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

/// Whether this is a Windows path such as `C:\work\a.rs`, not a scope of the kind `C`.
fn starts_with_drive(text: &str) -> bool {
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    cfg!(windows)
        && matches!(text.as_bytes(), [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic())
}

/// The path with `/` between the names, in the one spelling that this system's scopes use.
fn comparable_path(raw: &str) -> String {
    let path = raw.replace('\\', "/");
    if !IGNORES_CASE {
        return path;
    }
    let path = name_key(&path);
    if !cfg!(windows) {
        return path;
    }
    if let Some(rest) = path.strip_prefix("//?/") {
        return rest.to_owned();
    }
    // Git Bash writes `/c/work` for `C:\work`.
    let bash_drive = path
        .strip_prefix('/')
        .and_then(|rest| rest.split_once('/'))
        .filter(|(drive, _)| matches!(drive.as_bytes(), [letter] if letter.is_ascii_alphabetic()));
    match bash_drive {
        Some((drive, rest)) => format!("{drive}:/{rest}"),
        None => path,
    }
}

fn normalize_rel_path(raw: &str, workspace_root: Option<&Path>) -> Result<String, BoardError> {
    let mut candidate = comparable_path(raw.trim());
    if let Some(root) = workspace_root {
        let root_str = comparable_path(&root.to_string_lossy());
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
        let is_drive = clean_segments.is_empty() && starts_with_drive(trimmed);
        if cfg!(windows) && !is_drive && !is_portable_name(seg) {
            return Err(BoardError::InvalidArgument(format!(
                "path scope `{raw}` contains `{seg}`, which is not a plain file name on Windows"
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

fn path_covers(parent_path: &str, child_path: &str) -> bool {
    parent_path == child_path
        || (child_path.starts_with(parent_path)
            && child_path.as_bytes().get(parent_path.len()) == Some(&b'/'))
}

/// Directional scope containment (`grant_scope >= target_scope`) across boards.
///
/// Returns `true` only when `grant_scope` on `grant_board_id` completely covers `target_scope` on
/// `target_board_id` (e.g. `board:*` covers any non-agent scope, `board:<id>` covers any scope on
/// that board, `path:dir` covers `path:dir/file` and `sym:dir/file#fn`, `path:file` covers
/// `sym:file#fn`, and exact equal scopes cover themselves). Narrow scopes never cover enclosing
/// files, parent directories, sibling paths, or whole boards.
pub(super) fn scope_covers_on_boards(
    grant_scope: &str,
    grant_board_id: u64,
    target_scope: &str,
    target_board_id: u64,
) -> bool {
    if grant_scope.starts_with("agent:") || target_scope.starts_with("agent:") {
        return grant_scope == target_scope;
    }
    if grant_scope == "board:*" {
        return true;
    }
    if target_scope == "board:*" {
        return false;
    }
    let target_effective_board = parse_board_scope_id(target_scope).unwrap_or(target_board_id);
    if let Some(grant_whole_board) = parse_board_scope_id(grant_scope) {
        return grant_whole_board == target_effective_board;
    }
    if parse_board_scope_id(target_scope).is_some() {
        return false;
    }
    if grant_board_id != target_board_id {
        return false;
    }
    if let Some(grant_path) = grant_scope.strip_prefix("path:") {
        if let Some(target_path) = target_scope.strip_prefix("path:") {
            return path_covers(grant_path, target_path);
        }
        if let Some(target_sym) = target_scope.strip_prefix("sym:") {
            return target_sym
                .rsplit_once('#')
                .is_some_and(|(target_file, _)| path_covers(grant_path, target_file));
        }
        return false;
    }
    grant_scope == target_scope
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

/// Whether an item with these scopes is in one of the `wanted` scopes. Without a wanted scope, every
/// item is.
pub(super) fn is_in_wanted_scope(
    wanted: &[String],
    item_scopes: &[String],
    item_board_id: u64,
) -> bool {
    wanted.is_empty()
        || wanted.iter().any(|wanted| {
            wanted == "board:*"
                || item_scopes.iter().any(|actual| {
                    actual == wanted || scopes_overlap_on_boards(wanted, 1, actual, item_board_id)
                })
        })
}

/// How closely two overlapping scopes belong together. A later one is closer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ScopeFit {
    /// One of them is a whole board.
    Board,
    /// One of them is a part of the other: a file of a directory, or a symbol of a file.
    Part,
    Same,
}

/// The closest fit between the `wanted` scopes and those of an item, or `None` when none overlap.
pub(super) fn closest_scope_fit(
    wanted: &[String],
    item_scopes: &[String],
    item_board_id: u64,
) -> Option<ScopeFit> {
    let fit = |wanted: &String, actual: &String| {
        if !scopes_overlap_on_boards(wanted, 1, actual, item_board_id) && wanted != actual {
            None
        } else if wanted.starts_with("board:") || actual.starts_with("board:") {
            Some(ScopeFit::Board)
        } else if wanted == actual {
            Some(ScopeFit::Same)
        } else {
            Some(ScopeFit::Part)
        }
    };
    wanted
        .iter()
        .flat_map(|wanted| {
            item_scopes
                .iter()
                .filter_map(move |actual| fit(wanted, actual))
        })
        .max()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn normalize(raw: &str) -> String {
        let root = if cfg!(windows) {
            r"\\?\C:\Users\me\Work"
        } else {
            "/home/me/Work"
        };
        normalize_scope(raw, Some(Path::new(root))).unwrap()
    }

    #[test]
    fn spellings_of_one_file_are_one_claim_where_case_is_ignored() {
        for (first, second) in [
            ("path:src/Auth.rs", "path:src/auth.rs"),
            ("sym:src/Auth.rs#Login", "sym:SRC/auth.rs#Login"),
            ("caf\u{e9}.rs", "cafe\u{301}.rs"),
        ] {
            assert_eq!(
                normalize(first) == normalize(second),
                IGNORES_CASE,
                "{first} {second}"
            );
        }
        // The case of a symbol matters everywhere.
        assert_ne!(normalize("sym:a.rs#Login"), normalize("sym:a.rs#login"));
        assert_eq!(normalize("src//./a.rs"), "path:src/a.rs");
    }

    #[test]
    fn scope_containment_is_strictly_directional_across_symbols_paths_and_boards() {
        // Exact match and parent -> child containment succeed.
        assert!(scope_covers_on_boards(
            "sym:src/vault.rs#helper",
            1,
            "sym:src/vault.rs#helper",
            1
        ));
        assert!(scope_covers_on_boards(
            "path:src/vault.rs",
            1,
            "sym:src/vault.rs#helper",
            1
        ));
        assert!(scope_covers_on_boards(
            "path:src",
            1,
            "path:src/vault.rs",
            1
        ));
        assert!(scope_covers_on_boards(
            "path:src",
            1,
            "sym:src/vault.rs#helper",
            1
        ));
        assert!(scope_covers_on_boards("board:1", 1, "path:src/vault.rs", 1));
        assert!(scope_covers_on_boards("board:1", 1, "board:1", 1));
        assert!(scope_covers_on_boards("board:*", 1, "board:2", 2));
        assert!(scope_covers_on_boards("board:*", 1, "path:src/vault.rs", 2));

        // Narrow grants must NEVER amplify to enclosing files, parent dirs, siblings, or boards.
        assert!(!scope_covers_on_boards(
            "sym:src/vault.rs#helper",
            1,
            "path:src/vault.rs",
            1
        ));
        assert!(!scope_covers_on_boards(
            "sym:src/vault.rs#helper",
            1,
            "sym:src/vault.rs#other",
            1
        ));
        assert!(!scope_covers_on_boards(
            "sym:src/vault.rs#helper",
            1,
            "path:src",
            1
        ));
        assert!(!scope_covers_on_boards(
            "sym:src/vault.rs#helper",
            1,
            "board:1",
            1
        ));
        assert!(!scope_covers_on_boards(
            "path:src/safe.rs",
            1,
            "path:src",
            1
        ));
        assert!(!scope_covers_on_boards(
            "path:src/safe.rs",
            1,
            "path:src/vault.rs",
            1
        ));
        assert!(!scope_covers_on_boards("path:src/safe.rs", 1, "board:1", 1));
        assert!(!scope_covers_on_boards(
            "path:src",
            1,
            "path:src2/vault.rs",
            1
        ));
        assert!(!scope_covers_on_boards(
            "path:src/vault.rs",
            1,
            "path:src/vault.rs",
            2
        ));
        assert!(!scope_covers_on_boards(
            "board:1",
            1,
            "path:src/vault.rs",
            2
        ));
        assert!(!scope_covers_on_boards("board:1", 1, "board:*", 1));
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_are_relative_to_the_workspace() {
        for raw in [
            r"C:\Users\me\Work\src\a.rs",
            r"c:/users/ME/work/src/A.rs",
            r"path:C:\Users\me\Work\src\a.rs",
            r"\\?\C:\Users\me\Work\src\a.rs",
            "/c/Users/me/Work/src/a.rs",
            r".\src\a.rs",
        ] {
            assert_eq!(normalize(raw), "path:src/a.rs", "{raw}");
        }
        assert_eq!(
            normalize(r"C:\Users\me\Work\src\a.rs#Login"),
            "sym:src/a.rs#Login"
        );
        assert_eq!(normalize(r"D:\Other\a.rs"), "path:d:/other/a.rs");
        for raw in ["path:a.rs:x", "path:a.rs::$DATA", "a.rs.", "path:src /a.rs"] {
            assert!(normalize_scope(raw, None).is_err(), "{raw}");
        }
        assert!(normalize_scope("C:a.rs", None).is_err());
    }
}
