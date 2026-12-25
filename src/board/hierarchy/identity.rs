//! Stable board identification for Git repositories, linked worktrees, and plain directories.

use std::{
    fs::{self, File},
    io::Read,
    path::{self, Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::board::{blob::sha256_hex, error::BoardError, hierarchy::MAX_BOARD_TREE_DEPTH};

/// Maximum bytes read from `.git/config` or `.git` pointer files during board identification.
const MAX_GIT_METADATA_BYTES: usize = 256 * 1024;

/// Kind of board in the hierarchy tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BoardKind {
    Root,
    Git,
    Dir,
    Child,
}

impl BoardKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Git => "git",
            Self::Dir => "dir",
            Self::Child => "child",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "root" => Ok(Self::Root),
            "git" => Ok(Self::Git),
            "dir" => Ok(Self::Dir),
            "child" | "sub" => Ok(Self::Child),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown board kind `{other}`"
            ))),
        }
    }
}

/// Stable content-derived identity of a workspace directory (`git:<hash>` or `dir:<hash>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardIdentity {
    pub key: String,
    pub name: String,
    pub kind: BoardKind,
    /// Checkout or directory root that becomes a mount of this board.
    pub mount: PathBuf,
}

/// Normalize a Git remote URL so HTTPS, SSH, SCP, and `.git`-suffixed variants hash to the same
/// stable board key.
pub fn normalize_remote_url(raw_url: &str) -> String {
    let mut value = raw_url.trim().to_owned();
    if !value.contains("://") {
        if let Some((left, right)) = value.split_once(':') {
            let host = left
                .rsplit_once('@')
                .map_or(left, |(_, host_part)| host_part);
            if !host.is_empty() && !host.contains('/') && !host.contains('\\') {
                value = format!("{host}/{right}");
            }
        }
    }
    if let Some((_, after_scheme)) = value.split_once("://") {
        value = after_scheme.to_owned();
    }
    if let Some((before_slash, after_slash)) = value.split_once('/') {
        let host = before_slash
            .rsplit_once('@')
            .map_or(before_slash, |(_, host_part)| host_part);
        value = format!("{host}/{after_slash}");
    } else if let Some((_, host_part)) = value.rsplit_once('@') {
        value = host_part.to_owned();
    }
    while let Some(stripped) = value.strip_suffix('/') {
        value = stripped.to_owned();
    }
    if value.len() >= 4
        && value
            .get(value.len().saturating_sub(4)..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".git"))
    {
        value.truncate(value.len().saturating_sub(4));
    }
    while let Some(stripped) = value.strip_suffix('/') {
        value = stripped.to_owned();
    }
    match value.split_once('/') {
        Some((host, path_part)) => format!("{}/{path_part}", host.to_ascii_lowercase()),
        None => value.to_ascii_lowercase(),
    }
}

/// Identify the stable board of `dir` without spawning subprocesses:
/// - Inside a Git checkout or linked Git worktree: `git:<sha256(origin_url or common_dir)[..32]>`
/// - Outside Git: `dir:<sha256(normalized_path)[..32]>`
pub fn identify_board(dir: &Path) -> Result<BoardIdentity, BoardError> {
    let resolved = resolve_dir(dir)?;
    if let Some(git_info) = discover_git_checkout(&resolved)? {
        let source = match git_info.origin_url {
            Some(url) => format!("remote:{}", normalize_remote_url(&url)),
            None => format!("common:{}", normalize_mount_key(&git_info.common_dir)),
        };
        let digest = sha256_hex(source.as_bytes());
        let key_suffix = digest.get(..32).unwrap_or(&digest);
        let name = git_info
            .primary_name
            .or_else(|| {
                git_info
                    .checkout_root
                    .file_name()
                    .and_then(|os| os.to_str())
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| git_info.checkout_root.to_string_lossy().into_owned());
        return Ok(BoardIdentity {
            key: format!("git:{key_suffix}"),
            name,
            kind: BoardKind::Git,
            mount: git_info.checkout_root,
        });
    }

    let mount_key = normalize_mount_key(&resolved);
    let digest = sha256_hex(mount_key.as_bytes());
    let key_suffix = digest.get(..32).unwrap_or(&digest);
    let name = resolved.file_name().and_then(|os| os.to_str()).map_or_else(
        || resolved.to_string_lossy().into_owned(),
        ToOwned::to_owned,
    );
    Ok(BoardIdentity {
        key: format!("dir:{key_suffix}"),
        name,
        kind: BoardKind::Dir,
        mount: resolved,
    })
}

struct DiscoveredGitCheckout {
    checkout_root: PathBuf,
    common_dir: PathBuf,
    origin_url: Option<String>,
    primary_name: Option<String>,
}

fn discover_git_checkout(start: &Path) -> Result<Option<DiscoveredGitCheckout>, BoardError> {
    let mut current = start.to_path_buf();
    for _ in 0..MAX_BOARD_TREE_DEPTH {
        let dot_git = current.join(".git");
        match fs::metadata(&dot_git) {
            Ok(meta) if meta.is_dir() => {
                let common_dir = resolve_dir(&dot_git)?;
                let origin_url = read_origin_url_from_git_config(&common_dir.join("config"))?;
                let primary_name = current
                    .file_name()
                    .and_then(|os| os.to_str())
                    .map(ToOwned::to_owned);
                return Ok(Some(DiscoveredGitCheckout {
                    checkout_root: current,
                    common_dir,
                    origin_url,
                    primary_name,
                }));
            }
            Ok(meta) if meta.is_file() => {
                let gitdir_text = read_bounded_text(&dot_git)?;
                if let Some(raw_gitdir) = gitdir_text
                    .lines()
                    .find_map(|line| line.trim().strip_prefix("gitdir:"))
                {
                    let gitdir_rel = Path::new(raw_gitdir.trim());
                    let gitdir = if gitdir_rel.is_absolute() {
                        resolve_dir(gitdir_rel)?
                    } else {
                        resolve_dir(&current.join(gitdir_rel))?
                    };
                    let common_dir = resolve_git_common_dir(&gitdir)?;
                    let origin_url = read_origin_url_from_git_config(&common_dir.join("config"))?;
                    let primary_name = common_dir
                        .parent()
                        .and_then(|parent| parent.file_name())
                        .and_then(|os| os.to_str())
                        .map(ToOwned::to_owned);
                    return Ok(Some(DiscoveredGitCheckout {
                        checkout_root: current,
                        common_dir,
                        origin_url,
                        primary_name,
                    }));
                }
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(BoardError::Io(error)),
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if parent == current {
            break;
        }
        current = parent.to_path_buf();
    }
    Ok(None)
}

fn resolve_git_common_dir(gitdir: &Path) -> Result<PathBuf, BoardError> {
    let commondir_file = gitdir.join("commondir");
    if commondir_file.is_file() {
        let rel = read_bounded_text(&commondir_file)?;
        let trimmed = rel.trim();
        if !trimmed.is_empty() {
            let candidate = Path::new(trimmed);
            return if candidate.is_absolute() {
                resolve_dir(candidate)
            } else {
                resolve_dir(&gitdir.join(candidate))
            };
        }
    }
    Ok(gitdir.to_path_buf())
}

fn read_origin_url_from_git_config(config_path: &Path) -> Result<Option<String>, BoardError> {
    if !config_path.is_file() {
        return Ok(None);
    }
    let content = read_bounded_text(config_path)?;
    let mut in_origin_section = false;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let header = trimmed
                .strip_prefix('[')
                .and_then(|val| val.strip_suffix(']'))
                .unwrap_or("")
                .trim();
            in_origin_section = is_origin_remote_header(header);
            continue;
        }
        if in_origin_section {
            if let Some((key, value)) = trimmed.split_once('=') {
                if key.trim().eq_ignore_ascii_case("url") {
                    let clean = value.trim().trim_matches('"').trim();
                    if !clean.is_empty() {
                        return Ok(Some(clean.to_owned()));
                    }
                }
            }
        }
    }
    Ok(None)
}

fn is_origin_remote_header(header: &str) -> bool {
    let mut parts = header.splitn(2, char::is_whitespace);
    let Some(section) = parts.next() else {
        return false;
    };
    if !section.eq_ignore_ascii_case("remote") {
        return false;
    }
    let Some(rest) = parts.next() else {
        return false;
    };
    rest.trim().trim_matches('"') == "origin"
}

fn read_bounded_text(path: &Path) -> Result<String, BoardError> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_GIT_METADATA_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > MAX_GIT_METADATA_BYTES {
        return Err(BoardError::PreconditionFailed(format!(
            "git metadata file `{}` exceeds {MAX_GIT_METADATA_BYTES} bytes",
            path.display()
        )));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub(super) fn resolve_dir(dir: &Path) -> Result<PathBuf, BoardError> {
    if let Ok(canon) = oms_platform_user::canonicalize(dir) {
        return Ok(canon);
    }
    let abs = path::absolute(dir)
        .map(|resolved| oms_platform_user::shell_path(&resolved))
        .map_err(BoardError::Io)?;
    let mut existing = abs.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            return Ok(abs);
        };
        let Some(parent) = existing.parent() else {
            return Ok(abs);
        };
        if parent == existing {
            return Ok(abs);
        }
        tail.push(name.to_os_string());
        existing = parent;
    }
    let Ok(mut resolved) = oms_platform_user::canonicalize(existing) else {
        return Ok(abs);
    };
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(oms_platform_user::shell_path(&resolved))
}

pub(in crate::board) fn canonical_mount_string(dir: &Path) -> Result<String, BoardError> {
    let resolved = resolve_dir(dir)?;
    Ok(resolved.to_string_lossy().into_owned())
}

pub(super) fn normalize_mount_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let trimmed = if stripped.len() > 1 {
        stripped.trim_end_matches('/')
    } else {
        stripped
    };
    if cfg!(any(windows, target_os = "macos")) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_url_normalization_unifies_ssh_https_and_git_suffixes() {
        assert_eq!(
            normalize_remote_url("git@GitHub.com:Oh-My-Soup/oms-tool-board.git"),
            "github.com/Oh-My-Soup/oms-tool-board"
        );
        assert_eq!(
            normalize_remote_url("https://github.com/Oh-My-Soup/oms-tool-board/"),
            "github.com/Oh-My-Soup/oms-tool-board"
        );
        assert_eq!(
            normalize_remote_url("ssh://git@GITHUB.COM/Oh-My-Soup/oms-tool-board.git"),
            "github.com/Oh-My-Soup/oms-tool-board"
        );
    }
}
