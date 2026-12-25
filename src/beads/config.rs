//! Ancestor `.beads/` workspace discovery and `.beads/config.yaml` loader.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{self, Path, PathBuf},
};

use oms_platform_fs_safe::{ConfinedRoot, FsSafeError};
use serde::{Deserialize, Serialize};

use crate::beads::{
    error::BeadsError,
    repository::{BEADS_DIR_NAME, sanitize_issue_prefix},
};

/// Supported YAML configuration filenames inside `.beads/`.
pub const BEADS_CONFIG_FILES: &[&str] = &["config.yaml", "config.yml"];

/// Maximum accepted byte length for `.beads/config.yaml` (`CS-37`).
pub const MAX_BEADS_CONFIG_BYTES: usize = 64 * 1024;

/// Maximum number of scalar entries loaded from `.beads/config.yaml` (`CS-37`).
pub const MAX_BEADS_CONFIG_ENTRIES: usize = 256;

/// Maximum ancestor directory hops inspected during `.beads/` discovery (`CS-37`).
pub const MAX_ANCESTOR_SEARCH_DEPTH: usize = 64;

/// Default Git remote used by Beads branch synchronization.
pub const DEFAULT_BEADS_SYNC_REMOTE: &str = "origin";

/// Default Git branch name used by Beads branch synchronization (`refs/heads/oms-beads`).
pub const DEFAULT_BEADS_SYNC_BRANCH: &str = "oms-beads";

/// Parsed `.beads/config.yaml` settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsConfig {
    /// Optional issue ID prefix configured via `issue-prefix` (or `issue_prefix`).
    pub issue_prefix: Option<String>,
    /// Optional Git remote name configured via `sync-remote` (or `sync_remote`).
    pub sync_remote: Option<String>,
    /// Optional Git branch name configured via `sync-branch` (or `sync_branch`).
    pub sync_branch: Option<String>,
    /// Additional scalar key-value pairs present in `.beads/config.yaml`.
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

impl BeadsConfig {
    /// Resolve the effective issue prefix, falling back to `"bd"`.
    pub fn effective_prefix(&self) -> String {
        self.issue_prefix
            .as_deref()
            .map_or_else(|| "bd".to_owned(), sanitize_issue_prefix)
    }

    /// Resolve the effective Git sync remote, falling back to [`DEFAULT_BEADS_SYNC_REMOTE`].
    pub fn effective_sync_remote(&self) -> &str {
        self.sync_remote
            .as_deref()
            .filter(|remote| !remote.trim().is_empty())
            .unwrap_or(DEFAULT_BEADS_SYNC_REMOTE)
    }

    /// Resolve the effective full Git sync ref (`refs/heads/<branch>`).
    pub fn effective_sync_ref(&self) -> String {
        let branch = self
            .sync_branch
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(DEFAULT_BEADS_SYNC_BRANCH);
        if branch.starts_with("refs/") {
            branch.to_owned()
        } else {
            format!("refs/heads/{branch}")
        }
    }
}

/// Load `.beads/config.yaml` (or `.beads/config.yml`) if present inside `beads_dir`.
///
/// Missing config files return [`BeadsConfig::default()`]. Oversized, symlinked, non-UTF-8, or
/// malformed configuration files fail closed with [`BeadsError::Config`].
pub fn load_beads_config(beads_dir: &Path) -> Result<BeadsConfig, BeadsError> {
    let confined = match ConfinedRoot::open(beads_dir) {
        Ok(root) => root,
        Err(FsSafeError::NotFound { .. }) => return Ok(BeadsConfig::default()),
        Err(error) => {
            return Err(BeadsError::Config(format!(
                "unable to open `{}` securely: {error}",
                beads_dir.display()
            )));
        }
    };
    for filename in BEADS_CONFIG_FILES {
        let read = match confined.read_file_bounded(filename, MAX_BEADS_CONFIG_BYTES) {
            Ok(bounded) => bounded,
            Err(FsSafeError::NotFound { .. }) => continue,
            Err(error) => {
                return Err(BeadsError::Config(format!(
                    "unable to open `{filename}` inside `{}` securely: {error}",
                    beads_dir.display()
                )));
            }
        };
        if read.truncated {
            return Err(BeadsError::Config(format!(
                "`{filename}` inside `{}` exceeds the {MAX_BEADS_CONFIG_BYTES} byte limit",
                beads_dir.display()
            )));
        }
        let text = String::from_utf8(read.bytes).map_err(|_| {
            BeadsError::Config(format!(
                "`{filename}` inside `{}` is not valid UTF-8",
                beads_dir.display()
            ))
        })?;
        return parse_beads_config_yaml(&text);
    }
    Ok(BeadsConfig::default())
}

/// Parse a `.beads/config.yaml` document into [`BeadsConfig`].
pub fn parse_beads_config_yaml(raw: &str) -> Result<BeadsConfig, BeadsError> {
    if raw.len() > MAX_BEADS_CONFIG_BYTES {
        return Err(BeadsError::Config(format!(
            "beads config exceeds {MAX_BEADS_CONFIG_BYTES} bytes"
        )));
    }
    let mut config = BeadsConfig::default();
    let mut entry_count = 0usize;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line_no = line_idx.saturating_add(1);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once(':') else {
            return Err(BeadsError::Config(format!(
                "invalid YAML scalar on line {line_no}: missing `:` separator"
            )));
        };
        let key = raw_key.trim();
        validate_config_key(key, line_no)?;
        let value = parse_yaml_scalar(raw_val, line_no)?;

        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_BEADS_CONFIG_ENTRIES {
            return Err(BeadsError::Config(format!(
                "beads config exceeds maximum of {MAX_BEADS_CONFIG_ENTRIES} entries"
            )));
        }

        match key {
            "issue-prefix" | "issue_prefix" => {
                if !value.is_empty() {
                    validate_explicit_prefix(&value)?;
                    config.issue_prefix = Some(value.to_ascii_lowercase());
                }
            }
            "sync-remote" | "sync_remote" => {
                if !value.is_empty() {
                    validate_git_remote_name(&value)?;
                    config.sync_remote = Some(value);
                }
            }
            "sync-branch" | "sync_branch" => {
                if !value.is_empty() {
                    validate_git_branch_or_ref(&value)?;
                    config.sync_branch = Some(value);
                }
            }
            _ => {
                config.extra.insert(key.to_owned(), value);
            }
        }
    }

    Ok(config)
}

fn validate_config_key(key: &str, line_no: usize) -> Result<(), BeadsError> {
    if key.is_empty() || key.len() > 128 {
        return Err(BeadsError::Config(format!(
            "invalid config key length on line {line_no}"
        )));
    }
    if !key
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
    {
        return Err(BeadsError::Config(format!(
            "invalid config key `{key}` on line {line_no}"
        )));
    }
    Ok(())
}

fn parse_yaml_scalar(raw_value: &str, line_no: usize) -> Result<String, BeadsError> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(String::new());
    }
    let parsed = if let Some(rest) = trimmed.strip_prefix('"') {
        parse_quoted_scalar(rest, '"', line_no)?
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        parse_quoted_scalar(rest, '\'', line_no)?
    } else {
        strip_inline_comment(trimmed).trim().to_owned()
    };
    if parsed.len() > 1024 {
        return Err(BeadsError::Config(format!(
            "config value on line {line_no} exceeds 1024 bytes"
        )));
    }
    if parsed.chars().any(char::is_control) {
        return Err(BeadsError::Config(format!(
            "config value on line {line_no} contains control characters"
        )));
    }
    Ok(parsed)
}

fn parse_quoted_scalar(rest: &str, quote: char, line_no: usize) -> Result<String, BeadsError> {
    let mut out = String::new();
    let mut chars = rest.chars();
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        if escaped {
            match ch {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '\\' | '"' | '\'' => out.push(ch),
                other => {
                    return Err(BeadsError::Config(format!(
                        "unsupported escape `\\{other}` on line {line_no}"
                    )));
                }
            }
            escaped = false;
            continue;
        }
        if quote == '"' && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            let trailing = chars.as_str().trim();
            if !trailing.is_empty() && !trailing.starts_with('#') {
                return Err(BeadsError::Config(format!(
                    "unexpected trailing tokens after closing quote on line {line_no}"
                )));
            }
            return Ok(out);
        }
        out.push(ch);
    }
    Err(BeadsError::Config(format!(
        "unterminated quoted scalar on line {line_no}"
    )))
}

fn strip_inline_comment(unquoted: &str) -> &str {
    for (idx, ch) in unquoted.char_indices() {
        if ch == '#'
            && (idx == 0
                || unquoted
                    .get(..idx)
                    .and_then(|prefix| prefix.chars().last())
                    .is_some_and(char::is_whitespace))
        {
            return unquoted.get(..idx).unwrap_or(unquoted);
        }
    }
    unquoted
}

fn validate_explicit_prefix(raw: &str) -> Result<(), BeadsError> {
    let normalized = raw.trim().to_ascii_lowercase();
    let valid_start = normalized
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_lowercase());
    let valid_chars = normalized
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_');
    if !valid_start || !valid_chars || normalized.len() > 32 {
        return Err(BeadsError::Config(format!(
            "invalid issue-prefix `{raw}`: must start with a letter and have 1..=32 ASCII alphanumeric/`-`/`_` chars"
        )));
    }
    Ok(())
}

/// Validate a Git remote name so it cannot be interpreted as a CLI flag or control sequence.
pub(super) fn validate_git_remote_name(remote: &str) -> Result<String, BeadsError> {
    let trimmed = remote.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('-')
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(BeadsError::Config(format!(
            "invalid git remote name `{remote}`"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validate a Git branch name or `refs/heads/...` ref name cleanly.
///
/// Non-head refs (such as `refs/tags/*`, `refs/notes/*`, or `refs/remotes/*`) are rejected fail
/// closed.
pub(super) fn validate_git_branch_or_ref(raw: &str) -> Result<String, BeadsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed == "@"
        || trimmed.starts_with('-')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
        || trimmed.contains('\\')
        || trimmed.chars().any(|ch| {
            ch.is_control() || ch.is_whitespace() || matches!(ch, '~' | '^' | ':' | '?' | '*' | '[')
        })
    {
        return Err(BeadsError::Config(format!(
            "invalid git sync branch/ref `{raw}`"
        )));
    }
    let branch_tail = if trimmed.starts_with("refs/") {
        let Some(rest) = trimmed.strip_prefix("refs/heads/") else {
            return Err(BeadsError::Config(format!(
                "git sync ref `{raw}` must be under `refs/heads/`"
            )));
        };
        if rest.is_empty() {
            return Err(BeadsError::Config(format!(
                "git sync ref `{raw}` must name a branch under `refs/heads/`"
            )));
        }
        rest
    } else {
        trimmed
    };
    for segment in branch_tail.split('/') {
        if segment.is_empty()
            || segment.starts_with('.')
            || Path::new(segment)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
        {
            return Err(BeadsError::Config(format!(
                "invalid git sync branch/ref `{raw}`"
            )));
        }
    }
    Ok(trimmed.to_owned())
}

fn normalize_dir_path(input: &Path) -> Result<PathBuf, BeadsError> {
    match oms_platform_user::canonicalize(input) {
        Ok(canonical) => return Ok(canonical),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) => {}
        Err(error) => return Err(BeadsError::Io(error)),
    }

    let abs = oms_platform_user::shell_path(&path::absolute(input).map_err(BeadsError::Io)?);
    let mut existing_prefix = abs.as_path();
    let mut tail: Vec<OsString> = Vec::new();
    let canonical_prefix = loop {
        match fs::symlink_metadata(existing_prefix) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(BeadsError::InvalidArgument(format!(
                    "path `{}` traverses a dangling or unresolvable symlink",
                    existing_prefix.display()
                )));
            }
            Ok(_) => match oms_platform_user::canonicalize(existing_prefix) {
                Ok(canonical) => break canonical,
                Err(error) => return Err(BeadsError::Io(error)),
            },
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                let Some(name) = existing_prefix.file_name() else {
                    return Err(BeadsError::InvalidArgument(format!(
                        "path `{}` contains unresolvable traversal components",
                        input.display()
                    )));
                };
                let Some(parent) = existing_prefix.parent() else {
                    return Err(BeadsError::Io(error));
                };
                tail.push(name.to_os_string());
                existing_prefix = parent;
            }
            Err(error) => return Err(BeadsError::Io(error)),
        }
    };

    let mut resolved = canonical_prefix;
    for segment in tail.into_iter().rev() {
        resolved.push(segment);
    }
    Ok(oms_platform_user::shell_path(&resolved))
}

fn comparable_boundary_str(path: &Path) -> String {
    let stripped = oms_platform_user::shell_path(path);
    if cfg!(windows) {
        let lower = stripped
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        let trimmed = lower.trim_end_matches('\\');
        if trimmed.len() == 2 && trimmed.ends_with(':') {
            format!("{trimmed}\\")
        } else {
            trimmed.to_owned()
        }
    } else {
        stripped.to_string_lossy().into_owned()
    }
}

fn same_path(left: &Path, right: &Path) -> bool {
    if cfg!(windows) {
        comparable_boundary_str(left) == comparable_boundary_str(right)
    } else {
        oms_platform_user::shell_path(left) == oms_platform_user::shell_path(right)
    }
}

fn path_within_boundary(candidate: &Path, boundary: &Path) -> bool {
    if same_path(candidate, boundary) {
        return true;
    }
    if cfg!(windows) {
        let cand_lower = comparable_boundary_str(candidate);
        let bound_lower = comparable_boundary_str(boundary);
        let prefix = if bound_lower.ends_with('\\') {
            bound_lower
        } else {
            format!("{bound_lower}\\")
        };
        cand_lower.starts_with(&prefix)
    } else {
        oms_platform_user::shell_path(candidate)
            .starts_with(oms_platform_user::shell_path(boundary))
    }
}

fn current_home_dir() -> Option<PathBuf> {
    oms_platform_user::home_dir().and_then(|home| normalize_dir_path(&home).ok())
}

/// Discover the nearest ancestor directory containing `.beads/` starting from `start_dir`.
///
/// Confinement guarantees:
/// - When `confinement_root` is `Some(root)`, `start_dir` MUST lie inside `root` (otherwise
///   fails closed with [`BeadsError::InvalidArgument`]), search never ascends above `root`, and
///   any discovered `.beads` entry is verified not to symlink-escape `root`.
/// - When `confinement_root` is `None`, search stops before the OS home directory and stops at
///   an enclosing `.git` boundary when no `.beads/` exists there.
/// - If a `.beads` entry exists as a non-directory file, fails closed with [`BeadsError::Config`].
pub fn discover_beads_root(
    start_dir: &Path,
    confinement_root: Option<&Path>,
) -> Result<Option<PathBuf>, BeadsError> {
    let start = normalize_dir_path(start_dir)?;
    let boundary = match confinement_root {
        Some(raw_bound) => {
            let bound = normalize_dir_path(raw_bound)?;
            if !path_within_boundary(&start, &bound) {
                return Err(BeadsError::InvalidArgument(format!(
                    "start directory `{}` escapes confinement root `{}`",
                    start.display(),
                    bound.display()
                )));
            }
            Some(bound)
        }
        None => None,
    };
    let home = if boundary.is_none() {
        current_home_dir()
    } else {
        None
    };

    let mut current = start;
    for _ in 0..MAX_ANCESTOR_SEARCH_DEPTH {
        if let Some(ref home_dir) = home {
            if same_path(&current, home_dir) {
                return Ok(None);
            }
        }

        let candidate = current.join(BEADS_DIR_NAME);
        match fs::metadata(&candidate) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(BeadsError::Config(format!(
                        "`{}` exists but is not a directory",
                        candidate.display()
                    )));
                }
                let canonical_current = oms_platform_user::canonicalize(&current)?;
                if let Some(ref bound) = boundary {
                    let canonical_beads = oms_platform_user::canonicalize(&candidate)?;
                    if !path_within_boundary(&canonical_current, bound)
                        || !path_within_boundary(&canonical_beads, bound)
                    {
                        return Err(BeadsError::InvalidArgument(format!(
                            "discovered `{}` symlink-escapes confinement root `{}`",
                            candidate.display(),
                            bound.display()
                        )));
                    }
                }
                return Ok(Some(canonical_current));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(BeadsError::Io(error)),
        }

        // Do not cross an enclosing Git repository boundary without `.beads/`.
        let git_entry = current.join(".git");
        match fs::metadata(&git_entry) {
            Ok(_) => return Ok(None),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(BeadsError::Io(error)),
        }

        if let Some(ref bound) = boundary {
            if same_path(&current, bound) {
                return Ok(None);
            }
        }

        let Some(parent) = current.parent() else {
            return Ok(None);
        };
        if same_path(parent, &current) {
            return Ok(None);
        }
        current = parent.to_path_buf();
    }

    Ok(None)
}

/// Discover the root directory where `beads init` should initialize `.beads/`
/// (nearest enclosing `.git` root within confinement, or normalized `start_dir`).
pub fn discover_beads_init_root(
    start_dir: &Path,
    confinement_root: Option<&Path>,
) -> Result<PathBuf, BeadsError> {
    let start = normalize_dir_path(start_dir)?;
    let boundary = match confinement_root {
        Some(raw_bound) => {
            let bound = normalize_dir_path(raw_bound)?;
            if !path_within_boundary(&start, &bound) {
                return Err(BeadsError::InvalidArgument(format!(
                    "start directory `{}` escapes confinement root `{}`",
                    start.display(),
                    bound.display()
                )));
            }
            Some(bound)
        }
        None => None,
    };
    let home = if boundary.is_none() {
        current_home_dir()
    } else {
        None
    };

    let mut current = start.clone();
    for _ in 0..MAX_ANCESTOR_SEARCH_DEPTH {
        if let Some(ref home_dir) = home {
            if same_path(&current, home_dir) {
                break;
            }
        }
        let git_entry = current.join(".git");
        match fs::metadata(&git_entry) {
            Ok(_) => {
                let canonical_current = oms_platform_user::canonicalize(&current)?;
                let canonical_git = oms_platform_user::canonicalize(&git_entry)?;
                if let Some(ref bound) = boundary {
                    if !path_within_boundary(&canonical_current, bound)
                        || !path_within_boundary(&canonical_git, bound)
                    {
                        return Err(BeadsError::InvalidArgument(format!(
                            "discovered `{}` escapes confinement root `{}`",
                            git_entry.display(),
                            bound.display()
                        )));
                    }
                }
                return Ok(canonical_current);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(BeadsError::Io(error)),
        }
        if let Some(ref bound) = boundary {
            if same_path(&current, bound) {
                break;
            }
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if same_path(parent, &current) {
            break;
        }
        current = parent.to_path_buf();
    }
    if let Some(ref bound) = boundary {
        if !path_within_boundary(&start, bound) {
            return Err(BeadsError::InvalidArgument(format!(
                "start directory `{}` escapes confinement root `{}`",
                start.display(),
                bound.display()
            )));
        }
    }
    Ok(start)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_yaml_parses_prefix_sync_settings_and_rejects_malformed_lines() {
        let yaml = r#"
# Beads workspace settings
issue-prefix: "oms_core" # inline comment
sync-remote: upstream
sync-branch: 'oms-beads'
custom-flag: enabled
"#;
        let parsed = parse_beads_config_yaml(yaml).unwrap();
        assert_eq!(parsed.issue_prefix.as_deref(), Some("oms_core"));
        assert_eq!(parsed.effective_sync_remote(), "upstream");
        assert_eq!(parsed.effective_sync_ref(), "refs/heads/oms-beads");
        assert_eq!(
            parsed.extra.get("custom-flag").map(String::as_str),
            Some("enabled")
        );

        assert!(parse_beads_config_yaml("issue-prefix: 123bad").is_err());
        assert!(parse_beads_config_yaml("sync-remote: --exec=bad").is_err());
        assert!(parse_beads_config_yaml("sync-branch: bad..ref").is_err());
        assert!(parse_beads_config_yaml("sync-branch: refs/tags/v1.0").is_err());
        assert!(parse_beads_config_yaml("sync-branch: refs/notes/commits").is_err());
        assert!(parse_beads_config_yaml("sync-branch: refs/heads/").is_err());
        assert!(parse_beads_config_yaml("sync-branch: refs/heads/team/oms-beads").is_ok());
        assert!(parse_beads_config_yaml("not-a-mapping-line").is_err());
    }
}
