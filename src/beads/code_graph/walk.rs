//! Cancellable, heartbeat-refreshing, directory-handle-confined workspace traversal for
//! [`BeadsCodeGraphIndexer`](super::BeadsCodeGraphIndexer).

use oms_platform_fs_safe::{
    ConfinedRoot, EntryKind, FsSafeError, WalkConfig, WalkEntry, WalkLimitReason,
    WalkProblemReason, glob_match, walk_confined_from,
};
use oms_sdk::CancelSignal;

use crate::beads::{
    code_graph::{
        CodeGraphConfig, CodeGraphError, HARD_MAX_FILES,
        capability::path_matches_allowed_extensions, extract::sanitize_path_display,
        store::checked_add_usize,
    },
    repository::BEADS_DIR_NAME,
};

/// Maximum total entries inspected across directories during a single confined walk (`CS-37`).
const MAX_WALK_ENTRY_CEILING: usize = 100_000;

/// Maximum bytes read from any single `.gitignore` file during confined walks.
const MAX_GITIGNORE_BYTES: usize = 64 * 1024;

/// Maximum stacked `.gitignore` rules retained across nested directories (`CS-37`).
const MAX_STACKED_GITIGNORE_RULES: usize = 2_048;

/// Check cancellation and heartbeat every `WALK_CHECK_STRIDE` entries inside a directory.
const WALK_CHECK_STRIDE: usize = 64;

/// Discovered regular files ready for incremental indexing, plus whether the walked scope itself
/// was completely covered without filters, truncation, or unreadable directories.
pub(crate) struct DiscoveryResult {
    pub(crate) files: Vec<WalkEntry>,
    pub(crate) scope_complete: bool,
    pub(crate) symlinks_skipped: usize,
    pub(crate) warnings: Vec<String>,
}

/// Callback invoked periodically during bounded directory traversal to refresh the active run
/// heartbeat before the 30s stale-run timeout expires.
pub(crate) type HeartbeatHook<'a> = &'a mut dyn FnMut() -> Result<(), CodeGraphError>;

/// Discover regular workspace files beneath `subpath` (or root when `None`) strictly through the
/// held [`ConfinedRoot`] handle, checking `cancel` and refreshing `on_heartbeat` in bounded units.
pub(crate) fn discover_files_cancellable(
    confined: &ConfinedRoot,
    config: &CodeGraphConfig,
    allowed_extensions: &[String],
    subpath: Option<&str>,
    cancel: &CancelSignal,
    on_heartbeat: HeartbeatHook<'_>,
) -> Result<DiscoveryResult, CodeGraphError> {
    if cancel.is_cancelled() {
        return Err(CodeGraphError::Cancelled);
    }

    let mut scope_complete = true;
    let mut symlinks_skipped = 0_usize;
    let mut warnings: Vec<String> = Vec::new();

    let active_includes: Vec<String> = config
        .include_patterns
        .iter()
        .map(|pattern| pattern.trim())
        .filter(|pattern| !pattern.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let active_excludes: Vec<String> = config
        .exclude_patterns
        .iter()
        .map(|pattern| pattern.trim())
        .filter(|pattern| !pattern.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if !active_includes.is_empty() || !active_excludes.is_empty() || !allowed_extensions.is_empty()
    {
        scope_complete = false;
    }

    let compiled_excludes: Vec<ScopedRule> = active_excludes
        .iter()
        .filter_map(|raw| ScopedRule::parse(raw, ""))
        .collect();

    let scan_budget = config
        .max_files
        .checked_mul(4)
        .and_then(|value| value.checked_add(64))
        .unwrap_or(HARD_MAX_FILES.saturating_mul(2))
        .clamp(64, MAX_WALK_ENTRY_CEILING);

    let start_rel = subpath.unwrap_or("");
    // Start directory must exist and must not be a symlink; fail closed immediately on error.
    if !start_rel.is_empty() {
        match confined.stat_entry(start_rel) {
            Ok(info) if info.kind == EntryKind::Directory => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(CodeGraphError::SymlinkRejected(format!(
                    "refusing symlinked walk root `{}`",
                    sanitize_path_display(start_rel)
                )));
            }
            Ok(_) => {
                return Err(CodeGraphError::FsSafe(FsSafeError::NotADirectory {
                    path: start_rel.to_owned(),
                }));
            }
            Err(FsSafeError::SymlinkBlocked { path }) => {
                return Err(CodeGraphError::SymlinkRejected(format!(
                    "refusing symlinked walk root `{path}`"
                )));
            }
            Err(other) => return Err(CodeGraphError::FsSafe(other)),
        }
    }

    let mut stack: Vec<DirWorkItem> = vec![DirWorkItem {
        rel_dir: start_rel.to_owned(),
        depth: 0,
        inherited_config_excluded: false,
        gitignore_depth_len: 0,
    }];
    let mut gitignore_stack: Vec<ScopedRule> = Vec::new();
    let mut files: Vec<WalkEntry> = Vec::new();
    let mut total_scanned = 0_usize;

    while let Some(item) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(CodeGraphError::Cancelled);
        }
        on_heartbeat()?;
        gitignore_stack.truncate(item.gitignore_depth_len);

        let remaining_scan = scan_budget.saturating_sub(total_scanned);
        if remaining_scan == 0 {
            scope_complete = false;
            break;
        }

        let step_cfg = WalkConfig {
            max_depth: 1,
            max_entries: remaining_scan,
            follow_symlinks: false,
            include_hidden: config.include_hidden,
            exclude_patterns: Vec::new(),
            respect_gitignore_names: false,
        };

        let report = match walk_confined_from(confined, &item.rel_dir, &step_cfg) {
            Ok(report) => report,
            Err(FsSafeError::SymlinkBlocked { path }) => {
                if item.depth == 0 {
                    return Err(CodeGraphError::SymlinkRejected(format!(
                        "refusing symlinked walk root `{path}`"
                    )));
                }
                symlinks_skipped = checked_add_usize(symlinks_skipped, 1, "symlinks_skipped")?;
                push_bounded_warning(
                    &mut warnings,
                    &format!(
                        "blocked symlink traversal at `{}`",
                        sanitize_path_display(&path)
                    ),
                );
                continue;
            }
            Err(FsSafeError::NotFound { .. }) if item.depth > 0 => continue,
            Err(FsSafeError::PermissionDenied { .. } | FsSafeError::NotADirectory { .. })
                if item.depth > 0 =>
            {
                scope_complete = false;
                push_bounded_warning(
                    &mut warnings,
                    &format!(
                        "skipped unreadable directory `{}`",
                        sanitize_path_display(&item.rel_dir)
                    ),
                );
                continue;
            }
            Err(other) => {
                if item.depth == 0 {
                    return Err(CodeGraphError::FsSafe(other));
                }
                scope_complete = false;
                push_bounded_warning(
                    &mut warnings,
                    &format!(
                        "skipped unreadable directory `{}`",
                        sanitize_path_display(&item.rel_dir)
                    ),
                );
                continue;
            }
        };

        // `max_depth: 1` causes `walk_confined_from` to report `WalkLimitReason::MaxDepth`
        // whenever child directories exist; our outer DFS descends into them and enforces
        // `config.max_depth` directly. Only non-depth limits indicate incomplete single-dir scan.
        if report.truncated && report.limit_reason != Some(WalkLimitReason::MaxDepth) {
            scope_complete = false;
        }
        for problem in &report.problems {
            match problem.reason {
                WalkProblemReason::SymlinkBlocked => {
                    symlinks_skipped = checked_add_usize(symlinks_skipped, 1, "symlinks_skipped")?;
                    push_bounded_warning(
                        &mut warnings,
                        &format!(
                            "blocked symlink traversal at `{}`",
                            sanitize_path_display(&problem.rel_path)
                        ),
                    );
                }
                WalkProblemReason::PermissionDenied | WalkProblemReason::UnreadableDirectory => {
                    scope_complete = false;
                    push_bounded_warning(
                        &mut warnings,
                        &format!(
                            "skipped unreadable directory `{}`",
                            sanitize_path_display(&problem.rel_path)
                        ),
                    );
                }
                WalkProblemReason::GitignoreTruncated
                | WalkProblemReason::GitignoreInvalidUtf8
                | WalkProblemReason::GitignoreUnreadable
                | WalkProblemReason::GitignoreRuleLimitExceeded
                | WalkProblemReason::GitignoreInvalidRule => {}
            }
        }
        if report.omitted_problems > 0 {
            scope_complete = false;
            push_bounded_warning(
                &mut warnings,
                &format!(
                    "omitted {} additional non-fatal walk problem(s)",
                    report.omitted_problems
                ),
            );
        }

        if config.respect_gitignore {
            load_dir_gitignore_rules(confined, &item.rel_dir, &mut gitignore_stack);
        }
        let child_gitignore_len = gitignore_stack.len();

        let mut child_dirs: Vec<DirWorkItem> = Vec::new();
        for (idx, entry) in report.entries.into_iter().enumerate() {
            if idx.is_multiple_of(WALK_CHECK_STRIDE) {
                if cancel.is_cancelled() {
                    return Err(CodeGraphError::Cancelled);
                }
                on_heartbeat()?;
            }

            total_scanned = total_scanned.saturating_add(1);
            if total_scanned > scan_budget {
                scope_complete = false;
                break;
            }

            if is_mandatory_internal_path(&entry.rel_path) {
                continue;
            }

            let is_dir = entry.file_type == EntryKind::Directory;
            let excluded_by_config = eval_rules(
                &compiled_excludes,
                &entry.rel_path,
                is_dir,
                item.inherited_config_excluded,
            );
            let excluded_by_gitignore = config.respect_gitignore
                && eval_rules(&gitignore_stack, &entry.rel_path, is_dir, false);
            let is_excluded = excluded_by_config || excluded_by_gitignore;

            match entry.file_type {
                EntryKind::Symlink => {
                    if !is_excluded {
                        symlinks_skipped =
                            checked_add_usize(symlinks_skipped, 1, "symlinks_skipped")?;
                        push_bounded_warning(
                            &mut warnings,
                            &format!(
                                "skipped symlink `{}`",
                                sanitize_path_display(&entry.rel_path)
                            ),
                        );
                    }
                }
                EntryKind::Directory => {
                    let may_descend = !excluded_by_gitignore
                        && (!excluded_by_config
                            || may_unexclude_descendant(&compiled_excludes, &entry.rel_path));
                    if !may_descend {
                        continue;
                    }
                    let next_depth = item.depth.saturating_add(1);
                    if next_depth >= config.max_depth {
                        scope_complete = false;
                        continue;
                    }
                    child_dirs.push(DirWorkItem {
                        rel_dir: entry.rel_path,
                        depth: next_depth,
                        inherited_config_excluded: excluded_by_config,
                        gitignore_depth_len: child_gitignore_len,
                    });
                }
                EntryKind::File => {
                    if is_excluded {
                        continue;
                    }
                    if !matches_include_patterns(&entry.rel_path, &active_includes) {
                        scope_complete = false;
                        continue;
                    }
                    if !path_matches_allowed_extensions(&entry.rel_path, allowed_extensions) {
                        scope_complete = false;
                        continue;
                    }
                    files.push(entry);
                }
                EntryKind::Other => {}
            }
        }

        // Push child directories in reverse lexical order so LIFO DFS visits in ascending order.
        child_dirs.sort_by(|left, right| right.rel_dir.cmp(&left.rel_dir));
        stack.extend(child_dirs);
    }

    files.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
    if files.len() > config.max_files {
        files.truncate(config.max_files);
        scope_complete = false;
    }

    Ok(DiscoveryResult {
        files,
        scope_complete,
        symlinks_skipped,
        warnings,
    })
}

struct DirWorkItem {
    rel_dir: String,
    depth: usize,
    inherited_config_excluded: bool,
    gitignore_depth_len: usize,
}

#[derive(Debug, Clone)]
struct ScopedRule {
    base_dir: String,
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

impl ScopedRule {
    fn parse(raw: &str, base_dir: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return None;
        }
        let (negated, body) = match trimmed.strip_prefix('!') {
            Some(rest) if !rest.is_empty() => (true, rest),
            Some(_) => return None,
            None => (false, trimmed),
        };
        let (dir_only, without_slash) = match body.strip_suffix('/') {
            Some(rest) if !rest.is_empty() => (true, rest),
            Some(_) => return None,
            None => (false, body),
        };
        let (anchored, clean_pattern) = match without_slash.strip_prefix('/') {
            Some(rest) if !rest.is_empty() => (true, rest),
            Some(_) => return None,
            None => (without_slash.contains('/'), without_slash),
        };
        Some(Self {
            base_dir: base_dir.to_owned(),
            pattern: clean_pattern.to_owned(),
            negated,
            dir_only,
            anchored,
        })
    }

    fn matches(&self, rel_path: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        let scoped_rel = if self.base_dir.is_empty() {
            rel_path
        } else {
            let Some(tail) = rel_path
                .strip_prefix(&self.base_dir)
                .and_then(|rest| rest.strip_prefix('/'))
            else {
                return false;
            };
            tail
        };
        if self.anchored {
            glob_match(&self.pattern, scoped_rel)
        } else {
            let basename = scoped_rel.rsplit('/').next().unwrap_or(scoped_rel);
            glob_match(&self.pattern, basename) || glob_match(&self.pattern, scoped_rel)
        }
    }
}

fn eval_rules(rules: &[ScopedRule], rel_path: &str, is_dir: bool, initial_excluded: bool) -> bool {
    let mut excluded = initial_excluded;
    for rule in rules {
        if rule.matches(rel_path, is_dir) {
            excluded = !rule.negated;
        }
    }
    excluded
}

fn may_unexclude_descendant(rules: &[ScopedRule], dir_rel_path: &str) -> bool {
    rules.iter().any(|rule| {
        if !rule.negated {
            return false;
        }
        if !rule.anchored {
            return true;
        }
        rule.pattern.starts_with(dir_rel_path)
            || rule.pattern.contains("**")
            || dir_rel_path.starts_with(rule.pattern.split('/').next().unwrap_or(""))
    })
}

fn load_dir_gitignore_rules(
    confined: &ConfinedRoot,
    rel_dir: &str,
    out_rules: &mut Vec<ScopedRule>,
) {
    let gitignore_rel = if rel_dir.is_empty() {
        ".gitignore".to_owned()
    } else {
        format!("{rel_dir}/.gitignore")
    };
    let Ok(bounded) = confined.read_file_bounded(&gitignore_rel, MAX_GITIGNORE_BYTES) else {
        return;
    };
    let slice = if bounded.truncated {
        match bounded.bytes.iter().rposition(|byte| *byte == b'\n') {
            Some(pos) => bounded.bytes.get(..pos).unwrap_or(&[]),
            None => &[],
        }
    } else {
        bounded.bytes.as_slice()
    };
    for raw_line in slice.split(|byte| *byte == b'\n') {
        let line_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(line) = std::str::from_utf8(line_bytes) else {
            continue;
        };
        if out_rules.len() >= MAX_STACKED_GITIGNORE_RULES {
            break;
        }
        if let Some(rule) = ScopedRule::parse(line, rel_dir) {
            out_rules.push(rule);
        }
    }
}

fn is_mandatory_internal_path(rel_path: &str) -> bool {
    is_dir_or_child(rel_path, BEADS_DIR_NAME) || is_dir_or_child(rel_path, ".git")
}

fn is_dir_or_child(rel_path: &str, prefix: &str) -> bool {
    rel_path == prefix
        || rel_path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn matches_include_patterns(rel_path: &str, active_includes: &[String]) -> bool {
    if active_includes.is_empty() {
        return true;
    }
    let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
    active_includes.iter().any(|pattern| {
        glob_match(pattern, rel_path) || (!pattern.contains('/') && glob_match(pattern, basename))
    })
}

fn push_bounded_warning(warnings: &mut Vec<String>, raw: &str) {
    if warnings.len() < crate::beads::code_graph::MAX_REPORT_WARNINGS {
        warnings.push(oms_sdk::sanitize_terminal_text(raw));
    }
}
