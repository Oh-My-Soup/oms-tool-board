//! Isolated temporary Git branch synchronization (`refs/heads/oms-beads`) for Beads.
//!
//! All Git fetch, commit, and push operations execute inside an isolated ephemeral repository
//! directory with scrubbed Git environment variables, so the user's working tree, staging index,
//! and checked-out `HEAD` are never modified or dirtied.

use std::{
    env,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::beads::{
    config::{load_beads_config, validate_git_branch_or_ref, validate_git_remote_name},
    error::BeadsError,
    interchange::{
        BEADS_ISSUES_JSONL_FILE, BEADS_MEMORIES_JSONL_FILE, BeadsInterchangeSnapshot,
        BeadsMergeReport, MAX_INTERCHANGE_BYTES, assert_snapshot_bounds,
    },
    repository::BeadsRepository,
};

/// Default canonical Git sync ref for Beads snapshots.
pub const BEADS_SYNC_REF: &str = "refs/heads/oms-beads";

/// Default retry limit when concurrent pushes race on the remote ref (`CS-37`).
pub const MAX_BEADS_SYNC_ATTEMPTS: usize = 3;

/// Hard upper bound on sync retry attempts (`CS-37`).
const HARD_MAX_SYNC_ATTEMPTS: usize = 5;

/// Per-command Git subprocess timeout (`CS-37`).
const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum stdout/stderr bytes captured per Git command (`CS-37`).
const GIT_OUTPUT_LIMIT_BYTES: usize = MAX_INTERCHANGE_BYTES + 1024 * 1024;

const LAST_SYNC_OID_KEY: &str = "last_sync_oid";
const SCRUBBED_GIT_ENV_KEYS: &[&str] = &[
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_SHALLOW_FILE",
    "GIT_QUARANTINE_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_ATTR_SOURCE",
    "GIT_DEFAULT_HASH",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    "LC_ALL",
    "LC_MESSAGES",
    "LANG",
];

const COPIED_REMOTE_CONFIG_SUFFIXES: &[&str] = &[
    "proxy",
    "proxyAuthMethod",
    "uploadpack",
    "receivepack",
    "vcs",
    "serverOption",
];

/// Configuration options for [`BeadsRepository::sync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsSyncOptions {
    /// Git remote name (defaults to `.beads/config.yaml` `sync-remote` or `"origin"`).
    pub remote: Option<String>,
    /// Git branch or full ref (defaults to `.beads/config.yaml` `sync-branch` or `refs/heads/oms-beads`).
    pub sync_ref: Option<String>,
    /// Maximum retry attempts on non-fast-forward remote push races (clamped to `1..=5`).
    pub max_attempts: usize,
}

impl Default for BeadsSyncOptions {
    fn default() -> Self {
        Self {
            remote: None,
            sync_ref: None,
            max_attempts: MAX_BEADS_SYNC_ATTEMPTS,
        }
    }
}

/// Result of a completed [`BeadsRepository::sync`] operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsSyncReport {
    pub remote: String,
    pub sync_ref: String,
    pub pushed: bool,
    pub remote_created: bool,
    pub commit_oid: Option<String>,
    pub merge: BeadsMergeReport,
    pub summary: String,
}

/// Ephemeral isolated workspace cleaned up unconditionally on `Drop`.
struct TempSyncDir {
    path: PathBuf,
}

impl TempSyncDir {
    fn create() -> Result<Self, BeadsError> {
        let base = env::temp_dir();
        for _ in 0..32 {
            let mut token = [0_u8; 12];
            getrandom::fill(&mut token).map_err(|error| {
                BeadsError::SyncFailed(format!("OS CSPRNG unavailable for sync temp dir: {error}"))
            })?;
            let candidate = base.join(format!("oms-beads-sync-{}", hex::encode(token)));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(BeadsError::Io(error)),
            }
        }
        Err(BeadsError::SyncFailed(
            "unable to allocate isolated temporary directory for Beads sync".into(),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSyncDir {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temp directory cleanup during Drop cannot propagate errors"
        )]
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct GitOutput {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

impl BeadsRepository {
    /// Synchronize issues and project memories with a remote Git branch (default
    /// `refs/heads/oms-beads`) through an isolated temporary Git repository.
    ///
    /// Guarantees:
    /// - Never modifies, stages, commits, or checks out files in the user's workspace or `HEAD`.
    /// - Merges remote JSONL deterministically (three-way when the prior synced commit is
    ///   available, falling back cleanly to LWW + acyclic DAG reconciliation).
    /// - Pushes updates atomically with `--force-with-lease` and bounded retries (`CS-37`).
    pub fn sync(&self, options: &BeadsSyncOptions) -> Result<BeadsSyncReport, BeadsError> {
        let cfg = load_beads_config(self.beads_dir())?;
        let remote = match options.remote.as_deref() {
            Some(explicit) if !explicit.trim().is_empty() => validate_git_remote_name(explicit)?,
            _ => validate_git_remote_name(cfg.effective_sync_remote())?,
        };
        let sync_ref = match options.sync_ref.as_deref() {
            Some(explicit) if !explicit.trim().is_empty() => {
                let valid = validate_git_branch_or_ref(explicit)?;
                if valid.starts_with("refs/") {
                    valid
                } else {
                    format!("refs/heads/{valid}")
                }
            }
            _ => {
                let configured = cfg.effective_sync_ref();
                validate_git_branch_or_ref(&configured)?;
                configured
            }
        };
        let max_attempts = options.max_attempts.clamp(1, HARD_MAX_SYNC_ATTEMPTS);

        let configured_fetch_url = run_git(
            self.root(),
            &["remote", "get-url", "--", &remote],
            &[],
            false,
        )?
        .stdout
        .trim()
        .to_owned();
        if configured_fetch_url.is_empty() {
            return Err(BeadsError::SyncFailed(format!(
                "git remote `{remote}` has no configured URL"
            )));
        }

        let push_url_out = run_git(
            self.root(),
            &["remote", "get-url", "--push", "--all", "--", &remote],
            &[],
            true,
        )?;
        let configured_push_urls: Vec<String> = if push_url_out.exit_code == 0 {
            push_url_out
                .stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        } else {
            Vec::new()
        };

        let fetch_url = resolve_remote_url(self.root(), &configured_fetch_url)?;
        let push_urls: Vec<String> = if configured_push_urls.is_empty() {
            vec![fetch_url.clone()]
        } else {
            configured_push_urls
                .iter()
                .map(|url| resolve_remote_url(self.root(), url))
                .collect::<Result<Vec<_>, _>>()?
        };

        let object_format = run_git(
            self.root(),
            &["rev-parse", "--show-object-format"],
            &[],
            false,
        )?
        .stdout
        .trim()
        .to_owned();
        if object_format != "sha1" && object_format != "sha256" {
            return Err(BeadsError::SyncFailed(format!(
                "unsupported git object format `{object_format}`"
            )));
        }

        let mut copied_remote_cfg: Vec<(&str, Vec<String>)> = Vec::new();
        for &suffix in COPIED_REMOTE_CONFIG_SUFFIXES {
            let key = format!("remote.{remote}.{suffix}");
            let values = read_git_config_values(self.root(), &key)?;
            if !values.is_empty() {
                copied_remote_cfg.push((suffix, values));
            }
        }

        let mut aggregate = BeadsMergeReport::default();
        let temp_remote_name = format!("oms-beads-remote-{}", random_hex_8()?);

        for attempt in 1..=max_attempts {
            let temp_dir = TempSyncDir::create()?;
            let temp_root = temp_dir.path();
            let empty_template = temp_root.join("empty-template");
            let empty_hooks = temp_root.join("empty-hooks");
            let empty_attrs = temp_root.join("empty-attributes");
            let empty_global_cfg = temp_root.join("empty-global.gitconfig");
            fs::create_dir_all(&empty_template)?;
            fs::create_dir_all(&empty_hooks)?;
            File::create(&empty_attrs)?;
            File::create(&empty_global_cfg)?;

            let git_dir = temp_root.join(".git");
            let isolated_env = [
                (
                    "GIT_CONFIG_GLOBAL",
                    empty_global_cfg.to_string_lossy().into_owned(),
                ),
                ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
            ];
            let transport_env = [
                (
                    "GIT_CONFIG_GLOBAL",
                    empty_global_cfg.to_string_lossy().into_owned(),
                ),
                ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
                ("GIT_DIR", git_dir.to_string_lossy().into_owned()),
                ("GIT_WORK_TREE", temp_root.to_string_lossy().into_owned()),
            ];

            let object_format_arg = format!("--object-format={object_format}");
            let template_arg = format!("--template={}", empty_template.display());
            run_git(
                temp_root,
                &["init", "--quiet", &object_format_arg, &template_arg],
                &isolated_env,
                false,
            )?;

            let empty_hooks_str = empty_hooks.to_string_lossy().into_owned();
            let empty_attrs_str = empty_attrs.to_string_lossy().into_owned();
            for (key, value) in [
                ("user.name", "OMS Beads"),
                ("user.email", "beads@oms.local"),
                ("commit.gpgSign", "false"),
                ("core.hooksPath", empty_hooks_str.as_str()),
                ("core.attributesFile", empty_attrs_str.as_str()),
                ("core.excludesFile", empty_attrs_str.as_str()),
                ("core.autocrlf", "false"),
                ("core.fsmonitor", "false"),
                ("core.untrackedCache", "false"),
            ] {
                run_git(
                    temp_root,
                    &["config", "--local", key, value],
                    &isolated_env,
                    false,
                )?;
            }

            run_git(
                temp_root,
                &["remote", "add", "--", &temp_remote_name, &fetch_url],
                &isolated_env,
                false,
            )?;
            for push_url in &push_urls {
                run_git(
                    temp_root,
                    &[
                        "remote",
                        "set-url",
                        "--add",
                        "--push",
                        &temp_remote_name,
                        push_url,
                    ],
                    &isolated_env,
                    false,
                )?;
            }
            for (suffix, values) in &copied_remote_cfg {
                let target_key = format!("remote.{temp_remote_name}.{suffix}");
                for (idx, value) in values.iter().enumerate() {
                    let flag = if idx == 0 { "--replace-all" } else { "--add" };
                    run_git(
                        temp_root,
                        &["config", "--local", flag, &target_key, value],
                        &isolated_env,
                        false,
                    )?;
                }
            }

            let fetched = run_git(
                self.root(),
                &[
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    &temp_remote_name,
                    &sync_ref,
                ],
                &transport_env,
                true,
            )?;
            let has_remote_snapshot = fetched.exit_code == 0;
            if !has_remote_snapshot && !is_missing_remote_ref(&fetched) {
                return Err(BeadsError::SyncFailed(format!(
                    "unable to fetch `{remote}/{sync_ref}`: {}",
                    non_empty_detail(&fetched)
                )));
            }

            let expected_remote_oid = if has_remote_snapshot {
                let oid = run_git(
                    temp_root,
                    &["rev-parse", "--verify", "FETCH_HEAD"],
                    &isolated_env,
                    false,
                )?
                .stdout
                .trim()
                .to_owned();
                run_git(
                    temp_root,
                    &["update-ref", "refs/heads/oms-beads-sync", &oid],
                    &isolated_env,
                    false,
                )?;
                oid
            } else {
                String::new()
            };

            run_git(
                temp_root,
                &["symbolic-ref", "HEAD", "refs/heads/oms-beads-sync"],
                &isolated_env,
                false,
            )?;
            run_git(temp_root, &["read-tree", "--empty"], &isolated_env, false)?;

            let remote_snapshot = if has_remote_snapshot {
                read_commit_snapshot(temp_root, "FETCH_HEAD", &isolated_env)?
            } else {
                BeadsInterchangeSnapshot::default()
            };

            let base_snapshot = if has_remote_snapshot {
                self.read_last_sync_oid()?
                    .and_then(|last_oid| {
                        commit_exists(temp_root, &last_oid, &isolated_env)
                            .ok()
                            .filter(|exists| *exists)
                            .map(|_| last_oid)
                    })
                    .map(|base_oid| read_commit_snapshot(temp_root, &base_oid, &isolated_env))
                    .transpose()?
            } else {
                None
            };

            let merged =
                self.merge_interchange_three_way(base_snapshot.as_ref(), &remote_snapshot)?;
            aggregate.issues_updated = aggregate
                .issues_updated
                .saturating_add(merged.issues_updated);
            aggregate.dependencies_changed = aggregate
                .dependencies_changed
                .saturating_add(merged.dependencies_changed);
            aggregate.dependency_conflicts = aggregate
                .dependency_conflicts
                .max(merged.dependency_conflicts);
            aggregate.memories_updated = aggregate
                .memories_updated
                .saturating_add(merged.memories_updated);

            let consolidated = self.snapshot_interchange()?;
            assert_snapshot_bounds(&consolidated)?;

            let stage_beads_dir = temp_root.join(".beads");
            fs::create_dir_all(&stage_beads_dir)?;
            fs::write(
                stage_beads_dir.join(BEADS_ISSUES_JSONL_FILE),
                consolidated.issues_jsonl.as_bytes(),
            )?;
            fs::write(
                stage_beads_dir.join(BEADS_MEMORIES_JSONL_FILE),
                consolidated.memories_jsonl.as_bytes(),
            )?;

            let issues_rel = format!(".beads/{BEADS_ISSUES_JSONL_FILE}");
            let memories_rel = format!(".beads/{BEADS_MEMORIES_JSONL_FILE}");
            run_git(
                temp_root,
                &["add", "--force", "--", &issues_rel, &memories_rel],
                &isolated_env,
                false,
            )?;

            let needs_commit = if has_remote_snapshot {
                let diff = run_git(
                    temp_root,
                    &["diff", "--cached", "--quiet"],
                    &isolated_env,
                    true,
                )?;
                match diff.exit_code {
                    0 => false,
                    1 => true,
                    _ => {
                        return Err(BeadsError::SyncFailed(format!(
                            "unable to diff staged Beads snapshot: {}",
                            non_empty_detail(&diff)
                        )));
                    }
                }
            } else {
                true
            };

            let commit_oid = if needs_commit {
                run_git(
                    temp_root,
                    &[
                        "commit",
                        "--quiet",
                        "--no-gpg-sign",
                        "--no-verify",
                        "-m",
                        "sync native OMS beads",
                    ],
                    &isolated_env,
                    false,
                )?;
                let head_oid = run_git(
                    temp_root,
                    &["rev-parse", "--verify", "HEAD"],
                    &isolated_env,
                    false,
                )?
                .stdout
                .trim()
                .to_owned();

                let lease_arg = format!("--force-with-lease={sync_ref}:{expected_remote_oid}");
                let refspec = format!("HEAD:{sync_ref}");
                let pushed = run_git(
                    self.root(),
                    &[
                        "push",
                        "--porcelain",
                        "--no-follow-tags",
                        "--no-signed",
                        &lease_arg,
                        &temp_remote_name,
                        &refspec,
                    ],
                    &transport_env,
                    true,
                )?;

                if pushed.exit_code != 0 {
                    if attempt < max_attempts && is_retryable_push_failure(&pushed) {
                        continue;
                    }
                    return Err(BeadsError::SyncFailed(format!(
                        "unable to push `{remote}/{sync_ref}`: {}",
                        non_empty_detail(&pushed)
                    )));
                }
                self.write_last_sync_oid(&head_oid)?;
                Some(head_oid)
            } else {
                if !expected_remote_oid.is_empty() {
                    self.write_last_sync_oid(&expected_remote_oid)?;
                }
                (!expected_remote_oid.is_empty()).then_some(expected_remote_oid)
            };

            let summary = if needs_commit {
                format!(
                    "Synchronized Beads through {remote}/{sync_ref}: merged {} and pushed consolidated snapshot.",
                    format_merge_summary(&aggregate)
                )
            } else {
                format!(
                    "Beads already synchronized with {remote}/{sync_ref}: merged {} and verified remote ref.",
                    format_merge_summary(&aggregate)
                )
            };

            return Ok(BeadsSyncReport {
                remote,
                sync_ref,
                pushed: needs_commit,
                remote_created: !has_remote_snapshot && needs_commit,
                commit_oid,
                merge: aggregate,
                summary,
            });
        }

        Err(BeadsError::SyncFailed(
            "Beads sync exhausted retry limit due to concurrent remote updates".into(),
        ))
    }

    /// Convenience wrapper around [`sync`](Self::sync) specifying only an optional remote name.
    pub fn sync_remote(&self, remote: Option<&str>) -> Result<BeadsSyncReport, BeadsError> {
        self.sync(&BeadsSyncOptions {
            remote: remote.map(ToOwned::to_owned),
            ..BeadsSyncOptions::default()
        })
    }

    fn read_last_sync_oid(&self) -> Result<Option<String>, BeadsError> {
        let guard = self.lock_conn()?;
        let oid: Option<String> = guard
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![LAST_SYNC_OID_KEY],
                |row| row.get(0),
            )
            .optional()?;
        Ok(oid.filter(|val| !val.trim().is_empty()))
    }

    fn write_last_sync_oid(&self, oid: &str) -> Result<(), BeadsError> {
        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![LAST_SYNC_OID_KEY, oid],
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn format_merge_summary(report: &BeadsMergeReport) -> String {
    let conflicts = if report.dependency_conflicts > 0 {
        format!(
            ", {} dependency conflict(s) resolved deterministically",
            report.dependency_conflicts
        )
    } else {
        String::new()
    };
    format!(
        "{} issue update(s), {} dependency change(s), {} memory update(s){conflicts}",
        report.issues_updated, report.dependencies_changed, report.memories_updated
    )
}

fn random_hex_8() -> Result<String, BeadsError> {
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes)
        .map_err(|error| BeadsError::SyncFailed(format!("OS CSPRNG unavailable: {error}")))?;
    Ok(hex::encode(bytes))
}

fn commit_exists(
    repo_dir: &Path,
    oid: &str,
    extra_env: &[(&str, String)],
) -> Result<bool, BeadsError> {
    let spec = format!("{oid}^{{commit}}");
    let out = run_git(repo_dir, &["cat-file", "-e", &spec], extra_env, true)?;
    Ok(out.exit_code == 0)
}

fn read_commit_snapshot(
    repo_dir: &Path,
    revision: &str,
    extra_env: &[(&str, String)],
) -> Result<BeadsInterchangeSnapshot, BeadsError> {
    let issues_rel = format!(".beads/{BEADS_ISSUES_JSONL_FILE}");
    let memories_rel = format!(".beads/{BEADS_MEMORIES_JSONL_FILE}");
    let issues_jsonl = read_git_blob_file(repo_dir, revision, &issues_rel, extra_env)?;
    let memories_jsonl = read_git_blob_file(repo_dir, revision, &memories_rel, extra_env)?;
    Ok(BeadsInterchangeSnapshot {
        issues_jsonl,
        memories_jsonl,
    })
}

fn read_git_blob_file(
    repo_dir: &Path,
    revision: &str,
    relative_path: &str,
    extra_env: &[(&str, String)],
) -> Result<String, BeadsError> {
    let listed = run_git(
        repo_dir,
        &["ls-tree", "--name-only", revision, "--", relative_path],
        extra_env,
        false,
    )?;
    if listed.stdout.trim().is_empty() {
        return Ok(String::new());
    }
    let object_spec = format!("{revision}:{relative_path}");
    let obj_type = run_git(
        repo_dir,
        &["cat-file", "-t", &object_spec],
        extra_env,
        false,
    )?;
    if obj_type.stdout.trim() != "blob" {
        return Err(BeadsError::SyncFailed(format!(
            "`{relative_path}` in sync branch is not a regular git blob"
        )));
    }
    let obj_size_raw = run_git(
        repo_dir,
        &["cat-file", "-s", &object_spec],
        extra_env,
        false,
    )?;
    let obj_size: usize = obj_size_raw.stdout.trim().parse().map_err(|_| {
        BeadsError::SyncFailed(format!(
            "git returned invalid blob size for `{relative_path}`"
        ))
    })?;
    if obj_size > MAX_INTERCHANGE_BYTES {
        return Err(BeadsError::SyncFailed(format!(
            "`{relative_path}` ({obj_size} bytes) exceeds {MAX_INTERCHANGE_BYTES} byte sync limit"
        )));
    }
    let shown = run_git(repo_dir, &["show", &object_spec], extra_env, false)?;
    if shown.stdout.len() != obj_size {
        return Err(BeadsError::SyncFailed(format!(
            "git returned incomplete `{relative_path}` snapshot ({} of {obj_size} bytes)",
            shown.stdout.len()
        )));
    }
    Ok(shown.stdout)
}

fn read_git_config_values(root: &Path, key: &str) -> Result<Vec<String>, BeadsError> {
    let out = run_git(root, &["config", "--null", "--get-all", key], &[], true)?;
    if out.exit_code == 1 {
        return Ok(Vec::new());
    }
    if out.exit_code != 0 {
        return Err(BeadsError::SyncFailed(format!(
            "unable to read git config `{key}`: {}",
            non_empty_detail(&out)
        )));
    }
    let mut values: Vec<String> = out.stdout.split('\0').map(ToOwned::to_owned).collect();
    if values.last().is_some_and(String::is_empty) {
        let _ = values.pop();
    }
    Ok(values)
}

fn resolve_remote_url(root: &Path, configured: &str) -> Result<String, BeadsError> {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        return Err(BeadsError::SyncFailed("empty git remote URL".into()));
    }
    if trimmed.starts_with('~') || trimmed.contains("://") || looks_like_scp_remote(trimmed) {
        return Ok(trimmed.to_owned());
    }
    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        return Ok(trimmed.to_owned());
    }
    let joined = root.join(candidate);
    let resolved = fs::canonicalize(&joined).unwrap_or(joined);
    Ok(resolved.to_string_lossy().into_owned())
}

fn looks_like_scp_remote(url: &str) -> bool {
    if cfg!(windows)
        && matches!(
            url.as_bytes(),
            [drive, b':', ..] if drive.is_ascii_alphabetic()
        )
    {
        return false;
    }
    if let Some((host_part, path_part)) = url.split_once(':') {
        return !host_part.is_empty()
            && !host_part.contains('/')
            && !host_part.contains('\\')
            && !path_part.is_empty();
    }
    false
}

fn is_missing_remote_ref(out: &GitOutput) -> bool {
    let combined = format!("{}\n{}", out.stderr, out.stdout).to_ascii_lowercase();
    combined.contains("couldn't find remote ref")
        || combined.contains("could not find remote ref")
        || combined.contains("no such ref was fetched")
}

fn is_retryable_push_failure(out: &GitOutput) -> bool {
    let combined = format!("{}\n{}", out.stderr, out.stdout).to_ascii_lowercase();
    combined.contains("non-fast-forward")
        || combined.contains("fetch first")
        || combined.contains("stale info")
        || combined.contains("stale-info")
        || combined.contains("cannot lock ref")
        || combined.contains("failed to update ref")
        || combined.contains("reference already exists")
}

fn non_empty_detail(out: &GitOutput) -> String {
    let stderr = out.stderr.trim();
    if !stderr.is_empty() {
        return stderr.to_owned();
    }
    let stdout = out.stdout.trim();
    if !stdout.is_empty() {
        return stdout.to_owned();
    }
    format!("git exited with status {}", out.exit_code)
}

fn run_git(
    cwd: &Path,
    args: &[&str],
    extra_env: &[(&str, String)],
    allow_failure: bool,
) -> Result<GitOutput, BeadsError> {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for &scrub_key in SCRUBBED_GIT_ENV_KEYS {
        cmd.env_remove(scrub_key);
    }
    cmd.env("GCM_INTERACTIVE", "Never")
        .env("GIT_EDITOR", "true")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LANG", "C")
        .env("LC_MESSAGES", "C");

    for (key, value) in extra_env {
        cmd.env(key, value);
    }

    let mut child = cmd.spawn().map_err(|error| {
        BeadsError::SyncFailed(format!(
            "unable to spawn `git` for Beads sync (is git installed?): {error}"
        ))
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_thread =
        thread::spawn(move || read_pipe_bounded(stdout_pipe, GIT_OUTPUT_LIMIT_BYTES));
    let stderr_thread = thread::spawn(move || read_pipe_bounded(stderr_pipe, 1024 * 1024));

    let started = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(done) => break done,
            None if started.elapsed() >= GIT_COMMAND_TIMEOUT => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort kill on timed-out git child"
                )]
                let _ = child.kill();
                #[expect(clippy::let_underscore_must_use, reason = "reap timed-out git child")]
                let _ = child.wait();
                return Err(BeadsError::SyncFailed(format!(
                    "git command timed out after {}s",
                    GIT_COMMAND_TIMEOUT.as_secs()
                )));
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    };

    let (stdout_bytes, stdout_truncated) = stdout_thread
        .join()
        .map_err(|_| BeadsError::SyncFailed("git stdout reader thread panicked".into()))??;
    let (stderr_bytes, _stderr_truncated) = stderr_thread
        .join()
        .map_err(|_| BeadsError::SyncFailed("git stderr reader thread panicked".into()))??;

    if stdout_truncated {
        return Err(BeadsError::SyncFailed(
            "git stdout exceeded bounded Beads sync output cap".into(),
        ));
    }

    let stdout = String::from_utf8(stdout_bytes)
        .map_err(|_| BeadsError::SyncFailed("git returned non-UTF-8 stdout".into()))?;
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    let exit_code = status.code().unwrap_or(-1);
    let output = GitOutput {
        exit_code,
        stdout,
        stderr,
    };

    if !allow_failure && exit_code != 0 {
        let subcmd = args.first().copied().unwrap_or("command");
        return Err(BeadsError::SyncFailed(format!(
            "git {subcmd} failed: {}",
            non_empty_detail(&output)
        )));
    }
    Ok(output)
}

fn read_pipe_bounded<R: Read>(
    pipe: Option<R>,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), BeadsError> {
    let Some(mut reader) = pipe else {
        return Ok((Vec::new(), false));
    };
    let mut out = Vec::new();
    let limit = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    reader.by_ref().take(limit).read_to_end(&mut out)?;
    let truncated = out.len() > max_bytes;
    if truncated {
        out.truncate(max_bytes);
        let mut drain = [0_u8; 4096];
        while let Ok(read_len) = reader.read(&mut drain) {
            if read_len == 0 {
                break;
            }
        }
    }
    Ok((out, truncated))
}
