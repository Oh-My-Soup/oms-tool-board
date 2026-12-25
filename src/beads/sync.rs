//! Isolated temporary Git branch synchronization (`refs/heads/oms-beads`) for Beads.
//!
//! All Git fetch, commit, and push operations execute inside an isolated ephemeral repository
//! directory with scrubbed Git environment variables, so the user's working tree, staging index,
//! and checked-out `HEAD` are never modified or dirtied.

mod git;

use std::{
    fs::{self, File},
    path::{Path, PathBuf},
};

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use self::git::{
    commit_exists, is_missing_remote_ref, is_network_remote_url, is_retryable_push_failure,
    non_empty_detail, read_commit_snapshot, read_git_config_values, resolve_remote_url, run_git,
    validate_git_oid,
};
use crate::beads::{
    config::{load_beads_config, validate_git_branch_or_ref, validate_git_remote_name},
    error::BeadsError,
    interchange::{
        BEADS_ISSUES_JSONL_FILE, BEADS_MEMORIES_JSONL_FILE, BeadsInterchangeSnapshot,
        BeadsMergeReport, assert_snapshot_bounds, ensure_native_beads_gitignore,
    },
    repository::BeadsRepository,
};

/// Default canonical Git sync ref for Beads snapshots.
pub const BEADS_SYNC_REF: &str = "refs/heads/oms-beads";

/// Default retry limit when concurrent pushes race on the remote ref (`CS-37`).
pub const MAX_BEADS_SYNC_ATTEMPTS: usize = 3;

/// Hard upper bound on sync retry attempts (`CS-37`).
const HARD_MAX_SYNC_ATTEMPTS: usize = 5;

const LAST_SYNC_OID_KEY: &str = "last_sync_oid";

/// Safe non-command remote transport config suffixes copied from the workspace Git config.
///
/// Command-executing keys (`uploadpack`, `receivepack`, `vcs`) are deliberately excluded to
/// prevent arbitrary command execution from untrusted repository `.git/config` files.
const COPIED_REMOTE_CONFIG_SUFFIXES: &[&str] = &["proxy", "proxyAuthMethod", "serverOption"];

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

/// Ephemeral isolated workspace inside `.beads/` cleaned up unconditionally on `Drop`.
struct TempSyncDir {
    path: PathBuf,
}

impl TempSyncDir {
    fn create_in(beads_dir: &Path) -> Result<Self, BeadsError> {
        fs::create_dir_all(beads_dir)?;
        ensure_native_beads_gitignore(beads_dir);
        for _ in 0..32 {
            let mut token = [0_u8; 12];
            getrandom::fill(&mut token).map_err(|error| {
                BeadsError::SyncFailed(format!("OS CSPRNG unavailable for sync temp dir: {error}"))
            })?;
            let candidate = beads_dir.join(format!(".oms-sync-{}", hex::encode(token)));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(BeadsError::Io(error)),
            }
        }
        Err(BeadsError::SyncFailed(
            "unable to allocate workspace-confined temporary directory for Beads sync".into(),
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
        self.sync_with_network_policy(options, true)
    }

    pub(super) fn sync_with_network_policy(
        &self,
        options: &BeadsSyncOptions,
        allow_network: bool,
    ) -> Result<BeadsSyncReport, BeadsError> {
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

        if !allow_network
            && (is_network_remote_url(&fetch_url)
                || push_urls.iter().any(|url| is_network_remote_url(url)))
        {
            return Err(BeadsError::CapabilityDenied(format!(
                "beads sync remote `{remote}` requires network ProcessSpawn authority"
            )));
        }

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
            let temp_dir = TempSyncDir::create_in(self.beads_dir())?;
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
            let ceiling_dir = oms_platform_user::shell_path(self.beads_dir());
            let init_env = [
                (
                    "GIT_CONFIG_GLOBAL",
                    empty_global_cfg.to_string_lossy().into_owned(),
                ),
                ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
                (
                    "GIT_CEILING_DIRECTORIES",
                    ceiling_dir.to_string_lossy().into_owned(),
                ),
            ];
            let isolated_env = [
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
                &init_env,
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
                ("protocol.ext.allow", "never"),
            ] {
                run_git(
                    temp_root,
                    &["config", "--local", "--", key, value],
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
                        "--",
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
                        &["config", "--local", flag, "--", &target_key, value],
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
                    "--",
                    &temp_remote_name,
                    &sync_ref,
                ],
                &isolated_env,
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
                validate_git_oid(&oid)?;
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
                validate_git_oid(&head_oid)?;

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
                        "--",
                        &temp_remote_name,
                        &refspec,
                    ],
                    &isolated_env,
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
