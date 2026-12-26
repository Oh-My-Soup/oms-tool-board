//! Isolated temporary Git branch synchronization (`refs/heads/oms-beads`) for Beads.
//!
//! All Git fetch, commit, and push operations execute inside an isolated ephemeral repository
//! directory with scrubbed Git environment variables, so the user's working tree, staging index,
//! and checked-out `HEAD` are never modified or dirtied.

mod git;

use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use self::git::{
    assert_remote_tree_is_beads_only, commit_exists, config_env, is_missing_remote_ref,
    is_network_remote_url, is_retryable_push_failure, non_empty_detail, read_commit_snapshot,
    read_git_config_values, read_login_config, resolve_remote_url, run_git, validate_git_oid,
};
use crate::beads::{
    config::{load_beads_config, validate_git_branch_or_ref, validate_git_remote_name},
    error::BeadsError,
    interchange::{
        BEADS_ISSUES_JSONL_FILE, BEADS_MEMORIES_JSONL_FILE, BeadsInterchangeSnapshot,
        BeadsMergeReport, assert_snapshot_bounds, ensure_native_beads_gitignore, keep_foreign_data,
    },
    repository::BeadsRepository,
};

/// Default canonical Git sync ref for Beads snapshots.
pub const BEADS_SYNC_REF: &str = "refs/heads/oms-beads";

/// Default retry limit when concurrent pushes race on the remote ref (`CS-37`).
pub const MAX_BEADS_SYNC_ATTEMPTS: usize = 3;

/// Hard upper bound on sync retry attempts (`CS-37`).
const HARD_MAX_SYNC_ATTEMPTS: usize = 5;

/// Maximum directory depth traversed when relaxing read-only attributes during temp cleanup (`CS-37`).
const MAX_TEMP_CLEANUP_DEPTH: usize = 64;

/// Maximum bounded retry attempts when removing ephemeral sync directories (`CS-37`, `CS-45`).
const MAX_TEMP_CLEANUP_ATTEMPTS: u8 = 5;

/// Delay between bounded retry attempts during ephemeral sync directory cleanup.
const TEMP_CLEANUP_RETRY_DELAY: Duration = Duration::from_millis(50);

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
        if fs::symlink_metadata(beads_dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(BeadsError::Interchange(format!(
                "refused to create sync workspace inside symlinked `{}`",
                beads_dir.display()
            )));
        }
        fs::create_dir_all(beads_dir)?;
        ensure_native_beads_gitignore(beads_dir)?;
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
        remove_temp_dir_readonly_safe(&self.path);
    }
}

fn remove_temp_dir_readonly_safe(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        let Ok(()) = fs::remove_file(path) else {
            return;
        };
        return;
    }
    if fs::remove_dir_all(path).is_ok() {
        return;
    }

    // Git writes read-only (`0444` / `FILE_ATTRIBUTE_READONLY`) objects and packfiles under
    // `.git/objects/`. Relax read-only attributes without following symlinks and retry boundedly
    // for transient Windows handle locks (`CS-37`, `CS-45`).
    make_tree_writable_nofollow(path, 0);
    for attempt in 0..MAX_TEMP_CLEANUP_ATTEMPTS {
        match fs::remove_dir_all(path) {
            Ok(()) => return,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => {
                if attempt.saturating_add(1) < MAX_TEMP_CLEANUP_ATTEMPTS {
                    make_tree_writable_nofollow(path, 0);
                    thread::sleep(TEMP_CLEANUP_RETRY_DELAY);
                }
            }
        }
    }
}

fn make_tree_writable_nofollow(dir: &Path, depth: usize) {
    if depth > MAX_TEMP_CLEANUP_DEPTH {
        return;
    }
    make_entry_writable(dir, true);
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let entry_path = entry.path();
        if file_type.is_dir() {
            make_tree_writable_nofollow(&entry_path, depth.saturating_add(1));
        } else {
            make_entry_writable(&entry_path, false);
        }
    }
}

#[cfg(unix)]
fn make_entry_writable(path: &Path, is_dir: bool) {
    use std::os::unix::fs::PermissionsExt as _;

    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let mut perms = meta.permissions();
    let required_bits = if is_dir { 0o700 } else { 0o200 };
    let current_mode = perms.mode();
    if current_mode & required_bits != required_bits {
        perms.set_mode(current_mode | required_bits);
        let Ok(()) = fs::set_permissions(path, perms) else {
            return;
        };
    }
}

#[cfg(not(unix))]
fn make_entry_writable(path: &Path, _is_dir: bool) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[expect(
            clippy::permissions_set_readonly_false,
            reason = "function is `#[cfg(not(unix))]`, where Windows only clears the read-only attribute"
        )]
        perms.set_readonly(false);
        let Ok(()) = fs::set_permissions(path, perms) else {
            return;
        };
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
                if valid.starts_with("refs/heads/") {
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
        if !sync_ref.starts_with("refs/heads/") || sync_ref.len() <= "refs/heads/".len() {
            return Err(BeadsError::Config(format!(
                "git sync ref `{sync_ref}` must be under `refs/heads/`"
            )));
        }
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

        let uses_network = [&configured_fetch_url, &fetch_url]
            .into_iter()
            .chain(&configured_push_urls)
            .chain(&push_urls)
            .any(|url| is_network_remote_url(url));
        if uses_network && !allow_network {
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

        let login_env = if uses_network {
            config_env(read_login_config(self.root())?)
        } else {
            Vec::new()
        };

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
            let mut remote_env = isolated_env.to_vec();
            remote_env.extend(
                login_env
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.clone())),
            );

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
            let mut local_git_cfg: Vec<(&str, &str)> = vec![
                ("user.name", "OMS Beads"),
                ("user.email", "beads@oms.local"),
                ("commit.gpgSign", "false"),
                ("core.hooksPath", empty_hooks_str.as_str()),
                ("core.attributesFile", empty_attrs_str.as_str()),
                ("core.excludesFile", empty_attrs_str.as_str()),
                ("core.autocrlf", "false"),
                ("core.fsmonitor", "false"),
                ("core.untrackedCache", "false"),
                ("protocol.allow", "never"),
                ("protocol.file.allow", "always"),
            ];
            if allow_network {
                local_git_cfg.extend_from_slice(&[
                    ("protocol.https.allow", "always"),
                    ("protocol.ssh.allow", "always"),
                    ("protocol.git.allow", "always"),
                ]);
            }
            for (key, value) in local_git_cfg {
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
                &remote_env,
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
                assert_remote_tree_is_beads_only(
                    temp_root,
                    "FETCH_HEAD",
                    &sync_ref,
                    &isolated_env,
                )?;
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
            aggregate.issues_skipped = merged.issues_skipped;
            aggregate.warnings = merged.warnings;

            let mut consolidated = self.snapshot_interchange()?;
            consolidated.issues_jsonl =
                keep_foreign_data(&consolidated.issues_jsonl, &[&remote_snapshot.issues_jsonl])?;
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
                    &remote_env,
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
    let skipped = if report.issues_skipped > 0 {
        format!(", {} unsupported issue(s) skipped", report.issues_skipped)
    } else {
        String::new()
    };
    format!(
        "{} issue update(s), {} dependency change(s), {} memory update(s){conflicts}{skipped}",
        report.issues_updated, report.dependencies_changed, report.memories_updated
    )
}

fn random_hex_8() -> Result<String, BeadsError> {
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes)
        .map_err(|error| BeadsError::SyncFailed(format!("OS CSPRNG unavailable: {error}")))?;
    Ok(hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_sync_dir_drop_clears_readonly_git_objects_without_following_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let beads_dir = tmp.path().join(".beads");
        let outside_file = tmp.path().join("outside-readonly.txt");
        fs::write(&outside_file, "preserve me\n").unwrap();
        let mut outside_perms = fs::metadata(&outside_file).unwrap().permissions();
        outside_perms.set_readonly(true);
        fs::set_permissions(&outside_file, outside_perms).unwrap();

        let sync_path = {
            let sync_dir = TempSyncDir::create_in(&beads_dir).unwrap();
            let obj_dir = sync_dir.path().join(".git").join("objects").join("ab");
            fs::create_dir_all(&obj_dir).unwrap();
            let obj_file = obj_dir.join("cdef0123456789");
            fs::write(&obj_file, b"readonly git object").unwrap();
            let mut file_perms = fs::metadata(&obj_file).unwrap().permissions();
            file_perms.set_readonly(true);
            fs::set_permissions(&obj_file, file_perms).unwrap();

            #[cfg(unix)]
            {
                use std::os::unix::fs::{PermissionsExt as _, symlink};
                symlink(&outside_file, sync_dir.path().join("outside-link")).unwrap();
                let mut dir_perms = fs::metadata(&obj_dir).unwrap().permissions();
                dir_perms.set_mode(0o555);
                fs::set_permissions(&obj_dir, dir_perms).unwrap();
            }
            sync_dir.path().to_path_buf()
        };

        assert!(
            !sync_path.exists(),
            "TempSyncDir::drop must remove read-only object trees cleanly"
        );
        assert!(
            outside_file.exists(),
            "cleanup must never delete symlink targets outside the temp dir"
        );
        assert!(
            fs::metadata(&outside_file)
                .unwrap()
                .permissions()
                .readonly(),
            "cleanup must not mutate permissions of symlink targets outside the temp dir"
        );
        make_entry_writable(&outside_file, false);
    }
}
