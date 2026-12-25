//! Hardened, bounded Git subprocess execution, remote URL validation, and snapshot readers for
//! Beads branch synchronization.

use std::{
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::beads::{
    error::BeadsError,
    interchange::{
        BEADS_ISSUES_JSONL_FILE, BEADS_MEMORIES_JSONL_FILE, BeadsInterchangeSnapshot,
        MAX_INTERCHANGE_BYTES,
    },
};

/// Per-command Git subprocess timeout (`CS-37`).
const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum stdout/stderr bytes captured per Git command (`CS-37`).
const GIT_OUTPUT_LIMIT_BYTES: usize = MAX_INTERCHANGE_BYTES + 1024 * 1024;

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
    "GIT_CEILING_DIRECTORIES",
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

pub(super) struct GitOutput {
    pub(super) exit_code: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

pub(super) fn validate_git_oid(oid: &str) -> Result<(), BeadsError> {
    let valid_len = oid.len() == 40 || oid.len() == 64;
    if !valid_len || !oid.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(BeadsError::SyncFailed(format!(
            "git returned invalid object id `{oid}`"
        )));
    }
    Ok(())
}

pub(super) fn commit_exists(
    repo_dir: &Path,
    oid: &str,
    extra_env: &[(&str, String)],
) -> Result<bool, BeadsError> {
    if validate_git_oid(oid).is_err() {
        return Ok(false);
    }
    let spec = format!("{oid}^{{commit}}");
    let out = run_git(repo_dir, &["cat-file", "-e", &spec], extra_env, true)?;
    Ok(out.exit_code == 0)
}

pub(super) fn read_commit_snapshot(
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

pub(super) fn read_git_config_values(root: &Path, key: &str) -> Result<Vec<String>, BeadsError> {
    let out = run_git(
        root,
        &["config", "--null", "--get-all", "--", key],
        &[],
        true,
    )?;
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
    values.retain(|value| !value.chars().any(char::is_control));
    Ok(values)
}

pub(super) fn resolve_remote_url(root: &Path, configured: &str) -> Result<String, BeadsError> {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        return Err(BeadsError::SyncFailed("empty git remote URL".into()));
    }
    if trimmed.starts_with('-') || trimmed.chars().any(char::is_control) {
        return Err(BeadsError::SyncFailed(format!(
            "refused unsafe git remote URL `{trimmed}`"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.starts_with("fd::") {
        return Err(BeadsError::SyncFailed(format!(
            "refused command-executing git remote URL `{trimmed}`"
        )));
    }
    if trimmed.starts_with('~') || trimmed.contains("://") || looks_like_scp_remote(trimmed) {
        return Ok(trimmed.to_owned());
    }
    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        return Ok(oms_platform_user::shell_path(candidate)
            .to_string_lossy()
            .into_owned());
    }
    let joined = root.join(candidate);
    let resolved = oms_platform_user::canonicalize(&joined)
        .unwrap_or_else(|_| oms_platform_user::shell_path(&joined));
    Ok(resolved.to_string_lossy().into_owned())
}

pub(super) fn is_network_remote_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    if lower.starts_with("file://") {
        return false;
    }
    lower.contains("://") || looks_like_scp_remote(url.trim())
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

pub(super) fn is_missing_remote_ref(out: &GitOutput) -> bool {
    let combined = format!("{}\n{}", out.stderr, out.stdout).to_ascii_lowercase();
    combined.contains("couldn't find remote ref")
        || combined.contains("could not find remote ref")
        || combined.contains("no such ref was fetched")
}

pub(super) fn is_retryable_push_failure(out: &GitOutput) -> bool {
    let combined = format!("{}\n{}", out.stderr, out.stdout).to_ascii_lowercase();
    combined.contains("non-fast-forward")
        || combined.contains("fetch first")
        || combined.contains("stale info")
        || combined.contains("stale-info")
        || combined.contains("cannot lock ref")
        || combined.contains("failed to update ref")
        || combined.contains("reference already exists")
}

pub(super) fn non_empty_detail(out: &GitOutput) -> String {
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

pub(super) fn run_git(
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
