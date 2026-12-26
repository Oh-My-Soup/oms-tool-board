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
    "GIT_ALLOW_PROTOCOL",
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

pub(super) fn assert_remote_tree_is_beads_only(
    repo_dir: &Path,
    revision: &str,
    sync_ref: &str,
    extra_env: &[(&str, String)],
) -> Result<(), BeadsError> {
    let listed = run_git(repo_dir, &["ls-tree", "-z", revision], extra_env, false)?;
    for entry in listed.stdout.split('\0') {
        if entry.is_empty() {
            continue;
        }
        let Some((header, name)) = entry.split_once('\t') else {
            return Err(BeadsError::SyncFailed(format!(
                "unable to parse git tree entry while inspecting `{sync_ref}`"
            )));
        };
        let mut header_parts = header.split(' ');
        let _mode = header_parts.next();
        let entry_type = header_parts.next().unwrap_or("");
        if entry_type != "tree" || name != ".beads" {
            return Err(BeadsError::SyncFailed(format!(
                "refused to sync into `{sync_ref}` because remote tree contains non-`.beads/` entry `{name}`"
            )));
        }
    }
    Ok(())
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

/// The settings with which the user's `git` logs in to remotes: `credential.*` and
/// `core.sshCommand`.
///
/// They name commands to run, so they come only from the files of the system and of the user, never
/// from the config of the repository, which somebody else may have written.
pub(super) fn read_login_config(root: &Path) -> Result<Vec<(String, String)>, BeadsError> {
    let mut entries = read_login_entries(root, &["--system"])?;
    entries.extend(read_login_entries(root, &["--global"])?);
    Ok(entries)
}

fn read_login_entries(root: &Path, file: &[&str]) -> Result<Vec<(String, String)>, BeadsError> {
    let mut args = vec!["config"];
    args.extend(file);
    args.extend([
        "--includes",
        "--null",
        "--get-regexp",
        r"^(credential\..*|core\.sshcommand)$",
    ]);
    let out = run_git(root, &args, &[], true)?;
    // It also fails when there is no such file. Without a login, the fetch tells what is missing.
    if out.exit_code != 0 {
        return Ok(Vec::new());
    }

    let entries = out.stdout.split('\0').filter(|entry| !entry.is_empty());
    Ok(entries
        .map(|entry| {
            // A key without `=` has no value and means true.
            let (key, value) = entry.split_once('\n').unwrap_or((entry, "true"));
            (key.to_owned(), value.to_owned())
        })
        .collect())
}

/// `entries` as environment variables of one `git` command, so that no secret in them is written to
/// the workspace.
pub(super) fn config_env(entries: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut env = vec![("GIT_CONFIG_COUNT".to_owned(), entries.len().to_string())];
    for (index, (key, value)) in entries.into_iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{index}"), key));
        env.push((format!("GIT_CONFIG_VALUE_{index}"), value));
    }
    env
}

/// Allowed explicit URL schemes for Beads Git synchronization (`CS-55`, `R19`).
const ALLOWED_GIT_URL_SCHEMES: &[&str] = &["file", "https", "ssh", "git"];

/// Redact embedded userinfo/token credentials in both explicit URLs (`scheme://token@host/...`,
/// `scheme://user:pass@host/...`) and schemeless network-authority / UNC paths
/// (`//token@host/...`, `\\token@host\...`, which Git for Windows emits after stripping `file:`)
/// before surfacing URLs or Git stderr (`CS-55`, `R19`).
pub(super) fn redact_url_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;

    while let Some(remaining) = text.get(cursor..) {
        let Some((rel_sep, is_backslash)) = find_next_authority_sep(remaining) else {
            out.push_str(remaining);
            break;
        };
        let sep_pos = cursor.saturating_add(rel_sep);
        let after_sep = sep_pos.saturating_add(2);

        out.push_str(text.get(cursor..after_sep).unwrap_or(""));
        if !starts_authority_at(text, sep_pos, is_backslash) {
            cursor = after_sep;
            continue;
        }

        let rest = text.get(after_sep..).unwrap_or("");
        let auth_len = rest
            .find(|ch: char| {
                ch.is_whitespace()
                    || matches!(
                        ch,
                        '/' | '\\' | '?' | '#' | '\'' | '"' | '`' | '<' | '>' | ')' | ';' | ','
                    )
            })
            .unwrap_or(rest.len());
        let authority = rest.get(..auth_len).unwrap_or("");
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]");
            out.push_str(authority.get(at_pos..).unwrap_or(""));
        } else {
            out.push_str(authority);
        }
        cursor = after_sep.saturating_add(auth_len);
    }
    out
}

fn find_next_authority_sep(text: &str) -> Option<(usize, bool)> {
    match (text.find("//"), text.find(r"\\")) {
        (Some(fwd), Some(back)) => {
            if fwd <= back {
                Some((fwd, false))
            } else {
                Some((back, true))
            }
        }
        (Some(fwd), None) => Some((fwd, false)),
        (None, Some(back)) => Some((back, true)),
        (None, None) => None,
    }
}

fn has_valid_url_scheme(before_colon: &str) -> bool {
    before_colon
        .rsplit(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.')))
        .next()
        .is_some_and(|scheme| {
            !scheme.is_empty()
                && scheme
                    .chars()
                    .next()
                    .is_some_and(|first| first.is_ascii_alphabetic())
        })
}

fn starts_authority_at(text: &str, sep_pos: usize, is_backslash: bool) -> bool {
    let prefix = text.get(..sep_pos).unwrap_or("");
    if prefix.is_empty() {
        return true;
    }
    if !is_backslash {
        if let Some(before_colon) = prefix.strip_suffix(':') {
            return has_valid_url_scheme(before_colon);
        }
        if let Some(before_scheme_sep) = prefix.strip_suffix("://") {
            return has_valid_url_scheme(before_scheme_sep);
        }
    }
    let Some(prev) = prefix.chars().next_back() else {
        return true;
    };
    prev.is_whitespace()
        || matches!(
            prev,
            '\'' | '"' | '`' | '<' | '(' | '[' | '{' | ',' | ';' | '='
        )
        || (is_backslash && prev == '/')
}

pub(super) fn resolve_remote_url(root: &Path, configured: &str) -> Result<String, BeadsError> {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        return Err(BeadsError::SyncFailed("empty git remote URL".into()));
    }
    if trimmed.starts_with('-') || trimmed.chars().any(char::is_control) {
        return Err(BeadsError::SyncFailed(format!(
            "refused unsafe git remote URL `{}`",
            redact_url_credentials(trimmed)
        )));
    }
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if scheme.contains("::") {
            return Err(BeadsError::SyncFailed(format!(
                "refused remote-helper git URL `{}`",
                redact_url_credentials(trimmed)
            )));
        }
        let lower_scheme = scheme.to_ascii_lowercase();
        if !ALLOWED_GIT_URL_SCHEMES.contains(&lower_scheme.as_str()) {
            return Err(BeadsError::SyncFailed(format!(
                "refused unsupported git remote protocol `{lower_scheme}` in `{}`",
                redact_url_credentials(trimmed)
            )));
        }
        if rest.is_empty() {
            return Err(BeadsError::SyncFailed(format!(
                "refused incomplete git remote URL `{}`",
                redact_url_credentials(trimmed)
            )));
        }
        return Ok(trimmed.to_owned());
    }
    if trimmed.contains("::") {
        return Err(BeadsError::SyncFailed(format!(
            "refused remote-helper git URL `{}`",
            redact_url_credentials(trimmed)
        )));
    }
    if trimmed.starts_with('~') || looks_like_scp_remote(trimmed) || is_unc_remote_path(trimmed) {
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
    let trimmed = url.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if scheme.eq_ignore_ascii_case("file") {
            return !is_local_file_url_authority_and_path(rest);
        }
        return true;
    }
    is_unc_remote_path(trimmed) || looks_like_scp_remote(trimmed)
}

/// Returns `true` only for strictly local `file:` URLs (`file:///...` or `file://localhost/...`)
/// whose path portion does not smuggle a UNC/network share (`file:////host/share`,
/// `file:///\\host\share`, `file://attacker.example/share/...`).
fn is_local_file_url_authority_and_path(after_scheme: &str) -> bool {
    if after_scheme.is_empty() {
        return false;
    }
    if let Some(after_slash) = after_scheme.strip_prefix('/') {
        // `file:///local/path` or `file:///C:/local/path`; reject `file:////host/share` or
        // `file:///\\host\share`.
        return !after_slash.is_empty()
            && !after_slash.starts_with('/')
            && !after_slash.starts_with('\\');
    }
    let Some(sep_idx) = after_scheme.find(['/', '\\']) else {
        return false;
    };
    let Some(authority) = after_scheme.get(..sep_idx) else {
        return false;
    };
    let Some(path_tail) = after_scheme.get(sep_idx.saturating_add(1)..) else {
        return false;
    };
    authority.eq_ignore_ascii_case("localhost")
        && !path_tail.is_empty()
        && !path_tail.starts_with('/')
        && !path_tail.starts_with('\\')
}

/// Returns `true` for Windows UNC paths (`\\host\share`, `\\?\UNC\host\share`, `/\host\share`,
/// `\/host/share`) and POSIX-style UNC paths (`//host/share`, `//?/UNC/host/share`) while
/// allowing genuine local Windows verbatim drive paths (`\\?\C:\...`) and POSIX local paths
/// (`/tmp/...`, `///tmp/...`).
fn is_unc_remote_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&second) = bytes.get(1) else {
        return false;
    };
    let is_sep = |byte: u8| byte == b'/' || byte == b'\\';
    if !(is_sep(first) && is_sep(second)) {
        return false;
    }

    let rest = raw.get(2..).unwrap_or("");
    // Three or more leading forward slashes (`///tmp/repo.git`) normalize to POSIX `/` local
    // paths unless immediately followed by a backslash.
    if first == b'/' && second == b'/' && rest.starts_with('/') {
        return false;
    }

    // Check Windows device/verbatim namespaces (`\\?\...`, `\\.\...`, `//?/...`, `//./...`).
    if let Some(after_ns) = rest
        .strip_prefix("?\\")
        .or_else(|| rest.strip_prefix("?/"))
        .or_else(|| rest.strip_prefix(".\\"))
        .or_else(|| rest.strip_prefix("./"))
    {
        if after_ns.len() >= 4
            && after_ns
                .get(..3)
                .is_some_and(|tag| tag.eq_ignore_ascii_case("unc"))
            && after_ns.as_bytes().get(3).is_some_and(|&sep| is_sep(sep))
        {
            return true;
        }
        // Verbatim local drive path (`\\?\C:\repo.git` or `//?/C:/repo.git`) is local.
        if matches!(
            after_ns.as_bytes(),
            [drive, b':', sep, ..] if drive.is_ascii_alphabetic() && is_sep(*sep)
        ) {
            return false;
        }
    }

    true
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
            && !host_part.starts_with('-')
            && !host_part.contains('/')
            && !host_part.contains('\\')
            && !host_part.chars().any(char::is_whitespace)
            && !path_part.is_empty()
            && !path_part.starts_with(':');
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
        return redact_url_credentials(stderr);
    }
    let stdout = out.stdout.trim();
    if !stdout.is_empty() {
        return redact_url_credentials(stdout);
    }
    format!("git exited with status {}", out.exit_code)
}

fn build_git_command(cwd: &Path, args: &[&str], extra_env: &[(&str, String)]) -> Command {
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
    cmd
}

pub(super) fn run_git(
    cwd: &Path,
    args: &[&str],
    extra_env: &[(&str, String)],
    allow_failure: bool,
) -> Result<GitOutput, BeadsError> {
    let mut cmd = build_git_command(cwd, args, extra_env);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_url_validation_allows_safe_protocols_and_rejects_helpers_with_redaction() {
        let root = Path::new("/tmp/workspace");
        assert!(resolve_remote_url(root, "https://github.com/org/repo.git").is_ok());
        assert!(resolve_remote_url(root, "ssh://git@github.com/org/repo.git").is_ok());
        assert!(resolve_remote_url(root, "git://example.com/org/repo.git").is_ok());
        assert!(resolve_remote_url(root, "file:///tmp/repo.git").is_ok());
        assert!(resolve_remote_url(root, "git@github.com:org/repo.git").is_ok());
        assert!(resolve_remote_url(root, "https://[::1]/org/repo.git").is_ok());

        for bad in [
            "ext::sh -c evil",
            "fd::17,18/foo",
            "hg::https://token123@example.invalid/repo",
            "customhelper::some/path",
            "evil::https://user:supersecret@example.invalid/repo.git",
            "http://user:supersecret@example.invalid/repo.git",
            "ftp://tok_abc@example.invalid/repo.git",
        ] {
            let err = resolve_remote_url(root, bad).unwrap_err();
            let rendered = err.to_string();
            assert!(!rendered.contains("token123"), "leaked secret: {rendered}");
            assert!(
                !rendered.contains("supersecret"),
                "leaked secret: {rendered}"
            );
            assert!(!rendered.contains("tok_abc"), "leaked secret: {rendered}");
        }
    }

    #[test]
    fn url_credential_redaction_masks_tokens_and_passwords_containing_at_signs() {
        assert_eq!(
            redact_url_credentials(
                "fatal: unable to access 'https://ghp_secret99@github.com/org/repo.git/': 403"
            ),
            "fatal: unable to access 'https://[REDACTED]@github.com/org/repo.git/': 403"
        );
        assert_eq!(
            redact_url_credentials("https://user:p@ss@host.invalid:8443/org/repo.git"),
            "https://[REDACTED]@host.invalid:8443/org/repo.git"
        );
        assert_eq!(
            redact_url_credentials("https://tok1@a.invalid/1 https://u:p2@b.invalid/2"),
            "https://[REDACTED]@a.invalid/1 https://[REDACTED]@b.invalid/2"
        );
        assert_eq!(
            redact_url_credentials("https://github.com/org/repo@v1"),
            "https://github.com/org/repo@v1"
        );
    }

    #[test]
    fn url_credential_redaction_masks_schemeless_authority_and_unc_userinfo() {
        assert_eq!(
            redact_url_credentials("'//ghp_super_secret_beads_token_987654@localhost/repo.git'"),
            "'//[REDACTED]@localhost/repo.git'"
        );
        assert_eq!(
            redact_url_credentials(
                "fatal: '//ghp_super_secret_beads_token_987654@localhost/nonexistent-oms-beads-repo.git' does not appear to be a git repository"
            ),
            "fatal: '//[REDACTED]@localhost/nonexistent-oms-beads-repo.git' does not appear to be a git repository"
        );
        assert_eq!(
            redact_url_credentials("//user:p@ss@host.invalid:8443/org/repo.git"),
            "//[REDACTED]@host.invalid:8443/org/repo.git"
        );
        assert_eq!(
            redact_url_credentials(
                r"fatal: '\\ghp_super_secret_beads_token_987654@localhost\share\repo.git'"
            ),
            r"fatal: '\\[REDACTED]@localhost\share\repo.git'"
        );
        assert_eq!(
            redact_url_credentials("file:////tok_unc@localhost/share/repo.git"),
            "file:////[REDACTED]@localhost/share/repo.git"
        );
        assert_eq!(
            redact_url_credentials(r"file:///\\tok_unc@localhost\share\repo.git"),
            r"file:///\\[REDACTED]@localhost\share\repo.git"
        );
        // Non-credential local paths and path segments containing `@` remain intact.
        for unchanged in [
            "file:///tmp/dir@v1/repo.git",
            "///tmp/dir@v1/repo.git",
            "//localhost/share/repo@v1.git",
            r"\\?\C:\Users\me\repo@v1.git",
            "https://example.com//dir@v1/repo",
        ] {
            assert_eq!(redact_url_credentials(unchanged), unchanged);
        }
    }

    #[test]
    fn login_settings_reach_git_without_the_other_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("user.gitconfig");
        std::fs::write(
            &config,
            "[credential]\n\thelper =\n\thelper = store --file /x\n\
             [credential \"https://example.com\"]\n\tuseHttpPath\n\
             [core]\n\tsshCommand = ssh -i /key\n\thooksPath = /hooks\n",
        )
        .unwrap();
        let config = config.to_string_lossy();
        let entries = read_login_entries(tmp.path(), &["--file", &config]).unwrap();
        let expected = [
            ("credential.helper", ""),
            ("credential.helper", "store --file /x"),
            ("credential.https://example.com.usehttppath", "true"),
            ("core.sshcommand", "ssh -i /key"),
        ];
        assert_eq!(
            entries,
            expected.map(|(key, value)| (key.to_owned(), value.to_owned()))
        );

        let env = config_env(entries);
        let env: Vec<_> = env
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        let seen = run_git(tmp.path(), &["config", "core.sshCommand"], &env, false).unwrap();
        assert_eq!(seen.stdout.trim(), "ssh -i /key");
    }

    #[test]
    fn git_command_builder_scrubs_git_allow_protocol_and_override_env_vars() {
        assert!(SCRUBBED_GIT_ENV_KEYS.contains(&"GIT_ALLOW_PROTOCOL"));

        let cmd = build_git_command(Path::new("/tmp"), &["status"], &[]);
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(
            envs.iter()
                .any(|(key, val)| *key == "GIT_ALLOW_PROTOCOL" && val.is_none()),
            "GIT_ALLOW_PROTOCOL must be explicitly scrubbed from spawned git commands"
        );
    }

    #[test]
    fn network_remote_classification_flags_remote_file_urls_and_unc_paths_while_allowing_local_files()
     {
        let root = Path::new("/tmp/workspace");

        for network_url in [
            "file://attacker.example/share/repo.git",
            "FILE://attacker.example/share/repo.git",
            "file://10.0.0.1/share/repo.git",
            "file:////attacker.example/share/repo.git",
            r"file:///\\attacker.example\share\repo.git",
            "file://localhost//attacker.example/share/repo.git",
            r"file://localhost/\attacker.example\share\repo.git",
            r"\\attacker.example\share\repo.git",
            "//attacker.example/share/repo.git",
            r"\\?\UNC\attacker.example\share\repo.git",
            "//?/UNC/attacker.example/share/repo.git",
            r"/\attacker.example\share\repo.git",
            r"\/attacker.example/share/repo.git",
            "https://github.com/org/repo.git",
            "ssh://git@github.com/org/repo.git",
            "git://example.com/org/repo.git",
            "git@github.com:org/repo.git",
        ] {
            assert!(
                is_network_remote_url(network_url),
                "expected `{network_url}` to be classified as a network remote"
            );
            let resolved = resolve_remote_url(root, network_url).unwrap();
            assert!(
                is_network_remote_url(&resolved),
                "resolved `{resolved}` from `{network_url}` must stay classified as a network remote"
            );
        }

        for local_url in [
            "file:///tmp/repo.git",
            "file:///C:/repo.git",
            "file://localhost/tmp/repo.git",
            "file://LOCALHOST/tmp/repo.git",
            "/tmp/repo.git",
            "///tmp/repo.git",
            "../bare.git",
            r"\\?\C:\Users\me\repo.git",
        ] {
            assert!(
                !is_network_remote_url(local_url),
                "expected `{local_url}` to be classified as a local remote"
            );
        }
    }
}
