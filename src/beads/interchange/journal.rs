//! Crash-safe journaled publication and recovery for Beads JSONL interchange files.

use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::beads::{
    error::BeadsError,
    interchange::{
        BEADS_ISSUES_JSONL_FILE, BEADS_MEMORIES_JSONL_FILE, BeadsInterchangeSnapshot,
        assert_snapshot_bounds, keep_foreign_data, read_bounded_optional_file,
    },
};

/// Crash-recovery journal filename coordinating atomic JSONL publication with SQLite commits.
pub const BEADS_INTERCHANGE_JOURNAL_FILE: &str = "oms-interchange-journal.json";

const MAX_INTERCHANGE_JOURNAL_BYTES: usize = 4096;
const MAX_BEADS_GITIGNORE_BYTES: usize = 64 * 1024;
const INTERCHANGE_GENERATION_KEY: &str = "interchange_generation";
const INTERCHANGE_JOURNAL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InterchangeJournal {
    version: u32,
    generation: String,
    had_issues: bool,
    had_memories: bool,
}

pub(in crate::beads) fn ensure_native_beads_gitignore(beads_dir: &Path) -> Result<(), BeadsError> {
    let confined = ConfinedRoot::open(beads_dir).map_err(|error| {
        BeadsError::Interchange(format!(
            "unable to open `{}` securely: {error}",
            beads_dir.display()
        ))
    })?;
    let existing = match confined.read_file_bounded(".gitignore", MAX_BEADS_GITIGNORE_BYTES) {
        Ok(bounded) => {
            if bounded.truncated {
                return Err(BeadsError::Interchange(format!(
                    "`.gitignore` inside `{}` exceeds the {MAX_BEADS_GITIGNORE_BYTES} byte limit",
                    beads_dir.display()
                )));
            }
            String::from_utf8(bounded.bytes).map_err(|_| {
                BeadsError::Interchange(format!(
                    "`.gitignore` inside `{}` is not valid UTF-8",
                    beads_dir.display()
                ))
            })?
        }
        Err(FsSafeError::NotFound { .. }) => String::new(),
        Err(error) => {
            return Err(BeadsError::Interchange(format!(
                "unable to read `.gitignore` inside `{}` securely: {error}",
                beads_dir.display()
            )));
        }
    };
    let required = [
        "oms-beads.sqlite*",
        BEADS_INTERCHANGE_JOURNAL_FILE,
        ".oms-interchange-*",
        ".oms-sync-*",
    ];
    let existing_lines: Vec<&str> = existing.lines().map(str::trim).collect();
    let missing: Vec<&str> = required
        .into_iter()
        .filter(|entry| !existing_lines.contains(entry))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for entry in missing {
        updated.push_str(entry);
        updated.push('\n');
    }
    confined
        .write_file_atomic(".gitignore", updated.as_bytes(), false, true)
        .map_err(|error| {
            BeadsError::Interchange(format!(
                "unable to update `.gitignore` inside `{}` securely: {error}",
                beads_dir.display()
            ))
        })?;
    Ok(())
}

struct InterchangeEntry {
    target_name: &'static str,
    staged_name: String,
    backup_name: String,
    temp_backup_name: String,
    target: PathBuf,
    staged: PathBuf,
    backup: PathBuf,
    temp_backup: PathBuf,
    had_target: bool,
}

impl InterchangeEntry {
    fn new(beads_dir: &Path, generation: &str, kind: &str, had_target: bool) -> Self {
        let target_name = if kind == "issues" {
            BEADS_ISSUES_JSONL_FILE
        } else {
            BEADS_MEMORIES_JSONL_FILE
        };
        let staged_name = format!(".oms-interchange-{generation}-{kind}.new");
        let backup_name = format!(".oms-interchange-{generation}-{kind}.old");
        let temp_backup_name = format!(".oms-interchange-{generation}-{kind}.old.tmp");
        Self {
            target: beads_dir.join(target_name),
            staged: beads_dir.join(&staged_name),
            backup: beads_dir.join(&backup_name),
            temp_backup: beads_dir.join(&temp_backup_name),
            target_name,
            staged_name,
            backup_name,
            temp_backup_name,
            had_target,
        }
    }
}

fn remove_file_if_exists(file: &Path) -> Result<(), BeadsError> {
    match fs::remove_file(file) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(BeadsError::Io(error)),
    }
}

fn remove_confined_file(confined: &ConfinedRoot, filename: &str) -> Result<(), BeadsError> {
    match confined.remove_file(filename) {
        Ok(()) | Err(FsSafeError::NotFound { .. }) => Ok(()),
        Err(error) => Err(BeadsError::Interchange(format!(
            "unable to remove `{filename}` securely: {error}"
        ))),
    }
}

fn cleanup_legacy_journal_tmp(confined: &ConfinedRoot) -> Result<(), BeadsError> {
    let legacy_tmp = format!("{BEADS_INTERCHANGE_JOURNAL_FILE}.tmp");
    match confined.stat_entry(&legacy_tmp) {
        Ok(info) if info.kind == EntryKind::File => remove_confined_file(confined, &legacy_tmp),
        Ok(_) | Err(FsSafeError::NotFound { .. }) => Ok(()),
        Err(error) => Err(BeadsError::Interchange(format!(
            "unable to inspect legacy `{legacy_tmp}` securely: {error}"
        ))),
    }
}

fn write_and_sync(path: &Path, bytes: &[u8]) -> Result<(), BeadsError> {
    let mut file = File::options().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn remove_file_best_effort(file: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort staging cleanup while already returning the primary publication error"
    )]
    let _ = remove_file_if_exists(file);
}

fn preserve_target(
    confined: &ConfinedRoot,
    beads_dir: &Path,
    entry: &InterchangeEntry,
) -> Result<(), BeadsError> {
    if !check_optional_regular_entry(confined, entry.target_name, "target")? {
        return Err(BeadsError::Interchange(format!(
            "refused to preserve missing interchange file `{}`",
            entry.target_name
        )));
    }
    let has_backup = check_optional_regular_entry(confined, &entry.backup_name, "backup file")?;
    let has_temp_backup =
        check_optional_regular_entry(confined, &entry.temp_backup_name, "backup temp file")?;

    if cfg!(windows) {
        if has_backup {
            remove_file_if_exists(&entry.backup)?;
        }
        oms_platform_user::rename(&entry.target, &entry.backup)?;
        return Ok(());
    }

    if has_temp_backup {
        remove_file_if_exists(&entry.temp_backup)?;
    }
    let copy_result = (|| -> Result<(), BeadsError> {
        let mut src = confined
            .open_file_readonly(entry.target_name)
            .map_err(|error| {
                BeadsError::Interchange(format!(
                    "unable to open `{}` securely for backup: {error}",
                    entry.target_name
                ))
            })?;
        let mut dst = File::options()
            .write(true)
            .create_new(true)
            .open(&entry.temp_backup)?;
        io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        Ok(())
    })();
    if let Err(error) = copy_result {
        remove_file_best_effort(&entry.temp_backup);
        return Err(error);
    }
    if let Err(error) = oms_platform_user::rename(&entry.temp_backup, &entry.backup) {
        remove_file_best_effort(&entry.temp_backup);
        return Err(BeadsError::Io(error));
    }
    oms_platform_user::sync_directory(beads_dir)?;
    Ok(())
}

fn read_interchange_journal(
    confined: &ConfinedRoot,
) -> Result<Option<InterchangeJournal>, BeadsError> {
    let read = match confined.read_file_bounded(
        BEADS_INTERCHANGE_JOURNAL_FILE,
        MAX_INTERCHANGE_JOURNAL_BYTES,
    ) {
        Ok(bounded) => bounded,
        Err(FsSafeError::NotFound { .. }) => {
            cleanup_legacy_journal_tmp(confined)?;
            return Ok(None);
        }
        Err(error) => {
            return Err(BeadsError::Interchange(format!(
                "unable to read native Beads interchange journal securely: {error}"
            )));
        }
    };
    if read.truncated {
        return Err(BeadsError::Interchange(
            "native Beads interchange journal is oversized".into(),
        ));
    }
    let journal: InterchangeJournal = serde_json::from_slice(&read.bytes).map_err(|error| {
        BeadsError::Interchange(format!(
            "native Beads interchange journal is invalid: {error}"
        ))
    })?;
    let valid_gen = journal.generation.len() == 32
        && journal
            .generation
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase());
    if journal.version != INTERCHANGE_JOURNAL_VERSION || !valid_gen {
        return Err(BeadsError::Interchange(
            "native Beads interchange journal has an unsupported format".into(),
        ));
    }
    Ok(Some(journal))
}

fn read_interchange_generation(conn: &Connection) -> Result<String, BeadsError> {
    let has_meta: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if has_meta.is_none() {
        return Ok(String::new());
    }
    let gen: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![INTERCHANGE_GENERATION_KEY],
            |row| row.get(0),
        )
        .optional()?;
    Ok(gen.unwrap_or_default())
}

/// Complete or roll back an interrupted atomic JSONL interchange publication.
pub(in crate::beads) fn recover_interchange_publication(
    tx: &Transaction<'_>,
    beads_dir: &Path,
) -> Result<(), BeadsError> {
    let confined = ConfinedRoot::open(beads_dir).map_err(|error| {
        BeadsError::Interchange(format!(
            "unable to open `{}` securely for interchange recovery: {error}",
            beads_dir.display()
        ))
    })?;
    let Some(journal) = read_interchange_journal(&confined)? else {
        return Ok(());
    };
    let entries = [
        InterchangeEntry::new(beads_dir, &journal.generation, "issues", journal.had_issues),
        InterchangeEntry::new(
            beads_dir,
            &journal.generation,
            "memories",
            journal.had_memories,
        ),
    ];

    // Pre-validate every recovery path without following symlinks before mutating any file.
    let mut entry_states = Vec::with_capacity(entries.len());
    for entry in &entries {
        let has_target = check_optional_regular_entry(&confined, entry.target_name, "target")?;
        let has_staged =
            check_optional_regular_entry(&confined, &entry.staged_name, "staged file")?;
        let has_backup =
            check_optional_regular_entry(&confined, &entry.backup_name, "backup file")?;
        let _has_temp_backup =
            check_optional_regular_entry(&confined, &entry.temp_backup_name, "backup temp file")?;
        entry_states.push((entry, has_target, has_staged, has_backup));
    }

    let roll_forward = read_interchange_generation(tx)? == journal.generation;
    if roll_forward {
        for (entry, has_target, has_staged, has_backup) in &entry_states {
            if *has_staged {
                if entry.had_target && !*has_backup {
                    if !*has_target {
                        return Err(BeadsError::Interchange(
                            "interchange recovery lost prior snapshot".into(),
                        ));
                    }
                    preserve_target(&confined, beads_dir, entry)?;
                } else if *has_target {
                    remove_confined_file(&confined, entry.target_name)?;
                }
                oms_platform_user::rename(&entry.staged, &entry.target)?;
            }
            if !check_optional_regular_entry(&confined, entry.target_name, "target")? {
                return Err(BeadsError::Interchange(
                    "interchange recovery missing committed snapshot".into(),
                ));
            }
        }
    } else {
        for (entry, has_target, has_staged, has_backup) in &entry_states {
            if *has_backup {
                if *has_target {
                    remove_confined_file(&confined, entry.target_name)?;
                }
                oms_platform_user::rename(&entry.backup, &entry.target)?;
            } else if !entry.had_target {
                if *has_target {
                    remove_confined_file(&confined, entry.target_name)?;
                }
            } else if !*has_target {
                return Err(BeadsError::Interchange(
                    "interchange recovery missing last committed snapshot".into(),
                ));
            }
            if *has_staged {
                remove_file_if_exists(&entry.staged)?;
            }
        }
    }

    for entry in &entries {
        remove_file_if_exists(&entry.staged)?;
        remove_file_if_exists(&entry.backup)?;
        remove_file_if_exists(&entry.temp_backup)?;
    }
    remove_confined_file(&confined, BEADS_INTERCHANGE_JOURNAL_FILE)?;
    cleanup_legacy_journal_tmp(&confined)?;
    oms_platform_user::sync_directory(beads_dir)?;
    Ok(())
}

fn generate_generation_hex() -> Result<String, BeadsError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| BeadsError::Interchange(format!("OS CSPRNG unavailable: {error}")))?;
    Ok(hex::encode(bytes))
}

/// Write `snapshot` to the files of the project and return what they hold now. The issues that other
/// programs added to the file, or to the `incoming` one, stay as [`keep_foreign_data`] describes.
pub(super) fn publish_interchange_snapshot(
    tx: &Transaction<'_>,
    beads_dir: &Path,
    mut snapshot: BeadsInterchangeSnapshot,
    incoming_issues: &str,
) -> Result<BeadsInterchangeSnapshot, BeadsError> {
    recover_interchange_publication(tx, beads_dir)?;
    let current_issues = read_bounded_optional_file(beads_dir, BEADS_ISSUES_JSONL_FILE)?;
    snapshot.issues_jsonl =
        keep_foreign_data(&snapshot.issues_jsonl, &[&current_issues, incoming_issues])?;
    assert_snapshot_bounds(&snapshot)?;

    let confined = ConfinedRoot::open(beads_dir).map_err(|error| {
        BeadsError::Interchange(format!(
            "unable to open `{}` securely for interchange publication: {error}",
            beads_dir.display()
        ))
    })?;
    let had_issues = check_optional_regular_entry(&confined, BEADS_ISSUES_JSONL_FILE, "target")?;
    let had_memories =
        check_optional_regular_entry(&confined, BEADS_MEMORIES_JSONL_FILE, "target")?;

    let generation = generate_generation_hex()?;
    let issues = InterchangeEntry::new(beads_dir, &generation, "issues", had_issues);
    let memories = InterchangeEntry::new(beads_dir, &generation, "memories", had_memories);
    let journal = InterchangeJournal {
        version: INTERCHANGE_JOURNAL_VERSION,
        generation: generation.clone(),
        had_issues,
        had_memories,
    };

    let stage_result = (|| -> Result<(), BeadsError> {
        write_and_sync(&issues.staged, snapshot.issues_jsonl.as_bytes())?;
        write_and_sync(&memories.staged, snapshot.memories_jsonl.as_bytes())?;
        let mut encoded_journal = serde_json::to_vec(&journal)?;
        encoded_journal.push(b'\n');
        confined
            .write_file_atomic(
                BEADS_INTERCHANGE_JOURNAL_FILE,
                &encoded_journal,
                false,
                true,
            )
            .map_err(|error| {
                BeadsError::Interchange(format!(
                    "unable to write native Beads interchange journal securely: {error}"
                ))
            })?;
        oms_platform_user::sync_directory(beads_dir)?;
        Ok(())
    })();

    if let Err(error) = stage_result {
        remove_file_best_effort(&issues.staged);
        remove_file_best_effort(&memories.staged);
        return Err(error);
    }

    for entry in [&issues, &memories] {
        if entry.had_target {
            preserve_target(&confined, beads_dir, entry)?;
        }
        oms_platform_user::rename(&entry.staged, &entry.target)?;
    }
    oms_platform_user::sync_directory(beads_dir)?;

    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![INTERCHANGE_GENERATION_KEY, generation],
    )?;
    Ok(snapshot)
}

fn check_optional_regular_entry(
    confined: &ConfinedRoot,
    filename: &str,
    label: &str,
) -> Result<bool, BeadsError> {
    match confined.stat_entry(filename) {
        Ok(info) if info.kind == EntryKind::File => Ok(true),
        Ok(_) => Err(BeadsError::Interchange(format!(
            "refused non-regular interchange {label} `{filename}`"
        ))),
        Err(FsSafeError::NotFound { .. }) => Ok(false),
        Err(error) => Err(BeadsError::Interchange(format!(
            "unable to stat interchange {label} `{filename}` securely: {error}"
        ))),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn write_and_sync_refuses_symlinks_and_existing_files_without_truncating_target() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let victim = tmp.path().join("outside-victim.txt");
        fs::write(&victim, "preserved-content\n").expect("write victim");

        let link = tmp.path().join("staged.new");
        symlink(&victim, &link).expect("create symlink");
        assert!(write_and_sync(&link, b"overwritten\n").is_err());
        assert_eq!(
            fs::read_to_string(&victim).expect("read victim"),
            "preserved-content\n"
        );

        let existing = tmp.path().join("existing.new");
        fs::write(&existing, "keep-me\n").expect("write existing");
        assert!(write_and_sync(&existing, b"overwrite\n").is_err());
        assert_eq!(
            fs::read_to_string(&existing).expect("read existing"),
            "keep-me\n"
        );
    }
}
