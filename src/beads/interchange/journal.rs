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
        assert_snapshot_bounds,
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

fn interchange_paths(
    beads_dir: &Path,
    generation: &str,
    kind: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let target = beads_dir.join(if kind == "issues" {
        BEADS_ISSUES_JSONL_FILE
    } else {
        BEADS_MEMORIES_JSONL_FILE
    });
    let staged = beads_dir.join(format!(".oms-interchange-{generation}-{kind}.new"));
    let backup = beads_dir.join(format!(".oms-interchange-{generation}-{kind}.old"));
    (target, staged, backup)
}

fn remove_file_if_exists(file: &Path) -> Result<(), BeadsError> {
    match fs::remove_file(file) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(BeadsError::Io(error)),
    }
}

fn write_and_sync(path: &Path, bytes: &[u8]) -> Result<(), BeadsError> {
    let mut file = File::create(path)?;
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
    beads_dir: &Path,
    target_name: &str,
    target: &Path,
    backup: &Path,
) -> Result<(), BeadsError> {
    let meta = fs::symlink_metadata(target)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(BeadsError::Interchange(format!(
            "refused to preserve non-regular interchange file `{target_name}`"
        )));
    }
    if cfg!(windows) {
        remove_file_if_exists(backup)?;
        oms_platform_user::rename(target, backup)?;
        return Ok(());
    }
    let confined = ConfinedRoot::open(beads_dir).map_err(|error| {
        BeadsError::Interchange(format!(
            "unable to open `{}` securely while backing up `{target_name}`: {error}",
            beads_dir.display()
        ))
    })?;
    let temp_backup = backup.with_extension("old.tmp");
    remove_file_if_exists(&temp_backup)?;
    let copy_result = (|| -> Result<(), BeadsError> {
        let mut src = confined.open_file_readonly(target_name).map_err(|error| {
            BeadsError::Interchange(format!(
                "unable to open `{target_name}` securely for backup: {error}"
            ))
        })?;
        let mut dst = File::options()
            .write(true)
            .create_new(true)
            .open(&temp_backup)?;
        io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        Ok(())
    })();
    if let Err(error) = copy_result {
        remove_file_best_effort(&temp_backup);
        return Err(error);
    }
    if let Err(error) = oms_platform_user::rename(&temp_backup, backup) {
        remove_file_best_effort(&temp_backup);
        return Err(BeadsError::Io(error));
    }
    oms_platform_user::sync_directory(beads_dir)?;
    Ok(())
}

fn read_interchange_journal(beads_dir: &Path) -> Result<Option<InterchangeJournal>, BeadsError> {
    let confined = ConfinedRoot::open(beads_dir).map_err(|error| {
        BeadsError::Interchange(format!(
            "unable to open `{}` securely for interchange recovery: {error}",
            beads_dir.display()
        ))
    })?;
    let read = match confined.read_file_bounded(
        BEADS_INTERCHANGE_JOURNAL_FILE,
        MAX_INTERCHANGE_JOURNAL_BYTES,
    ) {
        Ok(bounded) => bounded,
        Err(FsSafeError::NotFound { .. }) => {
            remove_file_if_exists(
                &beads_dir.join(format!("{BEADS_INTERCHANGE_JOURNAL_FILE}.tmp")),
            )?;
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
    let Some(journal) = read_interchange_journal(beads_dir)? else {
        return Ok(());
    };
    let entries = [
        (
            BEADS_ISSUES_JSONL_FILE,
            interchange_paths(beads_dir, &journal.generation, "issues"),
            journal.had_issues,
        ),
        (
            BEADS_MEMORIES_JSONL_FILE,
            interchange_paths(beads_dir, &journal.generation, "memories"),
            journal.had_memories,
        ),
    ];

    let roll_forward = read_interchange_generation(tx)? == journal.generation;
    if roll_forward {
        for (target_name, (target, staged, backup), had_target) in &entries {
            if staged.is_file() {
                if *had_target && !backup.is_file() {
                    if !target.is_file() {
                        return Err(BeadsError::Interchange(
                            "interchange recovery lost prior snapshot".into(),
                        ));
                    }
                    preserve_target(beads_dir, target_name, target, backup)?;
                } else {
                    remove_file_if_exists(target)?;
                }
                oms_platform_user::rename(staged, target)?;
            }
            if !target.is_file() {
                return Err(BeadsError::Interchange(
                    "interchange recovery missing committed snapshot".into(),
                ));
            }
        }
    } else {
        for (_target_name, (target, staged, backup), had_target) in &entries {
            if backup.is_file() {
                remove_file_if_exists(target)?;
                oms_platform_user::rename(backup, target)?;
            } else if !*had_target {
                remove_file_if_exists(target)?;
            } else if !target.is_file() {
                return Err(BeadsError::Interchange(
                    "interchange recovery missing last committed snapshot".into(),
                ));
            }
            remove_file_if_exists(staged)?;
        }
    }

    for (_target_name, (_target, staged, backup), _had_target) in &entries {
        remove_file_if_exists(staged)?;
        remove_file_if_exists(backup)?;
        remove_file_if_exists(&backup.with_extension("old.tmp"))?;
    }
    remove_file_if_exists(&beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE))?;
    oms_platform_user::sync_directory(beads_dir)?;
    Ok(())
}

fn generate_generation_hex() -> Result<String, BeadsError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| BeadsError::Interchange(format!("OS CSPRNG unavailable: {error}")))?;
    Ok(hex::encode(bytes))
}

pub(super) fn publish_interchange_snapshot(
    tx: &Transaction<'_>,
    beads_dir: &Path,
    snapshot: &BeadsInterchangeSnapshot,
) -> Result<(), BeadsError> {
    assert_snapshot_bounds(snapshot)?;
    recover_interchange_publication(tx, beads_dir)?;

    let confined = ConfinedRoot::open(beads_dir).map_err(|error| {
        BeadsError::Interchange(format!(
            "unable to open `{}` securely for interchange publication: {error}",
            beads_dir.display()
        ))
    })?;
    let had_issues = check_optional_regular_target(&confined, BEADS_ISSUES_JSONL_FILE)?;
    let had_memories = check_optional_regular_target(&confined, BEADS_MEMORIES_JSONL_FILE)?;

    let generation = generate_generation_hex()?;
    let issues = interchange_paths(beads_dir, &generation, "issues");
    let memories = interchange_paths(beads_dir, &generation, "memories");
    let journal = InterchangeJournal {
        version: INTERCHANGE_JOURNAL_VERSION,
        generation: generation.clone(),
        had_issues,
        had_memories,
    };
    let journal_path = beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE);
    let journal_tmp = beads_dir.join(format!("{BEADS_INTERCHANGE_JOURNAL_FILE}.tmp"));

    let stage_result = (|| -> Result<(), BeadsError> {
        write_and_sync(&issues.1, snapshot.issues_jsonl.as_bytes())?;
        write_and_sync(&memories.1, snapshot.memories_jsonl.as_bytes())?;
        let mut encoded_journal = serde_json::to_vec(&journal)?;
        encoded_journal.push(b'\n');
        write_and_sync(&journal_tmp, &encoded_journal)?;
        oms_platform_user::rename(&journal_tmp, &journal_path)?;
        oms_platform_user::sync_directory(beads_dir)?;
        Ok(())
    })();

    if let Err(error) = stage_result {
        remove_file_best_effort(&issues.1);
        remove_file_best_effort(&memories.1);
        remove_file_best_effort(&journal_tmp);
        return Err(error);
    }

    for (target_name, (target, staged, backup), had_target) in [
        (BEADS_ISSUES_JSONL_FILE, &issues, had_issues),
        (BEADS_MEMORIES_JSONL_FILE, &memories, had_memories),
    ] {
        if had_target {
            preserve_target(beads_dir, target_name, target, backup)?;
        }
        oms_platform_user::rename(staged, target)?;
    }
    oms_platform_user::sync_directory(beads_dir)?;

    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![INTERCHANGE_GENERATION_KEY, generation],
    )?;
    Ok(())
}

fn check_optional_regular_target(
    confined: &ConfinedRoot,
    filename: &str,
) -> Result<bool, BeadsError> {
    match confined.stat_entry(filename) {
        Ok(info) if info.kind == EntryKind::File => Ok(true),
        Ok(_) => Err(BeadsError::Interchange(format!(
            "refused to overwrite non-regular interchange target `{filename}`"
        ))),
        Err(FsSafeError::NotFound { .. }) => Ok(false),
        Err(error) => Err(BeadsError::Interchange(format!(
            "unable to stat `{filename}` securely: {error}"
        ))),
    }
}
