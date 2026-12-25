//! Crash-safe journaled publication and recovery for Beads JSONL interchange files.

use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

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
const INTERCHANGE_GENERATION_KEY: &str = "interchange_generation";
const INTERCHANGE_JOURNAL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InterchangeJournal {
    version: u32,
    generation: String,
    had_issues: bool,
    had_memories: bool,
}

pub(in crate::beads) fn ensure_native_beads_gitignore(beads_dir: &Path) {
    let gitignore_path = beads_dir.join(".gitignore");
    let existing = fs::read_to_string(&gitignore_path).unwrap_or_default();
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
        return;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for entry in missing {
        updated.push_str(entry);
        updated.push('\n');
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the .gitignore is a convenience; initialization does not depend on it"
    )]
    let _ = fs::write(&gitignore_path, updated);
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
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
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

fn preserve_target(target: &Path, backup: &Path) -> Result<(), BeadsError> {
    if cfg!(windows) {
        remove_file_if_exists(backup)?;
        oms_platform_user::rename(target, backup)?;
        return Ok(());
    }
    let temp_backup = backup.with_extension("old.tmp");
    remove_file_if_exists(&temp_backup)?;
    if let Err(error) = fs::copy(target, &temp_backup) {
        remove_file_best_effort(&temp_backup);
        return Err(BeadsError::Io(error));
    }
    if let Err(error) = oms_platform_user::rename(&temp_backup, backup) {
        remove_file_best_effort(&temp_backup);
        return Err(BeadsError::Io(error));
    }
    Ok(())
}

fn read_interchange_journal(beads_dir: &Path) -> Result<Option<InterchangeJournal>, BeadsError> {
    let journal_path = beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE);
    let file = match File::open(&journal_path) {
        Ok(opened) => opened,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            remove_file_if_exists(
                &beads_dir.join(format!("{BEADS_INTERCHANGE_JOURNAL_FILE}.tmp")),
            )?;
            return Ok(None);
        }
        Err(error) => return Err(BeadsError::Io(error)),
    };

    let mut raw = Vec::new();
    let limit = u64::try_from(MAX_INTERCHANGE_JOURNAL_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    file.take(limit).read_to_end(&mut raw)?;
    if raw.len() > MAX_INTERCHANGE_JOURNAL_BYTES {
        return Err(BeadsError::Interchange(
            "native Beads interchange journal is oversized".into(),
        ));
    }
    let journal: InterchangeJournal = serde_json::from_slice(&raw).map_err(|error| {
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
            interchange_paths(beads_dir, &journal.generation, "issues"),
            journal.had_issues,
        ),
        (
            interchange_paths(beads_dir, &journal.generation, "memories"),
            journal.had_memories,
        ),
    ];

    let roll_forward = read_interchange_generation(tx)? == journal.generation;
    if roll_forward {
        for ((target, staged, backup), had_target) in &entries {
            if staged.is_file() {
                if *had_target && !backup.is_file() {
                    if !target.is_file() {
                        return Err(BeadsError::Interchange(
                            "interchange recovery lost prior snapshot".into(),
                        ));
                    }
                    preserve_target(target, backup)?;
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
        for ((target, staged, backup), had_target) in &entries {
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

    for ((_target, staged, backup), _had_target) in &entries {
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

    let generation = generate_generation_hex()?;
    let issues = interchange_paths(beads_dir, &generation, "issues");
    let memories = interchange_paths(beads_dir, &generation, "memories");
    let journal = InterchangeJournal {
        version: INTERCHANGE_JOURNAL_VERSION,
        generation: generation.clone(),
        had_issues: issues.0.is_file(),
        had_memories: memories.0.is_file(),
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

    for (target, staged, backup) in [&issues, &memories] {
        if target.is_file() {
            preserve_target(target, backup)?;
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
