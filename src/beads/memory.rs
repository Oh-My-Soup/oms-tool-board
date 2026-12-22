//! Project memories.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::beads::{
    error::BeadsError,
    issue::{BEADS_DETAIL_FIELD_CAP, PagedText, page_characters},
    repository::BeadsRepository,
    timestamp::now_iso_timestamp,
};

const MAX_MEMORY_BYTES: usize = 64 * 1024;
const MAX_MEMORY_KEY_BYTES: usize = 255;

/// Persistent project memory entry stored in Beads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsMemory {
    pub key: String,
    pub value: String,
    pub created_at: String,
    pub updated_at: String,
}

impl BeadsRepository {
    /// `remember`: Persist a project key-value insight in `memories` inside `BEGIN IMMEDIATE`.
    pub fn remember(
        &self,
        text: &str,
        explicit_key: Option<&str>,
    ) -> Result<BeadsMemory, BeadsError> {
        let insight = text.trim();
        if insight.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "memory text must not be empty".into(),
            ));
        }
        if insight.len() > MAX_MEMORY_BYTES {
            return Err(BeadsError::InvalidArgument(format!(
                "memory text exceeds {MAX_MEMORY_BYTES} byte limit"
            )));
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let key = match explicit_key.map(str::trim).filter(|name| !name.is_empty()) {
            Some(explicit) => {
                validate_memory_key(explicit)?;
                explicit.to_owned()
            }
            None => allocate_memory_key(&tx, insight)?,
        };

        let now = now_iso_timestamp();
        tx.execute(
            "INSERT INTO memories (key, value, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at",
            params![key, insight, now],
        )?;
        let mem = load_memory_from_conn(&tx, &key)?;
        tx.commit()?;
        Ok(mem)
    }

    /// `memory`: Retrieve a persistent project memory entry by `key`.
    pub fn memory(&self, key: &str) -> Result<BeadsMemory, BeadsError> {
        let clean = key.trim();
        validate_memory_key(clean)?;
        let guard = self.lock_conn()?;
        load_memory_from_conn(&guard, clean)
    }

    /// `memory_paged`: Retrieve a persistent project memory entry paged by character `offset`.
    pub fn memory_paged(
        &self,
        key: &str,
        offset: usize,
    ) -> Result<(BeadsMemory, PagedText), BeadsError> {
        let mem = self.memory(key)?;
        let paged = page_characters(
            &format!("Memory [{}]", mem.key),
            &mem.value,
            offset,
            BEADS_DETAIL_FIELD_CAP,
        )?;
        Ok((mem, paged))
    }

    /// List persistent memories with optional case-insensitive substring `query`.
    pub fn memories(
        &self,
        query: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<BeadsMemory>, BeadsError> {
        let guard = self.lock_conn()?;
        let needle = query.unwrap_or("").trim().to_owned();
        if needle.is_empty() {
            let mut stmt = guard.prepare(
                "SELECT key, value, created_at, updated_at FROM memories ORDER BY key ASC LIMIT ?1 OFFSET ?2",
            )?;
            let rows = stmt
                .query_map(
                    params![
                        i64::try_from(limit).unwrap_or(20),
                        i64::try_from(offset).unwrap_or(0),
                    ],
                    |row| {
                        Ok(BeadsMemory {
                            key: row.get(0)?,
                            value: row.get(1)?,
                            created_at: row.get(2)?,
                            updated_at: row.get(3)?,
                        })
                    },
                )?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let mut stmt = guard.prepare(
                "SELECT key, value, created_at, updated_at FROM memories
                 WHERE instr(lower(key), lower(?1)) > 0 OR instr(lower(value), lower(?1)) > 0
                 ORDER BY key ASC LIMIT ?2 OFFSET ?3",
            )?;
            let rows = stmt
                .query_map(
                    params![
                        needle,
                        i64::try_from(limit).unwrap_or(20),
                        i64::try_from(offset).unwrap_or(0),
                    ],
                    |row| {
                        Ok(BeadsMemory {
                            key: row.get(0)?,
                            value: row.get(1)?,
                            created_at: row.get(2)?,
                            updated_at: row.get(3)?,
                        })
                    },
                )?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    }
}

fn validate_memory_key(key: &str) -> Result<(), BeadsError> {
    if key.is_empty() || key.len() > MAX_MEMORY_KEY_BYTES {
        return Err(BeadsError::InvalidArgument(format!(
            "memory key must be 1..={MAX_MEMORY_KEY_BYTES} bytes"
        )));
    }
    if key.chars().any(char::is_control) {
        return Err(BeadsError::InvalidArgument(
            "memory key must not contain control characters".into(),
        ));
    }
    Ok(())
}

fn allocate_memory_key(conn: &Connection, text: &str) -> Result<String, BeadsError> {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in text.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            prev_dash = false;
        } else if !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let clean_slug = slug.trim_matches('-');
    let prefix = if clean_slug.is_empty() {
        "memory"
    } else {
        clean_slug
    };
    let digest = hex::encode(Sha256::digest(text.as_bytes()));
    for len in (16..=64).step_by(8) {
        #[expect(
            clippy::string_slice,
            reason = "a hex SHA-256 digest is 64 ASCII characters and `len` is at most 64"
        )]
        let candidate = format!("{prefix}-{}", &digest[..len]);
        let existing: Option<String> = conn
            .query_row(
                "SELECT value FROM memories WHERE key = ?1",
                params![candidate],
                |row| row.get(0),
            )
            .optional()?;
        if existing.as_deref().is_none_or(|value| value == text) {
            return Ok(candidate);
        }
    }
    Err(BeadsError::InvalidArgument(
        "unable to allocate collision-free memory key".into(),
    ))
}

fn load_memory_from_conn(conn: &Connection, key: &str) -> Result<BeadsMemory, BeadsError> {
    conn.query_row(
        "SELECT key, value, created_at, updated_at FROM memories WHERE key = ?1",
        params![key],
        |row| {
            Ok(BeadsMemory {
                key: row.get(0)?,
                value: row.get(1)?,
                created_at: row.get(2)?,
                updated_at: row.get(3)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| BeadsError::MemoryNotFound(key.to_owned()))
}
