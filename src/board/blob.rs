//! Content-addressed blobs.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::board::{
    error::BoardError,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    moderation::{AgentPerm, enforce_agent_perm, enforce_and_record_tripcode_budget},
    store::BoardStore,
};

/// Maximum blob payload size in bytes (4 MiB).
pub const MAX_BLOB_BYTES: usize = 4 * 1024 * 1024;

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Content-addressed blob metadata returned by `blob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobEntry {
    pub hash: String,
    pub size: usize,
    pub mime: String,
    pub watermark: u64,
}

impl BoardStore {
    /// `put_blob`: Store an immutable SHA-256 content-addressed blob in SQLite WAL,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn put_blob(
        &self,
        auth: &AgentAuth,
        bytes: &[u8],
        mime: &str,
    ) -> Result<BlobEntry, BoardError> {
        self.put_blob_with_auth(AuthInput::Public(auth), bytes, mime)
    }

    pub(super) fn put_blob_with_auth(
        &self,
        auth: AuthInput<'_>,
        bytes: &[u8],
        mime: &str,
    ) -> Result<BlobEntry, BoardError> {
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(BoardError::InvalidArgument(format!(
                "blob payload exceeds {MAX_BLOB_BYTES} byte cap"
            )));
        }
        let hash = sha256_hex(bytes);
        let mime_clean = if mime.trim().is_empty() {
            "application/octet-stream"
        } else {
            mime.trim()
        };

        let binding = SignedRequestBinding::put_blob(bytes, mime_clean)?;
        self.with_mutation_tx(auth, &binding, |tx, agent, wm, _prev_wm, now_ms| {
            enforce_agent_perm(agent, AgentPerm::Post)?;
            enforce_and_record_tripcode_budget(tx, agent, self.config().rate_limit, wm, now_ms)?;
            tx.execute(
                "INSERT OR IGNORE INTO blobs (hash, size, mime, data, watermark)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    hash,
                    i64::try_from(bytes.len()).unwrap_or(0),
                    mime_clean,
                    bytes,
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
            Ok(BlobEntry {
                hash,
                size: bytes.len(),
                mime: mime_clean.to_owned(),
                watermark: wm,
            })
        })
    }

    /// Load raw bytes of a previously stored blob by SHA-256 hex `hash`.
    pub fn get_blob(&self, hash: &str) -> Result<Vec<u8>, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        guard
            .query_row(
                "SELECT data FROM blobs WHERE hash = ?1",
                params![hash.trim()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| BoardError::NotFound(format!("blob `{}` not found", hash.trim())))
    }
}
