//! What a post keeps for later agents: the errors that it is about, its evidence, and the versions
//! of the files that it describes.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, Transaction, params};

use crate::board::{
    error::BoardError,
    post::PostRequest,
    store::{BoardStore, read_u64, to_db},
};

/// Most error signatures of one post.
pub const MAX_ERROR_SIGNATURES: usize = 16;

/// Most evidence references of one post.
pub const MAX_EVIDENCE_REFS: usize = 16;

/// Most file hashes of one post, or of one question about current files.
pub const MAX_FILE_HASHES: usize = 256;

/// Longest error signature in bytes.
pub const MAX_ERROR_SIGNATURE_BYTES: usize = 2 * 1024;

/// Longest evidence reference in bytes.
pub const MAX_EVIDENCE_REF_BYTES: usize = 512;

const MAX_CONTENT_HASH_BYTES: usize = 128;
const MAX_PATH_BYTES: usize = 4 * 1024;

/// A shorter signature must be a whole word of the other one: `ice` is not a part of `device`.
const MIN_PART_CHARS: usize = 4;

/// An error signature as its author wrote it, and in the form that is compared.
#[derive(Debug)]
struct ErrorSignature {
    signature: String,
    normalized: String,
}

/// Checked memory of one post, ready to insert.
#[derive(Debug)]
pub(super) struct PostMemory {
    error_signatures: Vec<ErrorSignature>,
    evidence_refs: Vec<String>,
    file_hashes: Vec<(String, String)>,
}

impl PostMemory {
    pub(super) fn check(store: &BoardStore, request: &PostRequest) -> Result<Self, BoardError> {
        check_count(
            "error_signatures",
            request.error_signatures.len(),
            MAX_ERROR_SIGNATURES,
        )?;
        check_count(
            "evidence_refs",
            request.evidence_refs.len(),
            MAX_EVIDENCE_REFS,
        )?;
        let error_signatures = request
            .error_signatures
            .iter()
            .map(|raw| {
                Ok(ErrorSignature {
                    signature: raw.trim().to_owned(),
                    normalized: check_error_signature(raw, MAX_ERROR_SIGNATURE_BYTES)?,
                })
            })
            .collect::<Result<_, BoardError>>()?;
        let evidence_refs = request
            .evidence_refs
            .iter()
            .map(|raw| check_evidence_ref(raw))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            error_signatures,
            evidence_refs,
            file_hashes: check_file_hashes(store, &request.file_hashes)?,
        })
    }

    /// The files that the post describes, as path scopes.
    pub(super) fn file_scopes(&self) -> impl Iterator<Item = String> + '_ {
        self.file_hashes
            .iter()
            .map(|(path, _)| format!("path:{path}"))
    }

    pub(super) fn insert(&self, tx: &Transaction<'_>, post_id: u64) -> Result<(), BoardError> {
        let db_post_id = to_db(post_id);
        for ErrorSignature {
            signature,
            normalized,
        } in &self.error_signatures
        {
            tx.execute(
                "INSERT OR IGNORE INTO post_error_signatures (post_id, normalized, signature)
                 VALUES (?1, ?2, ?3)",
                params![db_post_id, normalized, signature],
            )?;
        }
        for evidence_ref in &self.evidence_refs {
            tx.execute(
                "INSERT OR IGNORE INTO post_evidence_refs (post_id, evidence_ref) VALUES (?1, ?2)",
                params![db_post_id, evidence_ref],
            )?;
        }
        for (path, content_hash) in &self.file_hashes {
            tx.execute(
                "INSERT INTO post_file_hashes (post_id, path, content_hash) VALUES (?1, ?2, ?3)",
                params![db_post_id, path, content_hash],
            )?;
        }

        let (stored_signatures, stored_evidence_refs, stored_file_hashes) =
            load_post_memory(tx, post_id)?;
        let signatures = join_lines(&stored_signatures);
        let evidence_refs = join_lines(&stored_evidence_refs);
        let paths = join_lines(stored_file_hashes.iter().map(|(path, _)| path));
        if !(signatures.is_empty() && evidence_refs.is_empty() && paths.is_empty()) {
            tx.execute(
                "INSERT INTO post_memory_fts (rowid, error_signatures, evidence_refs, file_paths)
                 VALUES (?1, ?2, ?3, ?4)",
                params![db_post_id, signatures, evidence_refs, paths],
            )?;
        }
        Ok(())
    }
}

/// Remove all memory metadata rows and the contentless `post_memory_fts` entry for a purged post.
pub(super) fn purge_post_memory(tx: &Transaction<'_>, post_id: u64) -> Result<(), BoardError> {
    let (stored_signatures, stored_evidence_refs, stored_file_hashes) =
        load_post_memory(tx, post_id)?;
    let signatures = join_lines(&stored_signatures);
    let evidence_refs = join_lines(&stored_evidence_refs);
    let paths = join_lines(stored_file_hashes.iter().map(|(path, _)| path));
    let db_post_id = to_db(post_id);
    if !(signatures.is_empty() && evidence_refs.is_empty() && paths.is_empty()) {
        tx.execute(
            "INSERT INTO post_memory_fts (post_memory_fts, rowid, error_signatures, evidence_refs, file_paths)
             VALUES ('delete', ?1, ?2, ?3, ?4)",
            params![db_post_id, signatures, evidence_refs, paths],
        )?;
    }
    tx.execute(
        "DELETE FROM post_error_signatures WHERE post_id = ?1",
        params![db_post_id],
    )?;
    tx.execute(
        "DELETE FROM post_evidence_refs WHERE post_id = ?1",
        params![db_post_id],
    )?;
    tx.execute(
        "DELETE FROM post_file_hashes WHERE post_id = ?1",
        params![db_post_id],
    )?;
    Ok(())
}

fn join_lines<'a>(lines: impl IntoIterator<Item = &'a String>) -> String {
    let mut joined = String::new();
    for line in lines {
        joined.push_str(line);
        joined.push('\n');
    }
    joined
}

/// The memory columns of a stored post: error signatures, evidence references and file hashes.
pub(super) type StoredMemory = (Vec<String>, Vec<String>, Vec<(String, String)>);

pub(super) fn load_post_memory(
    conn: &Connection,
    post_id: u64,
) -> Result<StoredMemory, BoardError> {
    let error_signatures = conn
        .prepare_cached(
            "SELECT signature FROM post_error_signatures WHERE post_id = ?1 ORDER BY normalized",
        )?
        .query_map([to_db(post_id)], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let evidence_refs = conn
        .prepare_cached(
            "SELECT evidence_ref FROM post_evidence_refs WHERE post_id = ?1 ORDER BY evidence_ref",
        )?
        .query_map([to_db(post_id)], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let file_hashes = conn
        .prepare_cached(
            "SELECT path, content_hash FROM post_file_hashes WHERE post_id = ?1 ORDER BY path",
        )?
        .query_map([to_db(post_id)], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok((error_signatures, evidence_refs, file_hashes))
}

/// The posts that describe another version of one of the `current` files. A file that is not in
/// `current` does not count, because nothing is known about it.
pub(super) fn load_stale_posts(
    conn: &Connection,
    current: &[(String, String)],
) -> Result<BTreeSet<u64>, BoardError> {
    let mut statement = conn.prepare(
        "SELECT post_id FROM post_file_hashes
         WHERE path = ?1 AND content_hash <> ?2 COLLATE NOCASE",
    )?;
    let mut stale = BTreeSet::new();
    for (path, content_hash) in current {
        let mut rows = statement.query(params![path, content_hash])?;
        while let Some(row) = rows.next()? {
            stale.insert(read_u64(row, 0)?);
        }
    }
    Ok(stale)
}

/// How well the errors of each post fit the ones that an agent ran into, from above `0` to `1`.
/// Posts whose errors do not fit are missing. The signatures in `seen` are normalized.
pub(super) fn load_signature_fits(
    conn: &Connection,
    seen: &[String],
) -> Result<BTreeMap<u64, f64>, BoardError> {
    let mut fits = BTreeMap::new();
    if seen.is_empty() {
        return Ok(fits);
    }
    let mut statement = conn.prepare("SELECT post_id, normalized FROM post_error_signatures")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let stored = row.get_ref(1)?.as_str().map_err(rusqlite::Error::from)?;
        let fit = seen
            .iter()
            .map(|seen| signature_fit(stored, seen))
            .fold(0.0, f64::max);
        if fit > 0.0 {
            let best: &mut f64 = fits.entry(read_u64(row, 0)?).or_default();
            *best = best.max(fit);
        }
    }
    Ok(fits)
}

fn signature_fit(stored: &str, seen: &str) -> f64 {
    if stored == seen {
        return 1.0;
    }
    let (whole, part) = if stored.len() > seen.len() {
        (stored, seen)
    } else {
        (seen, stored)
    };
    let is_part = if part.chars().count() < MIN_PART_CHARS {
        whole
            .split(|ch: char| !ch.is_alphanumeric())
            .any(|word| word == part)
    } else {
        whole.contains(part)
    };
    if is_part { 0.75 } else { 0.0 }
}

/// The form in which error signatures are compared: lower case, with single spaces, and without
/// quotes, terminal colors and other control characters.
pub fn normalize_error_signature(raw: &str) -> String {
    let mut normalized = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            // A color code such as `ESC [ 0 ; 31 m` ends with its first letter.
            if chars.as_str().starts_with('[') {
                chars.by_ref().skip(1).find(|ch| ('@'..='~').contains(ch));
            }
        } else if ch.is_whitespace() || ch.is_control() {
            if !normalized.is_empty() && !normalized.ends_with(' ') {
                normalized.push(' ');
            }
        } else if !matches!(
            ch,
            '`' | '\'' | '"' | '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}'
        ) {
            normalized.extend(ch.to_lowercase());
        }
    }
    normalized.truncate(normalized.trim_end().len());
    normalized
}

/// The normalized form of `raw`, if it can identify an error and has at most `max_bytes` bytes.
pub(super) fn check_error_signature(raw: &str, max_bytes: usize) -> Result<String, BoardError> {
    if raw.len() > max_bytes {
        return Err(BoardError::InvalidArgument(format!(
            "error signature exceeds {max_bytes} bytes; use the error code or the line that stays \
             the same"
        )));
    }
    let normalized = normalize_error_signature(raw);
    if !normalized.contains(char::is_alphanumeric) {
        return Err(BoardError::InvalidArgument(format!(
            "error signature `{}` has no letters or digits",
            raw.trim()
        )));
    }
    Ok(normalized)
}

pub(super) fn check_evidence_ref(raw: &str) -> Result<String, BoardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BoardError::InvalidArgument(
            "evidence reference must not be empty".into(),
        ));
    }
    if trimmed.len() > MAX_EVIDENCE_REF_BYTES {
        return Err(BoardError::InvalidArgument(format!(
            "evidence reference exceeds {MAX_EVIDENCE_REF_BYTES} bytes; store long output with \
             the `blob` op and refer to it as `blob:<hash>`"
        )));
    }
    Ok(trimmed.to_owned())
}

/// The hashes with their paths in the form of path scopes, but without `path:`.
pub(super) fn check_file_hashes(
    store: &BoardStore,
    file_hashes: &[(String, String)],
) -> Result<Vec<(String, String)>, BoardError> {
    check_count("file hashes", file_hashes.len(), MAX_FILE_HASHES)?;
    let mut checked: BTreeMap<String, String> = BTreeMap::new();
    for (raw_path, raw_hash) in file_hashes {
        if raw_path.len() > MAX_PATH_BYTES {
            return Err(BoardError::InvalidArgument(format!(
                "path of a file hash exceeds {MAX_PATH_BYTES} bytes"
            )));
        }
        let scope = store.normalize_scope_str(raw_path)?;
        let path = scope.strip_prefix("path:").ok_or_else(|| {
            BoardError::InvalidArgument(format!("file hash needs a file path, got `{scope}`"))
        })?;
        let hash = raw_hash.trim();
        let is_hash = (1..=MAX_CONTENT_HASH_BYTES).contains(&hash.len())
            && hash.bytes().all(|byte| byte.is_ascii_graphic());
        if !is_hash {
            return Err(BoardError::InvalidArgument(format!(
                "content hash of `{path}` must be 1 to {MAX_CONTENT_HASH_BYTES} printable ASCII \
                 characters without spaces"
            )));
        }
        let previous = checked.insert(path.to_owned(), hash.to_owned());
        if previous.is_some_and(|previous| !previous.eq_ignore_ascii_case(hash)) {
            return Err(BoardError::InvalidArgument(format!(
                "`{path}` has two different content hashes"
            )));
        }
    }
    Ok(checked.into_iter().collect())
}

pub(super) fn check_count(name: &str, count: usize, max: usize) -> Result<(), BoardError> {
    if count > max {
        return Err(BoardError::InvalidArgument(format!(
            "at most {max} {name} are allowed, got {count}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_are_the_same_with_other_quotes_colors_and_spaces() {
        let plain = "error[e0502]: cannot borrow x as mutable";
        for raw in [
            "error[E0502]: cannot borrow `x` as mutable",
            "  Error[E0502]:\n   cannot borrow 'x'\tas mutable \r\n",
            "\u{1b}[1;31merror[E0502]\u{1b}[0m: cannot borrow \u{2018}x\u{2019} as mutable",
        ] {
            assert_eq!(normalize_error_signature(raw), plain, "{raw:?}");
        }
        // An unfinished color code takes the rest of the text with it, and nothing breaks.
        assert_eq!(normalize_error_signature("boom \u{1b}[0;3"), "boom");
        assert_eq!(normalize_error_signature("a\u{1b}b"), "ab");
    }

    #[test]
    fn a_signature_fits_the_error_that_contains_it() {
        let seen = normalize_error_signature("error[E0502]: cannot borrow `x` as mutable");
        assert!((signature_fit(&seen, &seen) - 1.0).abs() < f64::EPSILON);
        for (stored, is_part) in [
            ("e0502", true),
            ("cannot borrow", true),
            ("e0499", false),
            // Short signatures must be whole words.
            ("x", true),
            ("or", false),
        ] {
            assert_eq!(signature_fit(stored, &seen) > 0.0, is_part, "{stored}");
            assert_eq!(signature_fit(&seen, stored) > 0.0, is_part, "{stored}");
        }
    }
}
