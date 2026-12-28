//! Live workspace provenance revalidation outside attacker-writable SQLite cache state.
//!
//! Every candidate symbol, import/module edge, and file returned by scoped code-graph queries is
//! revalidated directly against the live workspace strictly through the held
//! [`oms_platform_fs_safe::ConfinedRoot`] handle so forged cache databases, moved/deleted files,
//! symlink swaps, or over-budget files can never leak unauthorized cached signatures.

use std::collections::BTreeMap;

use oms_platform_fs_safe::{ConfinedRoot, EntryKind};
use oms_sdk::CancelSignal;

use crate::beads::{
    code_graph::{
        CodeGraphEdge, CodeGraphError, CodeGraphSymbol, HARD_MAX_EDGES_PER_FILE,
        HARD_MAX_SYMBOLS_PER_FILE,
        extract::{
            ExtractedEdge, ExtractedSymbol, extract_symbols_and_edges_cancellable,
            language_for_path, sanitize_path_display,
        },
        indexer::sha256_hex,
    },
    repository::BEADS_DIR_NAME,
};

#[derive(Debug)]
enum VerifiedFileProvenance {
    Invalid,
    Oversized {
        size_bytes: u64,
    },
    Verified {
        content_hash: String,
        size_bytes: u64,
        language: String,
        symbols: Vec<ExtractedSymbol>,
        edges: Vec<ExtractedEdge>,
    },
}

/// Per-query live workspace provenance verifier backed by the held [`ConfinedRoot`] handle.
pub(crate) struct ProvenanceVerifier<'a> {
    confined_root: &'a ConfinedRoot,
    max_file_bytes: usize,
    cache: BTreeMap<String, VerifiedFileProvenance>,
}

impl<'a> ProvenanceVerifier<'a> {
    pub(crate) const fn new(confined_root: &'a ConfinedRoot, max_file_bytes: usize) -> Self {
        Self {
            confined_root,
            max_file_bytes,
            cache: BTreeMap::new(),
        }
    }

    pub(crate) fn verify_symbol(
        &mut self,
        file: &CachedFileHeader<'_>,
        candidate: &CodeGraphSymbol,
        cancel: &CancelSignal,
    ) -> Result<bool, CodeGraphError> {
        let Some(expected_hash) = file.content_hash else {
            return Ok(false);
        };
        if file.oversized {
            return Ok(false);
        }
        let state = self.load_or_verify_content(file, expected_hash, cancel)?;
        let VerifiedFileProvenance::Verified {
            content_hash,
            size_bytes,
            language,
            symbols,
            ..
        } = state
        else {
            return Ok(false);
        };
        if content_hash != expected_hash
            || *size_bytes != file.size_bytes
            || !language.eq_ignore_ascii_case(file.language)
        {
            return Ok(false);
        }
        Ok(symbols.iter().any(|live| {
            live.name == candidate.name
                && live.kind == candidate.kind
                && live.line == candidate.line
                && live.visibility == candidate.visibility
                && live.signature == candidate.signature
        }))
    }

    pub(crate) fn verify_edge(
        &mut self,
        file: &CachedFileHeader<'_>,
        candidate: &CodeGraphEdge,
        cancel: &CancelSignal,
    ) -> Result<bool, CodeGraphError> {
        let Some(expected_hash) = file.content_hash else {
            return Ok(false);
        };
        if file.oversized {
            return Ok(false);
        }
        let state = self.load_or_verify_content(file, expected_hash, cancel)?;
        let VerifiedFileProvenance::Verified {
            content_hash,
            size_bytes,
            language,
            edges,
            ..
        } = state
        else {
            return Ok(false);
        };
        if content_hash != expected_hash
            || *size_bytes != file.size_bytes
            || !language.eq_ignore_ascii_case(file.language)
        {
            return Ok(false);
        }
        Ok(edges.iter().any(|live| {
            live.target == candidate.target
                && live.resolved_path.as_deref().map(sanitize_path_display)
                    == candidate.resolved_path
                && live.kind == candidate.kind
                && live.line == candidate.line
        }))
    }

    pub(crate) fn verify_file(
        &mut self,
        file: &CachedFileHeader<'_>,
        cancel: &CancelSignal,
    ) -> Result<bool, CodeGraphError> {
        if cancel.is_cancelled() {
            return Err(CodeGraphError::Cancelled);
        }
        if file.oversized {
            if file.content_hash.is_some()
                || is_internal_or_unsafe_path(file.raw_path)
                || !language_for_path(file.raw_path).eq_ignore_ascii_case(file.language)
            {
                return Ok(false);
            }
            if !self.cache.contains_key(file.raw_path) {
                let entry = match self.confined_root.stat_entry(file.raw_path) {
                    Ok(info) if info.kind == EntryKind::File => VerifiedFileProvenance::Oversized {
                        size_bytes: info.size_bytes.unwrap_or(0),
                    },
                    _ => VerifiedFileProvenance::Invalid,
                };
                self.cache.insert(file.raw_path.to_owned(), entry);
            }
            return Ok(matches!(
                self.cache.get(file.raw_path),
                Some(VerifiedFileProvenance::Oversized { size_bytes }) if *size_bytes == file.size_bytes
            ));
        }

        let Some(expected_hash) = file.content_hash else {
            return Ok(false);
        };
        let state = self.load_or_verify_content(file, expected_hash, cancel)?;
        Ok(matches!(
            state,
            VerifiedFileProvenance::Verified {
                content_hash,
                size_bytes,
                language,
                ..
            } if content_hash == expected_hash
                && *size_bytes == file.size_bytes
                && language.eq_ignore_ascii_case(file.language)
        ))
    }

    fn load_or_verify_content(
        &mut self,
        file: &CachedFileHeader<'_>,
        expected_hash: &str,
        cancel: &CancelSignal,
    ) -> Result<&VerifiedFileProvenance, CodeGraphError> {
        if cancel.is_cancelled() {
            return Err(CodeGraphError::Cancelled);
        }
        if !self.cache.contains_key(file.raw_path) {
            let computed = self.compute_content_provenance(file, expected_hash, cancel)?;
            self.cache.insert(file.raw_path.to_owned(), computed);
        }
        Ok(self
            .cache
            .get(file.raw_path)
            .unwrap_or(&VerifiedFileProvenance::Invalid))
    }

    fn compute_content_provenance(
        &self,
        file: &CachedFileHeader<'_>,
        expected_hash: &str,
        cancel: &CancelSignal,
    ) -> Result<VerifiedFileProvenance, CodeGraphError> {
        if cancel.is_cancelled() {
            return Err(CodeGraphError::Cancelled);
        }
        if is_internal_or_unsafe_path(file.raw_path) {
            return Ok(VerifiedFileProvenance::Invalid);
        }
        let Ok(bounded) = self
            .confined_root
            .read_file_bounded(file.raw_path, self.max_file_bytes)
        else {
            return Ok(VerifiedFileProvenance::Invalid);
        };
        if bounded.truncated {
            return Ok(VerifiedFileProvenance::Invalid);
        }
        let actual_size = u64::try_from(bounded.bytes.len()).unwrap_or(u64::MAX);
        if actual_size != file.size_bytes {
            return Ok(VerifiedFileProvenance::Invalid);
        }
        let live_hash = sha256_hex(&bounded.bytes);
        if live_hash != expected_hash {
            return Ok(VerifiedFileProvenance::Invalid);
        }
        let live_lang = language_for_path(file.raw_path);
        if !live_lang.eq_ignore_ascii_case(file.language) {
            return Ok(VerifiedFileProvenance::Invalid);
        }
        let extracted = extract_symbols_and_edges_cancellable(
            file.raw_path,
            &live_lang,
            &bounded.bytes,
            HARD_MAX_SYMBOLS_PER_FILE,
            HARD_MAX_EDGES_PER_FILE,
            cancel,
        )?;
        Ok(VerifiedFileProvenance::Verified {
            content_hash: live_hash,
            size_bytes: actual_size,
            language: live_lang,
            symbols: extracted.symbols,
            edges: extracted.edges,
        })
    }
}

/// Cached file metadata extracted from a SQLite row for live provenance verification.
pub(crate) struct CachedFileHeader<'a> {
    pub(crate) raw_path: &'a str,
    pub(crate) language: &'a str,
    pub(crate) content_hash: Option<&'a str>,
    pub(crate) size_bytes: u64,
    pub(crate) oversized: bool,
}

/// Returns `true` if `raw_path` is empty or targets reserved `.beads` / `.git` internal metadata.
pub(crate) fn is_internal_or_unsafe_path(raw_path: &str) -> bool {
    raw_path.is_empty()
        || raw_path == BEADS_DIR_NAME
        || raw_path
            .strip_prefix(BEADS_DIR_NAME)
            .is_some_and(|rest| rest.starts_with('/'))
        || raw_path == ".git"
        || raw_path
            .strip_prefix(".git")
            .is_some_and(|rest| rest.starts_with('/'))
}
