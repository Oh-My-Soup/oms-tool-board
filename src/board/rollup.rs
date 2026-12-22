//! Payloads of `ROLLUP` and `AUDIT` posts and the provenance check of rollup sources.

use oms_board_kernel::clock::BoardKernelError;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::board::error::BoardError;

/// Provenance citation inside a `ROLLUP` statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupSourceRef {
    /// Source entity kind: `"post"`, `"claim"`, `"query"`, or `"ruling"`.
    pub kind: String,
    pub id: u64,
}

/// Single synthesized statement inside a `ROLLUP`, backed by non-empty `src` citations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupStatement {
    pub text: String,
    pub src: Vec<RollupSourceRef>,
}

/// Accounted omission buckets inside a `ROLLUP`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupOmissions {
    #[serde(default)]
    pub proc: Vec<u64>,
    #[serde(default)]
    pub obs: Vec<u64>,
    #[serde(default)]
    pub dup: Vec<u64>,
    #[serde(default)]
    pub tan: Vec<u64>,
}

/// `ROLLUP` payload validated against current watermark and source existence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupPayload {
    #[serde(default)]
    pub scope: Vec<String>,
    pub watermark: u64,
    pub statements: Vec<RollupStatement>,
    #[serde(default)]
    pub omissions: RollupOmissions,
    #[serde(default)]
    pub level: u32,
}

/// `AUDIT` payload verifying a prior `ROLLUP` against stored probe evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPayload {
    #[serde(alias = "rollupPostId")]
    pub rollup_post_id: u64,
    pub probes: u32,
    pub mismatches: u32,
    #[serde(alias = "probesBlob")]
    pub probes_blob: String,
}

pub(super) fn lookup_rollup_source_watermark(
    conn: &Connection,
    kind: &str,
    id: u64,
) -> Result<Option<u64>, BoardError> {
    let id_i64 = i64::try_from(id).unwrap_or(0);
    let src_wm: Option<i64> = match kind.trim() {
        "post" => conn
            .query_row(
                "SELECT watermark FROM posts WHERE id = ?1",
                params![id_i64],
                |row| row.get(0),
            )
            .optional()?,
        "claim" => conn
            .query_row(
                "SELECT watermark FROM claims WHERE id = ?1",
                params![id_i64],
                |row| row.get(0),
            )
            .optional()?,
        "query" => conn
            .query_row(
                "SELECT watermark FROM queries WHERE id = ?1",
                params![id_i64],
                |row| row.get(0),
            )
            .optional()?,
        "ruling" => conn
            .query_row(
                "SELECT watermark FROM rulings WHERE id = ?1",
                params![id_i64],
                |row| row.get(0),
            )
            .optional()?,
        other => {
            return Err(BoardError::InvalidArgument(format!(
                "unsupported ROLLUP source kind `{other}`"
            )));
        }
    };
    Ok(src_wm.map(|wm_i64| u64::try_from(wm_i64).unwrap_or(0)))
}

pub(super) fn map_rollup_kernel_error(
    kerr: BoardKernelError,
    rollup_watermark: u64,
    current_watermark: u64,
    citation_meta: &[(String, u64, Option<u64>)],
) -> BoardError {
    match kerr {
        BoardKernelError::FutureRollupWatermark => BoardError::FutureRollupWatermark {
            rollup_watermark,
            current_watermark,
        },
        BoardKernelError::EmptyRollupCitations => BoardError::PreconditionFailed(
            "ROLLUP requires at least one provenance-backed statement".into(),
        ),
        BoardKernelError::MissingRollupCitation => {
            if let Some((kind, id, _)) = citation_meta.iter().find(|(_, _, wm)| wm.is_none()) {
                BoardError::MissingRollupSource {
                    kind: kind.clone(),
                    id: *id,
                }
            } else {
                BoardError::PreconditionFailed("ROLLUP cited a missing provenance source".into())
            }
        }
        BoardKernelError::CitationExceedsRollupWatermark => {
            if let Some((kind, id, Some(item_wm))) = citation_meta
                .iter()
                .find(|(_, _, wm)| wm.is_some_and(|w| w > rollup_watermark))
            {
                BoardError::PreconditionFailed(format!(
                    "ROLLUP source `{kind}:{id}` has watermark {item_wm} > rollup.watermark {rollup_watermark}"
                ))
            } else {
                BoardError::PreconditionFailed(
                    "ROLLUP source watermark exceeds rollup.watermark".into(),
                )
            }
        }
        other => BoardError::PreconditionFailed(format!(
            "ROLLUP provenance validation failed: {other:?}"
        )),
    }
}
