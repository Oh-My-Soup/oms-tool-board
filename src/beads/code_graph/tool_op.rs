//! Tool dispatch, argument normalization, and terminal-safe formatting for `beads` `op: "index"`.

use std::{collections::BTreeMap, path::Path};

use oms_contracts::{CapabilitySpec, RelativeResourcePath};
use oms_sdk::{CancelSignal, SdkError, sanitize_terminal_text};
use serde_json::{Value, json};

use crate::beads::code_graph::{
    BeadsCodeGraphIndexer, BeadsCodeGraphStore, CodeGraphConfig, CodeGraphIndexReport,
    CodeGraphMode, CodeGraphQuery, CodeGraphQueryKind, CodeGraphQueryResult, CodeGraphStatusReport,
    DEFAULT_MAX_QUERY_RESULTS, DEFAULT_MAX_WALK_DEPTH, HARD_MAX_QUERY_RESULTS,
    capability::authorize_index_capabilities, extract::sanitize_single_line, query::QueryScope,
};

/// Parsed arguments forwarded from `BeadsToolExecutor` into `op: "index"`.
#[derive(Debug, Default)]
pub(crate) struct CodeGraphToolArgs {
    pub(crate) mode: Option<String>,
    pub(crate) query: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) subpath: Option<String>,
    pub(crate) language: Option<String>,
    pub(crate) include: Option<Vec<String>>,
    pub(crate) exclude: Option<Vec<String>>,
    pub(crate) max_files: Option<usize>,
    pub(crate) max_file_bytes: Option<usize>,
    pub(crate) max_symbols_per_file: Option<usize>,
    pub(crate) max_edges_per_file: Option<usize>,
    pub(crate) max_depth: Option<usize>,
    pub(crate) limit: Option<usize>,
}

/// Execute `beads` `op: "index"` with strict `R13` capability enforcement, cooperative
/// cancellation propagation, write-budget metering, and terminal-safe (`CS-55`) text/JSON
/// formatting.
pub(crate) fn execute_code_graph_op(
    workspace_dir: &Path,
    args: CodeGraphToolArgs,
    granted_capabilities: &[CapabilitySpec],
    cancel: &CancelSignal,
) -> Result<(String, Value), SdkError> {
    if cancel.is_cancelled() {
        return Err(SdkError::Cancelled(
            "code-graph invocation cancelled before execution".into(),
        ));
    }
    let raw_mode = args.mode.as_deref().unwrap_or("incremental");
    let mode = CodeGraphMode::parse(raw_mode)?;
    let requested_subpath = parse_optional_subpath(args.subpath.as_deref())?;
    let requested_max_depth = args.max_depth.unwrap_or(DEFAULT_MAX_WALK_DEPTH);

    let authorized = authorize_index_capabilities(
        granted_capabilities,
        mode,
        requested_subpath.as_ref(),
        args.max_file_bytes,
        requested_max_depth,
    )?;

    match mode {
        CodeGraphMode::Incremental | CodeGraphMode::Full => {
            let mut config = CodeGraphConfig {
                include_patterns: args.include.unwrap_or_default(),
                exclude_patterns: args.exclude.unwrap_or_default(),
                max_file_bytes: authorized.effective_max_file_bytes,
                max_depth: requested_max_depth,
                subpath: requested_subpath.map(|path| path.as_str().to_owned()),
                force_full: mode == CodeGraphMode::Full,
                ..CodeGraphConfig::default()
            };
            if let Some(max_files) = args.max_files {
                config.max_files = max_files;
            }
            if let Some(max_symbols) = args.max_symbols_per_file {
                config.max_symbols_per_file = max_symbols;
            }
            if let Some(max_edges) = args.max_edges_per_file {
                config.max_edges_per_file = max_edges;
            }
            if let Some(limit) = args.limit {
                config.max_query_results = limit;
            }
            config.validate()?;

            let store = BeadsCodeGraphStore::open_with_write_budget(
                workspace_dir,
                authorized.effective_max_write_bytes,
                cancel,
            )?;
            let indexer = BeadsCodeGraphIndexer::new(store, config)?
                .with_allowed_extensions(authorized.allowed_extensions)
                .with_cancel_signal(cancel.clone())
                .with_max_write_bytes(authorized.effective_max_write_bytes);
            let report = indexer.index()?;
            let text = sanitize_terminal_text(&format_index_report(&report));
            Ok((
                text.clone(),
                json!({
                    "op": "index",
                    "mode": mode.as_str(),
                    "report": report,
                    "text": text,
                }),
            ))
        }

        CodeGraphMode::Status => {
            let subpath_str = requested_subpath.as_ref().map(RelativeResourcePath::as_str);
            let status = match BeadsCodeGraphStore::open_readonly(workspace_dir)? {
                Some(store) => store.status_with_scope_and_cancel(
                    subpath_str,
                    QueryScope {
                        allowed_extensions: &authorized.allowed_extensions,
                        allow_subdirectories: authorized.allow_subdirectories,
                        max_file_bytes: authorized.effective_max_file_bytes,
                    },
                    cancel,
                )?,
                None => CodeGraphStatusReport {
                    indexed: false,
                    total_files: 0,
                    total_symbols: 0,
                    total_edges: 0,
                    oversized_files: 0,
                    partial_coverage: false,
                    last_indexed_at: None,
                    last_run_id: None,
                    languages: BTreeMap::new(),
                },
            };
            let text = sanitize_terminal_text(&format_status_report(&status));
            Ok((
                text.clone(),
                json!({
                    "op": "index",
                    "mode": "status",
                    "status": status,
                    "text": text,
                }),
            ))
        }

        CodeGraphMode::Query => {
            let inferred_kind = infer_query_kind(raw_mode, args.kind.as_deref())?;
            let max_results = args
                .limit
                .unwrap_or(DEFAULT_MAX_QUERY_RESULTS)
                .clamp(1, HARD_MAX_QUERY_RESULTS);
            let query = CodeGraphQuery {
                query: args.query.unwrap_or_default(),
                kind: inferred_kind,
                path_prefix: requested_subpath.map(|path| path.as_str().to_owned()),
                language: args.language,
                limit: Some(max_results),
            };
            let result = match BeadsCodeGraphStore::open_readonly(workspace_dir)? {
                Some(store) => store.query_with_scope_and_cancel(
                    &query,
                    max_results,
                    QueryScope {
                        allowed_extensions: &authorized.allowed_extensions,
                        allow_subdirectories: authorized.allow_subdirectories,
                        max_file_bytes: authorized.effective_max_file_bytes,
                    },
                    cancel,
                )?,
                None => CodeGraphQueryResult {
                    indexed: false,
                    query: sanitize_single_line(&query.query, 512),
                    kind: query.kind,
                    files: Vec::new(),
                    symbols: Vec::new(),
                    edges: Vec::new(),
                    truncated: false,
                },
            };
            let text = sanitize_terminal_text(&format_query_result(&result));
            Ok((
                text.clone(),
                json!({
                    "op": "index",
                    "mode": "query",
                    "result": result,
                    "text": text,
                }),
            ))
        }
    }
}

fn parse_optional_subpath(raw: Option<&str>) -> Result<Option<RelativeResourcePath>, SdkError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => {
            let parsed = RelativeResourcePath::parse(value).map_err(|err| {
                SdkError::InvalidArgument(format!("invalid `subpath` for beads `index`: {err}"))
            })?;
            Ok((!parsed.is_root()).then_some(parsed))
        }
    }
}

fn infer_query_kind(
    raw_mode: &str,
    explicit_kind: Option<&str>,
) -> Result<CodeGraphQueryKind, SdkError> {
    if let Some(kind_str) = explicit_kind.map(str::trim).filter(|val| !val.is_empty()) {
        return Ok(CodeGraphQueryKind::parse(kind_str)?);
    }
    let inferred = match raw_mode.trim().to_ascii_lowercase().as_str() {
        "symbol" | "symbols" => CodeGraphQueryKind::Symbol,
        "import" | "imports" => CodeGraphQueryKind::Import,
        "file" | "files" => CodeGraphQueryKind::File,
        _ => CodeGraphQueryKind::All,
    };
    Ok(inferred)
}

fn format_index_report(report: &CodeGraphIndexReport) -> String {
    let coverage = if report.partial_coverage {
        "partial"
    } else {
        "complete"
    };
    let mut lines = vec![
        format!(
            "Code graph index ({}): run {}",
            report.mode.as_str(),
            report.run_id
        ),
        format!("Files scanned: {}", report.files_scanned),
        format!("Files added: {}", report.files_added),
        format!("Files changed: {}", report.files_changed),
        format!("Files removed: {}", report.files_removed),
        format!(
            "Files skipped (mtime/hash/oversized): {}/{}/{}",
            report.files_skipped_mtime, report.files_skipped_hash, report.files_skipped_oversized
        ),
        format!("Symlinks skipped: {}", report.symlinks_skipped),
        format!(
            "Extracted symbols/edges: {}/{}",
            report.symbols_indexed, report.edges_indexed
        ),
        format!("Coverage: {coverage}"),
        format!("Indexed at: {}", report.indexed_at),
    ];
    for warning in &report.warnings {
        lines.push(format!("Warning: {warning}"));
    }
    lines.join("\n")
}

fn format_status_report(status: &CodeGraphStatusReport) -> String {
    if !status.indexed {
        return "Code graph index is not initialized yet. Run `beads` with `op: \"index\"` to build it."
            .to_owned();
    }
    let coverage = if status.partial_coverage {
        "partial"
    } else {
        "complete"
    };
    let mut lines = vec![
        format!("Files indexed: {}", status.total_files),
        format!("Symbols indexed: {}", status.total_symbols),
        format!("Edges indexed: {}", status.total_edges),
        format!("Oversized files: {}", status.oversized_files),
        format!("Coverage: {coverage}"),
    ];
    if let Some(ref ts) = status.last_indexed_at {
        lines.push(format!("Last indexed at: {ts}"));
    }
    if let Some(ref run_id) = status.last_run_id {
        lines.push(format!("Last run: {run_id}"));
    }
    if !status.languages.is_empty() {
        let langs = status
            .languages
            .iter()
            .map(|(lang, count)| format!("{lang}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("Languages: {langs}"));
    }
    lines.join("\n")
}

fn format_query_result(result: &CodeGraphQueryResult) -> String {
    if !result.indexed {
        return "Code graph index is not initialized yet. Run `beads` with `op: \"index\"` first."
            .to_owned();
    }
    let mut lines = Vec::new();
    if !result.symbols.is_empty() {
        lines.push("## Symbols".to_owned());
        for sym in &result.symbols {
            let vis = if sym.visibility.is_empty() {
                String::new()
            } else {
                format!("{} ", sym.visibility)
            };
            lines.push(format!(
                "- {} [{}] {}{} ({}:{})",
                sym.name,
                sym.kind.as_str(),
                vis,
                sym.signature,
                sym.file_path,
                sym.line
            ));
        }
    }
    if !result.edges.is_empty() {
        lines.push("## Imports / Edges".to_owned());
        for edge in &result.edges {
            let resolved = edge
                .resolved_path
                .as_deref()
                .map_or_default(|path| format!(" -> {path}"));
            lines.push(format!(
                "- {}:{} [{}] {}{}",
                edge.source_path,
                edge.line,
                edge.kind.as_str(),
                edge.target,
                resolved
            ));
        }
    }
    if !result.files.is_empty() {
        lines.push("## Files".to_owned());
        for file in &result.files {
            lines.push(format!(
                "- {} [{}] ({} bytes)",
                file.path, file.language, file.size_bytes
            ));
        }
    }
    if lines.is_empty() {
        lines.push(format!("No code-graph matches for `{}`.", result.query));
    } else if result.truncated {
        lines.push("... results truncated to query cap.".to_owned());
    }
    lines.join("\n")
}
