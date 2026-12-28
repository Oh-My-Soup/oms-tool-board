//! Bounded, linear-time language detection and symbol/import extraction for the Beads code graph.
//!
//! All extracted symbol names, signatures, and import targets are capped (`CS-37`) and passed
//! through [`oms_sdk::sanitize_terminal_text`] (`CS-55`) so untrusted source files can never
//! emit terminal escape or bidirectional control sequences.

use std::path::Path;

use oms_sdk::{CancelSignal, sanitize_terminal_text};

use crate::beads::code_graph::{
    CodeGraphEdgeKind, CodeGraphError, CodeGraphSymbolKind, MAX_IMPORT_TARGET_BYTES,
    MAX_SYMBOL_NAME_BYTES,
};

/// Monotonic extractor algorithm version folded into per-file extraction fingerprints.
pub(crate) const CODE_GRAPH_EXTRACTOR_VERSION: u32 = 2;

const BINARY_PROBE_BYTES: usize = 8 * 1024;
const MAX_SIGNATURE_BYTES: usize = 256;
const EXTRACT_CANCEL_CHECK_STRIDE: usize = 256;

/// Extracted symbol prior to database persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtractedSymbol {
    pub(crate) name: String,
    pub(crate) kind: CodeGraphSymbolKind,
    pub(crate) line: usize,
    pub(crate) visibility: String,
    pub(crate) signature: String,
}

/// Extracted import/dependency edge prior to database persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtractedEdge {
    pub(crate) target: String,
    pub(crate) resolved_path: Option<String>,
    pub(crate) kind: CodeGraphEdgeKind,
    pub(crate) line: usize,
}

/// Bounded extraction output for a single source file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ExtractedCodeGraph {
    pub(crate) symbols: Vec<ExtractedSymbol>,
    pub(crate) edges: Vec<ExtractedEdge>,
    pub(crate) symbols_truncated: bool,
    pub(crate) edges_truncated: bool,
}

/// Sanitize and collapse an untrusted single-line identifier or path for terminal-safe output.
pub(crate) fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let cleaned = sanitize_terminal_text(raw);
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_utf8_bytes(&collapsed, max_bytes)
}

/// Sanitize a workspace-relative path for terminal-safe output while preserving path structure.
pub(crate) fn sanitize_path_display(raw: &str) -> String {
    let cleaned = sanitize_terminal_text(raw);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        if ch == '\n' || ch == '\t' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Classify a workspace-relative file path into a canonical lowercase language tag.
pub(crate) fn language_for_path(rel_path: &str) -> String {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("ts" | "tsx" | "mts" | "cts") => "typescript".to_owned(),
        Some("js" | "jsx" | "mjs" | "cjs") => "javascript".to_owned(),
        Some("py" | "pyi") => "python".to_owned(),
        Some("rs") => "rust".to_owned(),
        Some("go") => "go".to_owned(),
        Some("java") => "java".to_owned(),
        Some("kt" | "kts") => "kotlin".to_owned(),
        Some("c") => "c".to_owned(),
        Some("cc" | "cpp" | "cxx" | "hpp" | "hh" | "h") => "cpp".to_owned(),
        Some("cs") => "csharp".to_owned(),
        Some("rb") => "ruby".to_owned(),
        Some("php") => "php".to_owned(),
        Some("swift") => "swift".to_owned(),
        Some("sh" | "bash" | "zsh") => "shell".to_owned(),
        Some("json") => "json".to_owned(),
        Some("yaml" | "yml") => "yaml".to_owned(),
        Some("toml") => "toml".to_owned(),
        Some("md" | "mdx") => "markdown".to_owned(),
        Some("html" | "htm") => "html".to_owned(),
        Some("css" | "scss" | "sass") => "css".to_owned(),
        Some("sql") => "sql".to_owned(),
        Some(other) => sanitize_single_line(other, 32),
        None => "text".to_owned(),
    }
}

/// Extract symbols and import/module edges from a source file within strict per-file caps,
/// polling `cancel` every [`EXTRACT_CANCEL_CHECK_STRIDE`] lines so large files abort cleanly.
pub(crate) fn extract_symbols_and_edges_cancellable(
    rel_path: &str,
    language: &str,
    bytes: &[u8],
    max_symbols: usize,
    max_edges: usize,
    cancel: &CancelSignal,
) -> Result<ExtractedCodeGraph, CodeGraphError> {
    if cancel.is_cancelled() {
        return Err(CodeGraphError::Cancelled);
    }
    let probe_len = bytes.len().min(BINARY_PROBE_BYTES);
    if bytes
        .get(..probe_len)
        .is_some_and(|prefix| prefix.contains(&0))
    {
        return Ok(ExtractedCodeGraph::default());
    }
    let Ok(source) = std::str::from_utf8(bytes) else {
        return Ok(ExtractedCodeGraph::default());
    };

    let mut out = ExtractedCodeGraph::default();
    let mut collector = Collector {
        out: &mut out,
        rel_path,
        max_symbols,
        max_edges,
    };

    match language {
        "rust" => extract_rust(source, &mut collector, cancel)?,
        "typescript" | "javascript" => extract_ts_js(source, &mut collector, cancel)?,
        "python" => extract_python(source, &mut collector, cancel)?,
        "go" => extract_go(source, &mut collector, cancel)?,
        "c" | "cpp" => extract_c_cpp(source, &mut collector, cancel)?,
        "java" | "kotlin" | "csharp" | "swift" => {
            extract_jvm_or_c_family(source, &mut collector, cancel)?;
        }
        _ => {}
    }

    Ok(out)
}

struct Collector<'a> {
    out: &'a mut ExtractedCodeGraph,
    rel_path: &'a str,
    max_symbols: usize,
    max_edges: usize,
}

impl Collector<'_> {
    fn push_symbol(
        &mut self,
        raw_name: &str,
        kind: CodeGraphSymbolKind,
        line: usize,
        visibility: &str,
        raw_sig: &str,
    ) {
        let name = sanitize_single_line(raw_name, MAX_SYMBOL_NAME_BYTES);
        if name.is_empty() {
            return;
        }
        if self.out.symbols.len() >= self.max_symbols {
            self.out.symbols_truncated = true;
            return;
        }
        let vis = sanitize_single_line(visibility, 32);
        let signature = sanitize_single_line(raw_sig, MAX_SIGNATURE_BYTES);
        self.out.symbols.push(ExtractedSymbol {
            name,
            kind,
            line,
            visibility: vis,
            signature,
        });
    }

    fn push_edge(
        &mut self,
        raw_target: &str,
        kind: CodeGraphEdgeKind,
        line: usize,
        resolved_override: Option<String>,
    ) {
        let target = sanitize_single_line(raw_target, MAX_IMPORT_TARGET_BYTES);
        if target.is_empty() {
            return;
        }
        if self.out.edges.len() >= self.max_edges {
            self.out.edges_truncated = true;
            return;
        }
        let resolved_path = resolved_override
            .or_else(|| resolve_relative_import(self.rel_path, &target))
            .map(|path| sanitize_path_display(&path))
            .filter(|path| !path.is_empty());
        self.out.edges.push(ExtractedEdge {
            target,
            resolved_path,
            kind,
            line,
        });
    }
}

fn check_extract_cancel(idx: usize, cancel: &CancelSignal) -> Result<(), CodeGraphError> {
    if idx.is_multiple_of(EXTRACT_CANCEL_CHECK_STRIDE) && cancel.is_cancelled() {
        return Err(CodeGraphError::Cancelled);
    }
    Ok(())
}

fn extract_rust(
    source: &str,
    collector: &mut Collector<'_>,
    cancel: &CancelSignal,
) -> Result<(), CodeGraphError> {
    let mut in_block_comment = false;
    let mut pending_use: Option<(usize, String)> = None;

    for (idx, raw_line) in source.lines().enumerate() {
        check_extract_cancel(idx, cancel)?;
        let line_no = idx.saturating_add(1);
        let stripped = strip_c_style_comments(raw_line, &mut in_block_comment);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some((start_line, mut acc)) = pending_use.take() {
            acc.push(' ');
            acc.push_str(trimmed);
            if let Some(stmt_end) = acc.find(';') {
                if let Some(use_expr) = acc.get(..stmt_end) {
                    emit_rust_use_edges(use_expr, start_line, collector);
                }
            } else if acc.len() < 2048 {
                pending_use = Some((start_line, acc));
            }
            continue;
        }

        if trimmed.starts_with('#') {
            continue;
        }

        let (visibility, rest) = strip_rust_visibility(trimmed);

        if let Some(use_body) = rest.strip_prefix("use ") {
            if let Some(semi) = use_body.find(';') {
                if let Some(use_expr) = use_body.get(..semi) {
                    emit_rust_use_edges(use_expr, line_no, collector);
                }
            } else {
                pending_use = Some((line_no, use_body.to_owned()));
            }
            continue;
        }

        if let Some(extern_crate) = rest.strip_prefix("extern crate ") {
            if let Some(crate_name) = leading_ident(extern_crate) {
                collector.push_edge(crate_name, CodeGraphEdgeKind::Import, line_no, None);
            }
            continue;
        }

        if let Some(macro_rest) = rest.strip_prefix("macro_rules!") {
            if let Some(name) = leading_ident(macro_rest.trim_start()) {
                collector.push_symbol(name, CodeGraphSymbolKind::Macro, line_no, visibility, rest);
            }
            continue;
        }

        if let Some(mod_rest) = rest.strip_prefix("mod ") {
            if let Some(mod_name) = leading_ident(mod_rest.trim_start()) {
                collector.push_symbol(
                    mod_name,
                    CodeGraphSymbolKind::Module,
                    line_no,
                    visibility,
                    rest,
                );
                if mod_rest.contains(';') && !mod_rest.contains('{') {
                    let resolved = resolve_rust_mod_path(collector.rel_path, mod_name);
                    collector.push_edge(mod_name, CodeGraphEdgeKind::Module, line_no, resolved);
                }
            }
            continue;
        }

        let after_quals = strip_rust_fn_qualifiers(rest);
        let item = if let Some(body) = after_quals.strip_prefix("fn ") {
            Some((CodeGraphSymbolKind::Function, body))
        } else if let Some(body) = rest.strip_prefix("struct ") {
            Some((CodeGraphSymbolKind::Struct, body))
        } else if let Some(body) = rest.strip_prefix("enum ") {
            Some((CodeGraphSymbolKind::Enum, body))
        } else if let Some(body) = rest
            .strip_prefix("trait ")
            .or_else(|| rest.strip_prefix("unsafe trait "))
        {
            Some((CodeGraphSymbolKind::Trait, body))
        } else if let Some(body) = rest.strip_prefix("type ") {
            Some((CodeGraphSymbolKind::TypeAlias, body))
        } else if let Some(body) = rest.strip_prefix("const ") {
            Some((CodeGraphSymbolKind::Const, body))
        } else {
            rest.strip_prefix("static ")
                .map(|body| (CodeGraphSymbolKind::Static, body))
        };

        if let Some((kind, body)) = item {
            if let Some(name) = leading_ident(body.trim_start()) {
                collector.push_symbol(name, kind, line_no, visibility, rest);
            }
        }
    }
    Ok(())
}

fn emit_rust_use_edges(use_expr: &str, line_no: usize, collector: &mut Collector<'_>) {
    let cleaned = use_expr.trim();
    if cleaned.is_empty() {
        return;
    }
    if let Some((prefix, _)) = cleaned.split_once('{') {
        let base = prefix.trim().trim_end_matches("::").trim();
        if !base.is_empty() {
            collector.push_edge(base, CodeGraphEdgeKind::Import, line_no, None);
            return;
        }
    }
    let without_alias = cleaned
        .split_once(" as ")
        .map_or(cleaned, |(left, _)| left)
        .trim();
    if !without_alias.is_empty() {
        collector.push_edge(without_alias, CodeGraphEdgeKind::Import, line_no, None);
    }
}

fn strip_rust_visibility(line: &str) -> (&str, &str) {
    if let Some(after_pub) = line.strip_prefix("pub") {
        if let Some(rest) = after_pub.strip_prefix(' ') {
            return ("pub", rest.trim_start());
        }
        if let Some(paren_rest) = after_pub.strip_prefix('(') {
            if let Some(close_idx) = paren_rest.find(')') {
                let vis_end = 4_usize.saturating_add(close_idx).saturating_add(1);
                if let (Some(vis), Some(rem)) = (line.get(..vis_end), line.get(vis_end..)) {
                    return (vis, rem.trim_start());
                }
            }
        }
    }
    ("", line)
}

fn strip_rust_fn_qualifiers(mut rest: &str) -> &str {
    loop {
        if let Some(next) = rest.strip_prefix("async ") {
            rest = next.trim_start();
        } else if let Some(next) = rest.strip_prefix("const ") {
            if next.trim_start().starts_with("fn ") || next.trim_start().starts_with("unsafe ") {
                rest = next.trim_start();
            } else {
                break;
            }
        } else if let Some(next) = rest.strip_prefix("unsafe ") {
            rest = next.trim_start();
        } else if let Some(next) = rest.strip_prefix("extern ") {
            let trimmed = next.trim_start();
            if let Some(after_quote) = trimmed.strip_prefix('"') {
                if let Some((_, after_abi)) = after_quote.split_once('"') {
                    rest = after_abi.trim_start();
                    continue;
                }
            }
            rest = trimmed;
        } else {
            break;
        }
    }
    rest
}

fn resolve_rust_mod_path(rel_path: &str, mod_name: &str) -> Option<String> {
    let parent = parent_posix_dir(rel_path);
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let stem = file_name.strip_suffix(".rs")?;
    let base_dir = if stem == "lib" || stem == "main" || stem == "mod" {
        parent.to_owned()
    } else if parent.is_empty() {
        stem.to_owned()
    } else {
        format!("{parent}/{stem}")
    };
    let candidate = if base_dir.is_empty() {
        format!("{mod_name}.rs")
    } else {
        format!("{base_dir}/{mod_name}.rs")
    };
    normalize_confined_posix(&candidate)
}

fn extract_ts_js(
    source: &str,
    collector: &mut Collector<'_>,
    cancel: &CancelSignal,
) -> Result<(), CodeGraphError> {
    let mut in_block_comment = false;

    for (idx, raw_line) in source.lines().enumerate() {
        check_extract_cancel(idx, cancel)?;
        let line_no = idx.saturating_add(1);
        let stripped = strip_c_style_comments(raw_line, &mut in_block_comment);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Static ES imports & re-exports
        if trimmed.starts_with("import ") || trimmed.starts_with("import{") {
            if let Some(specifier) =
                extract_from_clause_string(trimmed).or_else(|| extract_first_quoted_string(trimmed))
            {
                collector.push_edge(&specifier, CodeGraphEdgeKind::Import, line_no, None);
            }
            continue;
        }
        if trimmed.starts_with("export ") && trimmed.contains(" from ") {
            if let Some(specifier) = extract_from_clause_string(trimmed) {
                collector.push_edge(&specifier, CodeGraphEdgeKind::ReExport, line_no, None);
            }
        }
        if let Some(req_target) = extract_require_target(trimmed) {
            collector.push_edge(&req_target, CodeGraphEdgeKind::Require, line_no, None);
        }

        let (visibility, mut rest) = if let Some(after) = trimmed.strip_prefix("export ") {
            let after_default = after.strip_prefix("default ").unwrap_or(after).trim_start();
            ("export", after_default)
        } else {
            ("", trimmed)
        };
        if let Some(after) = rest.strip_prefix("declare ") {
            rest = after.trim_start();
        }
        if let Some(after) = rest.strip_prefix("abstract ") {
            rest = after.trim_start();
        }
        if let Some(after) = rest.strip_prefix("async ") {
            rest = after.trim_start();
        }

        let item = if let Some(body) = rest.strip_prefix("function ") {
            Some((CodeGraphSymbolKind::Function, body.trim_start_matches('*')))
        } else if let Some(body) = rest.strip_prefix("class ") {
            Some((CodeGraphSymbolKind::Class, body))
        } else if let Some(body) = rest.strip_prefix("interface ") {
            Some((CodeGraphSymbolKind::Interface, body))
        } else if let Some(body) = rest.strip_prefix("type ") {
            Some((CodeGraphSymbolKind::TypeAlias, body))
        } else if let Some(body) = rest.strip_prefix("enum ") {
            Some((CodeGraphSymbolKind::Enum, body))
        } else if let Some(body) = rest
            .strip_prefix("const ")
            .or_else(|| rest.strip_prefix("let "))
            .or_else(|| rest.strip_prefix("var "))
        {
            if !visibility.is_empty() || body.contains("=>") {
                Some((CodeGraphSymbolKind::Const, body))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((kind, body)) = item {
            if let Some(name) = leading_ident(body.trim_start()) {
                collector.push_symbol(name, kind, line_no, visibility, trimmed);
            }
        }
    }
    Ok(())
}

fn extract_python(
    source: &str,
    collector: &mut Collector<'_>,
    cancel: &CancelSignal,
) -> Result<(), CodeGraphError> {
    for (idx, raw_line) in source.lines().enumerate() {
        check_extract_cancel(idx, cancel)?;
        let line_no = idx.saturating_add(1);
        let code = raw_line
            .split_once('#')
            .map_or(raw_line, |(left, _)| left)
            .trim();
        if code.is_empty() {
            continue;
        }
        if let Some(after_from) = code.strip_prefix("from ") {
            if let Some((module_part, _)) = after_from.split_once(" import ") {
                let target = module_part.trim();
                if !target.is_empty() {
                    collector.push_edge(target, CodeGraphEdgeKind::Import, line_no, None);
                }
            }
            continue;
        }
        if let Some(after_import) = code.strip_prefix("import ") {
            for item in after_import.split(',') {
                let target = item
                    .split_once(" as ")
                    .map_or(item, |(left, _)| left)
                    .trim();
                if !target.is_empty() {
                    collector.push_edge(target, CodeGraphEdgeKind::Import, line_no, None);
                }
            }
            continue;
        }
        if let Some(body) = code
            .strip_prefix("def ")
            .or_else(|| code.strip_prefix("async def "))
        {
            if let Some(name) = leading_ident(body.trim_start()) {
                let vis = if name.starts_with('_') {
                    "private"
                } else {
                    "public"
                };
                collector.push_symbol(name, CodeGraphSymbolKind::Function, line_no, vis, code);
            }
            continue;
        }
        if let Some(body) = code.strip_prefix("class ") {
            if let Some(name) = leading_ident(body.trim_start()) {
                let vis = if name.starts_with('_') {
                    "private"
                } else {
                    "public"
                };
                collector.push_symbol(name, CodeGraphSymbolKind::Class, line_no, vis, code);
            }
        }
    }
    Ok(())
}

fn extract_go(
    source: &str,
    collector: &mut Collector<'_>,
    cancel: &CancelSignal,
) -> Result<(), CodeGraphError> {
    let mut in_block_comment = false;
    let mut in_import_block = false;

    for (idx, raw_line) in source.lines().enumerate() {
        check_extract_cancel(idx, cancel)?;
        let line_no = idx.saturating_add(1);
        let stripped = strip_c_style_comments(raw_line, &mut in_block_comment);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }

        if in_import_block {
            if trimmed.starts_with(')') {
                in_import_block = false;
                continue;
            }
            if let Some(target) = extract_first_quoted_string(trimmed) {
                collector.push_edge(&target, CodeGraphEdgeKind::Import, line_no, None);
            }
            continue;
        }

        if let Some(after_import) = trimmed.strip_prefix("import ") {
            let body = after_import.trim();
            if body.starts_with('(') {
                if !body.contains(')') {
                    in_import_block = true;
                } else if let Some(target) = extract_first_quoted_string(body) {
                    collector.push_edge(&target, CodeGraphEdgeKind::Import, line_no, None);
                }
            } else if let Some(target) = extract_first_quoted_string(body) {
                collector.push_edge(&target, CodeGraphEdgeKind::Import, line_no, None);
            }
            continue;
        }

        if let Some(after_func) = trimmed.strip_prefix("func ") {
            let body = after_func.trim_start();
            let (kind, name_source) = if let Some(after_open) = body.strip_prefix('(') {
                match after_open.split_once(')') {
                    Some((_, after_recv)) => (CodeGraphSymbolKind::Method, after_recv.trim_start()),
                    None => continue,
                }
            } else {
                (CodeGraphSymbolKind::Function, body)
            };
            if let Some(name) = leading_ident(name_source) {
                let vis = go_visibility(name);
                collector.push_symbol(name, kind, line_no, vis, trimmed);
            }
            continue;
        }

        if let Some(after_type) = trimmed.strip_prefix("type ") {
            if let Some(name) = leading_ident(after_type.trim_start()) {
                let kind = if after_type.contains("interface") {
                    CodeGraphSymbolKind::Interface
                } else if after_type.contains("struct") {
                    CodeGraphSymbolKind::Struct
                } else {
                    CodeGraphSymbolKind::TypeAlias
                };
                collector.push_symbol(name, kind, line_no, go_visibility(name), trimmed);
            }
        }
    }
    Ok(())
}

fn go_visibility(name: &str) -> &'static str {
    if name.chars().next().is_some_and(char::is_uppercase) {
        "exported"
    } else {
        "package"
    }
}

fn extract_c_cpp(
    source: &str,
    collector: &mut Collector<'_>,
    cancel: &CancelSignal,
) -> Result<(), CodeGraphError> {
    let mut in_block_comment = false;

    for (idx, raw_line) in source.lines().enumerate() {
        check_extract_cancel(idx, cancel)?;
        let line_no = idx.saturating_add(1);
        let stripped = strip_c_style_comments(raw_line, &mut in_block_comment);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(after_inc) = trimmed.strip_prefix("#include") {
            let body = after_inc.trim();
            let target = body
                .strip_prefix('"')
                .and_then(|rest| rest.split_once('"').map(|(inner, _)| inner))
                .or_else(|| {
                    body.strip_prefix('<')
                        .and_then(|rest| rest.split_once('>').map(|(inner, _)| inner))
                });
            if let Some(header) = target {
                let resolved = if body.starts_with('"') {
                    resolve_relative_import(collector.rel_path, &format!("./{header}"))
                } else {
                    None
                };
                collector.push_edge(header, CodeGraphEdgeKind::Include, line_no, resolved);
            }
            continue;
        }

        if let Some(after_def) = trimmed.strip_prefix("#define ") {
            if let Some(name) = leading_ident(after_def.trim_start()) {
                collector.push_symbol(name, CodeGraphSymbolKind::Macro, line_no, "", trimmed);
            }
            continue;
        }

        let item = if let Some(body) = trimmed.strip_prefix("struct ") {
            Some((CodeGraphSymbolKind::Struct, body))
        } else if let Some(body) = trimmed.strip_prefix("class ") {
            Some((CodeGraphSymbolKind::Class, body))
        } else if let Some(body) = trimmed.strip_prefix("enum ") {
            Some((
                CodeGraphSymbolKind::Enum,
                body.strip_prefix("class ").unwrap_or(body),
            ))
        } else {
            trimmed
                .strip_prefix("namespace ")
                .map(|body| (CodeGraphSymbolKind::Namespace, body))
        };

        if let Some((kind, body)) = item {
            if let Some(name) = leading_ident(body.trim_start()) {
                collector.push_symbol(name, kind, line_no, "", trimmed);
            }
        }
    }
    Ok(())
}

fn extract_jvm_or_c_family(
    source: &str,
    collector: &mut Collector<'_>,
    cancel: &CancelSignal,
) -> Result<(), CodeGraphError> {
    let mut in_block_comment = false;

    for (idx, raw_line) in source.lines().enumerate() {
        check_extract_cancel(idx, cancel)?;
        let line_no = idx.saturating_add(1);
        let stripped = strip_c_style_comments(raw_line, &mut in_block_comment);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(after_imp) = trimmed
            .strip_prefix("import ")
            .or_else(|| trimmed.strip_prefix("using "))
        {
            let target = after_imp.trim().trim_end_matches(';').trim();
            if !target.is_empty() {
                collector.push_edge(target, CodeGraphEdgeKind::Import, line_no, None);
            }
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        for (pos, token) in tokens.iter().enumerate() {
            let kind = match *token {
                "class" => Some(CodeGraphSymbolKind::Class),
                "interface" | "protocol" => Some(CodeGraphSymbolKind::Interface),
                "enum" => Some(CodeGraphSymbolKind::Enum),
                "struct" => Some(CodeGraphSymbolKind::Struct),
                "func" | "fun" => Some(CodeGraphSymbolKind::Function),
                _ => None,
            };
            if let Some(sym_kind) = kind {
                if let Some(next_tok) = tokens.get(pos.saturating_add(1)) {
                    if let Some(name) = leading_ident(next_tok) {
                        let vis = tokens
                            .first()
                            .copied()
                            .filter(|tok| {
                                matches!(*tok, "public" | "private" | "protected" | "internal")
                            })
                            .unwrap_or("");
                        collector.push_symbol(name, sym_kind, line_no, vis, trimmed);
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

fn strip_c_style_comments(line: &str, in_block_comment: &mut bool) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut in_string: Option<char> = None;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if *in_block_comment {
            if ch == '*' && chars.peek() == Some(&'/') {
                chars.next();
                *in_block_comment = false;
            }
            continue;
        }
        if let Some(quote) = in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_string = None;
            }
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'/') {
            break;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            *in_block_comment = true;
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_string = Some(ch);
        }
        out.push(ch);
    }
    out
}

fn leading_ident(input: &str) -> Option<&str> {
    let mut end = 0_usize;
    for (idx, ch) in input.char_indices() {
        let valid = if idx == 0 {
            ch.is_ascii_alphabetic() || ch == '_' || ch == '$'
        } else {
            ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
        };
        if valid {
            end = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    if end == 0 { None } else { input.get(..end) }
}

fn extract_from_clause_string(line: &str) -> Option<String> {
    let (_, after_from) = line.split_once(" from ")?;
    extract_first_quoted_string(after_from)
}

fn extract_require_target(line: &str) -> Option<String> {
    let (_, after_req) = line.split_once("require(")?;
    extract_first_quoted_string(after_req)
}

fn extract_first_quoted_string(input: &str) -> Option<String> {
    let mut chars = input.chars();
    let quote = chars.find(|ch| *ch == '"' || *ch == '\'')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in chars {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return (!out.is_empty()).then_some(out);
        }
        out.push(ch);
    }
    None
}

fn parent_posix_dir(rel_path: &str) -> &str {
    match rel_path.rsplit_once('/') {
        Some((parent, _)) => parent,
        None => "",
    }
}

fn resolve_relative_import(rel_path: &str, target: &str) -> Option<String> {
    if !(target.starts_with("./") || target.starts_with("../")) {
        return None;
    }
    let parent = parent_posix_dir(rel_path);
    let combined = if parent.is_empty() {
        target.to_owned()
    } else {
        format!("{parent}/{target}")
    };
    normalize_confined_posix(&combined)
}

/// Normalize a workspace-relative POSIX path without ever allowing `..` to escape root.
fn normalize_confined_posix(raw: &str) -> Option<String> {
    let slash_normalized = raw.replace('\\', "/");
    let mut segments: Vec<&str> = Vec::new();
    for segment in slash_normalized.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            normal => segments.push(normal),
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = 0_usize;
    for (idx, ch) in input.char_indices() {
        let next = idx.saturating_add(ch.len_utf8());
        if next > max_bytes {
            break;
        }
        end = next;
    }
    input.get(..end).unwrap_or("").to_owned()
}

#[cfg(test)]
mod tests {
    use std::{fmt::Write, thread};

    use super::*;

    #[test]
    fn extract_symbols_and_edges_aborts_cleanly_when_cancelled_pre_or_mid_loop() {
        let (tx, rx) = CancelSignal::channel();
        assert!(tx.send(true).is_ok());
        let pre = extract_symbols_and_edges_cancellable(
            "src/lib.rs",
            "rust",
            b"pub fn alpha() {}\n",
            64,
            64,
            &rx,
        );
        assert!(matches!(pre, Err(CodeGraphError::Cancelled)));

        // Construct a large source file so extraction spans hundreds of stride checkpoints while a
        // peer thread flips the `CancelSignal` mid-extraction.
        let mut huge = String::with_capacity(4 * 1024 * 1024);
        for line_idx in 0..120_000_usize {
            assert!(writeln!(huge, "pub fn sym_{line_idx}() {{}}").is_ok());
        }
        let (mid_tx, mid_rx) = CancelSignal::channel();
        let flipper = thread::spawn(move || {
            thread::yield_now();
            let _ignored = mid_tx.send(true);
        });
        let res = extract_symbols_and_edges_cancellable(
            "src/huge.rs",
            "rust",
            huge.as_bytes(),
            120_000,
            64,
            &mid_rx,
        );
        assert!(flipper.join().is_ok());
        assert!(
            matches!(res, Err(CodeGraphError::Cancelled)),
            "in-flight cancellation during large-file extraction must return Cancelled, got {res:?}"
        );
    }
}
