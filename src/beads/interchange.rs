//! Crash-safe atomic JSONL export/import and deterministic three-way/LWW merge for Beads.

mod journal;
mod merge;
mod preserve;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use oms_platform_fs_safe::{ConfinedRoot, FsSafeError};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub use self::journal::BEADS_INTERCHANGE_JOURNAL_FILE;
use self::{
    journal::publish_interchange_snapshot,
    merge::{
        advance_issue_seq_past_imported, reconcile_dependencies_in_tx, upsert_merged_issue,
        upsert_merged_memory,
    },
};
pub(super) use self::{
    journal::{ensure_native_beads_gitignore, recover_interchange_publication},
    preserve::keep_foreign_data,
};
use crate::beads::{
    error::BeadsError,
    issue::{BeadsDependency, BeadsIssueStatus, BeadsIssueType, MAX_BODY_BYTES, MAX_TITLE_BYTES},
    memory::BeadsMemory,
    repository::BeadsRepository,
    timestamp::parse_iso_timestamp_ms,
};

/// Canonical JSONL filename for exported issues inside `.beads/`.
pub const BEADS_ISSUES_JSONL_FILE: &str = "issues.jsonl";

/// Canonical JSONL filename for exported project memories inside `.beads/`.
pub const BEADS_MEMORIES_JSONL_FILE: &str = "oms-memories.jsonl";

/// Maximum byte size accepted for any single JSONL snapshot file (`16 MiB`, `CS-37`).
pub const MAX_INTERCHANGE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum JSONL records accepted per snapshot file (`CS-37`).
pub const MAX_INTERCHANGE_RECORDS: usize = 100_000;

const INTERCHANGE_IMPORTED_KEY: &str = "interchange_imported";
const FALLBACK_TIMESTAMP: &str = "1970-01-01T00:00:00.000Z";
const MAX_ISSUE_ID_BYTES: usize = 255;
const MAX_MEMORY_BYTES: usize = 64 * 1024;
const MAX_MEMORY_KEY_BYTES: usize = 255;
/// Skipped records that a report describes. It only counts the others.
const MAX_IMPORT_WARNINGS: usize = 20;

/// Deterministic JSONL snapshot of a [`BeadsRepository`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsInterchangeSnapshot {
    pub issues_jsonl: String,
    pub memories_jsonl: String,
}

/// Summary of state changes applied during a JSONL interchange merge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsMergeReport {
    pub issues_updated: usize,
    pub dependencies_changed: usize,
    pub dependency_conflicts: usize,
    pub memories_updated: usize,
    /// Issues that OMS cannot store, such as one with a status that only another program has.
    #[serde(default)]
    pub issues_skipped: usize,
    /// Which issues were skipped and why, up to a limit.
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IssueRecord {
    id: String,
    #[serde(default = "default_rev")]
    rev: u64,
    title: String,
    #[serde(default = "default_status")]
    status: String,
    #[serde(default = "default_priority")]
    priority: u8,
    #[serde(default = "default_issue_type")]
    issue_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    assignee: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dependencies: Vec<BeadsDependency>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    design: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acceptance_criteria: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notes: Option<String>,
    #[serde(default = "default_timestamp")]
    created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_by: Option<String>,
    #[serde(default)]
    updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    closed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    close_reason: Option<String>,
    /// Fields of other programs.
    #[serde(flatten)]
    extra: Map<String, Value>,
}

fn default_rev() -> u64 {
    1
}

fn default_status() -> String {
    "open".to_owned()
}

fn default_priority() -> u8 {
    2
}

fn default_issue_type() -> String {
    "task".to_owned()
}

fn default_timestamp() -> String {
    FALLBACK_TIMESTAMP.to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedIssue {
    id: String,
    rev: u64,
    title: String,
    status: BeadsIssueStatus,
    priority: u8,
    issue_type: BeadsIssueType,
    assignee: String,
    parent_id: Option<String>,
    description: String,
    design: String,
    acceptance_criteria: String,
    notes: String,
    created_at: String,
    created_by: String,
    updated_at: String,
    started_at: Option<String>,
    closed_at: Option<String>,
    close_reason: String,
    dependencies: Vec<DepRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DepRow {
    issue_id: String,
    depends_on_id: String,
    dep_type: String,
    created_at: String,
    created_by: String,
}

impl NormalizedIssue {
    /// Canonical deterministic conflict tie-breaker independent of dependencies or `rev`.
    fn conflict_key(&self) -> String {
        serde_json::json!([
            &self.id,
            &self.title,
            self.status.as_str(),
            self.priority,
            self.issue_type.as_str(),
            &self.assignee,
            self.parent_id.as_deref().unwrap_or(""),
            &self.description,
            &self.design,
            &self.acceptance_criteria,
            &self.notes,
            &self.created_at,
            &self.created_by,
            self.started_at.as_deref().unwrap_or(""),
            self.closed_at.as_deref().unwrap_or(""),
            &self.close_reason,
        ])
        .to_string()
    }

    fn content_matches(&self, other: &Self) -> bool {
        self.conflict_key() == other.conflict_key() && self.updated_at == other.updated_at
    }
}

impl BeadsRepository {
    /// Serialize all issues, dependencies, and memories into deterministic JSONL without mutating
    /// disk state.
    pub fn snapshot_interchange(&self) -> Result<BeadsInterchangeSnapshot, BeadsError> {
        let guard = self.lock_conn()?;
        build_snapshot_from_conn(&guard)
    }

    /// Crash-safely export `.beads/issues.jsonl` and `.beads/oms-memories.jsonl` atomically
    /// coordinated with SQLite metadata.
    pub fn export_jsonl(&self) -> Result<BeadsInterchangeSnapshot, BeadsError> {
        let mut guard = self.lock_conn()?;
        let snapshot = {
            let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let snap = build_snapshot_from_conn(&tx)?;
            let published = publish_interchange_snapshot(&tx, self.beads_dir(), snap, "")?;
            tx.commit()?;
            published
        };
        let cleanup_tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        recover_interchange_publication(&cleanup_tx, self.beads_dir())?;
        cleanup_tx.commit()?;
        Ok(snapshot)
    }

    /// Read `.beads/issues.jsonl` and `.beads/oms-memories.jsonl` (if present) and merge them
    /// deterministically into SQLite.
    pub fn import_jsonl_files(&self) -> Result<BeadsMergeReport, BeadsError> {
        let issues_jsonl = read_bounded_optional_file(self.beads_dir(), BEADS_ISSUES_JSONL_FILE)?;
        let memories_jsonl =
            read_bounded_optional_file(self.beads_dir(), BEADS_MEMORIES_JSONL_FILE)?;
        self.merge_interchange(&issues_jsonl, &memories_jsonl)
    }

    /// Deterministically merge incoming JSONL streams into SQLite using LWW by `(id, updated_at)`
    /// plus deterministic conflict tie-breaking and acyclic causal dependency reconciliation, then
    /// atomically publish the consolidated local JSONL snapshots.
    pub fn merge_interchange(
        &self,
        issues_jsonl: &str,
        memories_jsonl: &str,
    ) -> Result<BeadsMergeReport, BeadsError> {
        let remote = BeadsInterchangeSnapshot {
            issues_jsonl: issues_jsonl.to_owned(),
            memories_jsonl: memories_jsonl.to_owned(),
        };
        self.merge_interchange_three_way(None, &remote)
    }

    /// Deterministically merge `remote` against local state with an optional common ancestor
    /// `base` snapshot (three-way merge when `base` is available, falling back cleanly to
    /// timestamp LWW + deterministic tie-breaking on concurrent edits), then atomically publish
    /// the consolidated local JSONL files.
    pub fn merge_interchange_three_way(
        &self,
        base: Option<&BeadsInterchangeSnapshot>,
        remote: &BeadsInterchangeSnapshot,
    ) -> Result<BeadsMergeReport, BeadsError> {
        assert_snapshot_bounds(remote)?;
        let ParsedIssues {
            issues: remote_issues,
            skipped,
            warnings,
        } = parse_issues_jsonl(&remote.issues_jsonl)?;
        let remote_memories = parse_memories_jsonl(&remote.memories_jsonl)?;

        let (base_issues_map, base_memories_map) = match base {
            Some(base_snap) => {
                assert_snapshot_bounds(base_snap)?;
                let base_issues: BTreeMap<String, NormalizedIssue> =
                    parse_issues_jsonl(&base_snap.issues_jsonl)?
                        .issues
                        .into_iter()
                        .map(|issue| (issue.id.clone(), issue))
                        .collect();
                let base_memories: BTreeMap<String, BeadsMemory> =
                    parse_memories_jsonl(&base_snap.memories_jsonl)?
                        .into_iter()
                        .map(|mem| (mem.key.clone(), mem))
                        .collect();
                (base_issues, base_memories)
            }
            None => (BTreeMap::new(), BTreeMap::new()),
        };

        let mut guard = self.lock_conn()?;
        let report = {
            let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut report = BeadsMergeReport {
                issues_skipped: skipped,
                warnings,
                ..BeadsMergeReport::default()
            };

            for incoming in &remote_issues {
                let base_entry = base_issues_map.get(&incoming.id);
                if upsert_merged_issue(&tx, incoming, base_entry)? {
                    report.issues_updated = report.issues_updated.saturating_add(1);
                }
            }

            let incoming_deps: Vec<DepRow> = remote_issues
                .iter()
                .flat_map(|issue| issue.dependencies.iter().cloned())
                .collect();
            let (dep_changes, dep_conflicts) = reconcile_dependencies_in_tx(&tx, &incoming_deps)?;
            report.dependencies_changed = dep_changes;
            report.dependency_conflicts = dep_conflicts;

            for incoming_mem in &remote_memories {
                let base_mem = base_memories_map.get(&incoming_mem.key);
                if upsert_merged_memory(&tx, incoming_mem, base_mem)? {
                    report.memories_updated = report.memories_updated.saturating_add(1);
                }
            }

            advance_issue_seq_past_imported(&tx)?;

            let changed = report.issues_updated > 0
                || report.dependencies_changed > 0
                || report.memories_updated > 0;
            if changed {
                let consolidated = build_snapshot_from_conn(&tx)?;
                publish_interchange_snapshot(
                    &tx,
                    self.beads_dir(),
                    consolidated,
                    &remote.issues_jsonl,
                )?;
            }
            tx.commit()?;
            report
        };

        let cleanup_tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        recover_interchange_publication(&cleanup_tx, self.beads_dir())?;
        cleanup_tx.commit()?;

        Ok(report)
    }
}

/// Import the files of a project that has no database yet. Returns what was skipped and why.
pub(super) fn import_initial_interchange_if_needed(
    tx: &Transaction<'_>,
    beads_dir: &Path,
) -> Result<Vec<String>, BeadsError> {
    let imported: Option<String> = tx
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![INTERCHANGE_IMPORTED_KEY],
            |row| row.get(0),
        )
        .optional()?;
    if imported.is_some() {
        return Ok(Vec::new());
    }

    let mut skipped_issues = Vec::new();
    let issues_jsonl = read_bounded_optional_file(beads_dir, BEADS_ISSUES_JSONL_FILE)?;
    let memories_jsonl = read_bounded_optional_file(beads_dir, BEADS_MEMORIES_JSONL_FILE)?;

    if !issues_jsonl.is_empty() || !memories_jsonl.is_empty() {
        let ParsedIssues {
            issues, warnings, ..
        } = parse_issues_jsonl(&issues_jsonl)?;
        skipped_issues = warnings;
        let memories = parse_memories_jsonl(&memories_jsonl)?;
        for issue in &issues {
            upsert_merged_issue(tx, issue, None)?;
        }
        let all_deps: Vec<DepRow> = issues
            .iter()
            .flat_map(|issue| issue.dependencies.iter().cloned())
            .collect();
        let _ = reconcile_dependencies_in_tx(tx, &all_deps)?;
        for mem in &memories {
            upsert_merged_memory(tx, mem, None)?;
        }
        advance_issue_seq_past_imported(tx)?;
    }

    tx.execute(
        "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, '1')",
        params![INTERCHANGE_IMPORTED_KEY],
    )?;
    Ok(skipped_issues)
}

pub(super) fn assert_snapshot_bounds(
    snapshot: &BeadsInterchangeSnapshot,
) -> Result<(), BeadsError> {
    for (label, content) in [
        (BEADS_ISSUES_JSONL_FILE, &snapshot.issues_jsonl),
        (BEADS_MEMORIES_JSONL_FILE, &snapshot.memories_jsonl),
    ] {
        if content.len() > MAX_INTERCHANGE_BYTES {
            return Err(BeadsError::Interchange(format!(
                "`{label}` exceeds the {MAX_INTERCHANGE_BYTES} byte snapshot limit"
            )));
        }
        let line_count = content
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        if line_count > MAX_INTERCHANGE_RECORDS {
            return Err(BeadsError::Interchange(format!(
                "`{label}` exceeds the {MAX_INTERCHANGE_RECORDS} record snapshot limit"
            )));
        }
    }
    Ok(())
}

fn read_bounded_optional_file(beads_dir: &Path, filename: &str) -> Result<String, BeadsError> {
    let confined = match ConfinedRoot::open(beads_dir) {
        Ok(root) => root,
        Err(FsSafeError::NotFound { .. }) => return Ok(String::new()),
        Err(error) => {
            return Err(BeadsError::Interchange(format!(
                "unable to open `{}` securely: {error}",
                beads_dir.display()
            )));
        }
    };
    let read = match confined.read_file_bounded(filename, MAX_INTERCHANGE_BYTES) {
        Ok(bounded) => bounded,
        Err(FsSafeError::NotFound { .. }) => return Ok(String::new()),
        Err(error) => {
            return Err(BeadsError::Interchange(format!(
                "unable to read `{filename}` securely: {error}"
            )));
        }
    };
    if read.truncated {
        return Err(BeadsError::Interchange(format!(
            "`{filename}` exceeds the {MAX_INTERCHANGE_BYTES} byte import limit"
        )));
    }
    String::from_utf8(read.bytes)
        .map_err(|_| BeadsError::Interchange(format!("`{filename}` is not valid UTF-8")))
}

fn build_snapshot_from_conn(conn: &Connection) -> Result<BeadsInterchangeSnapshot, BeadsError> {
    let issues_jsonl = serialize_issues_from_conn(conn)?;
    let memories_jsonl = serialize_memories_from_conn(conn)?;
    Ok(BeadsInterchangeSnapshot {
        issues_jsonl,
        memories_jsonl,
    })
}

fn serialize_issues_from_conn(conn: &Connection) -> Result<String, BeadsError> {
    let mut dep_stmt = conn.prepare(
        "SELECT issue_id, depends_on_id, type, created_at, created_by
         FROM dependencies
         ORDER BY issue_id ASC, type ASC, depends_on_id ASC",
    )?;
    let dep_rows = dep_stmt
        .query_map([], |row| {
            let created_by: String = row.get(4)?;
            Ok(BeadsDependency {
                issue_id: row.get(0)?,
                depends_on_id: row.get(1)?,
                dep_type: row.get(2)?,
                created_at: row.get(3)?,
                created_by: (!created_by.is_empty()).then_some(created_by),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut deps_by_issue: BTreeMap<String, Vec<BeadsDependency>> = BTreeMap::new();
    for dep in dep_rows {
        deps_by_issue
            .entry(dep.issue_id.clone())
            .or_default()
            .push(dep);
    }

    let mut issue_stmt = conn.prepare(
        "SELECT id, rev, title, description, design, acceptance_criteria, notes,
                status, priority, issue_type, assignee, parent_id,
                created_at, created_by, updated_at, started_at, closed_at, close_reason
         FROM issues
         ORDER BY id ASC",
    )?;
    let raw_issues = issue_stmt
        .query_map([], |row| {
            let non_empty = |text: String| (!text.is_empty()).then_some(text);
            Ok(IssueRecord {
                id: row.get(0)?,
                rev: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                title: row.get(2)?,
                description: non_empty(row.get(3)?),
                design: non_empty(row.get(4)?),
                acceptance_criteria: non_empty(row.get(5)?),
                notes: non_empty(row.get(6)?),
                status: row.get(7)?,
                priority: u8::try_from(row.get::<_, i64>(8)?).unwrap_or(2),
                issue_type: row.get(9)?,
                assignee: non_empty(row.get(10)?),
                parent: row.get(11)?,
                dependencies: Vec::new(),
                created_at: row.get(12)?,
                created_by: non_empty(row.get(13)?),
                updated_at: row.get(14)?,
                started_at: row.get(15)?,
                closed_at: row.get(16)?,
                close_reason: non_empty(row.get(17)?),
                extra: Map::new(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut out = String::new();
    for mut record in raw_issues {
        if let Some(deps) = deps_by_issue.remove(&record.id) {
            record.dependencies = deps;
        }
        out.push_str(&serde_json::to_string(&record)?);
        out.push('\n');
    }
    Ok(out)
}

fn serialize_memories_from_conn(conn: &Connection) -> Result<String, BeadsError> {
    let mut stmt =
        conn.prepare("SELECT key, value, created_at, updated_at FROM memories ORDER BY key ASC")?;
    let rows = stmt
        .query_map([], |row| {
            Ok(BeadsMemory {
                key: row.get(0)?,
                value: row.get(1)?,
                created_at: row.get(2)?,
                updated_at: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut out = String::new();
    for mem in rows {
        out.push_str(&serde_json::to_string(&mem)?);
        out.push('\n');
    }
    Ok(out)
}

fn validate_issue_id(id: &str) -> Result<(), BeadsError> {
    if id.is_empty()
        || id.len() > MAX_ISSUE_ID_BYTES
        || !id.chars().next().is_some_and(|ch| ch.is_ascii_alphabetic())
        || !id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return Err(BeadsError::Interchange(format!("invalid issue id `{id}`")));
    }
    Ok(())
}

fn validate_dep_type_import(raw: &str) -> Result<String, BeadsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_lowercase())
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    {
        return Err(BeadsError::Interchange(format!(
            "invalid dependency type `{raw}`"
        )));
    }
    Ok(trimmed.to_owned())
}

/// The issues of a file that OMS can store, and what it had to skip.
struct ParsedIssues {
    issues: Vec<NormalizedIssue>,
    skipped: usize,
    warnings: Vec<String>,
}

/// One line of an issue file.
struct IssueLine {
    id: String,
    content: IssueContent,
    /// Fields that OMS does not know.
    extra: Map<String, Value>,
}

enum IssueContent {
    Issue(Box<NormalizedIssue>),
    /// The mark of a deleted issue.
    Deleted,
    /// Why OMS cannot store the issue.
    Unsupported(String),
}

/// Read the issues of a file. One that OMS cannot store does not keep the others out, because other
/// Beads programs have more states and types of issues.
fn parse_issues_jsonl(content: &str) -> Result<ParsedIssues, BeadsError> {
    let mut parsed = ParsedIssues {
        issues: Vec::new(),
        skipped: 0,
        warnings: Vec::new(),
    };
    for (line_no, _, fields) in parse_object_lines(content)? {
        let line = read_issue_line(fields, line_no);
        let reason = match line.content {
            IssueContent::Issue(issue) => {
                parsed.issues.push(*issue);
                continue;
            }
            IssueContent::Deleted => continue,
            IssueContent::Unsupported(reason) => reason,
        };
        parsed.skipped = parsed.skipped.saturating_add(1);
        if parsed.warnings.len() < MAX_IMPORT_WARNINGS {
            parsed.warnings.push(format!(
                "Skipped issue `{}` in line {line_no} of `{BEADS_ISSUES_JSONL_FILE}`: {reason}",
                line.id
            ));
        }
    }
    let untold = parsed.skipped.saturating_sub(parsed.warnings.len());
    if untold > 0 {
        parsed
            .warnings
            .push(format!("Skipped {untold} more issue(s)."));
    }
    Ok(parsed)
}

/// The number, the text and the JSON object of each line that is not empty.
fn parse_object_lines(content: &str) -> Result<Vec<(usize, &str, Value)>, BeadsError> {
    if content.len() > MAX_INTERCHANGE_BYTES {
        return Err(BeadsError::Interchange(format!(
            "`{BEADS_ISSUES_JSONL_FILE}` exceeds {MAX_INTERCHANGE_BYTES} bytes"
        )));
    }
    let mut lines = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        if lines.len() >= MAX_INTERCHANGE_RECORDS {
            return Err(BeadsError::Interchange(format!(
                "`{BEADS_ISSUES_JSONL_FILE}` exceeds {MAX_INTERCHANGE_RECORDS} records"
            )));
        }
        let line_no = idx.saturating_add(1);
        let fields: Map<String, Value> = serde_json::from_str(text).map_err(|error| {
            BeadsError::Interchange(format!(
                "`{BEADS_ISSUES_JSONL_FILE}` line {line_no} is invalid JSON: {error}"
            ))
        })?;
        lines.push((line_no, text, Value::Object(fields)));
    }
    Ok(lines)
}

fn read_issue_line(fields: Value, line_no: usize) -> IssueLine {
    let id = fields.get("id").and_then(Value::as_str);
    let id = id.unwrap_or_default().trim().to_owned();
    let mut record: IssueRecord = match serde_json::from_value(fields) {
        Ok(record) => record,
        Err(error) => {
            return IssueLine {
                id,
                content: IssueContent::Unsupported(error.to_string()),
                extra: Map::new(),
            };
        }
    };

    let extra = std::mem::take(&mut record.extra);
    let content = if record.status.trim() == "tombstone" {
        IssueContent::Deleted
    } else {
        match normalize_issue_record(record, line_no) {
            Ok(issue) => IssueContent::Issue(Box::new(issue)),
            Err(error) => IssueContent::Unsupported(error.to_string()),
        }
    };
    IssueLine { id, content, extra }
}

fn normalize_issue_record(
    record: IssueRecord,
    line_no: usize,
) -> Result<NormalizedIssue, BeadsError> {
    let id = record.id.trim().to_owned();
    validate_issue_id(&id)?;
    let title = record.title.trim().to_owned();
    if title.is_empty() || title.len() > MAX_TITLE_BYTES {
        return Err(BeadsError::Interchange(format!(
            "`{BEADS_ISSUES_JSONL_FILE}` line {line_no} has invalid title"
        )));
    }
    if record.priority > 4 {
        return Err(BeadsError::Interchange(format!(
            "`{BEADS_ISSUES_JSONL_FILE}` line {line_no} has priority {} out of 0..=4",
            record.priority
        )));
    }
    let status = BeadsIssueStatus::parse(&record.status)?;
    let issue_type = BeadsIssueType::parse(&record.issue_type)?;

    let description = record.description.unwrap_or_default();
    let design = record.design.unwrap_or_default();
    let acceptance_criteria = record.acceptance_criteria.unwrap_or_default();
    let notes = record.notes.unwrap_or_default();
    let close_reason = record.close_reason.unwrap_or_default();
    for (field, value) in [
        ("description", &description),
        ("design", &design),
        ("acceptance_criteria", &acceptance_criteria),
        ("notes", &notes),
        ("close_reason", &close_reason),
    ] {
        if value.len() > MAX_BODY_BYTES {
            return Err(BeadsError::Interchange(format!(
                "`{BEADS_ISSUES_JSONL_FILE}` line {line_no} field `{field}` exceeds body limit"
            )));
        }
    }

    let created_at = normalize_timestamp(&record.created_at, FALLBACK_TIMESTAMP);
    let updated_at = if record.updated_at.trim().is_empty() {
        created_at.clone()
    } else {
        normalize_timestamp(&record.updated_at, &created_at)
    };
    let started_at = record
        .started_at
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(|val| normalize_timestamp(val, &updated_at));
    let closed_at = record
        .closed_at
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(|val| normalize_timestamp(val, &updated_at));
    let created_by = record.created_by.unwrap_or_default().trim().to_owned();
    let assignee = record.assignee.unwrap_or_default().trim().to_owned();

    let mut deps = Vec::with_capacity(record.dependencies.len());
    let mut dep_parents = BTreeSet::new();
    for dep in record.dependencies {
        let dep_issue = dep.issue_id.trim();
        if !dep_issue.is_empty() && dep_issue != id {
            return Err(BeadsError::Interchange(format!(
                "`{BEADS_ISSUES_JSONL_FILE}` line {line_no}: dependency issue_id `{dep_issue}` does not match `{id}`"
            )));
        }
        let target = dep.depends_on_id.trim().to_owned();
        if target.is_empty() || target.len() > 1024 {
            return Err(BeadsError::Interchange(format!(
                "`{BEADS_ISSUES_JSONL_FILE}` line {line_no}: invalid dependency target"
            )));
        }
        let dep_type = validate_dep_type_import(&dep.dep_type)?;
        if dep_type == "parent-child" {
            dep_parents.insert(target.clone());
        }
        deps.push(DepRow {
            issue_id: id.clone(),
            depends_on_id: target,
            dep_type,
            created_at: normalize_timestamp(&dep.created_at, &created_at),
            created_by: dep.created_by.unwrap_or_default().trim().to_owned(),
        });
    }
    if dep_parents.len() > 1 {
        return Err(BeadsError::Interchange(format!(
            "`{BEADS_ISSUES_JSONL_FILE}` line {line_no}: issue `{id}` has multiple parent-child dependencies"
        )));
    }
    let dep_parent = dep_parents.into_iter().next();
    let explicit_parent = record
        .parent
        .as_deref()
        .map(str::trim)
        .filter(|parent| !parent.is_empty())
        .map(ToOwned::to_owned);
    if let (Some(exp), Some(dep_p)) = (&explicit_parent, &dep_parent) {
        if exp != dep_p {
            return Err(BeadsError::Interchange(format!(
                "`{BEADS_ISSUES_JSONL_FILE}` line {line_no}: issue `{id}` parent disagrees with parent-child dependency"
            )));
        }
    }
    let parent_id = explicit_parent
        .or(dep_parent.clone())
        .filter(|parent| parent != &id);
    if let Some(ref pid) = parent_id {
        validate_issue_id(pid)?;
        if dep_parent.is_none() {
            deps.push(DepRow {
                issue_id: id.clone(),
                depends_on_id: pid.clone(),
                dep_type: "parent-child".to_owned(),
                created_at: created_at.clone(),
                created_by: created_by.clone(),
            });
        }
    }

    let rev = record.rev.max(1);
    let _ = i64::try_from(rev).map_err(|_| {
        BeadsError::Interchange(format!(
            "`{BEADS_ISSUES_JSONL_FILE}` line {line_no} has revision `{rev}` exceeding supported range"
        ))
    })?;

    Ok(NormalizedIssue {
        id,
        rev,
        title,
        status,
        priority: record.priority,
        issue_type,
        assignee,
        parent_id,
        description,
        design,
        acceptance_criteria,
        notes,
        created_at,
        created_by,
        updated_at,
        started_at,
        closed_at,
        close_reason,
        dependencies: deps,
    })
}

fn parse_memories_jsonl(content: &str) -> Result<Vec<BeadsMemory>, BeadsError> {
    if content.len() > MAX_INTERCHANGE_BYTES {
        return Err(BeadsError::Interchange(format!(
            "`{BEADS_MEMORIES_JSONL_FILE}` exceeds {MAX_INTERCHANGE_BYTES} bytes"
        )));
    }
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if out.len() >= MAX_INTERCHANGE_RECORDS {
            return Err(BeadsError::Interchange(format!(
                "`{BEADS_MEMORIES_JSONL_FILE}` exceeds {MAX_INTERCHANGE_RECORDS} records"
            )));
        }
        let line_no = idx.saturating_add(1);
        let mut mem: BeadsMemory = serde_json::from_str(trimmed).map_err(|error| {
            BeadsError::Interchange(format!(
                "`{BEADS_MEMORIES_JSONL_FILE}` line {line_no} is invalid JSON: {error}"
            ))
        })?;
        let trimmed_key = mem.key.trim().to_owned();
        mem.key = trimmed_key;
        if mem.key.is_empty()
            || mem.key.len() > MAX_MEMORY_KEY_BYTES
            || mem.key.chars().any(char::is_control)
        {
            return Err(BeadsError::Interchange(format!(
                "`{BEADS_MEMORIES_JSONL_FILE}` line {line_no} has invalid memory key"
            )));
        }
        if mem.value.len() > MAX_MEMORY_BYTES {
            return Err(BeadsError::Interchange(format!(
                "`{BEADS_MEMORIES_JSONL_FILE}` line {line_no} memory value exceeds {MAX_MEMORY_BYTES} bytes"
            )));
        }
        mem.created_at = normalize_timestamp(&mem.created_at, FALLBACK_TIMESTAMP);
        mem.updated_at = normalize_timestamp(&mem.updated_at, &mem.created_at);
        out.push(mem);
    }
    Ok(out)
}

fn normalize_timestamp(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if parse_iso_timestamp_ms(trimmed).is_some() {
        trimmed.to_owned()
    } else {
        fallback.to_owned()
    }
}
