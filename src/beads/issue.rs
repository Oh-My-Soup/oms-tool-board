//! Issues: types, creation, reading and paged fields.

use oms_beads_kernel::{
    paging::compute_page_bounds as kernel_compute_page_bounds,
    types::BeadPriority as KernelBeadPriority,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::beads::{
    error::BeadsError,
    graph::{insert_dependency_in_tx, parse_dependency_spec},
    repository::BeadsRepository,
    timestamp::now_iso_timestamp,
};

/// Maximum issue results returned per paged `list` / `ready` / `blocked` tool call.
pub const BEADS_LIST_RESULT_CAP: usize = 50;

/// Maximum IDs shown inline in a single non-paged `show` call.
pub const BEADS_SHOW_ID_CAP: usize = 5;

/// Character page size for paged `show(field, offset)`, `memory(key, offset)`, and `dep_tree(id, offset)`.
pub const BEADS_DETAIL_FIELD_CAP: usize = 8_000;

pub(super) const MAX_TITLE_BYTES: usize = 512;
pub(super) const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Issue classification faithful to upstream `beads.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BeadsIssueType {
    Bug,
    Feature,
    Task,
    Epic,
    Chore,
}

impl BeadsIssueType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bug => "bug",
            Self::Feature => "feature",
            Self::Task => "task",
            Self::Epic => "epic",
            Self::Chore => "chore",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BeadsError> {
        match raw.trim() {
            "bug" => Ok(Self::Bug),
            "feature" => Ok(Self::Feature),
            "task" => Ok(Self::Task),
            "epic" => Ok(Self::Epic),
            "chore" => Ok(Self::Chore),
            other => Err(BeadsError::InvalidArgument(format!(
                "invalid issue_type `{other}` (expected bug, feature, task, epic, or chore)"
            ))),
        }
    }
}

/// Lifecycle status of a Beads issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BeadsIssueStatus {
    Open,
    InProgress,
    Closed,
    Deferred,
}

impl BeadsIssueStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::Closed => "closed",
            Self::Deferred => "deferred",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BeadsError> {
        match raw.trim() {
            "open" => Ok(Self::Open),
            "in_progress" => Ok(Self::InProgress),
            "closed" => Ok(Self::Closed),
            "deferred" => Ok(Self::Deferred),
            other => Err(BeadsError::InvalidArgument(format!(
                "invalid status `{other}` (expected open, in_progress, closed, or deferred)"
            ))),
        }
    }
}

/// Directed dependency link (`issue_id` depends on `depends_on_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsDependency {
    pub issue_id: String,
    pub depends_on_id: String,
    #[serde(rename = "type")]
    pub dep_type: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
}

/// Summary of an unclosed blocking issue attached to `BeadsIssue::blocked_by`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsBlockerSummary {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

fn default_issue_rev() -> u64 {
    1
}

/// Hydrated Beads issue record faithful to upstream `BeadsIssue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsIssue {
    pub id: String,
    #[serde(default = "default_issue_rev")]
    pub rev: u64,
    pub title: String,
    pub status: BeadsIssueStatus,
    pub priority: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_priority: Option<u8>,
    pub issue_type: BeadsIssueType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<BeadsDependency>,
    pub dependency_count: usize,
    pub dependent_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<BeadsBlockerSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub design: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acceptance_criteria: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
}

/// Character-paged text slice returned by paged `show`, `memory`, or `dep_tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedText {
    pub label: String,
    pub slice: String,
    pub rendered: String,
    pub offset: usize,
    pub end_offset: usize,
    pub total_chars: usize,
    pub next_offset: Option<usize>,
}

/// Issue field names selectable in paged `show(id, field, offset)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BeadsShowField {
    Description,
    Design,
    AcceptanceCriteria,
    Notes,
    CloseReason,
}

impl BeadsShowField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Description => "description",
            Self::Design => "design",
            Self::AcceptanceCriteria => "acceptance_criteria",
            Self::Notes => "notes",
            Self::CloseReason => "close_reason",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BeadsError> {
        match raw.trim() {
            "description" => Ok(Self::Description),
            "design" => Ok(Self::Design),
            "acceptance_criteria" | "acceptance" => Ok(Self::AcceptanceCriteria),
            "notes" => Ok(Self::Notes),
            "close_reason" => Ok(Self::CloseReason),
            other => Err(BeadsError::InvalidArgument(format!(
                "invalid show field `{other}` (expected description, design, acceptance_criteria, notes, or close_reason)"
            ))),
        }
    }
}

/// Input parameters for `BeadsRepository::create`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateIssueInput {
    pub title: String,
    pub description: Option<String>,
    pub issue_type: Option<BeadsIssueType>,
    pub priority: Option<u8>,
    pub parent: Option<String>,
    #[serde(default)]
    pub deps: Vec<String>,
    pub design: Option<String>,
    pub acceptance: Option<String>,
    pub actor: String,
}

impl CreateIssueInput {
    /// Construct a minimal task creation request with `title` and `actor`.
    pub fn new(title: impl Into<String>, actor: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            description: None,
            issue_type: None,
            priority: None,
            parent: None,
            deps: Vec::new(),
            design: None,
            acceptance: None,
            actor: actor.into(),
        }
    }
}

impl BeadsRepository {
    /// `create`: Create a new Beads issue (`bug | feature | task | epic | chore`, `priority: 0..=4`)
    /// with optional `parent` and blocking `deps` inside `BEGIN IMMEDIATE`, enforcing strict DAG acyclicity.
    pub fn create(&self, input: CreateIssueInput) -> Result<BeadsIssue, BeadsError> {
        let title = input.title.trim().to_owned();
        if title.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "issue title must not be empty".into(),
            ));
        }
        if title.len() > MAX_TITLE_BYTES {
            return Err(BeadsError::InvalidArgument(format!(
                "issue title exceeds {MAX_TITLE_BYTES} byte limit"
            )));
        }
        let actor = input.actor.trim().to_owned();
        if actor.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "issue actor must not be empty".into(),
            ));
        }
        let priority = input.priority.unwrap_or(2);
        KernelBeadPriority::new_checked(priority).map_err(|_| {
            BeadsError::InvalidArgument(format!("issue priority must be in 0..=4, got {priority}"))
        })?;
        let issue_type = input.issue_type.unwrap_or(BeadsIssueType::Task);
        let description = input.description.unwrap_or_default();
        let design = input.design.unwrap_or_default();
        let acceptance = input.acceptance.unwrap_or_default();
        for (label, text) in [
            ("description", &description),
            ("design", &design),
            ("acceptance", &acceptance),
        ] {
            if text.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(format!(
                    "{label} exceeds {MAX_BODY_BYTES} byte limit"
                )));
            }
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let parent_id = match input
            .parent
            .as_deref()
            .map(str::trim)
            .filter(|parent| !parent.is_empty())
        {
            Some(parent) => {
                require_issue_exists(&tx, parent)?;
                Some(parent.to_owned())
            }
            None => None,
        };

        let issue_id = allocate_next_issue_id(&tx)?;
        let now = now_iso_timestamp();

        tx.execute(
            "INSERT INTO issues (
                id, rev, title, description, design, acceptance_criteria, notes,
                status, priority, issue_type, assignee, parent_id,
                created_at, created_by, updated_at, started_at, closed_at, close_reason
             ) VALUES (
                ?1, 1, ?2, ?3, ?4, ?5, '',
                'open', ?6, ?7, '', ?8,
                ?9, ?10, ?9, NULL, NULL, ''
             )",
            params![
                issue_id,
                title,
                description,
                design,
                acceptance,
                i64::from(priority),
                issue_type.as_str(),
                parent_id,
                now,
                actor,
            ],
        )?;

        if let Some(ref pid) = parent_id {
            insert_dependency_in_tx(&tx, &issue_id, pid, "parent-child", &actor, &now, false)?;
        }

        for raw_dep in &input.deps {
            let (dep_type, blocker_id) = parse_dependency_spec(raw_dep)?;
            require_issue_exists(&tx, &blocker_id)?;
            insert_dependency_in_tx(&tx, &issue_id, &blocker_id, &dep_type, &actor, &now, true)?;
        }

        let hydrated = hydrate_issue_from_conn(&tx, &issue_id)?;
        tx.commit()?;
        Ok(hydrated)
    }

    /// `show`: Hydrate one or more issues by ID.
    pub fn show(&self, ids: &[String]) -> Result<Vec<BeadsIssue>, BeadsError> {
        if ids.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "show requires at least one issue id".into(),
            ));
        }
        let guard = self.lock_conn()?;
        let mut out = Vec::with_capacity(ids.len());
        for raw in ids {
            let trimmed = raw.trim();
            out.push(hydrate_issue_from_conn(&guard, trimmed)?);
        }
        Ok(out)
    }

    /// `show_field_paged`: Read a specific long text field of `id` paged by character `offset`.
    pub fn show_field_paged(
        &self,
        id: &str,
        field: BeadsShowField,
        offset: usize,
    ) -> Result<(BeadsIssue, PagedText), BeadsError> {
        let guard = self.lock_conn()?;
        let issue = hydrate_issue_from_conn(&guard, id.trim())?;
        let raw_val = match field {
            BeadsShowField::Description => issue.description.as_deref().unwrap_or(""),
            BeadsShowField::Design => issue.design.as_deref().unwrap_or(""),
            BeadsShowField::AcceptanceCriteria => {
                issue.acceptance_criteria.as_deref().unwrap_or("")
            }
            BeadsShowField::Notes => issue.notes.as_deref().unwrap_or(""),
            BeadsShowField::CloseReason => issue.close_reason.as_deref().unwrap_or(""),
        };
        let paged = page_characters(
            &format!("{} {}", issue.id, field.as_str()),
            raw_val,
            offset,
            BEADS_DETAIL_FIELD_CAP,
        )?;
        Ok((issue, paged))
    }

    /// `list`: List issues ordered by `(priority ASC, seq ASC, id ASC)`, optionally filtered by `status`.
    pub fn list(
        &self,
        status: Option<BeadsIssueStatus>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<BeadsIssue>, BeadsError> {
        let guard = self.lock_conn()?;
        let ids: Vec<String> = if let Some(st) = status {
            let mut stmt = guard.prepare(
                "SELECT id FROM issues WHERE status = ?1 ORDER BY priority ASC, seq ASC, id ASC LIMIT ?2 OFFSET ?3",
            )?;
            let rows = stmt
                .query_map(
                    params![st.as_str(), sql_bound(limit), sql_bound(offset),],
                    |row| row.get(0),
                )?
                .collect::<Result<Vec<String>, _>>()?;
            rows
        } else {
            let mut stmt = guard.prepare(
                "SELECT id FROM issues ORDER BY priority ASC, seq ASC, id ASC LIMIT ?1 OFFSET ?2",
            )?;
            let rows = stmt
                .query_map(params![sql_bound(limit), sql_bound(offset),], |row| {
                    row.get(0)
                })?
                .collect::<Result<Vec<String>, _>>()?;
            rows
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(hydrate_issue_from_conn(&guard, &id)?);
        }
        Ok(out)
    }
}

/// A `LIMIT` or `OFFSET` for SQLite. A number that does not fit is larger than any table.
pub(super) fn sql_bound(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(super) fn require_issue_exists(conn: &Connection, id: &str) -> Result<(), BeadsError> {
    let exists: Option<i64> = conn
        .query_row("SELECT 1 FROM issues WHERE id = ?1", params![id], |row| {
            row.get(0)
        })
        .optional()?;
    if exists.is_none() {
        return Err(BeadsError::IssueNotFound(id.to_owned()));
    }
    Ok(())
}

fn allocate_next_issue_id(tx: &Transaction<'_>) -> Result<String, BeadsError> {
    let prefix: String = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'issue_prefix'",
            [],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "bd".to_owned());

    let seq_raw: String = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'next_issue_seq'",
            [],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "1".to_owned());

    let mut seq: u64 = seq_raw.parse().unwrap_or(1);
    loop {
        let candidate = format!("{prefix}-{seq}");
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM issues WHERE id = ?1",
                params![candidate],
                |row| row.get(0),
            )
            .optional()?;
        // The counter comes from a file that another program can have written.
        seq = seq
            .checked_add(1)
            .ok_or_else(|| BeadsError::InvalidArgument("issue number counter overflow".into()))?;
        if exists.is_none() {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('next_issue_seq', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![seq.to_string()],
            )?;
            return Ok(candidate);
        }
    }
}

pub(super) fn hydrate_issue_from_conn(
    conn: &Connection,
    id: &str,
) -> Result<BeadsIssue, BeadsError> {
    let row = conn
        .query_row(
            "SELECT id, rev, title, description, design, acceptance_criteria, notes,
                    status, priority, issue_type, assignee, parent_id,
                    created_at, created_by, updated_at, started_at, closed_at, close_reason
             FROM issues WHERE id = ?1",
            params![id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    u8::try_from(row.get::<_, i64>(8)?).unwrap_or(2),
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, Option<String>>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(13)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, Option<String>>(15)?,
                    row.get::<_, Option<String>>(16)?,
                    row.get::<_, String>(17)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| BeadsError::IssueNotFound(id.to_owned()))?;

    let (
        issue_id,
        rev,
        title,
        description,
        design,
        acceptance_criteria,
        notes,
        status_raw,
        priority,
        issue_type_raw,
        assignee,
        parent_id,
        created_at,
        created_by,
        updated_at,
        started_at,
        closed_at,
        close_reason,
    ) = row;

    let status = BeadsIssueStatus::parse(&status_raw)?;
    let issue_type = BeadsIssueType::parse(&issue_type_raw)?;

    let mut dep_stmt = conn.prepare(
        "SELECT issue_id, depends_on_id, type, created_at, created_by
         FROM dependencies WHERE issue_id = ?1 ORDER BY type ASC, depends_on_id ASC",
    )?;
    let dependencies = dep_stmt
        .query_map(params![issue_id], |row| {
            let cb: String = row.get(4)?;
            Ok(BeadsDependency {
                issue_id: row.get(0)?,
                depends_on_id: row.get(1)?,
                dep_type: row.get(2)?,
                created_at: row.get(3)?,
                created_by: (!cb.is_empty()).then_some(cb),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut blk_stmt = conn.prepare(
        "SELECT d.depends_on_id, b.title, b.status
         FROM dependencies d
         LEFT JOIN issues b ON b.id = d.depends_on_id
         WHERE d.issue_id = ?1
           AND d.type IN ('blocks', 'conditional-blocks', 'waits-for')
           AND (b.id IS NULL OR b.status <> 'closed')
         ORDER BY d.depends_on_id ASC",
    )?;
    let blocked_by = blk_stmt
        .query_map(params![issue_id], |row| {
            Ok(BeadsBlockerSummary {
                id: row.get(0)?,
                title: row.get(1)?,
                status: row.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let dependent_count = usize::try_from(conn.query_row::<i64, _, _>(
        "SELECT COUNT(*) FROM dependencies WHERE depends_on_id = ?1",
        params![issue_id],
        |row| row.get(0),
    )?)
    .unwrap_or(0);

    let non_empty = |text: String| -> Option<String> { (!text.is_empty()).then_some(text) };

    Ok(BeadsIssue {
        id: issue_id,
        rev,
        title,
        status,
        priority,
        effective_priority: None,
        issue_type,
        assignee: non_empty(assignee),
        parent: parent_id,
        dependency_count: dependencies.len(),
        dependent_count,
        dependencies,
        blocked_by,
        description: non_empty(description),
        design: non_empty(design),
        acceptance_criteria: non_empty(acceptance_criteria),
        notes: non_empty(notes),
        created_at,
        created_by: non_empty(created_by),
        updated_at,
        started_at,
        closed_at,
        close_reason: non_empty(close_reason),
    })
}

/// Character-indexed pagination helper faithful to `pagedText` in upstream `beads.ts`,
/// backed directly by Verus-verified `oms_beads_kernel::paging::compute_page_bounds`.
pub fn page_characters(
    label: &str,
    value: &str,
    offset: usize,
    page_cap: usize,
) -> Result<PagedText, BeadsError> {
    let chars: Vec<char> = value.chars().collect();
    let total = chars.len();
    if offset > total {
        return Err(BeadsError::InvalidArgument(format!(
            "`offset` ({offset}) exceeds the {total} character `{label}` length"
        )));
    }
    let bounds = kernel_compute_page_bounds(total, offset, page_cap);
    #[expect(
        clippy::indexing_slicing,
        reason = "page bounds satisfy start <= end <= total, which is `chars.len()`"
    )]
    let slice: String = chars[bounds.start..bounds.end].iter().collect();
    let next_offset = bounds.next_offset();
    let mut lines = vec![
        format!(
            "{label} characters {}-{} of {total}",
            bounds.start, bounds.end
        ),
        String::new(),
        slice.clone(),
    ];
    if let Some(next) = next_offset {
        lines.push(String::new());
        lines.push(format!(
            "... more; request the same value with offset {next}."
        ));
    }
    Ok(PagedText {
        label: label.to_owned(),
        slice,
        rendered: lines.join("\n"),
        offset: bounds.start,
        end_offset: bounds.end,
        total_chars: total,
        next_offset,
    })
}
