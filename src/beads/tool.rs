//! The `beads` tool: arguments, descriptor and dispatch.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, FsConstraints, MountMode, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{CancelSignal, SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;

use crate::{
    beads::{
        claim::UpdateIssueInput,
        code_graph::{CodeGraphToolArgs, execute_code_graph_op, required_capabilities_for_index},
        error::BeadsError,
        issue::{
            BEADS_DETAIL_FIELD_CAP, BEADS_LIST_RESULT_CAP, BEADS_SHOW_ID_CAP, BeadsIssue,
            BeadsIssueStatus, BeadsIssueType, BeadsShowField, CreateIssueInput, page_characters,
        },
        render::{format_issue_detail, format_issue_line},
        repository::BeadsRepository,
        sync::BeadsSyncOptions,
    },
    tool_call::{bounded_details, run_blocking, truncate_preview},
};

/// Canonical tool identifier advertised by [`BeadsToolExecutor`].
pub const BEADS_TOOL_ID: &str = "beads";

/// Default workspace root handle advertised in static [`ToolDescriptor`] capabilities.
pub const BEADS_WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Program handle advertised in static [`ToolDescriptor`] `ProcessSpawn` capability for `sync`.
pub const BEADS_GIT_PROGRAM_HANDLE: &str = "git";

/// Maximum batch IDs accepted in a single `close` operation.
pub const BEADS_BATCH_ID_CAP: usize = 50;

/// Bounded tool text output cap in characters.
pub const BEADS_TOOL_TEXT_CAP: usize = 64_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BeadsToolArgs {
    op: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    ids: Option<Vec<String>>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    field: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, alias = "issueType")]
    issue_type: Option<String>,
    #[serde(default)]
    priority: Option<u8>,
    #[serde(default, alias = "blocker")]
    parent: Option<String>,
    #[serde(default)]
    deps: Option<Vec<String>>,
    #[serde(default)]
    claim: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    design: Option<String>,
    #[serde(default, alias = "acceptance_criteria")]
    acceptance: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, alias = "expectedRev")]
    expected_rev: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default, alias = "depType")]
    dep_type: Option<String>,
    #[serde(default)]
    remote: Option<String>,
    #[serde(default, alias = "syncBranch")]
    sync_branch: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    subpath: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    include: Option<Vec<String>>,
    #[serde(default)]
    exclude: Option<Vec<String>>,
    #[serde(default, alias = "maxFiles")]
    max_files: Option<usize>,
    #[serde(default, alias = "maxFileBytes")]
    max_file_bytes: Option<usize>,
    #[serde(default, alias = "maxSymbolsPerFile")]
    max_symbols_per_file: Option<usize>,
    #[serde(default, alias = "maxEdgesPerFile")]
    max_edges_per_file: Option<usize>,
    #[serde(default, alias = "maxDepth")]
    max_depth: Option<usize>,
}

/// Slot 3 [`oms_sdk::Tool`] executor for the native Beads project issue & dependency-DAG tracker.
#[derive(Debug, Clone)]
pub struct BeadsToolExecutor {
    workspace_dir: PathBuf,
    shared_repo: Arc<Mutex<Option<BeadsRepository>>>,
}

impl BeadsToolExecutor {
    /// Create a [`BeadsToolExecutor`] anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            shared_repo: Arc::new(Mutex::new(None)),
        }
    }

    /// Create a [`BeadsToolExecutor`] wrapping an already-initialized [`BeadsRepository`].
    pub fn from_repository(repo: BeadsRepository) -> Self {
        let workspace_dir = repo.root().to_path_buf();
        Self {
            workspace_dir,
            shared_repo: Arc::new(Mutex::new(Some(repo))),
        }
    }

    /// Configured workspace root directory.
    pub fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }

    fn open_or_cached_repo(&self) -> Result<BeadsRepository, BeadsError> {
        let mut guard = self
            .shared_repo
            .lock()
            .map_err(|_| BeadsError::InvalidArgument("beads executor mutex poisoned".into()))?;
        if let Some(repo) = guard.as_ref() {
            return Ok(repo.clone());
        }
        let repo = BeadsRepository::open(&self.workspace_dir)?;
        *guard = Some(repo.clone());
        Ok(repo)
    }

    fn init_repo(&self, prefix: Option<&str>) -> Result<BeadsRepository, BeadsError> {
        let mut guard = self
            .shared_repo
            .lock()
            .map_err(|_| BeadsError::InvalidArgument("beads executor mutex poisoned".into()))?;
        let repo = BeadsRepository::initialize(&self.workspace_dir, prefix)?;
        *guard = Some(repo.clone());
        Ok(repo)
    }

    fn actor_for_call(args: &BeadsToolArgs, invocation: &ToolInvocation) -> String {
        if let Some(explicit) = args
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            return explicit.to_owned();
        }
        format!(
            "oms:session-{}:branch-{}",
            invocation.session_id.as_u64(),
            invocation.branch_id.as_u64()
        )
    }

    /// Carry out one operation. The result is the text for the model and the details.
    fn run(
        &self,
        op: &str,
        args: BeadsToolArgs,
        invocation: &ToolInvocation,
        cancel: &CancelSignal,
    ) -> Result<(String, serde_json::Value), SdkError> {
        if op == "index" {
            return execute_code_graph_op(
                &self.workspace_dir,
                CodeGraphToolArgs {
                    mode: args.mode,
                    query: args.query,
                    kind: args.kind,
                    subpath: args.subpath,
                    language: args.language,
                    include: args.include,
                    exclude: args.exclude,
                    max_files: args.max_files,
                    max_file_bytes: args.max_file_bytes,
                    max_symbols_per_file: args.max_symbols_per_file,
                    max_edges_per_file: args.max_edges_per_file,
                    max_depth: args.max_depth,
                    limit: args.limit,
                },
                &invocation.granted_capabilities,
                cancel,
            );
        }

        let actor = Self::actor_for_call(&args, invocation);
        let offset = args.offset.unwrap_or(0);
        let list_cap = match args.limit {
            None => BEADS_LIST_RESULT_CAP,
            Some(0) => {
                return Err(SdkError::InvalidArgument("`limit` must be >= 1".into()));
            }
            Some(n) => n.min(BEADS_LIST_RESULT_CAP),
        };

        let result = match op {
            "init" => {
                let repo = self.init_repo(args.prefix.as_deref())?;
                let prefix = repo.prefix()?;
                let mut txt = format!(
                    "Initialized native Beads at {} with issue prefix `{prefix}`.",
                    repo.beads_dir().display()
                );
                for warning in repo.import_warnings() {
                    txt.push('\n');
                    txt.push_str(warning);
                }
                (
                    txt.clone(),
                    serde_json::json!({
                        "op": "init",
                        "text": txt,
                        "prefix": prefix,
                        "root": repo.root().to_string_lossy(),
                        "warnings": repo.import_warnings(),
                    }),
                )
            }

            "create" => {
                let repo = self.open_or_cached_repo()?;
                let title = args
                    .title
                    .ok_or_else(|| SdkError::InvalidArgument("create requires `title`".into()))?;
                let issue_type = match args.issue_type {
                    Some(raw) => Some(BeadsIssueType::parse(&raw)?),
                    None => None,
                };
                let created = repo.create(CreateIssueInput {
                    title,
                    description: args.description,
                    issue_type,
                    priority: args.priority,
                    parent: args.parent,
                    deps: args.deps.unwrap_or_default(),
                    design: args.design,
                    acceptance: args.acceptance,
                    actor,
                })?;
                let txt = format!("Created {}", format_issue_line(&created));
                (
                    txt,
                    serde_json::json!({
                        "op": "create",
                        "issue": created,
                        "issues": [created],
                    }),
                )
            }

            "update" => {
                let repo = self.open_or_cached_repo()?;
                let id = args
                    .id
                    .ok_or_else(|| SdkError::InvalidArgument("update requires `id`".into()))?;
                let status = match args.status {
                    Some(raw) => Some(BeadsIssueStatus::parse(&raw)?),
                    None => None,
                };
                let updated = repo.update(UpdateIssueInput {
                    id,
                    claim: args.claim,
                    title: args.title,
                    description: args.description,
                    notes: args.notes,
                    design: args.design,
                    acceptance: args.acceptance,
                    priority: args.priority,
                    status,
                    expected_rev: args.expected_rev,
                    actor,
                })?;
                let txt = format!("Updated {}", format_issue_line(&updated));
                (
                    txt,
                    serde_json::json!({
                        "op": "update",
                        "issue": updated,
                        "issues": [updated],
                    }),
                )
            }

            "close" => {
                let repo = self.open_or_cached_repo()?;
                let ids = collect_beads_ids(&args)?;
                if ids.is_empty() {
                    return Err(SdkError::InvalidArgument(
                        "close requires `id` or `ids`".into(),
                    ));
                }
                let closed = repo.close(&ids, args.reason.as_deref())?;
                let txt = closed
                    .iter()
                    .map(|i| format!("Closed {}", format_issue_line(i)))
                    .collect::<Vec<_>>()
                    .join("\n");
                (
                    txt,
                    serde_json::json!({
                        "op": "close",
                        "issues": closed,
                    }),
                )
            }

            "show" => {
                let repo = self.open_or_cached_repo()?;
                let ids = collect_beads_ids(&args)?;
                if ids.is_empty() {
                    return Err(SdkError::InvalidArgument(
                        "show requires `id` or `ids`".into(),
                    ));
                }
                if let Some(raw_field) = args.field {
                    let [id] = ids.as_slice() else {
                        return Err(SdkError::InvalidArgument(
                            "paged show with `field` requires exactly one issue id".into(),
                        ));
                    };
                    let field = BeadsShowField::parse(&raw_field)?;
                    let (issue, paged) = repo.show_field_paged(id, field, offset)?;
                    (
                        paged.rendered.clone(),
                        serde_json::json!({
                            "op": "show",
                            "issues": [issue],
                            "text": paged.rendered,
                            "nextOffset": paged.next_offset,
                        }),
                    )
                } else {
                    if ids.len() > BEADS_SHOW_ID_CAP {
                        return Err(SdkError::InvalidArgument(format!(
                            "at most {BEADS_SHOW_ID_CAP} issue ids may be shown inline at once"
                        )));
                    }
                    let issues = repo.show(&ids)?;
                    let txt = issues
                        .iter()
                        .map(format_issue_detail)
                        .collect::<Vec<_>>()
                        .join("\n\n");
                    (
                        txt.clone(),
                        serde_json::json!({
                            "op": "show",
                            "issues": issues,
                            "text": txt,
                        }),
                    )
                }
            }

            "list" => {
                let repo = self.open_or_cached_repo()?;
                let status = match args.status {
                    Some(raw) => Some(BeadsIssueStatus::parse(&raw)?),
                    None => None,
                };
                let fetched = repo.list(status, list_cap + 1, offset)?;
                build_issue_list_output("list", fetched, "No issues found.", list_cap, offset)
            }

            "ready" => {
                let repo = self.open_or_cached_repo()?;
                let fetched = repo.ready(list_cap + 1, offset)?;
                build_issue_list_output(
                    "ready",
                    fetched,
                    "No ready work — every open issue is blocked or claimed.",
                    list_cap,
                    offset,
                )
            }

            "blocked" => {
                let repo = self.open_or_cached_repo()?;
                let fetched = repo.blocked(list_cap + 1, offset)?;
                build_issue_list_output("blocked", fetched, "No blocked issues.", list_cap, offset)
            }

            "dep_add" => {
                let repo = self.open_or_cached_repo()?;
                let child = args.id.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "dep_add requires `id` (the dependent child issue)".into(),
                    )
                })?;
                let blocker = args.parent.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "dep_add requires `parent` (the blocking issue)".into(),
                    )
                })?;
                let dep_type = args.dep_type.as_deref().unwrap_or("blocks");
                let inserted = repo.dep_add(&child, &blocker, dep_type, &actor)?;
                let txt = if inserted {
                    format!("{child} now depends on {blocker}.")
                } else {
                    format!("{child} already depends on {blocker}.")
                };
                (
                    txt.clone(),
                    serde_json::json!({
                        "op": "dep_add",
                        "inserted": inserted,
                        "text": txt,
                    }),
                )
            }

            "dep_tree" => {
                let repo = self.open_or_cached_repo()?;
                let id = args
                    .id
                    .ok_or_else(|| SdkError::InvalidArgument("dep_tree requires `id`".into()))?;
                let tree = repo.dep_tree(&id)?;
                let paged = page_characters(
                    &format!("{id} dependency tree"),
                    &tree,
                    offset,
                    BEADS_DETAIL_FIELD_CAP,
                )?;
                (
                    paged.rendered.clone(),
                    serde_json::json!({
                        "op": "dep_tree",
                        "text": paged.rendered,
                        "nextOffset": paged.next_offset,
                    }),
                )
            }

            "remember" => {
                let repo = self.open_or_cached_repo()?;
                let insight = args.text.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "remember requires `text` (the insight to store)".into(),
                    )
                })?;
                let mem = repo.remember(&insight, args.key.as_deref())?;
                let txt = format!(
                    "Remembered [{}]: {}",
                    mem.key,
                    truncate_preview(&mem.value, BEADS_DETAIL_FIELD_CAP)
                );
                (
                    txt.clone(),
                    serde_json::json!({
                        "op": "remember",
                        "key": mem.key,
                        "memory": mem,
                        "text": txt,
                    }),
                )
            }

            "memory" => {
                let repo = self.open_or_cached_repo()?;
                let key = args
                    .key
                    .ok_or_else(|| SdkError::InvalidArgument("memory requires `key`".into()))?;
                let (mem, paged) = repo.memory_paged(&key, offset)?;
                (
                    paged.rendered.clone(),
                    serde_json::json!({
                        "op": "memory",
                        "key": mem.key,
                        "text": paged.rendered,
                        "nextOffset": paged.next_offset,
                    }),
                )
            }

            "prime" => {
                let repo = self.open_or_cached_repo()?;
                let cap = args.limit.unwrap_or(20).clamp(1, 20);
                let txt = repo.prime(args.query.as_deref(), offset, cap)?;
                (
                    txt.clone(),
                    serde_json::json!({
                        "op": "prime",
                        "text": txt,
                    }),
                )
            }

            "stats" => {
                let repo = self.open_or_cached_repo()?;
                let stats = repo.stats()?;
                let txt = format!(
                    "Issues: {}\nOpen: {}\nIn progress: {}\nClosed: {}\nDeferred: {}\nReady: {}\nBlocked: {}\nDependencies: {}\nMemories: {}\nBlocking cycles: {}",
                    stats.total,
                    stats.open,
                    stats.in_progress,
                    stats.closed,
                    stats.deferred,
                    stats.ready,
                    stats.blocked,
                    stats.dependencies,
                    stats.memories,
                    stats.cycles
                );
                (
                    txt,
                    serde_json::json!({
                        "op": "stats",
                        "stats": stats,
                    }),
                )
            }

            "sync" => {
                let allow_network = check_sync_capabilities(&invocation.granted_capabilities)?;
                let repo = self.open_or_cached_repo()?;
                let report = repo.sync_with_network_policy(
                    &BeadsSyncOptions {
                        remote: args.remote,
                        sync_ref: args.sync_branch,
                        ..BeadsSyncOptions::default()
                    },
                    allow_network,
                )?;
                let mut txt = report.summary.clone();
                for warning in &report.merge.warnings {
                    txt.push('\n');
                    txt.push_str(warning);
                }
                (
                    txt.clone(),
                    serde_json::json!({
                        "op": "sync",
                        "report": report,
                        "text": txt,
                    }),
                )
            }

            other => {
                return Err(SdkError::InvalidArgument(format!(
                    "unsupported beads operation `{other}`"
                )));
            }
        };
        Ok(result)
    }
}

fn check_sync_capabilities(granted: &[CapabilitySpec]) -> Result<bool, SdkError> {
    if granted.is_empty() {
        return Ok(true);
    }
    let mut git_spawn_granted = false;
    let mut allow_network = false;
    for capability in granted {
        if let CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            allow_network: cap_network,
        } = capability
        {
            if allowed_program_handles
                .iter()
                .any(|handle| handle.as_str() == BEADS_GIT_PROGRAM_HANDLE)
            {
                git_spawn_granted = true;
                allow_network |= *cap_network;
            }
        }
    }
    if !git_spawn_granted {
        return Err(SdkError::CapabilityDenied(
            "beads `sync` requires granted `ProcessSpawn` capability for `git`".into(),
        ));
    }
    Ok(allow_network)
}

fn collect_beads_ids(args: &BeadsToolArgs) -> Result<Vec<String>, SdkError> {
    let mut out = Vec::new();
    if let Some(ref single) = args.id {
        let trimmed = single.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_owned());
        }
    }
    if let Some(ref many) = args.ids {
        for raw in many {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
    }
    if out.len() > BEADS_BATCH_ID_CAP {
        return Err(SdkError::InvalidArgument(format!(
            "at most {BEADS_BATCH_ID_CAP} issue ids may be processed at once"
        )));
    }
    Ok(out)
}

fn build_issue_list_output(
    op: &str,
    fetched_plus_one: Vec<BeadsIssue>,
    empty_msg: &str,
    cap: usize,
    offset: usize,
) -> (String, serde_json::Value) {
    let truncated = fetched_plus_one.len() > cap;
    let visible: Vec<BeadsIssue> = fetched_plus_one.into_iter().take(cap).collect();
    let next_offset = truncated.then_some(offset + visible.len());

    let text = if visible.is_empty() {
        empty_msg.to_owned()
    } else {
        let mut lines: Vec<String> = visible.iter().map(format_issue_line).collect();
        if let Some(next) = next_offset {
            lines.push(format!(
                "... more issues; call {op} again with offset {next}."
            ));
        }
        lines.join("\n")
    };

    let details = serde_json::json!({
        "op": op,
        "issues": visible,
        "truncated": truncated,
        "nextOffset": next_offset,
    });
    (text, details)
}

#[async_trait]
impl Tool for BeadsToolExecutor {
    fn descriptor(&self) -> ToolDescriptor {
        #[expect(
            clippy::expect_used,
            reason = "the handles are constants that pass validation, and `descriptor` cannot fail"
        )]
        let root_handle =
            ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).expect("static handle valid");
        #[expect(
            clippy::expect_used,
            reason = "the handles are constants that pass validation, and `descriptor` cannot fail"
        )]
        let git_handle =
            ResourceHandleId::new(BEADS_GIT_PROGRAM_HANDLE).expect("static git handle valid");
        ToolDescriptor {
            tool_id: BEADS_TOOL_ID.to_owned(),
            description: "Native SQLite WAL Beads project issue, strict dependency-DAG, atomic claim, and persistent project memory tracker."
                .to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "op": {
                        "type": "string",
                        "enum": [
                            "init", "create", "update", "close", "show", "list",
                            "ready", "blocked", "dep_add", "dep_tree",
                            "remember", "memory", "prime", "stats", "index", "sync"
                        ],
                        "description": "Native Beads operation."
                    },
                    "id": { "type": "string" },
                    "ids": { "type": "array", "items": { "type": "string" } },
                    "key": { "type": "string" },
                    "field": {
                        "type": "string",
                        "enum": ["description", "design", "acceptance_criteria", "notes", "close_reason"]
                    },
                    "title": { "type": "string" },
                    "description": { "type": "string" },
                    "issue_type": {
                        "type": "string",
                        "enum": ["bug", "feature", "task", "epic", "chore"]
                    },
                    "issueType": {
                        "type": "string",
                        "enum": ["bug", "feature", "task", "epic", "chore"]
                    },
                    "priority": { "type": "integer", "minimum": 0, "maximum": 4 },
                    "parent": { "type": "string" },
                    "blocker": { "type": "string" },
                    "deps": { "type": "array", "items": { "type": "string" } },
                    "claim": { "type": "boolean" },
                    "reason": { "type": "string" },
                    "notes": { "type": "string" },
                    "design": { "type": "string" },
                    "acceptance": { "type": "string" },
                    "text": { "type": "string" },
                    "status": {
                        "type": "string",
                        "enum": ["open", "in_progress", "closed", "deferred"]
                    },
                    "expected_rev": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional caller-observed issue revision for optimistic CAS updates."
                    },
                    "expectedRev": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Alias for expected_rev."
                    },
                    "limit": { "type": "integer", "minimum": 1 },
                    "offset": { "type": "integer", "minimum": 0 },
                    "query": { "type": "string" },
                    "prefix": { "type": "string" },
                    "actor": { "type": "string" },
                    "dep_type": { "type": "string" },
                    "remote": {
                        "type": "string",
                        "description": "Optional Git remote name for `sync` (defaults to `.beads/config.yaml` or `origin`)."
                    },
                    "sync_branch": {
                        "type": "string",
                        "description": "Optional Git branch/ref for `sync` (defaults to `refs/heads/oms-beads`)."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["incremental", "full", "reindex", "status", "query", "symbols", "imports", "files"],
                        "description": "Sub-mode for `index` (incremental/full reindex, read-only status, or query lookup)."
                    },
                    "kind": {
                        "type": "string",
                        "enum": ["all", "symbol", "import", "file"],
                        "description": "Entity filter for `index` query lookups."
                    },
                    "subpath": {
                        "type": "string",
                        "description": "Optional workspace-relative subpath scope for `index`."
                    },
                    "language": {
                        "type": "string",
                        "description": "Optional lowercase language filter for `index` query lookups."
                    },
                    "include": { "type": "array", "items": { "type": "string" } },
                    "exclude": { "type": "array", "items": { "type": "string" } },
                    "max_files": { "type": "integer", "minimum": 1 },
                    "max_file_bytes": { "type": "integer", "minimum": 1 },
                    "max_symbols_per_file": { "type": "integer", "minimum": 1 },
                    "max_edges_per_file": { "type": "integer", "minimum": 1 },
                    "max_depth": { "type": "integer", "minimum": 1 }
                },
                "required": ["op"]
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![git_handle],
                    allow_network: true,
                },
                CapabilitySpec::FsRead {
                    root_handle: root_handle.clone(),
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
                CapabilitySpec::FsWrite {
                    root_handle,
                    subpath: None,
                    max_write_bytes: Some(16 * 1024 * 1024),
                },
            ],
        }
    }

    /// Only `sync` starts `git`. Read-only `index` modes ask only for `FsRead`.
    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let op = arguments
            .get("op")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| SdkError::InvalidArgument("beads requires `op`".into()))?;
        let trimmed = op.trim();
        if trimmed == "index" {
            return required_capabilities_for_index(arguments);
        }
        let mut needed = self.descriptor().required_capabilities;
        if trimmed != "sync" {
            needed.retain(|capability| !matches!(capability, CapabilitySpec::ProcessSpawn { .. }));
        }
        Ok(needed)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "beads invocation cancelled before execution".into(),
            ));
        }

        let args: BeadsToolArgs = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid beads tool arguments: {error}"))
            })?;

        let op = args.op.trim().to_owned();
        ctx.progress
            .emit(format!("executing beads op `{op}`"), None, None)
            .await?;

        let tool = self.clone();
        let (text, details_json) = run_blocking(ctx.cancel, move |cancel| {
            tool.run(&op, args, &invocation, &cancel)
        })
        .await?;

        let bounded_text = truncate_preview(&text, BEADS_TOOL_TEXT_CAP);
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: bounded_text }],
            details_json: bounded_details(details_json),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
