//! The dependency graph: ready and blocked issues, edges, cycles and the tree view.

use std::collections::{BTreeMap, BTreeSet};

use oms_beads_kernel::{
    dag::{
        BeadsGraphState as KernelBeadsGraphState,
        check_edge_would_create_cycle as kernel_check_edge_would_create_cycle,
    },
    paging::compute_page_bounds as kernel_compute_page_bounds,
    types::{
        AgentId as KernelBeadsAgentId, BeadId as KernelBeadId, BeadPriority as KernelBeadPriority,
        BeadRev as KernelBeadRev, BeadsKernelError, DepEdge as KernelDepEdge,
    },
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::beads::{
    claim::{beads_agent_id, map_issue_type_to_kernel},
    error::BeadsError,
    issue::{
        BeadsIssue, BeadsIssueStatus, BeadsIssueType, hydrate_issue_from_conn, require_issue_exists,
    },
    render::collapse_whitespace,
    repository::BeadsRepository,
    timestamp::now_iso_timestamp,
};

/// Maximum lines emitted when rendering `dep_tree`.
pub const MAX_DEPENDENCY_TREE_LINES: usize = 200;

/// Dependency edge types that enforce execution blocking and strict DAG acyclicity.
pub const BLOCKING_DEPENDENCY_TYPES: &[&str] = &["blocks", "conditional-blocks", "waits-for"];

fn is_blocking_dep_type(dep_type: &str) -> bool {
    BLOCKING_DEPENDENCY_TYPES.contains(&dep_type)
}

fn validate_dep_type(raw: &str) -> Result<String, BeadsError> {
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
        return Err(BeadsError::InvalidArgument(format!(
            "invalid dependency type `{raw}`"
        )));
    }
    Ok(trimmed.to_owned())
}

pub(super) fn parse_dependency_spec(raw: &str) -> Result<(String, String), BeadsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BeadsError::InvalidArgument(
            "dependency reference must not be empty".into(),
        ));
    }
    if let Some((dep_type, target_id)) = trimmed.split_once(':') {
        let dt = validate_dep_type(dep_type)?;
        let tid = target_id.trim();
        if tid.is_empty() {
            return Err(BeadsError::InvalidArgument(format!(
                "dependency `{trimmed}` has empty target issue id"
            )));
        }
        Ok((dt, tid.to_owned()))
    } else {
        Ok(("blocks".to_owned(), trimmed.to_owned()))
    }
}

impl BeadsRepository {
    /// `ready`: Open issues whose blocking dependencies are ALL `closed`, ordered primarily by
    /// Verus-verified critical-path `effective_priority` (`0..=4`, ascending) via
    /// `oms_beads_kernel::dag::BeadsGraphState::compute_effective_priorities`, with deterministic
    /// tie-breakers `(original priority, created_at, seq, id)`.
    #[expect(
        clippy::indexing_slicing,
        reason = "kernel graph indices match `loaded.rows` one to one, and page bounds lie within the list"
    )]
    pub fn ready(&self, limit: usize, offset: usize) -> Result<Vec<BeadsIssue>, BeadsError> {
        let guard = self.lock_conn()?;
        let loaded = load_beads_graph_state(&guard)?;
        let effective_priorities = loaded.graph.compute_effective_priorities();
        let (ready_indices, _blocked_indices) = loaded.graph.collect_ready_and_blocked();
        let mut verified_ready: Vec<usize> = ready_indices
            .into_iter()
            .filter(|&idx| loaded.graph.is_bead_ready(idx))
            .collect();
        verified_ready.sort_by(|&left, &right| {
            let ra = &loaded.rows[left];
            let rb = &loaded.rows[right];
            effective_priorities[left]
                .0
                .cmp(&effective_priorities[right].0)
                .then_with(|| ra.priority.cmp(&rb.priority))
                .then_with(|| ra.created_at.cmp(&rb.created_at))
                .then_with(|| ra.seq.cmp(&rb.seq))
                .then_with(|| ra.id.cmp(&rb.id))
        });
        let bounds = kernel_compute_page_bounds(verified_ready.len(), offset, limit);
        let mut out = Vec::with_capacity(bounds.page_len());
        for &idx in &verified_ready[bounds.start..bounds.end] {
            let mut issue = hydrate_issue_from_conn(&guard, &loaded.rows[idx].id)?;
            issue.effective_priority = Some(effective_priorities[idx].0);
            out.push(issue);
        }
        Ok(out)
    }

    /// `blocked`: Unclosed issues with `>= 1` unclosed blocking dependency, ordered by `priority 0..=4`,
    /// computed directly via Verus-verified `oms_beads_kernel::dag::BeadsGraphState`.
    #[expect(
        clippy::indexing_slicing,
        reason = "kernel graph indices match `loaded.rows` one to one, and page bounds lie within the list"
    )]
    pub fn blocked(&self, limit: usize, offset: usize) -> Result<Vec<BeadsIssue>, BeadsError> {
        let guard = self.lock_conn()?;
        let loaded = load_beads_graph_state(&guard)?;
        let (_ready_indices, blocked_indices) = loaded.graph.collect_ready_and_blocked();
        let mut verified_blocked: Vec<usize> = blocked_indices
            .into_iter()
            .filter(|&idx| loaded.rows[idx].status != BeadsIssueStatus::Deferred)
            .collect();
        verified_blocked.sort_by(|&left, &right| {
            let ra = &loaded.rows[left];
            let rb = &loaded.rows[right];
            ra.priority
                .cmp(&rb.priority)
                .then_with(|| ra.seq.cmp(&rb.seq))
                .then_with(|| ra.id.cmp(&rb.id))
        });
        let bounds = kernel_compute_page_bounds(verified_blocked.len(), offset, limit);
        let mut out = Vec::with_capacity(bounds.page_len());
        for &idx in &verified_blocked[bounds.start..bounds.end] {
            out.push(hydrate_issue_from_conn(&guard, &loaded.rows[idx].id)?);
        }
        Ok(out)
    }

    /// `dep_add`: Add dependency edge `child_id -> blocker_id` inside `BEGIN IMMEDIATE`,
    /// running DFS cycle detection and rejecting self-loops and cycles fail-closed with
    /// [`BeadsError::DependencyCycleDetected`].
    pub fn dep_add(
        &self,
        child_id: &str,
        blocker_id: &str,
        dep_type: &str,
        actor: &str,
    ) -> Result<bool, BeadsError> {
        let child = child_id.trim();
        let blocker = blocker_id.trim();
        if child.is_empty() || blocker.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "dep_add requires non-empty `child_id` and `blocker_id`".into(),
            ));
        }
        let dt = validate_dep_type(dep_type)?;
        let clean_actor = actor.trim();
        if clean_actor.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "dep_add requires non-empty `actor`".into(),
            ));
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_issue_exists(&tx, child)?;
        require_issue_exists(&tx, blocker)?;
        let now = now_iso_timestamp();
        let inserted = insert_dependency_in_tx(&tx, child, blocker, &dt, clean_actor, &now, true)?;
        if inserted {
            tx.execute(
                "UPDATE issues SET updated_at = ?1 WHERE id = ?2",
                params![now, child],
            )?;
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// `dep_tree`: Render the full dependency tree starting at `root_id`.
    pub fn dep_tree(&self, root_id: &str) -> Result<String, BeadsError> {
        let guard = self.lock_conn()?;
        let root = hydrate_issue_from_conn(&guard, root_id.trim())?;
        let mut lines = vec![format!(
            "{} [{}] {}",
            root.id,
            root.status.as_str(),
            collapse_whitespace(&root.title)
        )];
        let mut visited = BTreeSet::new();
        visited.insert(root.id.clone());
        let mut truncated = false;

        walk_dep_tree(
            &guard,
            &root.id,
            "",
            &mut visited,
            &mut lines,
            &mut truncated,
        )?;

        if truncated {
            lines.push(format!(
                "... dependency tree truncated after {MAX_DEPENDENCY_TREE_LINES} lines"
            ));
        }
        Ok(lines.join("\n"))
    }
}

pub(super) struct BeadRowMeta {
    pub(super) seq: u64,
    pub(super) id: String,
    pub(super) priority: u8,
    pub(super) status: BeadsIssueStatus,
    pub(super) created_at: String,
}

pub(super) struct LoadedBeadsGraph {
    pub(super) graph: KernelBeadsGraphState,
    pub(super) rows: Vec<BeadRowMeta>,
    pub(super) cycles: usize,
}

pub(super) fn load_beads_graph_state(conn: &Connection) -> Result<LoadedBeadsGraph, BeadsError> {
    let mut stmt = conn.prepare(
        "SELECT seq, id, status, priority, issue_type, assignee, parent_id, created_at
         FROM issues
         ORDER BY seq ASC",
    )?;
    let raw_rows = stmt
        .query_map([], |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                u8::try_from(row.get::<_, i64>(3)?).unwrap_or(2),
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut graph = KernelBeadsGraphState::new();
    let mut id_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    let mut rows = Vec::with_capacity(raw_rows.len());

    for (seq, id, status_raw, priority, issue_type_raw, assignee, parent_id, created_at) in raw_rows
    {
        let status = BeadsIssueStatus::parse(&status_raw)?;
        let issue_type = BeadsIssueType::parse(&issue_type_raw)?;
        let k_prio = KernelBeadPriority::new_checked(priority).map_err(|_| {
            BeadsError::InvalidArgument(format!("issue priority must be in 0..=4, got {priority}"))
        })?;
        let parent_idx = parent_id
            .as_deref()
            .and_then(|parent| id_to_idx.get(parent).copied())
            .filter(|&pidx| pidx < graph.beads.len());

        let idx = graph
            .add_bead(
                KernelBeadId::new(seq),
                map_issue_type_to_kernel(issue_type),
                k_prio,
                parent_idx,
            )
            .map_err(|error| {
                BeadsError::InvalidArgument(format!(
                    "failed to load bead into kernel DAG: {error:?}"
                ))
            })?;

        match status {
            BeadsIssueStatus::Open => {}
            BeadsIssueStatus::InProgress | BeadsIssueStatus::Deferred => {
                let holder = if assignee.is_empty() {
                    KernelBeadsAgentId::new(0)
                } else {
                    beads_agent_id(&assignee)
                };
                graph
                    .claim_bead(idx, holder, KernelBeadRev::new(0))
                    .map_err(|error| {
                        BeadsError::InvalidArgument(format!(
                            "failed to project in-progress bead into kernel DAG: {error:?}"
                        ))
                    })?;
            }
            BeadsIssueStatus::Closed => {
                graph
                    .close_bead_at(idx, KernelBeadRev::new(0))
                    .map_err(|error| {
                        BeadsError::InvalidArgument(format!(
                            "failed to project closed bead into kernel DAG: {error:?}"
                        ))
                    })?;
            }
        }

        id_to_idx.insert(id.clone(), idx);
        rows.push(BeadRowMeta {
            seq,
            id,
            priority,
            status,
            created_at,
        });
    }

    let mut dep_stmt = conn.prepare(
        "SELECT DISTINCT issue_id, depends_on_id
         FROM dependencies
         WHERE type IN ('blocks', 'conditional-blocks', 'waits-for')
         ORDER BY issue_id, depends_on_id",
    )?;
    let dep_rows = dep_stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut cycles = 0_usize;
    for (child_id, blocker_id) in dep_rows {
        let (Some(&child_idx), Some(&blocker_idx)) =
            (id_to_idx.get(&child_id), id_to_idx.get(&blocker_id))
        else {
            continue;
        };
        match graph.add_blocking_edge(child_idx, blocker_idx) {
            Ok(()) | Err(BeadsKernelError::DuplicateEdge) => {}
            Err(BeadsKernelError::DependencyCycleDetected) => {
                cycles = cycles.saturating_add(1);
            }
            Err(other) => {
                return Err(BeadsError::InvalidArgument(format!(
                    "failed to project blocking edge into kernel DAG: {other:?}"
                )));
            }
        }
    }

    Ok(LoadedBeadsGraph {
        graph,
        rows,
        cycles,
    })
}

/// Insert a directed dependency edge `child_id -> blocker_id` after verifying strict DAG acyclicity
/// via Verus-verified `oms_beads_kernel::dag::check_edge_would_create_cycle` inside `BEGIN IMMEDIATE`.
pub(super) fn insert_dependency_in_tx(
    tx: &Transaction<'_>,
    child_id: &str,
    blocker_id: &str,
    dep_type: &str,
    actor: &str,
    created_at: &str,
    enforce_blocking_dag: bool,
) -> Result<bool, BeadsError> {
    if enforce_blocking_dag && is_blocking_dep_type(dep_type) {
        let mut id_stmt = tx.prepare("SELECT id FROM issues ORDER BY seq ASC")?;
        let idx_to_id: Vec<String> = id_stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut id_to_idx: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, issue_id) in idx_to_id.iter().enumerate() {
            id_to_idx.insert(issue_id.clone(), idx);
        }

        let child_idx = *id_to_idx
            .get(child_id)
            .ok_or_else(|| BeadsError::IssueNotFound(child_id.to_owned()))?;
        let blocker_idx = *id_to_idx
            .get(blocker_id)
            .ok_or_else(|| BeadsError::IssueNotFound(blocker_id.to_owned()))?;

        let mut dep_stmt = tx.prepare(
            "SELECT DISTINCT issue_id, depends_on_id
             FROM dependencies
             WHERE type IN ('blocks', 'conditional-blocks', 'waits-for')
             ORDER BY issue_id, depends_on_id",
        )?;
        let raw_edges = dep_stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut kernel_edges: Vec<KernelDepEdge> = Vec::with_capacity(raw_edges.len());
        for (src, dst) in raw_edges {
            if let (Some(&src_idx), Some(&dst_idx)) = (id_to_idx.get(&src), id_to_idx.get(&dst)) {
                kernel_edges.push(KernelDepEdge::new(src_idx, dst_idx));
            }
        }

        if let Err(kerr) = kernel_check_edge_would_create_cycle(
            idx_to_id.len(),
            &kernel_edges,
            child_idx,
            blocker_idx,
        ) {
            return Err(match kerr {
                BeadsKernelError::DependencyCycleDetected => {
                    let cycle_path = reconstruct_cycle_witness(
                        &idx_to_id,
                        &kernel_edges,
                        child_idx,
                        blocker_idx,
                    );
                    BeadsError::DependencyCycleDetected {
                        child_id: child_id.to_owned(),
                        blocker_id: blocker_id.to_owned(),
                        cycle_path,
                    }
                }
                other => BeadsError::InvalidArgument(format!(
                    "DAG kernel rejected dependency `{child_id} -> {blocker_id}`: {other:?}"
                )),
            });
        }
    } else if child_id == blocker_id {
        return Err(BeadsError::DependencyCycleDetected {
            child_id: child_id.to_owned(),
            blocker_id: blocker_id.to_owned(),
            cycle_path: vec![child_id.to_owned(), blocker_id.to_owned()],
        });
    }

    let changed = tx.execute(
        "INSERT OR IGNORE INTO dependencies (issue_id, depends_on_id, type, created_at, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![child_id, blocker_id, dep_type, created_at, actor],
    )?;
    Ok(changed > 0)
}

/// Reconstruct a diagnostic cycle path `[child, blocker, ..., child]` after
/// `oms_beads_kernel::dag::check_edge_would_create_cycle` rejects an edge.
#[expect(
    clippy::indexing_slicing,
    reason = "the caller takes every node index from `idx_to_id`, which also sizes `parent` and `visited`"
)]
fn reconstruct_cycle_witness(
    idx_to_id: &[String],
    edges: &[KernelDepEdge],
    child_idx: usize,
    blocker_idx: usize,
) -> Vec<String> {
    if child_idx == blocker_idx {
        return vec![idx_to_id[child_idx].clone(), idx_to_id[blocker_idx].clone()];
    }
    let n = idx_to_id.len();
    let mut parent: Vec<Option<usize>> = vec![None; n];
    let mut visited = vec![false; n];
    let mut queue = std::collections::VecDeque::new();
    visited[blocker_idx] = true;
    queue.push_back(blocker_idx);

    while let Some(cur) = queue.pop_front() {
        if cur == child_idx {
            let mut rev_path = vec![idx_to_id[child_idx].clone()];
            let mut cursor = child_idx;
            while cursor != blocker_idx {
                let Some(prev) = parent[cursor] else {
                    break;
                };
                rev_path.push(idx_to_id[prev].clone());
                cursor = prev;
            }
            rev_path.push(idx_to_id[child_idx].clone());
            rev_path.reverse();
            return rev_path;
        }
        for edge in edges {
            if edge.child_idx == cur && !visited[edge.blocker_idx] {
                visited[edge.blocker_idx] = true;
                parent[edge.blocker_idx] = Some(cur);
                queue.push_back(edge.blocker_idx);
            }
        }
    }

    vec![idx_to_id[child_idx].clone(), idx_to_id[blocker_idx].clone()]
}

fn walk_dep_tree(
    conn: &Connection,
    current_id: &str,
    indent: &str,
    visited: &mut BTreeSet<String>,
    lines: &mut Vec<String>,
    truncated: &mut bool,
) -> Result<(), BeadsError> {
    let mut dep_stmt = conn.prepare(
        "SELECT depends_on_id, type FROM dependencies WHERE issue_id = ?1 ORDER BY type ASC, depends_on_id ASC",
    )?;
    let deps = dep_stmt
        .query_map(params![current_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    for (idx, (target_id, dep_type)) in deps.iter().enumerate() {
        if lines.len() >= MAX_DEPENDENCY_TREE_LINES {
            *truncated = true;
            return Ok(());
        }
        let is_last = idx + 1 == deps.len();
        let connector = if is_last { "└─" } else { "├─" };
        let child_indent = if is_last {
            format!("{indent}   ")
        } else {
            format!("{indent}│  ")
        };

        let target_info: Option<(String, String)> = conn
            .query_row(
                "SELECT status, title FROM issues WHERE id = ?1",
                params![target_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        match target_info {
            Some((st, title)) => {
                lines.push(format!(
                    "{indent}{connector} {dep_type} -> {target_id} [{st}] {}",
                    collapse_whitespace(&title)
                ));
                if !visited.insert(target_id.clone()) {
                    if lines.len() < MAX_DEPENDENCY_TREE_LINES {
                        lines.push(format!("{child_indent}└─ (already shown)"));
                    }
                    continue;
                }
                walk_dep_tree(conn, target_id, &child_indent, visited, lines, truncated)?;
                if *truncated {
                    return Ok(());
                }
            }
            None => {
                lines.push(format!(
                    "{indent}{connector} {dep_type} -> {target_id} [missing]"
                ));
            }
        }
    }
    Ok(())
}
