//! Deterministic three-way/LWW issue & memory merge and Kosaraju SCC DAG reconciliation.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, Transaction, params};

use crate::beads::{
    error::BeadsError,
    graph::BLOCKING_DEPENDENCY_TYPES,
    interchange::{DepRow, NormalizedIssue},
    issue::{BeadsIssueStatus, BeadsIssueType},
    memory::BeadsMemory,
    timestamp::parse_iso_timestamp_ms,
};

fn compare_timestamps(left: &str, right: &str) -> std::cmp::Ordering {
    match (parse_iso_timestamp_ms(left), parse_iso_timestamp_ms(right)) {
        (Some(left_ms), Some(right_ms)) => left_ms.cmp(&right_ms),
        _ => left.cmp(right),
    }
}

fn load_existing_issue(
    tx: &Transaction<'_>,
    id: &str,
) -> Result<Option<NormalizedIssue>, BeadsError> {
    let row = tx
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
        .optional()?;
    let Some((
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
    )) = row
    else {
        return Ok(None);
    };
    Ok(Some(NormalizedIssue {
        id: issue_id,
        rev,
        title,
        status: BeadsIssueStatus::parse(&status_raw)?,
        priority,
        issue_type: BeadsIssueType::parse(&issue_type_raw)?,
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
        dependencies: Vec::new(),
    }))
}

fn should_incoming_issue_win(
    existing: Option<&NormalizedIssue>,
    incoming: &NormalizedIssue,
    base: Option<&NormalizedIssue>,
) -> bool {
    let Some(local) = existing else {
        return true;
    };
    if local.content_matches(incoming) {
        return false;
    }
    if let Some(ancestor) = base {
        let remote_unchanged = incoming.content_matches(ancestor);
        let local_unchanged = local.content_matches(ancestor);
        if remote_unchanged {
            return false;
        }
        if local_unchanged {
            return true;
        }
    }
    match compare_timestamps(&incoming.updated_at, &local.updated_at) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => incoming.conflict_key() > local.conflict_key(),
    }
}

fn checked_rev_to_db(issue_id: &str, rev: u64) -> Result<i64, BeadsError> {
    i64::try_from(rev).map_err(|_| {
        BeadsError::Interchange(format!(
            "issue `{issue_id}` revision `{rev}` exceeds maximum supported revision"
        ))
    })
}

fn checked_next_rev(issue_id: &str, rev: u64) -> Result<i64, BeadsError> {
    let bumped = rev.checked_add(1).ok_or_else(|| {
        BeadsError::Interchange(format!(
            "issue `{issue_id}` revision overflow advancing past `{rev}`"
        ))
    })?;
    checked_rev_to_db(issue_id, bumped)
}

pub(super) fn upsert_merged_issue(
    tx: &Transaction<'_>,
    incoming: &NormalizedIssue,
    base: Option<&NormalizedIssue>,
) -> Result<bool, BeadsError> {
    let existing = load_existing_issue(tx, &incoming.id)?;
    let next_rev_i64 = match existing {
        None => checked_rev_to_db(&incoming.id, incoming.rev.max(1))?,
        Some(ref local) if local.content_matches(incoming) => {
            if incoming.rev > local.rev {
                let rev_db = checked_rev_to_db(&incoming.id, incoming.rev)?;
                tx.execute(
                    "UPDATE issues SET rev = ?1 WHERE id = ?2",
                    params![rev_db, incoming.id],
                )?;
                return Ok(true);
            }
            return Ok(false);
        }
        Some(ref local) if !should_incoming_issue_win(Some(local), incoming, base) => {
            if incoming.rev >= local.rev {
                let bumped_db = checked_next_rev(&incoming.id, incoming.rev)?;
                tx.execute(
                    "UPDATE issues SET rev = ?1 WHERE id = ?2",
                    params![bumped_db, incoming.id],
                )?;
                return Ok(true);
            }
            return Ok(false);
        }
        Some(ref local) => {
            if incoming.rev > local.rev {
                checked_rev_to_db(&incoming.id, incoming.rev)?
            } else {
                checked_next_rev(&incoming.id, local.rev)?
            }
        }
    };
    tx.execute(
        "INSERT INTO issues (
            id, rev, title, description, design, acceptance_criteria, notes,
            status, priority, issue_type, assignee, parent_id,
            created_at, created_by, updated_at, started_at, closed_at, close_reason
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12,
            ?13, ?14, ?15, ?16, ?17, ?18
         )
         ON CONFLICT(id) DO UPDATE SET
            rev = excluded.rev,
            title = excluded.title,
            description = excluded.description,
            design = excluded.design,
            acceptance_criteria = excluded.acceptance_criteria,
            notes = excluded.notes,
            status = excluded.status,
            priority = excluded.priority,
            issue_type = excluded.issue_type,
            assignee = excluded.assignee,
            parent_id = excluded.parent_id,
            created_at = excluded.created_at,
            created_by = excluded.created_by,
            updated_at = excluded.updated_at,
            started_at = excluded.started_at,
            closed_at = excluded.closed_at,
            close_reason = excluded.close_reason",
        params![
            incoming.id,
            next_rev_i64,
            incoming.title,
            incoming.description,
            incoming.design,
            incoming.acceptance_criteria,
            incoming.notes,
            incoming.status.as_str(),
            i64::from(incoming.priority),
            incoming.issue_type.as_str(),
            incoming.assignee,
            incoming.parent_id,
            incoming.created_at,
            incoming.created_by,
            incoming.updated_at,
            incoming.started_at,
            incoming.closed_at,
            incoming.close_reason,
        ],
    )?;
    Ok(true)
}

pub(super) fn upsert_merged_memory(
    tx: &Transaction<'_>,
    incoming: &BeadsMemory,
    base: Option<&BeadsMemory>,
) -> Result<bool, BeadsError> {
    let existing: Option<BeadsMemory> = tx
        .query_row(
            "SELECT key, value, created_at, updated_at FROM memories WHERE key = ?1",
            params![incoming.key],
            |row| {
                Ok(BeadsMemory {
                    key: row.get(0)?,
                    value: row.get(1)?,
                    created_at: row.get(2)?,
                    updated_at: row.get(3)?,
                })
            },
        )
        .optional()?;

    let should_write = match existing {
        None => true,
        Some(ref local) => {
            if local == incoming {
                false
            } else if let Some(ancestor) = base {
                if incoming == ancestor {
                    false
                } else if local == ancestor {
                    true
                } else {
                    compare_memory_lww(incoming, local)
                }
            } else {
                compare_memory_lww(incoming, local)
            }
        }
    };

    if !should_write {
        return Ok(false);
    }

    tx.execute(
        "INSERT INTO memories (key, value, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            created_at = excluded.created_at,
            updated_at = excluded.updated_at",
        params![
            incoming.key,
            incoming.value,
            incoming.created_at,
            incoming.updated_at,
        ],
    )?;
    Ok(true)
}

fn compare_memory_lww(incoming: &BeadsMemory, local: &BeadsMemory) -> bool {
    match compare_timestamps(&incoming.updated_at, &local.updated_at) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            (&incoming.value, &incoming.created_at) > (&local.value, &local.created_at)
        }
    }
}

pub(super) fn reconcile_dependencies_in_tx(
    tx: &Transaction<'_>,
    incoming: &[DepRow],
) -> Result<(usize, usize), BeadsError> {
    let mut issues_stmt =
        tx.prepare("SELECT id, parent_id, created_at, created_by FROM issues ORDER BY id ASC")?;
    let issue_rows: Vec<(String, Option<String>, String, String)> = issues_stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let known_issues: BTreeSet<String> =
        issue_rows.iter().map(|(id, _, _, _)| id.clone()).collect();

    let mut existing_stmt = tx.prepare(
        "SELECT issue_id, depends_on_id, type, created_at, created_by FROM dependencies",
    )?;
    let existing: Vec<DepRow> = existing_stmt
        .query_map([], |row| {
            Ok(DepRow {
                issue_id: row.get(0)?,
                depends_on_id: row.get(1)?,
                dep_type: row.get(2)?,
                created_at: row.get(3)?,
                created_by: row.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    // Track earliest deterministic `(created_at, created_by)` metadata for matching `parent-child`
    // edges, while driving the winning parent strictly from the post-LWW `issues.parent_id` column.
    let mut parent_meta: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    let mut canonical_other: BTreeMap<(String, String, String), DepRow> = BTreeMap::new();
    for dep in existing.iter().chain(incoming.iter()) {
        if dep.dep_type == "parent-child" {
            let pkey = (dep.issue_id.clone(), dep.depends_on_id.clone());
            match parent_meta.get(&pkey) {
                Some((prev_at, prev_by))
                    if (prev_at.as_str(), prev_by.as_str())
                        <= (dep.created_at.as_str(), dep.created_by.as_str()) => {}
                _ => {
                    parent_meta.insert(pkey, (dep.created_at.clone(), dep.created_by.clone()));
                }
            }
            continue;
        }
        let key = (
            dep.issue_id.clone(),
            dep.depends_on_id.clone(),
            dep.dep_type.clone(),
        );
        match canonical_other.get(&key) {
            Some(prev)
                if (&prev.created_at, &prev.created_by) <= (&dep.created_at, &dep.created_by) => {}
            _ => {
                canonical_other.insert(key, dep.clone());
            }
        }
    }

    let mut non_blocking = Vec::new();
    let mut hierarchy = Vec::new();
    let mut blocking = Vec::new();
    let mut conflicts = 0usize;

    for (child_id, parent_opt, created_at, created_by) in &issue_rows {
        let Some(parent_id) = parent_opt else {
            continue;
        };
        if child_id == parent_id || !known_issues.contains(parent_id) {
            conflicts = conflicts.saturating_add(1);
            continue;
        }
        let (edge_created_at, edge_created_by) = parent_meta
            .get(&(child_id.clone(), parent_id.clone()))
            .cloned()
            .unwrap_or_else(|| (created_at.clone(), created_by.clone()));
        hierarchy.push(DepRow {
            issue_id: child_id.clone(),
            depends_on_id: parent_id.clone(),
            dep_type: "parent-child".to_owned(),
            created_at: edge_created_at,
            created_by: edge_created_by,
        });
    }

    for dep in canonical_other.into_values() {
        if dep.issue_id == dep.depends_on_id
            || !known_issues.contains(&dep.issue_id)
            || !known_issues.contains(&dep.depends_on_id)
        {
            conflicts = conflicts.saturating_add(1);
            continue;
        }
        if BLOCKING_DEPENDENCY_TYPES.contains(&dep.dep_type.as_str()) {
            blocking.push(dep);
        } else {
            non_blocking.push(dep);
        }
    }

    let (resolved_hierarchy, hierarchy_conflicts) = resolve_dag_cycles(&hierarchy);
    let (resolved_blocking, blocking_conflicts) = resolve_dag_cycles(&blocking);
    conflicts = conflicts
        .saturating_add(hierarchy_conflicts)
        .saturating_add(blocking_conflicts);

    let mut selected = Vec::with_capacity(
        non_blocking
            .len()
            .saturating_add(resolved_hierarchy.len())
            .saturating_add(resolved_blocking.len()),
    );
    selected.extend(non_blocking);
    selected.extend(resolved_hierarchy);
    selected.extend(resolved_blocking);
    selected.sort();

    let before_map: BTreeMap<(String, String, String), (&str, &str)> = existing
        .iter()
        .map(|row| {
            (
                (
                    row.issue_id.clone(),
                    row.depends_on_id.clone(),
                    row.dep_type.clone(),
                ),
                (row.created_at.as_str(), row.created_by.as_str()),
            )
        })
        .collect();
    let after_map: BTreeMap<(String, String, String), (&str, &str)> = selected
        .iter()
        .map(|row| {
            (
                (
                    row.issue_id.clone(),
                    row.depends_on_id.clone(),
                    row.dep_type.clone(),
                ),
                (row.created_at.as_str(), row.created_by.as_str()),
            )
        })
        .collect();

    let mut changes = 0usize;
    let all_keys: BTreeSet<_> = before_map.keys().chain(after_map.keys()).collect();
    for key in all_keys {
        if before_map.get(key) != after_map.get(key) {
            changes = changes.saturating_add(1);
        }
    }

    let parent_targets: BTreeMap<&str, &str> = selected
        .iter()
        .filter(|row| row.dep_type == "parent-child")
        .map(|row| (row.issue_id.as_str(), row.depends_on_id.as_str()))
        .collect();
    for (&child_id, &parent_id) in &parent_targets {
        let updated = tx.execute(
            "UPDATE issues SET parent_id = ?1 WHERE id = ?2 AND (parent_id IS NULL OR parent_id <> ?1)",
            params![parent_id, child_id],
        )?;
        changes = changes.saturating_add(updated);
    }
    let mut with_parent_stmt = tx.prepare("SELECT id FROM issues WHERE parent_id IS NOT NULL")?;
    let with_parent: Vec<String> = with_parent_stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for child_id in with_parent {
        if !parent_targets.contains_key(child_id.as_str()) {
            let cleared = tx.execute(
                "UPDATE issues SET parent_id = NULL WHERE id = ?1",
                params![child_id],
            )?;
            changes = changes.saturating_add(cleared);
        }
    }

    if changes > 0 {
        tx.execute("DELETE FROM dependencies", [])?;
        let mut insert_stmt = tx.prepare(
            "INSERT INTO dependencies (issue_id, depends_on_id, type, created_at, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for row in &selected {
            insert_stmt.execute(params![
                row.issue_id,
                row.depends_on_id,
                row.dep_type,
                row.created_at,
                row.created_by,
            ])?;
        }
    }

    Ok((changes, conflicts))
}

/// Deterministic Kosaraju SCC cycle resolver: within any strongly connected component of size > 1,
/// retains edges going from lexicographically smaller to larger node IDs and drops back-edges.
fn resolve_dag_cycles(rows: &[DepRow]) -> (Vec<DepRow>, usize) {
    let mut adjacency: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut nodes: BTreeSet<&str> = BTreeSet::new();

    for row in rows {
        nodes.insert(row.issue_id.as_str());
        nodes.insert(row.depends_on_id.as_str());
        adjacency
            .entry(row.issue_id.as_str())
            .or_default()
            .push(row.depends_on_id.as_str());
        reverse
            .entry(row.depends_on_id.as_str())
            .or_default()
            .push(row.issue_id.as_str());
    }
    for list in adjacency.values_mut().chain(reverse.values_mut()) {
        list.sort_unstable();
        list.dedup();
    }

    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut finish_order: Vec<&str> = Vec::with_capacity(nodes.len());
    for &root in &nodes {
        if !visited.insert(root) {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(root, 0)];
        while let Some((node, next_idx)) = stack.last_mut() {
            let current = *node;
            let targets = adjacency.get(current).map_or(&[][..], Vec::as_slice);
            if let Some(&target) = targets.get(*next_idx) {
                *next_idx = next_idx.saturating_add(1);
                if visited.insert(target) {
                    stack.push((target, 0));
                }
            } else {
                finish_order.push(current);
                stack.pop();
            }
        }
    }

    let mut comp_by_node: BTreeMap<&str, usize> = BTreeMap::new();
    let mut components: Vec<Vec<&str>> = Vec::new();
    for &root in finish_order.iter().rev() {
        if comp_by_node.contains_key(root) {
            continue;
        }
        let comp_idx = components.len();
        let mut members = Vec::new();
        let mut stack = vec![root];
        comp_by_node.insert(root, comp_idx);
        while let Some(node) = stack.pop() {
            members.push(node);
            if let Some(sources) = reverse.get(node) {
                for &source in sources {
                    if !comp_by_node.contains_key(source) {
                        comp_by_node.insert(source, comp_idx);
                        stack.push(source);
                    }
                }
            }
        }
        members.sort_unstable();
        components.push(members);
    }

    let mut rank_by_node: BTreeMap<&str, usize> = BTreeMap::new();
    for comp in &components {
        for (rank, &node) in comp.iter().enumerate() {
            rank_by_node.insert(node, rank);
        }
    }

    let mut selected = Vec::with_capacity(rows.len());
    let mut conflicts = 0usize;
    for row in rows {
        if row.issue_id == row.depends_on_id {
            conflicts = conflicts.saturating_add(1);
            continue;
        }
        let src_comp = comp_by_node.get(row.issue_id.as_str()).copied();
        let dst_comp = comp_by_node.get(row.depends_on_id.as_str()).copied();
        let in_cycle_scc = src_comp.is_some()
            && src_comp == dst_comp
            && src_comp
                .and_then(|idx| components.get(idx))
                .is_some_and(|members| members.len() > 1);
        if !in_cycle_scc
            || rank_by_node.get(row.issue_id.as_str())
                < rank_by_node.get(row.depends_on_id.as_str())
        {
            selected.push(row.clone());
        } else {
            conflicts = conflicts.saturating_add(1);
        }
    }

    (selected, conflicts)
}

pub(super) fn advance_issue_seq_past_imported(tx: &Transaction<'_>) -> Result<(), BeadsError> {
    let prefix: String = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'issue_prefix'",
            [],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "bd".to_owned());
    let current_seq: u64 = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'next_issue_seq'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(1);

    let prefix_dash = format!("{prefix}-");
    let mut stmt = tx.prepare("SELECT id FROM issues")?;
    let ids: Vec<String> = stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;

    let mut max_needed = current_seq;
    for id in ids {
        if let Some(rest) = id.strip_prefix(&prefix_dash) {
            if let Ok(num) = rest.parse::<u64>() {
                if let Some(next_seq) = num.checked_add(1) {
                    max_needed = max_needed.max(next_seq);
                }
            }
        }
    }

    if max_needed > current_seq {
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('next_issue_seq', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![max_needed.to_string()],
        )?;
    }
    Ok(())
}
