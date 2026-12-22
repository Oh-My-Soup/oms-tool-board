//! Issue changes: claims, releases, status changes and closing, checked by the kernel.

use oms_beads_kernel::{
    claim::{
        atomic_claim_bead as kernel_atomic_claim_bead, close_bead as kernel_close_bead,
        release_claim as kernel_release_claim, reopen_bead as kernel_reopen_bead,
    },
    types::{
        AgentId as KernelBeadsAgentId, BeadId as KernelBeadId,
        BeadIssueType as KernelBeadIssueType, BeadNode as KernelBeadNode,
        BeadPriority as KernelBeadPriority, BeadRev as KernelBeadRev,
        BeadStatus as KernelBeadStatus, BeadsKernelError,
    },
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::beads::{
    error::BeadsError,
    issue::{
        BeadsIssue, BeadsIssueStatus, BeadsIssueType, MAX_BODY_BYTES, MAX_TITLE_BYTES,
        hydrate_issue_from_conn,
    },
    repository::BeadsRepository,
    timestamp::now_iso_timestamp,
    tool::BEADS_BATCH_ID_CAP,
};

/// Input parameters for `BeadsRepository::update`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateIssueInput {
    pub id: String,
    pub claim: Option<bool>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub notes: Option<String>,
    pub design: Option<String>,
    pub acceptance: Option<String>,
    pub priority: Option<u8>,
    pub status: Option<BeadsIssueStatus>,
    #[serde(default)]
    pub expected_rev: Option<u64>,
    pub actor: String,
}

impl BeadsRepository {
    /// `update`: Modify fields and/or atomically claim (`claim = Some(true)`) an issue
    /// inside `BEGIN IMMEDIATE`.
    ///
    /// When `claim == Some(true)`, sets `assignee = actor` and `status = "in_progress"` ONLY if
    /// the issue is currently unassigned or already assigned to `actor`. Any concurrent claim
    /// by another actor is rejected fail-closed with [`BeadsError::AlreadyClaimed`].
    #[expect(
        clippy::needless_pass_by_value,
        reason = "public signature used by callers that hand over the input"
    )]
    pub fn update(&self, input: UpdateIssueInput) -> Result<BeadsIssue, BeadsError> {
        let id = input.id.trim().to_owned();
        if id.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "update requires non-empty `id`".into(),
            ));
        }

        let has_change = input.claim.is_some()
            || input.title.is_some()
            || input.description.is_some()
            || input.notes.is_some()
            || input.design.is_some()
            || input.acceptance.is_some()
            || input.priority.is_some()
            || input.status.is_some();
        if !has_change {
            return Err(BeadsError::InvalidArgument(
                "update requires at least one field change or `claim`".into(),
            ));
        }

        if let Some(requested_priority) = input.priority {
            KernelBeadPriority::new_checked(requested_priority).map_err(|_| {
                BeadsError::InvalidArgument(format!(
                    "issue priority must be in 0..=4, got {requested_priority}"
                ))
            })?;
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let (
            seq_i64,
            cur_status_raw,
            cur_priority_i64,
            cur_issue_type_raw,
            cur_assignee,
            cur_started_at,
            cur_closed_at,
            cur_rev_i64,
        ): (i64, String, i64, String, String, Option<String>, Option<String>, i64) = tx
            .query_row(
                "SELECT seq, status, priority, issue_type, assignee, started_at, closed_at, rev FROM issues WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| BeadsError::IssueNotFound(id.clone()))?;

        let seq = u64::try_from(seq_i64).unwrap_or(0);
        let cur_status = BeadsIssueStatus::parse(&cur_status_raw)?;
        let cur_priority = u8::try_from(cur_priority_i64).unwrap_or(2);
        let cur_issue_type = BeadsIssueType::parse(&cur_issue_type_raw)?;
        let cur_rev = u64::try_from(cur_rev_i64).unwrap_or(1);
        let cas_expected_rev = input.expected_rev.unwrap_or(cur_rev);
        let expected_rev = KernelBeadRev::new(cas_expected_rev);
        let actor = input.actor.trim();

        let now = now_iso_timestamp();
        let mut next_status = cur_status;
        let mut next_assignee = cur_assignee.clone();
        let mut next_started_at = cur_started_at;
        let mut next_closed_at = cur_closed_at;
        let next_rev: u64;

        match input.claim {
            Some(true) => {
                if actor.is_empty() {
                    return Err(BeadsError::InvalidArgument(
                        "atomic claim requires non-empty `actor`".into(),
                    ));
                }
                if cur_status == BeadsIssueStatus::Deferred {
                    if cas_expected_rev != cur_rev {
                        return Err(BeadsError::StaleRevision {
                            id,
                            expected: cas_expected_rev,
                            actual: cur_rev,
                        });
                    }
                    return Err(BeadsError::InvalidClaimState {
                        id,
                        status: cur_status_raw,
                    });
                }
                let mut node = build_kernel_bead_node(
                    seq,
                    cur_rev,
                    cur_issue_type,
                    cur_status,
                    cur_priority,
                    &cur_assignee,
                )?;
                let bumped =
                    kernel_atomic_claim_bead(&mut node, beads_agent_id(actor), expected_rev)
                        .map_err(|kerr| {
                            map_claim_kernel_error(
                                kerr,
                                &id,
                                &cur_status_raw,
                                &cur_assignee,
                                cas_expected_rev,
                                cur_rev,
                            )
                        })?;
                if cur_status == BeadsIssueStatus::InProgress && cur_assignee.is_empty() {
                    return Err(BeadsError::AlreadyClaimed {
                        id,
                        holder: "<unknown>".to_owned(),
                    });
                }
                if !cur_assignee.is_empty() && cur_assignee != actor {
                    return Err(BeadsError::AlreadyClaimed {
                        id,
                        holder: cur_assignee,
                    });
                }
                next_status = BeadsIssueStatus::InProgress;
                actor.clone_into(&mut next_assignee);
                if next_started_at.is_none() {
                    next_started_at = Some(now.clone());
                }
                next_rev = bumped.as_u64();
            }
            Some(false) => {
                if cur_status == BeadsIssueStatus::Deferred {
                    if cas_expected_rev != cur_rev {
                        return Err(BeadsError::StaleRevision {
                            id,
                            expected: cas_expected_rev,
                            actual: cur_rev,
                        });
                    }
                    return Err(BeadsError::InvalidClaimState {
                        id,
                        status: cur_status_raw,
                    });
                }
                let mut node = build_kernel_bead_node(
                    seq,
                    cur_rev,
                    cur_issue_type,
                    cur_status,
                    cur_priority,
                    &cur_assignee,
                )?;
                let bumped = kernel_release_claim(&mut node, beads_agent_id(actor), expected_rev)
                    .map_err(|kerr| match kerr {
                    BeadsKernelError::NotClaimHolder
                        if cur_assignee.is_empty() && cur_status == BeadsIssueStatus::Open =>
                    {
                        BeadsError::InvalidClaimState {
                            id: id.clone(),
                            status: cur_status_raw.clone(),
                        }
                    }
                    other => map_claim_kernel_error(
                        other,
                        &id,
                        &cur_status_raw,
                        &cur_assignee,
                        cas_expected_rev,
                        cur_rev,
                    ),
                })?;
                if actor.is_empty() || cur_assignee != actor {
                    return Err(BeadsError::AlreadyClaimed {
                        id,
                        holder: if cur_assignee.is_empty() {
                            "<unknown>".to_owned()
                        } else {
                            cur_assignee
                        },
                    });
                }
                next_status = BeadsIssueStatus::Open;
                next_assignee.clear();
                next_rev = bumped.as_u64();
            }
            None => {
                if let Some(requested_status) = input.status {
                    // Prevent foreign-actor claim hijacking on an `in_progress` bead held by another assignee,
                    // while letting stale caller `expected_rev` fail closed via the Verus kernel first!
                    if cur_status == BeadsIssueStatus::InProgress {
                        if !cur_assignee.is_empty() && (actor.is_empty() || cur_assignee != actor) {
                            if cas_expected_rev != cur_rev {
                                let mut node = build_kernel_bead_node(
                                    seq,
                                    cur_rev,
                                    cur_issue_type,
                                    cur_status,
                                    cur_priority,
                                    &cur_assignee,
                                )?;
                                let outcome = match requested_status {
                                    BeadsIssueStatus::Closed => {
                                        kernel_close_bead(&mut node, expected_rev)
                                    }
                                    _ => kernel_release_claim(
                                        &mut node,
                                        beads_agent_id(actor),
                                        expected_rev,
                                    ),
                                };
                                let Err(kerr) = outcome else {
                                    return Err(BeadsError::StaleRevision {
                                        id,
                                        expected: cas_expected_rev,
                                        actual: cur_rev,
                                    });
                                };
                                return Err(map_claim_kernel_error(
                                    kerr,
                                    &id,
                                    &cur_status_raw,
                                    &cur_assignee,
                                    cas_expected_rev,
                                    cur_rev,
                                ));
                            }
                            if requested_status == BeadsIssueStatus::Open {
                                // Drive Verus-verified `release_claim` so non-holder fails closed.
                                let mut node = build_kernel_bead_node(
                                    seq,
                                    cur_rev,
                                    cur_issue_type,
                                    cur_status,
                                    cur_priority,
                                    &cur_assignee,
                                )?;
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "the claim is rejected below whatever the kernel returns"
                                )]
                                let _ = kernel_release_claim(
                                    &mut node,
                                    beads_agent_id(actor),
                                    expected_rev,
                                );
                            }
                            return Err(BeadsError::AlreadyClaimed {
                                id,
                                holder: cur_assignee,
                            });
                        }
                        if cur_assignee.is_empty()
                            && requested_status != BeadsIssueStatus::InProgress
                        {
                            if cas_expected_rev != cur_rev {
                                return Err(BeadsError::StaleRevision {
                                    id,
                                    expected: cas_expected_rev,
                                    actual: cur_rev,
                                });
                            }
                            return Err(BeadsError::AlreadyClaimed {
                                id,
                                holder: "<unknown>".to_owned(),
                            });
                        }
                    }

                    match (cur_status, requested_status) {
                        (BeadsIssueStatus::InProgress, BeadsIssueStatus::Open) => {
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let bumped = kernel_release_claim(
                                &mut node,
                                beads_agent_id(actor),
                                expected_rev,
                            )
                            .map_err(|kerr| {
                                map_claim_kernel_error(
                                    kerr,
                                    &id,
                                    &cur_status_raw,
                                    &cur_assignee,
                                    cas_expected_rev,
                                    cur_rev,
                                )
                            })?;
                            next_status = BeadsIssueStatus::Open;
                            next_assignee.clear();
                            next_rev = bumped.as_u64();
                        }
                        (BeadsIssueStatus::Closed, BeadsIssueStatus::Open) => {
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let bumped =
                                kernel_reopen_bead(&mut node, expected_rev).map_err(|kerr| {
                                    map_claim_kernel_error(
                                        kerr,
                                        &id,
                                        &cur_status_raw,
                                        &cur_assignee,
                                        cas_expected_rev,
                                        cur_rev,
                                    )
                                })?;
                            next_status = BeadsIssueStatus::Open;
                            next_assignee.clear();
                            next_closed_at = None;
                            next_rev = bumped.as_u64();
                        }
                        (
                            BeadsIssueStatus::Open
                            | BeadsIssueStatus::InProgress
                            | BeadsIssueStatus::Closed,
                            BeadsIssueStatus::Closed,
                        ) => {
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let bumped =
                                kernel_close_bead(&mut node, expected_rev).map_err(|kerr| {
                                    map_claim_kernel_error(
                                        kerr,
                                        &id,
                                        &cur_status_raw,
                                        &cur_assignee,
                                        cas_expected_rev,
                                        cur_rev,
                                    )
                                })?;
                            next_status = BeadsIssueStatus::Closed;
                            next_assignee.clear();
                            next_closed_at = Some(now.clone());
                            next_rev = bumped.as_u64();
                        }
                        (BeadsIssueStatus::Open, BeadsIssueStatus::InProgress) => {
                            if actor.is_empty() {
                                return Err(BeadsError::InvalidArgument(
                                    "transitioning to `in_progress` requires non-empty `actor`"
                                        .into(),
                                ));
                            }
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let bumped = kernel_atomic_claim_bead(
                                &mut node,
                                beads_agent_id(actor),
                                expected_rev,
                            )
                            .map_err(|kerr| {
                                map_claim_kernel_error(
                                    kerr,
                                    &id,
                                    &cur_status_raw,
                                    &cur_assignee,
                                    cas_expected_rev,
                                    cur_rev,
                                )
                            })?;
                            if !cur_assignee.is_empty() && cur_assignee != actor {
                                return Err(BeadsError::AlreadyClaimed {
                                    id,
                                    holder: cur_assignee,
                                });
                            }
                            next_status = BeadsIssueStatus::InProgress;
                            actor.clone_into(&mut next_assignee);
                            if next_started_at.is_none() {
                                next_started_at = Some(now.clone());
                            }
                            next_rev = bumped.as_u64();
                        }
                        (BeadsIssueStatus::Closed, BeadsIssueStatus::InProgress) => {
                            let mut node = build_kernel_bead_node(
                                seq,
                                cur_rev,
                                cur_issue_type,
                                cur_status,
                                cur_priority,
                                &cur_assignee,
                            )?;
                            let Err(err) = kernel_atomic_claim_bead(
                                &mut node,
                                beads_agent_id(actor),
                                expected_rev,
                            ) else {
                                return Err(BeadsError::InvalidClaimState {
                                    id,
                                    status: cur_status_raw,
                                });
                            };
                            return Err(map_claim_kernel_error(
                                err,
                                &id,
                                &cur_status_raw,
                                &cur_assignee,
                                cas_expected_rev,
                                cur_rev,
                            ));
                        }
                        (_, target) => {
                            if cas_expected_rev != cur_rev {
                                return Err(BeadsError::StaleRevision {
                                    id,
                                    expected: cas_expected_rev,
                                    actual: cur_rev,
                                });
                            }
                            let bumped = expected_rev.checked_next().map_err(|_| {
                                BeadsError::InvalidArgument(
                                    "issue revision counter overflow".into(),
                                )
                            })?;
                            next_status = target;
                            if matches!(
                                target,
                                BeadsIssueStatus::Deferred | BeadsIssueStatus::Closed
                            ) {
                                next_assignee.clear();
                            }
                            if target == BeadsIssueStatus::Closed {
                                next_closed_at = Some(now.clone());
                            } else if cur_status == BeadsIssueStatus::Closed {
                                next_closed_at = None;
                            }
                            next_rev = bumped.as_u64();
                        }
                    }
                } else {
                    if cas_expected_rev != cur_rev {
                        return Err(BeadsError::StaleRevision {
                            id,
                            expected: cas_expected_rev,
                            actual: cur_rev,
                        });
                    }
                    let bumped = expected_rev.checked_next().map_err(|_| {
                        BeadsError::InvalidArgument("issue revision counter overflow".into())
                    })?;
                    next_rev = bumped.as_u64();
                }
            }
        }

        let clean_title = match input.title.as_deref() {
            Some(raw_title) => {
                let trimmed = raw_title.trim();
                if trimmed.is_empty() || trimmed.len() > MAX_TITLE_BYTES {
                    return Err(BeadsError::InvalidArgument(
                        "issue title must be non-empty and <= 512 bytes".into(),
                    ));
                }
                Some(trimmed)
            }
            None => None,
        };
        if let Some(ref desc) = input.description {
            if desc.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(
                    "description exceeds max length".into(),
                ));
            }
        }
        if let Some(ref notes) = input.notes {
            if notes.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(
                    "notes exceeds max length".into(),
                ));
            }
        }
        if let Some(ref design) = input.design {
            if design.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(
                    "design exceeds max length".into(),
                ));
            }
        }
        if let Some(ref acceptance) = input.acceptance {
            if acceptance.len() > MAX_BODY_BYTES {
                return Err(BeadsError::InvalidArgument(
                    "acceptance exceeds max length".into(),
                ));
            }
        }

        let next_rev_i64 = i64::try_from(next_rev)
            .map_err(|_| BeadsError::InvalidArgument("issue revision counter overflow".into()))?;
        let rows_affected = tx.execute(
            "UPDATE issues
             SET title = COALESCE(?1, title),
                 description = COALESCE(?2, description),
                 notes = COALESCE(?3, notes),
                 design = COALESCE(?4, design),
                 acceptance_criteria = COALESCE(?5, acceptance_criteria),
                 priority = COALESCE(?6, priority),
                 status = ?7,
                 assignee = ?8,
                 started_at = ?9,
                 closed_at = ?10,
                 updated_at = ?11,
                 rev = ?12
             WHERE id = ?13 AND rev = ?14",
            params![
                clean_title,
                input.description.as_deref(),
                input.notes.as_deref(),
                input.design.as_deref(),
                input.acceptance.as_deref(),
                input.priority.map(i64::from),
                next_status.as_str(),
                next_assignee,
                next_started_at,
                next_closed_at,
                now,
                next_rev_i64,
                id,
                cur_rev_i64,
            ],
        )?;
        if rows_affected != 1 {
            return Err(BeadsError::StaleRevision {
                id,
                expected: cas_expected_rev,
                actual: cur_rev,
            });
        }

        let updated = hydrate_issue_from_conn(&tx, &id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// `close`: Close a single issue or batch of issues with an optional `reason`
    /// inside `BEGIN IMMEDIATE`, driven by Verus-verified `oms_beads_kernel::claim::close_bead`.
    pub fn close(
        &self,
        ids: &[String],
        reason: Option<&str>,
    ) -> Result<Vec<BeadsIssue>, BeadsError> {
        let mut unique_ids = Vec::new();
        for raw in ids {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !unique_ids.iter().any(|x| x == trimmed) {
                unique_ids.push(trimmed.to_owned());
            }
        }
        if unique_ids.is_empty() {
            return Err(BeadsError::InvalidArgument(
                "close requires at least one issue id".into(),
            ));
        }
        if unique_ids.len() > BEADS_BATCH_ID_CAP {
            return Err(BeadsError::InvalidArgument(format!(
                "at most {BEADS_BATCH_ID_CAP} issue ids may be closed at once"
            )));
        }
        let close_reason = reason.unwrap_or("").trim();
        if close_reason.len() > MAX_BODY_BYTES {
            return Err(BeadsError::InvalidArgument(
                "close reason exceeds maximum body size".into(),
            ));
        }

        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now_iso_timestamp();

        let mut pending_updates = Vec::with_capacity(unique_ids.len());
        for id in &unique_ids {
            let (seq_i64, status_raw, priority_i64, issue_type_raw, assignee, rev_i64): (
                i64,
                String,
                i64,
                String,
                String,
                i64,
            ) = tx
                .query_row(
                    "SELECT seq, status, priority, issue_type, assignee, rev FROM issues WHERE id = ?1",
                    params![id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
                )
                .optional()?
                .ok_or_else(|| BeadsError::IssueNotFound(id.clone()))?;

            let cur_status = BeadsIssueStatus::parse(&status_raw)?;
            let cur_issue_type = BeadsIssueType::parse(&issue_type_raw)?;
            let cur_priority = u8::try_from(priority_i64).unwrap_or(2);
            let cur_rev = u64::try_from(rev_i64).unwrap_or(1);
            let mut node = build_kernel_bead_node(
                u64::try_from(seq_i64).unwrap_or(0),
                cur_rev,
                cur_issue_type,
                cur_status,
                cur_priority,
                &assignee,
            )?;
            let bumped =
                kernel_close_bead(&mut node, KernelBeadRev::new(cur_rev)).map_err(|kerr| {
                    map_claim_kernel_error(kerr, id, &status_raw, &assignee, cur_rev, cur_rev)
                })?;
            let next_rev_i64 = i64::try_from(bumped.as_u64()).map_err(|_| {
                BeadsError::InvalidArgument("issue revision counter overflow".into())
            })?;
            pending_updates.push((id.clone(), rev_i64, cur_rev, next_rev_i64));
        }

        for (id, cur_rev_i64, cur_rev, next_rev_i64) in &pending_updates {
            let rows_affected = tx.execute(
                "UPDATE issues SET status = 'closed', assignee = '', closed_at = ?1, close_reason = ?2, updated_at = ?1, rev = ?3 WHERE id = ?4 AND rev = ?5",
                params![now, close_reason, next_rev_i64, id, cur_rev_i64],
            )?;
            if rows_affected != 1 {
                return Err(BeadsError::StaleRevision {
                    id: id.clone(),
                    expected: *cur_rev,
                    actual: *cur_rev,
                });
            }
        }
        let mut out = Vec::with_capacity(unique_ids.len());
        for id in &unique_ids {
            out.push(hydrate_issue_from_conn(&tx, id)?);
        }
        tx.commit()?;
        Ok(out)
    }
}

pub(super) fn beads_agent_id(actor: &str) -> KernelBeadsAgentId {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-beads-agent-v1:");
    hasher.update(actor.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = digest;
    KernelBeadsAgentId::new(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
}

pub(super) fn map_issue_type_to_kernel(issue_type: BeadsIssueType) -> KernelBeadIssueType {
    match issue_type {
        BeadsIssueType::Bug => KernelBeadIssueType::Bug,
        BeadsIssueType::Feature => KernelBeadIssueType::Feature,
        BeadsIssueType::Task => KernelBeadIssueType::Task,
        BeadsIssueType::Epic => KernelBeadIssueType::Epic,
        BeadsIssueType::Chore => KernelBeadIssueType::Chore,
    }
}

fn map_status_to_kernel(status: BeadsIssueStatus) -> KernelBeadStatus {
    match status {
        BeadsIssueStatus::Open => KernelBeadStatus::Open,
        BeadsIssueStatus::InProgress | BeadsIssueStatus::Deferred => KernelBeadStatus::InProgress,
        BeadsIssueStatus::Closed => KernelBeadStatus::Closed,
    }
}

fn build_kernel_bead_node(
    seq: u64,
    rev: u64,
    issue_type: BeadsIssueType,
    status: BeadsIssueStatus,
    priority: u8,
    assignee: &str,
) -> Result<KernelBeadNode, BeadsError> {
    let k_prio = KernelBeadPriority::new_checked(priority).map_err(|_| {
        BeadsError::InvalidArgument(format!("issue priority must be in 0..=4, got {priority}"))
    })?;
    let k_assignee = (!assignee.is_empty()).then(|| beads_agent_id(assignee));
    Ok(KernelBeadNode::new(
        KernelBeadId::new(seq),
        KernelBeadRev::new(rev),
        map_issue_type_to_kernel(issue_type),
        map_status_to_kernel(status),
        k_prio,
        k_assignee,
        None,
    ))
}

fn map_claim_kernel_error(
    kerr: BeadsKernelError,
    id: &str,
    cur_status: &str,
    cur_assignee: &str,
    expected_rev: u64,
    actual_rev: u64,
) -> BeadsError {
    match kerr {
        BeadsKernelError::RevisionMismatch => BeadsError::StaleRevision {
            id: id.to_owned(),
            expected: expected_rev,
            actual: actual_rev,
        },
        BeadsKernelError::BeadClosed | BeadsKernelError::BeadNotClosed => {
            BeadsError::InvalidClaimState {
                id: id.to_owned(),
                status: cur_status.to_owned(),
            }
        }
        BeadsKernelError::AlreadyClaimed { .. } | BeadsKernelError::NotClaimHolder => {
            BeadsError::AlreadyClaimed {
                id: id.to_owned(),
                holder: if cur_assignee.is_empty() {
                    "<unknown>".to_owned()
                } else {
                    cur_assignee.to_owned()
                },
            }
        }
        BeadsKernelError::CounterOverflow => {
            BeadsError::InvalidArgument("issue revision counter overflow".into())
        }
        BeadsKernelError::InvalidPriority => {
            BeadsError::InvalidArgument("issue priority must be in 0..=4".into())
        }
        other => {
            BeadsError::InvalidArgument(format!("beads kernel rejected transition: {other:?}"))
        }
    }
}
