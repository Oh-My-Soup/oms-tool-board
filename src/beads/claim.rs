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
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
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
        let current = CurrentIssue::load(&tx, &id, input.expected_rev)?;
        let next = current.next_state(input.claim, input.status, input.actor.trim())?;

        let now = now_iso_timestamp();
        let started_at = match current.started_at.clone() {
            None if next.is_claimed => Some(now.clone()),
            earlier => earlier,
        };
        let closed_at = match next.closing {
            Closing::Closed => Some(now.clone()),
            Closing::Reopened => None,
            Closing::Unchanged => current.closed_at.clone(),
        };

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

        let next_rev_i64 = next.stored_rev()?;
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
                next.status.as_str(),
                next.assignee,
                started_at,
                closed_at,
                now,
                next_rev_i64,
                id,
                current.stored_rev,
            ],
        )?;
        if rows_affected != 1 {
            return Err(current.stale_revision());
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
            let current = CurrentIssue::load(&tx, id, None)?;
            let next = current.close()?;
            pending_updates.push((next.stored_rev()?, current));
        }

        for (next_rev_i64, current) in &pending_updates {
            let rows_affected = tx.execute(
                "UPDATE issues SET status = 'closed', assignee = '', closed_at = ?1, close_reason = ?2, updated_at = ?1, rev = ?3 WHERE id = ?4 AND rev = ?5",
                params![now, close_reason, next_rev_i64, current.id, current.stored_rev],
            )?;
            if rows_affected != 1 {
                return Err(current.stale_revision());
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

/// The stored state of an issue that a change starts from, inside the transaction of the change.
struct CurrentIssue {
    id: String,
    seq: u64,
    status: BeadsIssueStatus,
    priority: u8,
    issue_type: BeadsIssueType,
    /// Empty if nobody has claimed the issue.
    assignee: String,
    started_at: Option<String>,
    closed_at: Option<String>,
    rev: u64,
    stored_rev: i64,
    /// The revision that the caller has seen. Without one, any revision is right.
    expected_rev: u64,
}

/// What a change does to the time at which the issue was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closing {
    Unchanged,
    Closed,
    Reopened,
}

/// The state after a change that the kernel or the revision check has accepted.
struct NextState {
    status: BeadsIssueStatus,
    assignee: String,
    rev: KernelBeadRev,
    /// The actor holds the issue now, so work on it has started.
    is_claimed: bool,
    closing: Closing,
}

impl NextState {
    fn stored_rev(&self) -> Result<i64, BeadsError> {
        i64::try_from(self.rev.as_u64())
            .map_err(|_| BeadsError::InvalidArgument("issue revision counter overflow".into()))
    }
}

impl CurrentIssue {
    fn load(tx: &Transaction<'_>, id: &str, expected_rev: Option<u64>) -> Result<Self, BeadsError> {
        type Columns = (
            i64,
            String,
            i64,
            String,
            String,
            Option<String>,
            Option<String>,
            i64,
        );
        let (seq, status, priority, issue_type, assignee, started_at, closed_at, stored_rev): Columns =
            tx.query_row(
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
            .ok_or_else(|| BeadsError::IssueNotFound(id.to_owned()))?;
        let rev = u64::try_from(stored_rev).unwrap_or(1);
        Ok(Self {
            id: id.to_owned(),
            seq: u64::try_from(seq).unwrap_or(0),
            status: BeadsIssueStatus::parse(&status)?,
            priority: u8::try_from(priority).unwrap_or(2),
            issue_type: BeadsIssueType::parse(&issue_type)?,
            assignee,
            started_at,
            closed_at,
            rev,
            stored_rev,
            expected_rev: expected_rev.unwrap_or(rev),
        })
    }

    /// Decide what `claim` and `status` do to the issue. A claim sets the status itself, so another
    /// status next to it is refused.
    fn next_state(
        &self,
        claim: Option<bool>,
        status: Option<BeadsIssueStatus>,
        actor: &str,
    ) -> Result<NextState, BeadsError> {
        if let (Some(is_claim), Some(requested)) = (claim, status) {
            let implied = if is_claim {
                BeadsIssueStatus::InProgress
            } else {
                BeadsIssueStatus::Open
            };
            if requested != implied {
                return Err(BeadsError::InvalidArgument(format!(
                    "`claim: {is_claim}` sets the status to `{}`, so it cannot be combined with status `{}`",
                    implied.as_str(),
                    requested.as_str()
                )));
            }
        }
        match (claim, status) {
            (Some(true), _) if actor.is_empty() => Err(BeadsError::InvalidArgument(
                "atomic claim requires non-empty `actor`".into(),
            )),
            (Some(_), _) if self.status == BeadsIssueStatus::Deferred => {
                self.check_revision()?;
                Err(self.invalid_claim_state())
            }
            (Some(true), _) => self.claim(actor),
            (Some(false), _) => self.release(actor),
            (None, Some(requested)) => self.change_status(requested, actor),
            (None, None) => Ok(NextState {
                status: self.status,
                assignee: self.assignee.clone(),
                rev: self.next_revision()?,
                is_claimed: false,
                closing: Closing::Unchanged,
            }),
        }
    }

    fn change_status(
        &self,
        requested: BeadsIssueStatus,
        actor: &str,
    ) -> Result<NextState, BeadsError> {
        use BeadsIssueStatus::{Closed, Deferred, InProgress, Open};

        // The kernel lets anybody close an issue. Here only the holder may take it out of
        // `in_progress`.
        let is_held_by_other = !self.assignee.is_empty() && self.assignee != actor;
        let has_unknown_holder = self.assignee.is_empty() && requested != InProgress;
        if self.status == InProgress && (is_held_by_other || has_unknown_holder) {
            self.check_revision()?;
            return Err(self.already_claimed());
        }

        match (self.status, requested) {
            (InProgress, Open) => self.release(actor),
            (Closed, Open) => {
                let rev = kernel_reopen_bead(&mut self.kernel_node()?, self.expected_kernel_rev())
                    .map_err(|kerr| self.rejected(kerr))?;
                Ok(NextState {
                    status: Open,
                    assignee: String::new(),
                    rev,
                    is_claimed: false,
                    closing: Closing::Reopened,
                })
            }
            (Open | InProgress | Closed, Closed) => self.close(),
            // Without a holder, nobody could claim, release or defer the issue again.
            (Open | Deferred | Closed, InProgress) => {
                if self.status != Closed && actor.is_empty() {
                    return Err(BeadsError::InvalidArgument(
                        "transitioning to `in_progress` requires non-empty `actor`".into(),
                    ));
                }
                self.claim(actor)
            }
            (Open | Deferred, Open)
            | (InProgress, InProgress)
            | (Deferred, Closed)
            | (_, Deferred) => {
                let rev = self.next_revision()?;
                let is_unassigned = matches!(requested, Deferred | Closed);
                Ok(NextState {
                    status: requested,
                    assignee: if is_unassigned {
                        String::new()
                    } else {
                        self.assignee.clone()
                    },
                    rev,
                    is_claimed: false,
                    closing: if requested == Closed {
                        Closing::Closed
                    } else if self.status == Closed {
                        Closing::Reopened
                    } else {
                        Closing::Unchanged
                    },
                })
            }
        }
    }

    fn claim(&self, actor: &str) -> Result<NextState, BeadsError> {
        let rev = kernel_atomic_claim_bead(
            &mut self.kernel_node()?,
            beads_agent_id(actor),
            self.expected_kernel_rev(),
        )
        .map_err(|kerr| self.rejected(kerr))?;
        // The kernel knows the holder only by a hash, and not at all if the name is missing.
        let has_unknown_holder =
            self.status == BeadsIssueStatus::InProgress && self.assignee.is_empty();
        if has_unknown_holder || (!self.assignee.is_empty() && self.assignee != actor) {
            return Err(self.already_claimed());
        }
        Ok(NextState {
            status: BeadsIssueStatus::InProgress,
            assignee: actor.to_owned(),
            rev,
            is_claimed: true,
            closing: Closing::Unchanged,
        })
    }

    fn release(&self, actor: &str) -> Result<NextState, BeadsError> {
        let rev = kernel_release_claim(
            &mut self.kernel_node()?,
            beads_agent_id(actor),
            self.expected_kernel_rev(),
        )
        .map_err(|kerr| match kerr {
            BeadsKernelError::NotClaimHolder
                if self.assignee.is_empty() && self.status == BeadsIssueStatus::Open =>
            {
                self.invalid_claim_state()
            }
            other => self.rejected(other),
        })?;
        if actor.is_empty() || self.assignee != actor {
            return Err(self.already_claimed());
        }
        Ok(NextState {
            status: BeadsIssueStatus::Open,
            assignee: String::new(),
            rev,
            is_claimed: false,
            closing: Closing::Unchanged,
        })
    }

    fn close(&self) -> Result<NextState, BeadsError> {
        let rev = kernel_close_bead(&mut self.kernel_node()?, self.expected_kernel_rev())
            .map_err(|kerr| self.rejected(kerr))?;
        Ok(NextState {
            status: BeadsIssueStatus::Closed,
            assignee: String::new(),
            rev,
            is_claimed: false,
            closing: Closing::Closed,
        })
    }

    fn kernel_node(&self) -> Result<KernelBeadNode, BeadsError> {
        let priority = KernelBeadPriority::new_checked(self.priority).map_err(|_| {
            BeadsError::InvalidArgument(format!(
                "issue priority must be in 0..=4, got {}",
                self.priority
            ))
        })?;
        let assignee = (!self.assignee.is_empty()).then(|| beads_agent_id(&self.assignee));
        Ok(KernelBeadNode::new(
            KernelBeadId::new(self.seq),
            KernelBeadRev::new(self.rev),
            map_issue_type_to_kernel(self.issue_type),
            map_status_to_kernel(self.status),
            priority,
            assignee,
            None,
        ))
    }

    fn expected_kernel_rev(&self) -> KernelBeadRev {
        KernelBeadRev::new(self.expected_rev)
    }

    fn check_revision(&self) -> Result<(), BeadsError> {
        if self.expected_rev == self.rev {
            Ok(())
        } else {
            Err(self.stale_revision())
        }
    }

    /// The next revision for a change that the kernel has no transition for.
    fn next_revision(&self) -> Result<KernelBeadRev, BeadsError> {
        self.check_revision()?;
        self.expected_kernel_rev()
            .checked_next()
            .map_err(|kerr| self.rejected(kerr))
    }

    fn stale_revision(&self) -> BeadsError {
        BeadsError::StaleRevision {
            id: self.id.clone(),
            expected: self.expected_rev,
            actual: self.rev,
        }
    }

    fn invalid_claim_state(&self) -> BeadsError {
        BeadsError::InvalidClaimState {
            id: self.id.clone(),
            status: self.status.as_str().to_owned(),
        }
    }

    fn already_claimed(&self) -> BeadsError {
        BeadsError::AlreadyClaimed {
            id: self.id.clone(),
            holder: if self.assignee.is_empty() {
                "<unknown>".to_owned()
            } else {
                self.assignee.clone()
            },
        }
    }

    fn rejected(&self, kerr: BeadsKernelError) -> BeadsError {
        match kerr {
            BeadsKernelError::RevisionMismatch => self.stale_revision(),
            BeadsKernelError::BeadClosed | BeadsKernelError::BeadNotClosed => {
                self.invalid_claim_state()
            }
            BeadsKernelError::AlreadyClaimed { .. } | BeadsKernelError::NotClaimHolder => {
                self.already_claimed()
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
