//! Text form of issues.

use crate::beads::issue::{BeadsIssue, BeadsIssueStatus};

/// Inline preview cap per field in multi-field `show`.
pub const BEADS_DETAIL_PREVIEW_CAP: usize = 1_500;

pub(super) fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn truncate_preview(value: &str, max_chars: usize) -> String {
    let count = value.chars().count();
    if count <= max_chars {
        value.to_owned()
    } else {
        let prefix: String = value.chars().take(max_chars).collect();
        format!("{prefix}[...{}ch elided...]", count - max_chars)
    }
}

pub(super) fn format_issue_line(issue: &BeadsIssue) -> String {
    let active_blockers = if matches!(
        issue.status,
        BeadsIssueStatus::Open | BeadsIssueStatus::InProgress
    ) {
        &issue.blocked_by[..]
    } else {
        &[]
    };

    let glyph = if active_blockers.is_empty() {
        match issue.status {
            BeadsIssueStatus::Open => "O",
            BeadsIssueStatus::InProgress => ">",
            BeadsIssueStatus::Closed => "X",
            BeadsIssueStatus::Deferred => "~",
        }
    } else {
        "!"
    };

    let mut line = format!(
        "{glyph} {} [P{}] [{}] {}",
        issue.id,
        issue.priority,
        issue.issue_type.as_str(),
        collapse_whitespace(&issue.title)
    );

    let mut qualifiers = Vec::new();
    if issue.status == BeadsIssueStatus::InProgress {
        match &issue.assignee {
            Some(holder) => qualifiers.push(format!("claimed by {}", collapse_whitespace(holder))),
            None => qualifiers.push("in progress".to_owned()),
        }
    }
    if !active_blockers.is_empty() {
        let shown: Vec<&str> = active_blockers
            .iter()
            .take(3)
            .map(|blocker| blocker.id.as_str())
            .collect();
        let rem = active_blockers.len().saturating_sub(shown.len());
        if rem > 0 {
            qualifiers.push(format!("blocked by: {}, ... +{rem} more", shown.join(", ")));
        } else {
            qualifiers.push(format!("blocked by: {}", shown.join(", ")));
        }
    }
    if let Some(ref parent) = issue.parent {
        qualifiers.push(format!("parent: {parent}"));
    }
    if !qualifiers.is_empty() {
        line.push_str(" (");
        line.push_str(&qualifiers.join("; "));
        line.push(')');
    }
    truncate_preview(&line, 4_000)
}

pub(super) fn format_issue_detail(issue: &BeadsIssue) -> String {
    let mut lines = vec![format_issue_line(issue)];
    let mut append = |label: Option<&str>, val: Option<&String>| {
        let Some(body) = val.map(|text| text.trim()).filter(|text| !text.is_empty()) else {
            return;
        };
        lines.push(String::new());
        let preview = truncate_preview(body, BEADS_DETAIL_PREVIEW_CAP);
        match label {
            Some(heading) => lines.push(format!("{heading}: {preview}")),
            None => lines.push(preview),
        }
    };
    append(None, issue.description.as_ref());
    append(Some("Design"), issue.design.as_ref());
    append(Some("Acceptance"), issue.acceptance_criteria.as_ref());
    append(Some("Notes"), issue.notes.as_ref());
    append(Some("Close reason"), issue.close_reason.as_ref());
    lines.join("\n")
}
