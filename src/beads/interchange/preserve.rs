//! Keeps what other programs wrote to an issue file when OMS writes it again.
//!
//! `issues.jsonl` belongs to every Beads program of the project. They store fields, states and
//! deleted issues that the database of OMS does not have.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::beads::{
    error::BeadsError,
    interchange::{IssueContent, IssueLine, parse_object_lines, read_issue_line},
};

/// The `exported` issues of the database, with everything from the `previous` files that they lack.
///
/// - A record that OMS cannot store, and one that is not in the database, stays as it is.
/// - Any other issue keeps its unknown fields and its dependencies on issues that OMS cannot store.
///
/// The first file with an issue decides what is kept of it.
pub(in crate::beads) fn keep_foreign_data(
    exported: &str,
    previous: &[&str],
) -> Result<String, BeadsError> {
    let mut lines: BTreeMap<String, String> = BTreeMap::new();
    let mut stored: BTreeMap<String, Value> = BTreeMap::new();
    for (_, raw, fields) in parse_object_lines(exported)? {
        let id = issue_id(&fields);
        lines.insert(id.clone(), raw.to_owned());
        stored.insert(id, fields);
    }
    let stored_ids: BTreeSet<String> = stored.keys().cloned().collect();

    let PreviousRecords { by_id, without_id } = first_records(previous)?;
    for (id, (line_no, raw, fields)) in by_id {
        let dependencies = fields.get("dependencies").cloned();
        let IssueLine { content, extra, .. } = read_issue_line(fields, line_no);
        let is_supported = matches!(content, IssueContent::Issue(_));
        let Some(issue) = stored.get_mut(&id).filter(|_| is_supported) else {
            lines.insert(id, raw.to_owned());
            continue;
        };

        if add_missing(issue, extra, dependencies, &stored_ids) {
            lines.insert(id, issue.to_string());
        }
    }

    let mut out = String::with_capacity(exported.len());
    for line in lines.values().map(String::as_str).chain(without_id) {
        out.push_str(line);
        out.push('\n');
    }
    Ok(out)
}

/// The records of some files. A record is the number, the text and the fields of its line.
struct PreviousRecords<'a> {
    by_id: BTreeMap<String, (usize, &'a str, Value)>,
    without_id: BTreeSet<&'a str>,
}

/// The first record of each issue in `files`, and the records without an id.
fn first_records<'a>(files: &[&'a str]) -> Result<PreviousRecords<'a>, BeadsError> {
    let mut records = PreviousRecords {
        by_id: BTreeMap::new(),
        without_id: BTreeSet::new(),
    };
    for file in files {
        for (line_no, raw, fields) in parse_object_lines(file)? {
            let id = issue_id(&fields);
            if id.is_empty() {
                records.without_id.insert(raw);
                continue;
            }

            records.by_id.entry(id).or_insert((line_no, raw, fields));
        }
    }
    Ok(records)
}

fn issue_id(fields: &Value) -> String {
    let id = fields.get("id").and_then(Value::as_str);
    id.unwrap_or_default().trim().to_owned()
}

/// Add `extra` fields and lost `dependencies` to `issue`. Returns whether that changed it.
fn add_missing(
    issue: &mut Value,
    extra: Map<String, Value>,
    dependencies: Option<Value>,
    stored_ids: &BTreeSet<String>,
) -> bool {
    let Value::Object(issue) = issue else {
        return false;
    };
    let mut changed = !extra.is_empty();
    issue.extend(extra);

    let Some(Value::Array(dependencies)) = dependencies else {
        return changed;
    };
    let mut kept = match issue.remove("dependencies") {
        Some(Value::Array(kept)) => kept,
        _ => Vec::new(),
    };
    for dependency in dependencies {
        changed |= add_dependency(&mut kept, dependency, stored_ids);
    }
    if !kept.is_empty() {
        issue.insert("dependencies".to_owned(), Value::Array(kept));
    }
    changed
}

/// Add the unknown fields of `dependency` to the same one in `kept`, or the whole dependency when
/// its target is an issue that the database does not have. One that is missing for another reason
/// was removed on purpose.
fn add_dependency(kept: &mut Vec<Value>, dependency: Value, stored_ids: &BTreeSet<String>) -> bool {
    let text = |dependency: &Value, key: &str| {
        let value = dependency.get(key).and_then(Value::as_str);
        value.unwrap_or_default().trim().to_owned()
    };
    let target = text(&dependency, "depends_on_id");
    let kind = text(&dependency, "type");

    let same = kept
        .iter_mut()
        .find(|kept| text(kept, "depends_on_id") == target && text(kept, "type") == kind);
    let Some(same) = same else {
        let is_foreign = !stored_ids.contains(&target);
        if is_foreign {
            kept.push(dependency);
        }
        return is_foreign;
    };

    let (Value::Object(same), Value::Object(dependency)) = (same, dependency) else {
        return false;
    };
    let mut changed = false;
    for (key, value) in dependency {
        let is_known = matches!(
            key.as_str(),
            "issue_id" | "depends_on_id" | "type" | "created_at" | "created_by"
        );
        if !is_known {
            same.insert(key, value);
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn lines(records: &[Value]) -> String {
        let mut text = String::new();
        for record in records {
            text.push_str(&record.to_string());
            text.push('\n');
        }
        text
    }

    #[test]
    fn everything_that_the_database_lacks_stays_in_the_file() {
        let stored_dependency = json!({
            "issue_id": "bd-1", "depends_on_id": "bd-2", "type": "blocks",
            "created_at": "2026-01-01T00:00:00Z"
        });
        let exported = lines(&[
            json!({ "id": "bd-1", "title": "New title", "dependencies": [stored_dependency] }),
            json!({ "id": "bd-2", "title": "Second" }),
        ]);

        let mut dependency_with_metadata = stored_dependency.clone();
        dependency_with_metadata["metadata"] = json!("{}");
        let on_blocked = json!({
            "issue_id": "bd-1", "depends_on_id": "bd-3", "type": "blocks",
            "created_at": "2026-01-01T00:00:00Z"
        });
        let removed = json!({
            "issue_id": "bd-1", "depends_on_id": "bd-2", "type": "related",
            "created_at": "2026-01-01T00:00:00Z"
        });
        let blocked = json!({ "id": "bd-3", "title": "Waits", "status": "blocked" });
        let deleted = json!({ "id": "bd-4", "title": "Gone", "status": "tombstone" });
        let not_imported = json!({ "id": "bd-5", "title": "Pulled later" });
        let previous = lines(&[
            json!({
                "id": "bd-1", "title": "Old title", "labels": ["ui"],
                "dependencies": [dependency_with_metadata, on_blocked, removed]
            }),
            blocked.clone(),
            deleted.clone(),
            not_imported.clone(),
        ]);

        let written = keep_foreign_data(&exported, &[&previous]).unwrap();
        let records: Vec<Value> = written
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            records,
            [
                json!({
                    "id": "bd-1", "title": "New title", "labels": ["ui"],
                    "dependencies": [dependency_with_metadata, on_blocked]
                }),
                json!({ "id": "bd-2", "title": "Second" }),
                blocked,
                deleted,
                not_imported,
            ]
        );

        // The next export finds nothing new, so a sync does not push the same issues forever.
        assert_eq!(keep_foreign_data(&exported, &[&written]).unwrap(), written);
        assert_eq!(keep_foreign_data(&exported, &[]).unwrap(), exported);
        assert!(keep_foreign_data(&exported, &["<<<<<<< HEAD\n"]).is_err());
    }
}
