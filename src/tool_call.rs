//! What the `board` and `beads` tools share in a call: the limits of the output.

use std::io;

use serde_json::Value;

/// Largest size of the details of one result. A frame of the module connection holds 1 MiB, and the
/// text of the result needs its share of that.
const MAX_DETAILS_BYTES: usize = 512 * 1024;

/// Lengths to which the strings of details that are too large are cut, one after the other. The
/// last one still holds an id, a hash or a scope.
const STRING_LIMITS: [usize; 3] = [8_000, 1_000, 200];

/// Details that fit into a frame. A change is already stored when its details are too large, so the
/// caller must get an answer and not an error of the connection.
pub(crate) fn bounded_details(details: Value) -> Value {
    if fits(&details) {
        return details;
    }
    for max_chars in STRING_LIMITS {
        let shorter = with_short_strings(&details, max_chars);
        if fits(&shorter) {
            return shorter;
        }
    }
    serde_json::json!({ "op": details.get("op"), "detailsOmitted": true })
}

/// The first `max_chars` characters of `value`, with a note about what is missing.
pub(crate) fn truncate_preview(value: &str, max_chars: usize) -> String {
    let count = value.chars().count();
    if count <= max_chars {
        value.to_owned()
    } else {
        let prefix: String = value.chars().take(max_chars).collect();
        format!("{prefix}[...{}ch elided...]", count - max_chars)
    }
}

fn with_short_strings(value: &Value, max_chars: usize) -> Value {
    match value {
        Value::String(text) => Value::String(truncate_preview(text, max_chars)),
        Value::Array(items) => items
            .iter()
            .map(|item| with_short_strings(item, max_chars))
            .collect(),
        Value::Object(fields) => fields
            .iter()
            .map(|(name, field)| (name.clone(), with_short_strings(field, max_chars)))
            .collect(),
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
    }
}

fn fits(details: &Value) -> bool {
    serde_json::to_writer(Room(MAX_DETAILS_BYTES), details).is_ok()
}

/// A writer that keeps nothing and fails when more than this number of bytes is written.
struct Room(usize);

impl io::Write for Room {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(buf.len())
            .ok_or(io::ErrorKind::FileTooLarge)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
