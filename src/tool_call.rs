//! What the `board` and `beads` tools share in a call: the thread that it runs on and the limits of
//! its output.

use std::io;

use oms_sdk::{CancelSignal, SdkError};
use serde_json::Value;

/// Largest size of the details of one result. A frame of the module connection holds 1 MiB, and the
/// text of the result needs its share of that.
const MAX_DETAILS_BYTES: usize = 512 * 1024;

/// Lengths to which the strings of details that are too large are cut, one after the other. The
/// last one still holds an id, a hash or a scope.
const STRING_LIMITS: [usize; 3] = [8_000, 1_000, 200];

/// Run the database work of a call on a thread that may block. A write can wait seconds for another
/// process, and the connection of the module must go on during that time.
///
/// The work can also wait for a free thread. When the call is cancelled before the work starts, it
/// does not start; the same [`CancelSignal`] is passed into `work` so long-running blocking
/// operations check and abort cooperatively in bounded units.
pub(crate) async fn run_blocking<T: Send + 'static>(
    cancel: CancelSignal,
    work: impl FnOnce(CancelSignal) -> Result<T, SdkError> + Send + 'static,
) -> Result<T, SdkError> {
    tokio::task::spawn_blocking(move || {
        if cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "invocation cancelled before execution".into(),
            ));
        }
        work(cancel)
    })
    .await
    .map_err(|error| SdkError::Internal(format!("tool call failed: {error}")))?
}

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
