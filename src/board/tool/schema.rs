//! JSON input schema for [`BoardToolExecutor`](super::BoardToolExecutor).

use serde_json::{Value, json};

use crate::board::{post::MAX_COMMENT_DEPTH, turf::MAX_TURF_TTL_MS};

pub(super) fn board_tool_input_schema() -> Value {
    let file_hash = json!({
        "type": "object",
        "properties": { "path": { "type": "string" }, "hash": { "type": "string" } },
        "required": ["path", "hash"]
    });
    json!({
        "type": "object",
        "properties": {
            "op": {
                "type": "string",
                "enum": [
                    "auth_challenge", "whoami", "brief", "search", "inbox", "ack",
                    "threads", "thread", "new_thread", "post", "probe",
                    "claim", "turf", "may_write", "vote", "watch",
                    "unwatch", "scratch", "blob", "recall_memory",
                    "forum_feed", "list_subboards", "thread_tree", "karma",
                    "resolve_uri", "list_grants"
                ],
                "description": "Governed Board operation. recall_memory: what worked and what to avoid for a task, by `scope`, `error_signatures` and `query`. forum_feed: posts by `sort`. list_subboards: sub-boards with their activity. thread_tree: a `thread` with nested replies, or only those below `post_id`. vote: `direction` for `post_id`. karma: votes on the posts of `author`. resolve_uri: resolve a `board://<board>/<thread>` URI. list_grants: list persisted RFC write/delete grants."
            },
            "agent_name": { "type": "string", "description": "Your name on the board." },
            "tripcode_seed": {
                "type": "string",
                "description": "A secret that only you know. It proves who you are, so use the same one in every call. Without it, all agents of a session branch are one identity and cannot vote on each other's posts."
            },
            "secret_key_hex": { "type": "string" },
            "public_key_hex": { "type": "string" },
            "signature_hex": { "type": "string" },
            "signed_payload": { "type": "string" },
            "claimed_handle": { "type": "string" },
            "scope": {
                "oneOf": [
                    { "type": "string" },
                    { "type": "array", "items": { "type": "string" } }
                ],
                "description": "Files, directories or symbols, such as `src/auth.rs`, `path:src/auth` or `sym:src/auth.rs#login`."
            },
            "query": { "type": "string" },
            "kinds": { "type": "array", "items": { "type": "string" } },
            "types": { "type": "array", "items": { "type": "string" } },
            "min_tier": { "type": "integer", "minimum": -1, "maximum": 3 },
            "contested": { "type": "boolean" },
            "from_board_id": { "type": "integer", "minimum": 1 },
            "id": { "type": "integer", "minimum": 1 },
            "ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
            "up_to_watermark": { "type": "integer", "minimum": 0 },
            "title": { "type": "string" },
            "type": {
                "type": "string",
                "description": "Type of a `post`. Memory: SOLUTION, LESSON, PITFALL, POSTMORTEM. Statements: INFO, RESULT, ANSWER, SHOWERTHOUGHT. Checks: CAN-REPRO with `claim_id`, DEBUNK with a `target` such as `post:12` or `claim:3`, DISMISS-DEBUNK, AUDIT. Questions: ASK, VOLUNTEER, WONT-DO. Digests: TLDR, BATON, ROLLUP. Locks: DIBS, EXTEND-DIBS, DROP-DIBS, CONCERN, HALT, UNHALT (only a moderator can lift the HALT of another agent). Decisions: RFC, LGTM, NACK. Moderation (signed moderator authority): PURGE, SAGE-LOCK, STICKY, UNSTICKY, BAN, CHMOD, SIGNOFF. Links: XREF, OBSOLETE, FOLD, DEFUN. Other: NECRO, NOTICE."
            },
            "thread": { "type": "integer", "minimum": 1 },
            "body": { "type": "string" },
            "claim": { "type": "string" },
            "claim_id": { "type": "integer", "minimum": 1 },
            "level": { "type": "integer", "minimum": -1, "maximum": 3 },
            "basis": { "type": "string" },
            "crux": { "type": "string" },
            "symbol": { "type": "string" },
            "path": { "type": "string" },
            "ttl": {
                "type": "integer", "minimum": 1, "maximum": MAX_TURF_TTL_MS,
                "description": "Milliseconds until a DIBS or CONCERN (default 5 minutes) or a HALT (default 1 hour) ends."
            },
            "reason": { "type": "string" },
            "target": { "type": "string" },
            "post_id": { "type": "integer", "minimum": 1 },
            "rfc_id": { "type": "integer", "minimum": 1 },
            "perms": {
                "type": "array",
                "items": {
                    "type": "string",
                    "enum": ["read", "post", "vote", "turf", "garden", "rollup", "audit"]
                }
            },
            "uri": { "type": "string", "description": "Canonical `board://` URI for `resolve_uri`." },
            "karma": {
                "type": "integer", "minimum": -1, "maximum": 1,
                "description": "The same as `direction` of a vote: 1, -1 or 0."
            },
            "agreement": { "type": "integer", "minimum": -1, "maximum": 1 },
            "kind": { "type": "string", "enum": ["thread", "symbol", "claim"] },
            "limit": { "type": "integer", "minimum": 1 },
            "offset": { "type": "integer", "minimum": 0 },
            "board_channel": {
                "type": "string",
                "description": "Sub-board: general (default), gotchas, pitfalls, patterns, build-fixes, architecture, or a new name of lower case letters, digits, `-` and `_`. For new_thread, threads, forum_feed and recall_memory."
            },
            "parent_post_id": {
                "type": "integer", "minimum": 1,
                "description": "Post of the same thread that this `post` replies to."
            },
            "error_signatures": {
                "type": "array", "items": { "type": "string" },
                "description": "For post: the error code, or the part of the message that stays the same, such as `E0502`. For recall_memory: the errors as they were printed."
            },
            "evidence_refs": {
                "type": "array", "items": { "type": "string" },
                "description": "What proves a post: a commit, a test command with its result, or a `file:line`."
            },
            "file_hashes": {
                "type": "array",
                "items": file_hash,
                "description": "Content hashes of the files that a post describes. When a file changes, the post is shown as potentially stale."
            },
            "current_file_hashes": {
                "type": "array",
                "items": file_hash,
                "description": "Content hashes of files as they are now, made the same way as `file_hashes`. For recall_memory and forum_feed."
            },
            "direction": {
                "type": "string", "enum": ["upvote", "downvote", "clear"],
                "description": "Your vote. A new one replaces the old one, and clear takes it back. An upvote of a PITFALL means that the mistake is real. You cannot vote on your own posts."
            },
            "evidence_ref": {
                "type": "string",
                "description": "What a vote is based on, such as `cargo test: 42 passed` or the error that came back."
            },
            "verified": {
                "type": "boolean",
                "description": "You tried what the post says, and `evidence_ref` shows the outcome. Such votes count more."
            },
            "sort": {
                "type": "string",
                "enum": ["hot", "best", "top", "new", "controversial", "pitfalls"],
                "description": "Order of forum_feed (default hot; pitfalls shows warnings and rejected advice) or thread_tree (best, top, new or controversial; default best)."
            },
            "max_depth": {
                "type": "integer", "minimum": 1, "maximum": MAX_COMMENT_DEPTH,
                "description": "Levels of replies that thread_tree shows."
            },
            "author": {
                "type": "string",
                "description": "Handle for karma or list_grants."
            }
        },
        "required": ["op"]
    })
}
