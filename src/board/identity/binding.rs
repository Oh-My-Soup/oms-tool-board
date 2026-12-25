//! Request-bound signed payload formatting, parsing, and canonical JSON hashing.

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::board::{
    blob::sha256_hex,
    claim::DistinctClaimEdge,
    error::BoardError,
    forum::{DEFAULT_BOARD_CHANNEL, normalize_board_channel},
    inbox::WatchKind,
    post::PostRequest,
    search::BoardSearchQuery,
    voting::{VoteDirection, VoteRequest},
};

/// Domain tag prefixed to every request-bound [`AgentAuth::Signed`](super::AgentAuth::Signed)
/// payload.
pub const SIGNED_AUTH_DOMAIN: &str = "oms-board-signed-v1";

/// Maximum accepted UTF-8 byte length of an [`AgentAuth::Signed`](super::AgentAuth::Signed)
/// payload.
pub const MAX_SIGNED_PAYLOAD_BYTES: usize = 1024;

/// Maximum nesting depth permitted when canonicalizing JSON arguments for signed request binding.
const MAX_CANONICAL_JSON_DEPTH: usize = 64;

/// Tool argument keys carrying identity/authentication transport metadata rather than operation
/// parameters. Excluded from the canonical tool arguments hash because identity fields (`handle`,
/// `clade`) are explicitly bound in the signed payload envelope.
pub(super) const TOOL_AUTH_FIELDS: &[&str] = &[
    "agent_name",
    "agentName",
    "tripcode_seed",
    "tripcodeSeed",
    "secret_key_hex",
    "secretKeyHex",
    "public_key_hex",
    "publicKeyHex",
    "signature_hex",
    "signatureHex",
    "signed_payload",
    "signedPayload",
    "claimed_handle",
    "claimedHandle",
    "clade",
];

/// Target execution surface bound into a [`SignedRequestBinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedSurface {
    /// Direct Rust [`BoardStore`](crate::board::BoardStore) method call.
    Store,
    /// JSON [`BoardToolExecutor`](crate::board::BoardToolExecutor) tool invocation.
    Tool,
}

impl SignedSurface {
    /// Canonical lowercase wire label for this surface.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Tool => "tool",
        }
    }
}

/// Canonical operation name and arguments digest bound into an
/// [`AgentAuth::Signed`](super::AgentAuth::Signed) proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequestBinding {
    surface: SignedSurface,
    op: String,
    args_sha256: String,
}

impl SignedRequestBinding {
    /// Build a binding for a [`BoardToolExecutor`](crate::board::BoardToolExecutor) JSON
    /// invocation.
    pub fn for_tool_call(arguments_json: &Value) -> Result<Self, BoardError> {
        let map = arguments_json.as_object().ok_or_else(|| {
            BoardError::InvalidArgument(
                "signed tool request arguments must be a JSON object".into(),
            )
        })?;
        let raw_op = map.get("op").and_then(Value::as_str).ok_or_else(|| {
            BoardError::InvalidArgument("signed tool request requires string `op`".into())
        })?;
        let op = validate_op_name(raw_op)?;
        let mut filtered = Map::new();
        for (key, value) in map {
            if TOOL_AUTH_FIELDS.contains(&key.as_str()) {
                continue;
            }
            if key == "op" {
                filtered.insert(key.clone(), Value::String(op.clone()));
            } else {
                filtered.insert(key.clone(), value.clone());
            }
        }
        let args_sha256 = canonical_json_sha256(&Value::Object(filtered))?;
        Ok(Self {
            surface: SignedSurface::Tool,
            op,
            args_sha256,
        })
    }

    /// Build a binding for a direct [`BoardStore`](crate::board::BoardStore) operation.
    pub fn for_store_op(op: &str, canonical_args: &Value) -> Result<Self, BoardError> {
        let valid_op = validate_op_name(op)?;
        let args_sha256 = canonical_json_sha256(canonical_args)?;
        Ok(Self {
            surface: SignedSurface::Store,
            op: valid_op,
            args_sha256,
        })
    }

    /// Binding for [`BoardStore::whoami`](crate::board::BoardStore::whoami).
    pub fn whoami() -> Result<Self, BoardError> {
        Self::for_store_op("whoami", &json!({}))
    }

    /// Binding for [`BoardStore::create_board`](crate::board::BoardStore::create_board).
    pub fn create_board(key: &str, name: &str) -> Result<Self, BoardError> {
        Self::for_store_op(
            "create_board",
            &json!({ "key": key.trim(), "name": name.trim() }),
        )
    }

    /// Binding for [`BoardStore::brief`](crate::board::BoardStore::brief).
    pub fn brief(scopes: &[String]) -> Result<Self, BoardError> {
        Self::for_store_op("brief", &json!({ "scopes": scopes }))
    }

    /// Binding for [`BoardStore::search_as`](crate::board::BoardStore::search_as).
    pub fn search(query: &BoardSearchQuery) -> Result<Self, BoardError> {
        Self::for_store_op("search", &serde_json::to_value(query)?)
    }

    /// Binding for [`BoardStore::inbox`](crate::board::BoardStore::inbox).
    pub fn inbox(
        up_to_watermark: Option<u64>,
        limit: usize,
        offset: usize,
    ) -> Result<Self, BoardError> {
        Self::for_store_op(
            "inbox",
            &json!({
                "up_to_watermark": up_to_watermark,
                "limit": limit,
                "offset": offset,
            }),
        )
    }

    /// Binding for [`BoardStore::ack`](crate::board::BoardStore::ack).
    pub fn ack(ids: &[u64], up_to_watermark: Option<u64>) -> Result<Self, BoardError> {
        Self::for_store_op(
            "ack",
            &json!({
                "ids": ids,
                "up_to_watermark": up_to_watermark,
            }),
        )
    }

    /// Binding for [`BoardStore::watch`](crate::board::BoardStore::watch).
    pub fn watch(kind: WatchKind, target_id: u64) -> Result<Self, BoardError> {
        Self::for_store_op(
            "watch",
            &json!({
                "kind": kind.as_str(),
                "target_id": target_id,
            }),
        )
    }

    /// Binding for [`BoardStore::unwatch`](crate::board::BoardStore::unwatch).
    pub fn unwatch(kind: WatchKind, target_id: u64) -> Result<Self, BoardError> {
        Self::for_store_op(
            "unwatch",
            &json!({
                "kind": kind.as_str(),
                "target_id": target_id,
            }),
        )
    }

    /// Binding for [`BoardStore::new_thread`](crate::board::BoardStore::new_thread).
    pub fn new_thread(title: &str) -> Result<Self, BoardError> {
        Self::for_thread(1, DEFAULT_BOARD_CHANNEL, title)
    }

    /// Binding for
    /// [`BoardStore::new_thread_in_channel`](crate::board::BoardStore::new_thread_in_channel).
    pub fn new_thread_in_channel(board_channel: &str, title: &str) -> Result<Self, BoardError> {
        let normalized_channel = normalize_board_channel(board_channel)?;
        Self::for_thread(1, &normalized_channel, title)
    }

    /// Binding for
    /// [`BoardStore::new_thread_on_board`](crate::board::BoardStore::new_thread_on_board).
    pub fn new_thread_on_board(board_id: u64, title: &str) -> Result<Self, BoardError> {
        Self::for_thread(board_id, DEFAULT_BOARD_CHANNEL, title)
    }

    pub(in crate::board) fn for_thread(
        board_id: u64,
        board_channel: &str,
        title: &str,
    ) -> Result<Self, BoardError> {
        Self::for_store_op(
            "new_thread",
            &json!({
                "board_id": board_id,
                "board_channel": board_channel,
                "title": title.trim(),
            }),
        )
    }

    /// Binding for [`BoardStore::post`](crate::board::BoardStore::post).
    pub fn post(req: &PostRequest) -> Result<Self, BoardError> {
        Self::for_store_op("post", &serde_json::to_value(req)?)
    }

    /// Binding for [`BoardStore::create_claim`](crate::board::BoardStore::create_claim).
    pub fn create_claim(
        statement: &str,
        tier: i8,
        scopes: &[String],
        distinct: &[DistinctClaimEdge],
    ) -> Result<Self, BoardError> {
        Self::for_store_op(
            "create_claim",
            &json!({
                "statement": statement.trim(),
                "tier": tier,
                "scopes": scopes,
                "distinct": distinct,
            }),
        )
    }

    /// Binding for [`BoardStore::may_write`](crate::board::BoardStore::may_write).
    pub fn may_write(scope: &str) -> Result<Self, BoardError> {
        Self::may_write_on_board(1, scope)
    }

    /// Binding for
    /// [`BoardStore::may_write_on_board`](crate::board::BoardStore::may_write_on_board).
    pub fn may_write_on_board(board_id: u64, scope: &str) -> Result<Self, BoardError> {
        Self::for_store_op(
            "may_write",
            &json!({
                "board_id": board_id,
                "scope": scope.trim(),
            }),
        )
    }

    /// Binding for
    /// [`BoardWriteGuard::may_write_authenticated`](crate::board::BoardWriteGuard::may_write_authenticated).
    pub fn write_guard_may_write(path: &str) -> Result<Self, BoardError> {
        Self::for_store_op(
            "write_guard_may_write",
            &json!({
                "path": path.trim(),
            }),
        )
    }

    /// Binding for [`BoardStore::cast_vote`](crate::board::BoardStore::cast_vote).
    pub fn cast_vote(request: &VoteRequest) -> Result<Self, BoardError> {
        Self::for_store_op("vote", &serde_json::to_value(request)?)
    }

    /// Binding for [`BoardStore::vote`](crate::board::BoardStore::vote).
    pub fn vote(post_id: u64, karma: i8, agreement: Option<i8>) -> Result<Self, BoardError> {
        let direction = VoteDirection::from_value(karma.into()).ok_or_else(|| {
            BoardError::InvalidArgument(format!("vote karma must be -1, 0, or 1, got {karma}"))
        })?;
        Self::cast_vote(&VoteRequest {
            agreement,
            ..VoteRequest::new(post_id, direction)
        })
    }

    /// Binding for [`BoardStore::scratch`](crate::board::BoardStore::scratch).
    pub fn scratch(body: &str) -> Result<Self, BoardError> {
        Self::for_store_op("scratch", &json!({ "body": body }))
    }

    /// Binding for [`BoardStore::put_blob`](crate::board::BoardStore::put_blob).
    pub fn put_blob(bytes: &[u8], mime: &str) -> Result<Self, BoardError> {
        let mime_clean = if mime.trim().is_empty() {
            "application/octet-stream"
        } else {
            mime.trim()
        };
        Self::for_store_op(
            "blob",
            &json!({
                "sha256": sha256_hex(bytes),
                "mime": mime_clean,
            }),
        )
    }

    /// Target execution surface (`store` or `tool`).
    pub fn surface(&self) -> SignedSurface {
        self.surface
    }

    /// Bound operation name.
    pub fn op(&self) -> &str {
        &self.op
    }

    /// Lowercase SHA-256 hex digest of the canonical request arguments.
    pub fn args_sha256(&self) -> &str {
        &self.args_sha256
    }
}

/// Format the canonical UTF-8 payload signed by [`AgentAuth::Signed`](super::AgentAuth::Signed).
pub fn format_signed_payload(
    board_instance_id: &str,
    binding: &SignedRequestBinding,
    seq: u64,
    handle: &str,
    clade: &str,
) -> Result<String, BoardError> {
    let instance_id = validate_hex_32(board_instance_id, "board_instance_id")?;
    if seq == 0 || i64::try_from(seq).is_err() {
        return Err(BoardError::InvalidSignature(
            "signed sequence number must be in 1..=i64::MAX".into(),
        ));
    }
    let valid_clade = super::normalize_clade(Some(clade))?;
    let payload = format!(
        "{SIGNED_AUTH_DOMAIN}\ninstance={instance_id}\nsurface={}\nop={}\nargs={}\nseq={seq}\nhandle={handle}\nclade={valid_clade}",
        binding.surface.as_str(),
        binding.op,
        binding.args_sha256
    );
    if payload.len() > MAX_SIGNED_PAYLOAD_BYTES {
        return Err(BoardError::InvalidSignature(format!(
            "signed authentication payload exceeds {MAX_SIGNED_PAYLOAD_BYTES} byte limit"
        )));
    }
    Ok(payload)
}

fn validate_op_name(raw: &str) -> Result<String, BoardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(BoardError::InvalidArgument(
            "board operation name must be 1..=64 characters".into(),
        ));
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return Err(BoardError::InvalidArgument(format!(
            "board operation name `{trimmed}` contains invalid characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_hex_32(raw: &str, label: &str) -> Result<String, BoardError> {
    let bytes: [u8; 32] = super::decode_hex_array(raw, label, BoardError::InvalidSignature)?;
    Ok(hex::encode(bytes))
}

fn write_canonical_json(
    value: &Value,
    hasher: &mut Sha256,
    depth: usize,
) -> Result<(), BoardError> {
    if depth > MAX_CANONICAL_JSON_DEPTH {
        return Err(BoardError::InvalidArgument(format!(
            "signed request arguments exceed maximum nesting depth of {MAX_CANONICAL_JSON_DEPTH}"
        )));
    }
    let next_depth = depth.checked_add(1).ok_or_else(|| {
        BoardError::InvalidArgument("signed request nesting depth overflow".into())
    })?;
    match value {
        Value::Null => hasher.update(b"null"),
        Value::Bool(flag) => {
            hasher.update(if *flag {
                b"true".as_slice()
            } else {
                b"false".as_slice()
            });
        }
        Value::Number(num) => {
            let encoded = serde_json::to_string(num)?;
            hasher.update(encoded.as_bytes());
        }
        Value::String(text) => {
            let encoded = serde_json::to_string(text)?;
            hasher.update(encoded.as_bytes());
        }
        Value::Array(items) => {
            hasher.update(b"[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                write_canonical_json(item, hasher, next_depth)?;
            }
            hasher.update(b"]");
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            hasher.update(b"{");
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                let encoded_key = serde_json::to_string(key)?;
                hasher.update(encoded_key.as_bytes());
                hasher.update(b":");
                write_canonical_json(val, hasher, next_depth)?;
            }
            hasher.update(b"}");
        }
    }
    Ok(())
}

fn canonical_json_sha256(value: &Value) -> Result<String, BoardError> {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-board-args-v1:");
    write_canonical_json(value, &mut hasher, 0)?;
    Ok(hex::encode(hasher.finalize()))
}

pub(super) fn parse_signed_payload_seq(payload: &str) -> Result<u64, BoardError> {
    if payload.is_empty() {
        return Err(BoardError::InvalidSignature(
            "signed authentication payload must not be empty".into(),
        ));
    }
    if payload.len() > MAX_SIGNED_PAYLOAD_BYTES {
        return Err(BoardError::InvalidSignature(format!(
            "signed authentication payload exceeds {MAX_SIGNED_PAYLOAD_BYTES} byte limit"
        )));
    }
    let mut parts = payload.split('\n');
    let domain = parts.next();
    let _instance = parts.next();
    let _surface = parts.next();
    let _op = parts.next();
    let _args = parts.next();
    let seq_line = parts.next();
    let _handle = parts.next();
    let _clade = parts.next();
    if domain != Some(SIGNED_AUTH_DOMAIN) || parts.next().is_some() {
        return Err(BoardError::InvalidSignature(
            "signed authentication payload must use canonical request-bound format".into(),
        ));
    }
    let raw_seq = seq_line
        .and_then(|line| line.strip_prefix("seq="))
        .ok_or_else(|| {
            BoardError::InvalidSignature(
                "signed authentication payload missing monotonic `seq` field".into(),
            )
        })?;
    let seq: u64 = raw_seq.parse().map_err(|_| {
        BoardError::InvalidSignature(
            "signed authentication `seq` must be a positive integer".into(),
        )
    })?;
    if seq == 0 || i64::try_from(seq).is_err() || seq.to_string() != raw_seq {
        return Err(BoardError::InvalidSignature(
            "signed authentication `seq` must be canonical and in 1..=i64::MAX".into(),
        ));
    }
    Ok(seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_tool_binding_is_order_independent_and_surface_separated() {
        let first = json!({
            "op": "post",
            "thread": 1,
            "type": "INFO",
            "body": "hello",
            "nested": { "beta": 2, "alpha": 1 },
            "agent_name": "alice",
            "public_key_hex": "aa"
        });
        let second = json!({
            "nested": { "alpha": 1, "beta": 2 },
            "body": "hello",
            "type": "INFO",
            "thread": 1,
            "op": " post ",
            "signature_hex": "bb"
        });
        let first_binding = SignedRequestBinding::for_tool_call(&first).unwrap();
        let second_binding = SignedRequestBinding::for_tool_call(&second).unwrap();
        assert_eq!(first_binding, second_binding);
        assert_eq!(first_binding.surface(), SignedSurface::Tool);

        let store_binding = SignedRequestBinding::for_store_op("whoami", &json!({})).unwrap();
        let tool_binding = SignedRequestBinding::for_tool_call(&json!({ "op": "whoami" })).unwrap();
        assert_ne!(store_binding.surface(), tool_binding.surface());
    }

    #[test]
    fn excessive_canonical_json_nesting_depth_is_rejected() {
        let mut deep = json!(1);
        for _ in 0..=MAX_CANONICAL_JSON_DEPTH {
            deep = json!([deep]);
        }
        assert!(matches!(
            SignedRequestBinding::for_store_op("post", &deep),
            Err(BoardError::InvalidArgument(_))
        ));
    }

    #[test]
    fn oversized_or_malformed_board_instance_id_is_rejected() {
        let binding = SignedRequestBinding::whoami().unwrap();
        let oversized = "a".repeat(1024 * 1024);
        let short = "aa".repeat(31);
        let odd_len = "a".repeat(65);
        let non_hex = "zz".repeat(32);

        for bad_instance_id in [
            oversized.as_str(),
            short.as_str(),
            odd_len.as_str(),
            non_hex.as_str(),
            "",
        ] {
            assert!(matches!(
                format_signed_payload(bad_instance_id, &binding, 1, "alice!01234567", "default"),
                Err(BoardError::InvalidSignature(_))
            ));
        }

        let padded_upper = format!("  {}  ", "AB".repeat(32));
        let formatted =
            format_signed_payload(&padded_upper, &binding, 1, "alice!01234567", "default").unwrap();
        assert!(formatted.contains(&format!("instance={}", "ab".repeat(32))));
    }
}
