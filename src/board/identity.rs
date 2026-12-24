//! Agent identities: Ed25519 credentials, tripcode handles and request-bound signature checks.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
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

/// Domain tag prefixed to every request-bound [`AgentAuth::Signed`] payload.
pub const SIGNED_AUTH_DOMAIN: &str = "oms-board-signed-v1";

/// Maximum accepted UTF-8 byte length of an [`AgentAuth::Signed`] payload.
pub const MAX_SIGNED_PAYLOAD_BYTES: usize = 1024;

/// Maximum nesting depth permitted when canonicalizing JSON arguments for signed request binding.
const MAX_CANONICAL_JSON_DEPTH: usize = 64;

/// Maximum UTF-8 byte length of an agent clade tag.
const MAX_CLADE_BYTES: usize = 64;

/// Domain tag separating session-fallback Ed25519 derivation from caller-supplied `tripcode_seed`.
const SESSION_FALLBACK_DOMAIN: &[u8] = b"oms-board-session-fallback-v1:";

/// Tool argument keys carrying identity/authentication transport metadata rather than operation
/// parameters. Excluded from the canonical tool arguments hash because identity fields (`handle`,
/// `clade`) are explicitly bound in the signed payload envelope.
const TOOL_AUTH_FIELDS: &[&str] = &[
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
    /// Direct Rust [`BoardStore`](super::BoardStore) method call.
    Store,
    /// JSON [`BoardToolExecutor`](super::BoardToolExecutor) tool invocation.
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

/// Canonical operation name and arguments digest bound into an [`AgentAuth::Signed`] proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequestBinding {
    surface: SignedSurface,
    op: String,
    args_sha256: String,
}

impl SignedRequestBinding {
    /// Build a binding for a [`BoardToolExecutor`](super::BoardToolExecutor) JSON invocation.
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

    /// Build a binding for a direct [`BoardStore`](super::BoardStore) operation.
    pub fn for_store_op(op: &str, canonical_args: &Value) -> Result<Self, BoardError> {
        let valid_op = validate_op_name(op)?;
        let args_sha256 = canonical_json_sha256(canonical_args)?;
        Ok(Self {
            surface: SignedSurface::Store,
            op: valid_op,
            args_sha256,
        })
    }

    /// Binding for [`BoardStore::whoami`](super::BoardStore::whoami).
    pub fn whoami() -> Result<Self, BoardError> {
        Self::for_store_op("whoami", &json!({}))
    }

    /// Binding for [`BoardStore::create_board`](super::BoardStore::create_board).
    pub fn create_board(key: &str, name: &str) -> Result<Self, BoardError> {
        Self::for_store_op(
            "create_board",
            &json!({ "key": key.trim(), "name": name.trim() }),
        )
    }

    /// Binding for [`BoardStore::brief`](super::BoardStore::brief).
    pub fn brief(scopes: &[String]) -> Result<Self, BoardError> {
        Self::for_store_op("brief", &json!({ "scopes": scopes }))
    }

    /// Binding for [`BoardStore::search_as`](super::BoardStore::search_as).
    pub fn search(query: &BoardSearchQuery) -> Result<Self, BoardError> {
        Self::for_store_op("search", &serde_json::to_value(query)?)
    }

    /// Binding for [`BoardStore::inbox`](super::BoardStore::inbox).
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

    /// Binding for [`BoardStore::ack`](super::BoardStore::ack).
    pub fn ack(ids: &[u64], up_to_watermark: Option<u64>) -> Result<Self, BoardError> {
        Self::for_store_op(
            "ack",
            &json!({
                "ids": ids,
                "up_to_watermark": up_to_watermark,
            }),
        )
    }

    /// Binding for [`BoardStore::watch`](super::BoardStore::watch).
    pub fn watch(kind: WatchKind, target_id: u64) -> Result<Self, BoardError> {
        Self::for_store_op(
            "watch",
            &json!({
                "kind": kind.as_str(),
                "target_id": target_id,
            }),
        )
    }

    /// Binding for [`BoardStore::unwatch`](super::BoardStore::unwatch).
    pub fn unwatch(kind: WatchKind, target_id: u64) -> Result<Self, BoardError> {
        Self::for_store_op(
            "unwatch",
            &json!({
                "kind": kind.as_str(),
                "target_id": target_id,
            }),
        )
    }

    /// Binding for [`BoardStore::new_thread`](super::BoardStore::new_thread).
    pub fn new_thread(title: &str) -> Result<Self, BoardError> {
        Self::for_thread(1, DEFAULT_BOARD_CHANNEL, title)
    }

    /// Binding for [`BoardStore::new_thread_in_channel`](super::BoardStore::new_thread_in_channel).
    pub fn new_thread_in_channel(board_channel: &str, title: &str) -> Result<Self, BoardError> {
        let normalized_channel = normalize_board_channel(board_channel)?;
        Self::for_thread(1, &normalized_channel, title)
    }

    /// Binding for [`BoardStore::new_thread_on_board`](super::BoardStore::new_thread_on_board).
    pub fn new_thread_on_board(board_id: u64, title: &str) -> Result<Self, BoardError> {
        Self::for_thread(board_id, DEFAULT_BOARD_CHANNEL, title)
    }

    pub(super) fn for_thread(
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

    /// Binding for [`BoardStore::post`](super::BoardStore::post).
    pub fn post(req: &PostRequest) -> Result<Self, BoardError> {
        Self::for_store_op("post", &serde_json::to_value(req)?)
    }

    /// Binding for [`BoardStore::create_claim`](super::BoardStore::create_claim).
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

    /// Binding for [`BoardStore::may_write`](super::BoardStore::may_write).
    pub fn may_write(scope: &str) -> Result<Self, BoardError> {
        Self::may_write_on_board(1, scope)
    }

    /// Binding for [`BoardStore::may_write_on_board`](super::BoardStore::may_write_on_board).
    pub fn may_write_on_board(board_id: u64, scope: &str) -> Result<Self, BoardError> {
        Self::for_store_op(
            "may_write",
            &json!({
                "board_id": board_id,
                "scope": scope.trim(),
            }),
        )
    }

    /// Binding for [`BoardStore::cast_vote`](super::BoardStore::cast_vote).
    pub fn cast_vote(request: &VoteRequest) -> Result<Self, BoardError> {
        Self::for_store_op("vote", &serde_json::to_value(request)?)
    }

    /// Binding for [`BoardStore::vote`](super::BoardStore::vote).
    pub fn vote(post_id: u64, karma: i8, agreement: Option<i8>) -> Result<Self, BoardError> {
        let direction = VoteDirection::from_value(karma.into()).ok_or_else(|| {
            BoardError::InvalidArgument(format!("vote karma must be -1, 0, or 1, got {karma}"))
        })?;
        Self::cast_vote(&VoteRequest {
            agreement,
            ..VoteRequest::new(post_id, direction)
        })
    }

    /// Binding for [`BoardStore::scratch`](super::BoardStore::scratch).
    pub fn scratch(body: &str) -> Result<Self, BoardError> {
        Self::for_store_op("scratch", &json!({ "body": body }))
    }

    /// Binding for [`BoardStore::put_blob`](super::BoardStore::put_blob).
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

/// Format the canonical UTF-8 payload signed by [`AgentAuth::Signed`].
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
    let valid_clade = normalize_clade(Some(clade))?;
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
    let trimmed = raw.trim();
    let decoded = hex::decode(trimmed)
        .map_err(|error| BoardError::InvalidSignature(format!("invalid {label}: {error}")))?;
    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| BoardError::InvalidSignature(format!("{label} must decode to 32 bytes")))?;
    Ok(hex::encode(bytes))
}

fn normalize_clade(raw: Option<&str>) -> Result<String, BoardError> {
    let Some(trimmed) = raw.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok("default".to_owned());
    };
    if trimmed.len() > MAX_CLADE_BYTES {
        return Err(BoardError::InvalidArgument(format!(
            "agent clade exceeds {MAX_CLADE_BYTES} byte limit"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(BoardError::InvalidArgument(
            "agent clade must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_owned())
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

fn parse_signed_payload_seq(payload: &str) -> Result<u64, BoardError> {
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

pub(super) fn normalize_public_key_hex(public_key_hex: &str) -> Result<String, BoardError> {
    let pk_bytes = hex::decode(public_key_hex.trim()).map_err(|error| {
        BoardError::InvalidSignature(format!("invalid public_key_hex: {error}"))
    })?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| BoardError::InvalidSignature("Ed25519 public key must be 32 bytes".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|error| BoardError::InvalidSignature(error.to_string()))?;
    Ok(hex::encode(verifying_key.as_bytes()))
}

fn validate_agent_name(raw: &str) -> Result<String, BoardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(BoardError::InvalidArgument(
            "agent handle name must be 1..=64 characters".into(),
        ));
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(BoardError::InvalidArgument(format!(
            "agent handle name `{trimmed}` may only contain ASCII letters, digits, '-', or '_'"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Deterministically derive the 8-hex-character tripcode from an Ed25519 [`VerifyingKey`].
pub fn derive_tripcode_suffix(verifying_key: &VerifyingKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-board-tripcode-v1:");
    hasher.update(verifying_key.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let [first, second, third, fourth, ..] = digest;
    hex::encode([first, second, third, fourth])
}

/// Deterministically derive the full `handle!tripcode` string for `(name, verifying_key)`.
pub fn derive_tripcode_handle(
    name: &str,
    verifying_key: &VerifyingKey,
) -> Result<String, BoardError> {
    let valid_name = validate_agent_name(name)?;
    let suffix = derive_tripcode_suffix(verifying_key);
    Ok(format!("{valid_name}!{suffix}"))
}

/// Cryptographic Ed25519 identity credentials for a Board agent (`handle!tripcode`).
#[derive(Clone)]
pub struct AgentCredentials {
    name: String,
    handle: String,
    tripcode: String,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    clade: String,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "secret signing key is deliberately omitted; the verifying key is shown as public_key_hex"
)]
impl std::fmt::Debug for AgentCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentCredentials")
            .field("name", &self.name)
            .field("handle", &self.handle)
            .field("tripcode", &self.tripcode)
            .field("public_key_hex", &self.public_key_hex())
            .field("clade", &self.clade)
            .finish()
    }
}

impl AgentCredentials {
    /// Construct credentials from an explicit Ed25519 [`SigningKey`].
    pub fn from_signing_key(
        name: impl AsRef<str>,
        signing_key: SigningKey,
    ) -> Result<Self, BoardError> {
        let valid_name = validate_agent_name(name.as_ref())?;
        let verifying_key = signing_key.verifying_key();
        let tripcode = derive_tripcode_suffix(&verifying_key);
        let handle = format!("{valid_name}!{tripcode}");
        Ok(Self {
            name: valid_name,
            handle,
            tripcode,
            signing_key,
            verifying_key,
            clade: "default".to_owned(),
        })
    }

    /// Construct credentials from raw 32-byte Ed25519 secret key material.
    pub fn from_secret_bytes(
        name: impl AsRef<str>,
        secret_bytes: &[u8; 32],
    ) -> Result<Self, BoardError> {
        let signing_key = SigningKey::from_bytes(secret_bytes);
        Self::from_signing_key(name, signing_key)
    }

    /// Deterministically derive an Ed25519 keypair and `handle!tripcode` from a secret seed.
    pub fn from_seed(name: impl AsRef<str>, seed: impl AsRef<str>) -> Result<Self, BoardError> {
        let seed_str = seed.as_ref();
        if seed_str.trim().is_empty() {
            return Err(BoardError::AuthenticationFailed(
                "tripcode seed must not be empty".into(),
            ));
        }
        let mut hasher = Sha256::new();
        hasher.update(b"oms-board-ed25519-seed-v1:");
        hasher.update(seed_str.as_bytes());
        let secret: [u8; 32] = hasher.finalize().into();
        Self::from_secret_bytes(name, &secret)
    }

    /// Generate a fresh random Ed25519 keypair via OS CSPRNG.
    pub fn generate(name: impl AsRef<str>) -> Result<Self, BoardError> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|error| {
            BoardError::AuthenticationFailed(format!("OS CSPRNG unavailable: {error}"))
        })?;
        Self::from_secret_bytes(name, &secret)
    }

    /// Attach a model clade tag (used for independent multi-clade canon reproduction).
    pub fn with_clade(mut self, clade: impl Into<String>) -> Self {
        self.clade = clade.into();
        self
    }

    /// Display name prefix before `'!'`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Canonical `handle!tripcode` identifier (e.g. `arch!8f3a1c2b`).
    pub fn handle(&self) -> &str {
        &self.handle
    }

    /// 8-hex-character tripcode suffix.
    pub fn tripcode(&self) -> &str {
        &self.tripcode
    }

    /// Model clade identifier.
    pub fn clade(&self) -> &str {
        &self.clade
    }

    /// Ed25519 verifying (public) key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Hex-encoded 32-byte Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key.as_bytes())
    }

    /// Hex-encoded 32-byte Ed25519 secret key seed.
    pub fn secret_key_hex(&self) -> String {
        hex::encode(self.signing_key.to_bytes())
    }

    /// Sign an arbitrary UTF-8 payload using Ed25519, returning a 128-hex-char signature.
    pub fn sign_payload(&self, payload: &str) -> String {
        let sig: Signature = self.signing_key.sign(payload.as_bytes());
        hex::encode(sig.to_bytes())
    }

    /// Build a detached [`AgentAuth::Signed`] proof over `payload`.
    ///
    /// [`BoardStore`](super::BoardStore) and [`BoardToolExecutor`](super::BoardToolExecutor)
    /// require `payload` to use the canonical request-bound format built by
    /// [`sign_request`](Self::sign_request) and [`format_signed_payload`].
    pub fn to_signed_auth(&self, payload: impl Into<String>) -> AgentAuth {
        let payload_str = payload.into();
        let signature_hex = self.sign_payload(&payload_str);
        AgentAuth::Signed {
            name: self.name.clone(),
            public_key_hex: self.public_key_hex(),
            payload: payload_str,
            signature_hex,
            claimed_handle: Some(self.handle.clone()),
            clade: Some(self.clade.clone()),
        }
    }

    /// Build a request-bound, replay-protected [`AgentAuth::Signed`] proof for `binding` on
    /// `board_instance_id` using per-key monotonic sequence number `seq`.
    pub fn sign_request(
        &self,
        board_instance_id: &str,
        seq: u64,
        binding: &SignedRequestBinding,
    ) -> Result<AgentAuth, BoardError> {
        let payload =
            format_signed_payload(board_instance_id, binding, seq, &self.handle, &self.clade)?;
        Ok(self.to_signed_auth(payload))
    }

    /// Attach request-bound detached Ed25519 authentication fields (`agent_name`,
    /// `public_key_hex`, `signed_payload`, `signature_hex`, `claimed_handle`, `clade`) to a
    /// [`BoardToolExecutor`](super::BoardToolExecutor) JSON argument object.
    pub fn sign_tool_arguments(
        &self,
        board_instance_id: &str,
        seq: u64,
        arguments_json: &Value,
    ) -> Result<Value, BoardError> {
        let mut obj = arguments_json.as_object().cloned().ok_or_else(|| {
            BoardError::InvalidArgument("tool arguments must be a JSON object".into())
        })?;
        let binding = SignedRequestBinding::for_tool_call(arguments_json)?;
        let auth = self.sign_request(board_instance_id, seq, &binding)?;
        let AgentAuth::Signed {
            name,
            public_key_hex,
            payload,
            signature_hex,
            claimed_handle,
            clade,
        } = auth
        else {
            return Err(BoardError::InvalidSignature(
                "failed constructing signed tool arguments".into(),
            ));
        };
        for field in TOOL_AUTH_FIELDS {
            obj.remove(*field);
        }
        obj.insert("agent_name".to_owned(), Value::String(name));
        obj.insert("public_key_hex".to_owned(), Value::String(public_key_hex));
        obj.insert("signed_payload".to_owned(), Value::String(payload));
        obj.insert("signature_hex".to_owned(), Value::String(signature_hex));
        if let Some(handle) = claimed_handle {
            obj.insert("claimed_handle".to_owned(), Value::String(handle));
        }
        if let Some(clade_tag) = clade {
            obj.insert("clade".to_owned(), Value::String(clade_tag));
        }
        Ok(Value::Object(obj))
    }

    /// Derive a domain-separated session-fallback identity keyed by a per-database CSPRNG secret
    /// so caller-supplied `tripcode_seed` values can never derive a session-fallback keypair.
    pub(super) fn from_session_fallback(
        name: &str,
        fallback_secret: &[u8; 32],
        session_id: u64,
        branch_id: u64,
        clade: Option<&str>,
    ) -> Result<Self, BoardError> {
        let mut hasher = Sha256::new();
        hasher.update(SESSION_FALLBACK_DOMAIN);
        hasher.update(fallback_secret);
        hasher.update(session_id.to_le_bytes());
        hasher.update(branch_id.to_le_bytes());
        let secret: [u8; 32] = hasher.finalize().into();
        let mut creds = Self::from_secret_bytes(name, &secret)?;
        creds.clade = normalize_clade(clade)?;
        Ok(creds)
    }
}

/// Authentication proof presented on every [`BoardStore`](super::BoardStore) operation.
#[derive(Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "public enum; boxing a variant would change its API"
)]
pub enum AgentAuth {
    /// In-memory Ed25519 [`AgentCredentials`].
    Credentials(AgentCredentials),
    /// Deterministic tripcode seed + optional `claimed_handle` anti-spoof assertion.
    Seed {
        name: String,
        seed: String,
        claimed_handle: Option<String>,
        clade: Option<String>,
    },
    /// Hex-encoded 32-byte Ed25519 secret key + optional `claimed_handle`.
    SecretKey {
        name: String,
        secret_key_hex: String,
        claimed_handle: Option<String>,
        clade: Option<String>,
    },
    /// Detached Ed25519 public key + signed challenge payload + optional `claimed_handle`.
    Signed {
        name: String,
        public_key_hex: String,
        payload: String,
        signature_hex: String,
        claimed_handle: Option<String>,
        clade: Option<String>,
    },
    /// Unauthenticated raw handle attempt — ALWAYS rejected fail-closed to prevent spoofing.
    UnauthenticatedHandle { claimed_handle: String },
}

impl std::fmt::Debug for AgentAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Credentials(creds) => f.debug_tuple("Credentials").field(creds).finish(),
            Self::Seed {
                name,
                claimed_handle,
                clade,
                ..
            } => f
                .debug_struct("Seed")
                .field("name", name)
                .field("seed", &"[REDACTED]")
                .field("claimed_handle", claimed_handle)
                .field("clade", clade)
                .finish(),
            Self::SecretKey {
                name,
                claimed_handle,
                clade,
                ..
            } => f
                .debug_struct("SecretKey")
                .field("name", name)
                .field("secret_key_hex", &"[REDACTED]")
                .field("claimed_handle", claimed_handle)
                .field("clade", clade)
                .finish(),
            Self::Signed {
                name,
                public_key_hex,
                claimed_handle,
                clade,
                ..
            } => f
                .debug_struct("Signed")
                .field("name", name)
                .field("public_key_hex", public_key_hex)
                .field("signature_hex", &"[REDACTED]")
                .field("claimed_handle", claimed_handle)
                .field("clade", clade)
                .finish_non_exhaustive(),
            Self::UnauthenticatedHandle { claimed_handle } => f
                .debug_struct("UnauthenticatedHandle")
                .field("claimed_handle", claimed_handle)
                .finish(),
        }
    }
}

impl From<&AgentCredentials> for AgentAuth {
    fn from(creds: &AgentCredentials) -> Self {
        Self::Credentials(creds.clone())
    }
}

impl From<AgentCredentials> for AgentAuth {
    fn from(creds: AgentCredentials) -> Self {
        Self::Credentials(creds)
    }
}

#[derive(Debug, Clone)]
pub(super) struct VerifiedIdentity {
    pub(super) name: String,
    pub(super) tripcode: String,
    pub(super) handle: String,
    pub(super) public_key_hex: String,
    pub(super) clade: String,
}

#[derive(Debug, Clone)]
pub(super) struct VerifiedAuthProof {
    pub(super) identity: VerifiedIdentity,
    /// Per-key monotonic sequence number when authenticated via [`AgentAuth::Signed`].
    pub(super) signed_seq: Option<u64>,
}

/// Crate-internal authentication input allowing [`BoardToolExecutor`](super::BoardToolExecutor)
/// to verify and consume a tool-level signed request once and forward the verified identity to
/// [`BoardStore`](super::BoardStore) without exposing a forgeable public [`AgentAuth`] variant.
#[derive(Clone, Copy)]
pub(super) enum AuthInput<'a> {
    Public(&'a AgentAuth),
    PreVerified(&'a VerifiedIdentity),
}

pub(super) fn verify_credentials(creds: &AgentCredentials) -> Result<VerifiedIdentity, BoardError> {
    let valid_clade = normalize_clade(Some(creds.clade()))?;
    let challenge = format!("oms-board-auth-v1:{}", creds.handle());
    let sig_hex = creds.sign_payload(&challenge);
    let sig_bytes = hex::decode(&sig_hex)
        .map_err(|error| BoardError::InvalidSignature(format!("hex decode failed: {error}")))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|error| BoardError::InvalidSignature(error.to_string()))?;
    creds
        .verifying_key()
        .verify_strict(challenge.as_bytes(), &sig)
        .map_err(|error| BoardError::InvalidSignature(error.to_string()))?;
    Ok(VerifiedIdentity {
        name: creds.name().to_owned(),
        tripcode: creds.tripcode().to_owned(),
        handle: creds.handle().to_owned(),
        public_key_hex: creds.public_key_hex(),
        clade: valid_clade,
    })
}

pub(super) fn verify_agent_auth(
    auth: &AgentAuth,
    board_instance_id: &str,
    binding: &SignedRequestBinding,
) -> Result<VerifiedAuthProof, BoardError> {
    match auth {
        AgentAuth::UnauthenticatedHandle { claimed_handle } => {
            Err(BoardError::AuthenticationFailed(format!(
                "unauthenticated handle `{claimed_handle}` rejected: Ed25519 key or tripcode seed required"
            )))
        }
        AgentAuth::Credentials(creds) => Ok(VerifiedAuthProof {
            identity: verify_credentials(creds)?,
            signed_seq: None,
        }),
        AgentAuth::Seed {
            name,
            seed,
            claimed_handle,
            clade,
        } => {
            let mut creds = AgentCredentials::from_seed(name, seed)?;
            creds.clade = normalize_clade(clade.as_deref())?;
            if let Some(claimed) = claimed_handle {
                if claimed.trim() != creds.handle() {
                    return Err(BoardError::IdentitySpoofRejected {
                        claimed_handle: claimed.trim().to_owned(),
                        actual_handle: creds.handle().to_owned(),
                    });
                }
            }
            Ok(VerifiedAuthProof {
                identity: verify_credentials(&creds)?,
                signed_seq: None,
            })
        }
        AgentAuth::SecretKey {
            name,
            secret_key_hex,
            claimed_handle,
            clade,
        } => {
            let raw = hex::decode(secret_key_hex.trim()).map_err(|error| {
                BoardError::AuthenticationFailed(format!("invalid secret_key_hex: {error}"))
            })?;
            let secret: [u8; 32] = raw.try_into().map_err(|_| {
                BoardError::AuthenticationFailed(
                    "Ed25519 secret_key_hex must decode to exactly 32 bytes".into(),
                )
            })?;
            let mut creds = AgentCredentials::from_secret_bytes(name, &secret)?;
            creds.clade = normalize_clade(clade.as_deref())?;
            if let Some(claimed) = claimed_handle {
                if claimed.trim() != creds.handle() {
                    return Err(BoardError::IdentitySpoofRejected {
                        claimed_handle: claimed.trim().to_owned(),
                        actual_handle: creds.handle().to_owned(),
                    });
                }
            }
            Ok(VerifiedAuthProof {
                identity: verify_credentials(&creds)?,
                signed_seq: None,
            })
        }
        AgentAuth::Signed {
            name,
            public_key_hex,
            payload,
            signature_hex,
            claimed_handle,
            clade,
        } => {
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
            let pk_bytes = hex::decode(public_key_hex.trim()).map_err(|error| {
                BoardError::InvalidSignature(format!("invalid public_key_hex: {error}"))
            })?;
            let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
                BoardError::InvalidSignature("Ed25519 public key must be 32 bytes".into())
            })?;
            let verifying_key = VerifyingKey::from_bytes(&pk_arr)
                .map_err(|error| BoardError::InvalidSignature(error.to_string()))?;

            let sig_bytes = hex::decode(signature_hex.trim()).map_err(|error| {
                BoardError::InvalidSignature(format!("invalid signature_hex: {error}"))
            })?;
            let sig = Signature::from_slice(&sig_bytes)
                .map_err(|error| BoardError::InvalidSignature(error.to_string()))?;

            verifying_key
                .verify_strict(payload.as_bytes(), &sig)
                .map_err(|error| BoardError::InvalidSignature(error.to_string()))?;

            let valid_name = validate_agent_name(name)?;
            let tripcode = derive_tripcode_suffix(&verifying_key);
            let actual_handle = format!("{valid_name}!{tripcode}");

            if let Some(claimed) = claimed_handle {
                if claimed.trim() != actual_handle {
                    return Err(BoardError::IdentitySpoofRejected {
                        claimed_handle: claimed.trim().to_owned(),
                        actual_handle,
                    });
                }
            }

            let resolved_clade = normalize_clade(clade.as_deref())?;
            let seq = parse_signed_payload_seq(payload)?;
            let expected_payload = format_signed_payload(
                board_instance_id,
                binding,
                seq,
                &actual_handle,
                &resolved_clade,
            )?;
            if payload != &expected_payload {
                return Err(BoardError::InvalidSignature(
                    "signed authentication payload does not match board instance, operation, arguments, or identity"
                        .into(),
                ));
            }

            Ok(VerifiedAuthProof {
                identity: VerifiedIdentity {
                    name: valid_name,
                    tripcode,
                    handle: actual_handle,
                    public_key_hex: hex::encode(verifying_key.as_bytes()),
                    clade: resolved_clade,
                },
                signed_seq: Some(seq),
            })
        }
    }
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
    fn malformed_or_oversized_signed_payloads_are_rejected() {
        let instance_id = "11".repeat(32);
        let binding = SignedRequestBinding::whoami().unwrap();
        let creds = AgentCredentials::from_seed("alice", "alice-unit-seed").unwrap();

        // Non-canonical seq values and trailing newlines fail closed.
        for bad_seq in ["0", "01", "+1", "9223372036854775808", "abc"] {
            let bad_payload = format!(
                "{SIGNED_AUTH_DOMAIN}\ninstance={instance_id}\nsurface=store\nop=whoami\nargs={}\nseq={bad_seq}\nhandle={}\nclade=default",
                binding.args_sha256(),
                creds.handle()
            );
            let auth = creds.to_signed_auth(bad_payload);
            assert!(matches!(
                verify_agent_auth(&auth, &instance_id, &binding),
                Err(BoardError::InvalidSignature(_))
            ));
        }

        // Trailing newline fails closed.
        let valid_payload =
            format_signed_payload(&instance_id, &binding, 1, creds.handle(), "default").unwrap();
        let with_trailing_nl = creds.to_signed_auth(format!("{valid_payload}\n"));
        assert!(matches!(
            verify_agent_auth(&with_trailing_nl, &instance_id, &binding),
            Err(BoardError::InvalidSignature(_))
        ));

        // Oversized payload fails closed before parsing.
        let oversized = creds.to_signed_auth("x".repeat(MAX_SIGNED_PAYLOAD_BYTES + 1));
        assert!(matches!(
            verify_agent_auth(&oversized, &instance_id, &binding),
            Err(BoardError::InvalidSignature(_))
        ));

        // Excessive JSON nesting depth fails closed.
        let mut deep = json!(1);
        for _ in 0..=MAX_CANONICAL_JSON_DEPTH {
            deep = json!([deep]);
        }
        assert!(matches!(
            SignedRequestBinding::for_store_op("post", &deep),
            Err(BoardError::InvalidArgument(_))
        ));
    }
}
