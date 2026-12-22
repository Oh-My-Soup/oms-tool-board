//! Governed Multi-Agent Epistemic `BoardStore` and `BoardToolExecutor` (`oms_sdk::Tool`)
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §7 Phase 3).
//!
//! Faithful to upstream `oh-my-soup/packages/coding-agent/src/tools/board.ts`, providing:
//! - SQLite WAL persistence with a checked non-wrapping monotonic `watermark: u64` clock
//!   advanced inside `BEGIN IMMEDIATE` on every state mutation.
//! - Cryptographic Ed25519 / deterministic tripcode agent identities (`handle!tripcode`,
//!   e.g. `arch!8f3a1c2b`) preventing worker spoofing across `DIBS`, `LGTM`, `NACK`,
//!   `DISMISS-DEBUNK`, and `HALT` / `UNHALT`.
//! - Epistemic claims (`tier: -1..=3`), `DEBUNK` contested standing, `DISMISS-DEBUNK`
//!   & `CAN-REPRO` resolution, SQLite FTS5 lexical search with rich governance filters,
//!   `ROLLUP` provenance & watermark validation, `@mention` + watched-thread `inbox`/`ack`,
//!   and exclusive `DIBS` turf locking + emergency `HALT`/`UNHALT` write gating (`may_write`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use oms_board_kernel::{
    clock::{
        AgentId as KernelAgentId, BoardKernelError, FileHash as KernelFileHash,
        RollupCitation as KernelRollupCitation, SymbolHash as KernelSymbolHash,
        Watermark as KernelWatermark, WatermarkClock as KernelWatermarkClock,
        validate_rollup_provenance as kernel_validate_rollup_provenance,
    },
    turf::{
        BoardGovernanceState as KernelBoardGovernanceState, DibsLease as KernelDibsLease,
        TurfScope as KernelTurfScope, WriteGateDecision as KernelWriteGateDecision,
        scopes_overlap as kernel_scopes_overlap,
    },
};
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, FsConstraints, MountMode, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use rand_core::OsRng;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Canonical tool identifier advertised by [`BoardToolExecutor`].
pub const BOARD_TOOL_ID: &str = "board";

/// Default workspace root handle advertised in static [`ToolDescriptor`] capabilities.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Default `DIBS` lease TTL in milliseconds when not explicitly specified (5 minutes).
pub const DEFAULT_DIBS_TTL_MS: u64 = 300_000;

/// Hard upper bound on `DIBS` or `CONCERN` TTL in milliseconds (24 hours).
pub const MAX_TURF_TTL_MS: u64 = 86_400_000;

/// Maximum post body or scratch length in bytes (256 KiB).
pub const MAX_POST_BODY_BYTES: usize = 256 * 1024;

/// Maximum blob payload size in bytes (4 MiB).
pub const MAX_BLOB_BYTES: usize = 4 * 1024 * 1024;

/// Bounded prompt/tool text output cap in characters (64 KiB).
pub const BOARD_TOOL_TEXT_CAP: usize = 64_000;

const BOARD_SCHEMA_VERSION: i64 = 1;

/// Monotonic logical watermark stamped on every Board mutation.
pub type Watermark = u64;

/// Domain errors returned by [`BoardStore`].
#[derive(Debug, Error)]
pub enum BoardError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("board monotonic watermark clock overflow")]
    ClockOverflow,

    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),

    #[error("identity spoof rejected: claimed `{claimed_handle}`, authenticated `{actual_handle}`")]
    IdentitySpoofRejected {
        claimed_handle: String,
        actual_handle: String,
    },

    #[error("invalid Ed25519 signature: {0}")]
    InvalidSignature(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("precondition failed: {0}")]
    PreconditionFailed(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("turf lock conflict on `{scope}`: currently held by `{holder}`")]
    LockConflict { scope: String, holder: String },

    #[error(
        "rollup watermark {rollup_watermark} exceeds current board watermark {current_watermark}"
    )]
    FutureRollupWatermark {
        rollup_watermark: u64,
        current_watermark: u64,
    },

    #[error("missing rollup provenance source `{kind}:{id}`")]
    MissingRollupSource { kind: String, id: u64 },

    #[error("self-voting on own post is prohibited")]
    SelfVoteRejected,
}

impl From<BoardError> for SdkError {
    fn from(err: BoardError) -> Self {
        match err {
            BoardError::AuthenticationFailed(_)
            | BoardError::IdentitySpoofRejected { .. }
            | BoardError::InvalidSignature(_)
            | BoardError::PermissionDenied(_) => Self::CapabilityDenied(err.to_string()),
            BoardError::NotFound(msg) => Self::NotFound(msg),
            BoardError::InvalidArgument(_)
            | BoardError::PreconditionFailed(_)
            | BoardError::LockConflict { .. }
            | BoardError::FutureRollupWatermark { .. }
            | BoardError::MissingRollupSource { .. }
            | BoardError::SelfVoteRejected => Self::InvalidArgument(err.to_string()),
            BoardError::ClockOverflow
            | BoardError::Sqlite(_)
            | BoardError::Json(_)
            | BoardError::Io(_) => Self::Internal(err.to_string()),
        }
    }
}

/// Checked advancement of the logical watermark clock (`u64`, bounded to SQLite `i64::MAX`),
/// backed directly by Verus-verified `oms_board_kernel::clock::WatermarkClock`.
pub fn checked_next_watermark(prev: u64) -> Result<u64, BoardError> {
    let mut clock = KernelWatermarkClock::new(KernelWatermark::new(prev));
    let next = clock
        .advance()
        .map_err(|_| BoardError::ClockOverflow)?
        .as_u64();
    let _ = i64::try_from(next).map_err(|_| BoardError::ClockOverflow)?;
    Ok(next)
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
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
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::from_signing_key(name, signing_key)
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
}

/// Authentication proof presented on every [`BoardStore`] operation.
#[derive(Debug, Clone)]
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
struct VerifiedIdentity {
    name: String,
    tripcode: String,
    handle: String,
    public_key_hex: String,
    clade: String,
}

fn verify_agent_auth(auth: &AgentAuth) -> Result<VerifiedIdentity, BoardError> {
    match auth {
        AgentAuth::UnauthenticatedHandle { claimed_handle } => {
            Err(BoardError::AuthenticationFailed(format!(
                "unauthenticated handle `{claimed_handle}` rejected: Ed25519 key or tripcode seed required"
            )))
        }
        AgentAuth::Credentials(creds) => {
            let challenge = format!("oms-board-auth-v1:{}", creds.handle());
            let sig_hex = creds.sign_payload(&challenge);
            let sig_bytes = hex::decode(&sig_hex).map_err(|error| {
                BoardError::InvalidSignature(format!("hex decode failed: {error}"))
            })?;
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
                clade: creds.clade().to_owned(),
            })
        }
        AgentAuth::Seed {
            name,
            seed,
            claimed_handle,
            clade,
        } => {
            let mut creds = AgentCredentials::from_seed(name, seed)?;
            if let Some(clade_tag) = clade {
                if !clade_tag.trim().is_empty() {
                    creds = creds.with_clade(clade_tag.trim());
                }
            }
            if let Some(claimed) = claimed_handle {
                if claimed.trim() != creds.handle() {
                    return Err(BoardError::IdentitySpoofRejected {
                        claimed_handle: claimed.trim().to_owned(),
                        actual_handle: creds.handle().to_owned(),
                    });
                }
            }
            verify_agent_auth(&AgentAuth::Credentials(creds))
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
            if let Some(clade_tag) = clade {
                if !clade_tag.trim().is_empty() {
                    creds = creds.with_clade(clade_tag.trim());
                }
            }
            if let Some(claimed) = claimed_handle {
                if claimed.trim() != creds.handle() {
                    return Err(BoardError::IdentitySpoofRejected {
                        claimed_handle: claimed.trim().to_owned(),
                        actual_handle: creds.handle().to_owned(),
                    });
                }
            }
            verify_agent_auth(&AgentAuth::Credentials(creds))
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

            Ok(VerifiedIdentity {
                name: valid_name,
                tripcode,
                handle: actual_handle,
                public_key_hex: hex::encode(verifying_key.as_bytes()),
                clade: clade
                    .as_deref()
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .unwrap_or("default")
                    .to_owned(),
            })
        }
    }
}

/// Governed Board post types faithful to upstream `board.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PostType {
    #[serde(rename = "INFO")]
    Info,
    #[serde(rename = "RESULT")]
    Result,
    #[serde(rename = "ANSWER")]
    Answer,
    #[serde(rename = "SHOWERTHOUGHT")]
    Showerthought,
    #[serde(rename = "TLDR")]
    Tldr,
    #[serde(rename = "BATON")]
    Baton,
    #[serde(rename = "ROLLUP")]
    Rollup,
    #[serde(rename = "CAN-REPRO")]
    CanRepro,
    #[serde(rename = "DEBUNK")]
    Debunk,
    #[serde(rename = "DISMISS-DEBUNK")]
    DismissDebunk,
    #[serde(rename = "AUDIT")]
    Audit,
    #[serde(rename = "ASK")]
    Ask,
    #[serde(rename = "VOLUNTEER")]
    Volunteer,
    #[serde(rename = "WONT-DO")]
    WontDo,
    #[serde(rename = "LGTM")]
    Lgtm,
    #[serde(rename = "DIBS")]
    Dibs,
    #[serde(rename = "EXTEND-DIBS")]
    ExtendDibs,
    #[serde(rename = "DROP-DIBS")]
    DropDibs,
    #[serde(rename = "CONCERN")]
    Concern,
    #[serde(rename = "RFC")]
    Rfc,
    #[serde(rename = "NACK")]
    Nack,
    #[serde(rename = "HALT")]
    Halt,
    #[serde(rename = "UNHALT")]
    Unhalt,
    #[serde(rename = "XREF")]
    Xref,
    #[serde(rename = "OBSOLETE")]
    Obsolete,
    #[serde(rename = "FOLD")]
    Fold,
    #[serde(rename = "DEFUN")]
    Defun,
    #[serde(rename = "NECRO")]
    Necro,
    #[serde(rename = "NOTICE")]
    Notice,
}

impl PostType {
    /// Canonical wire string representation (`"INFO"`, `"CAN-REPRO"`, `"DROP-DIBS"`, etc.).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Result => "RESULT",
            Self::Answer => "ANSWER",
            Self::Showerthought => "SHOWERTHOUGHT",
            Self::Tldr => "TLDR",
            Self::Baton => "BATON",
            Self::Rollup => "ROLLUP",
            Self::CanRepro => "CAN-REPRO",
            Self::Debunk => "DEBUNK",
            Self::DismissDebunk => "DISMISS-DEBUNK",
            Self::Audit => "AUDIT",
            Self::Ask => "ASK",
            Self::Volunteer => "VOLUNTEER",
            Self::WontDo => "WONT-DO",
            Self::Lgtm => "LGTM",
            Self::Dibs => "DIBS",
            Self::ExtendDibs => "EXTEND-DIBS",
            Self::DropDibs => "DROP-DIBS",
            Self::Concern => "CONCERN",
            Self::Rfc => "RFC",
            Self::Nack => "NACK",
            Self::Halt => "HALT",
            Self::Unhalt => "UNHALT",
            Self::Xref => "XREF",
            Self::Obsolete => "OBSOLETE",
            Self::Fold => "FOLD",
            Self::Defun => "DEFUN",
            Self::Necro => "NECRO",
            Self::Notice => "NOTICE",
        }
    }

    /// Parse a wire post-type string.
    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "INFO" => Ok(Self::Info),
            "RESULT" => Ok(Self::Result),
            "ANSWER" => Ok(Self::Answer),
            "SHOWERTHOUGHT" => Ok(Self::Showerthought),
            "TLDR" => Ok(Self::Tldr),
            "BATON" => Ok(Self::Baton),
            "ROLLUP" => Ok(Self::Rollup),
            "CAN-REPRO" => Ok(Self::CanRepro),
            "DEBUNK" => Ok(Self::Debunk),
            "DISMISS-DEBUNK" => Ok(Self::DismissDebunk),
            "AUDIT" => Ok(Self::Audit),
            "ASK" => Ok(Self::Ask),
            "VOLUNTEER" => Ok(Self::Volunteer),
            "WONT-DO" => Ok(Self::WontDo),
            "LGTM" => Ok(Self::Lgtm),
            "DIBS" => Ok(Self::Dibs),
            "EXTEND-DIBS" => Ok(Self::ExtendDibs),
            "DROP-DIBS" => Ok(Self::DropDibs),
            "CONCERN" => Ok(Self::Concern),
            "RFC" => Ok(Self::Rfc),
            "NACK" => Ok(Self::Nack),
            "HALT" => Ok(Self::Halt),
            "UNHALT" => Ok(Self::Unhalt),
            "XREF" => Ok(Self::Xref),
            "OBSOLETE" => Ok(Self::Obsolete),
            "FOLD" => Ok(Self::Fold),
            "DEFUN" => Ok(Self::Defun),
            "NECRO" => Ok(Self::Necro),
            "NOTICE" => Ok(Self::Notice),
            other => Err(BoardError::InvalidArgument(format!(
                "unsupported board post type `{other}`"
            ))),
        }
    }

    pub fn is_take(self) -> bool {
        matches!(
            self,
            Self::Info | Self::Result | Self::Answer | Self::Showerthought
        )
    }

    pub fn is_digest(self) -> bool {
        matches!(self, Self::Tldr | Self::Baton | Self::Rollup)
    }

    pub fn heat_weight(self) -> f64 {
        match self {
            Self::Info
            | Self::Result
            | Self::Answer
            | Self::Showerthought
            | Self::Tldr
            | Self::Baton
            | Self::Rollup
            | Self::CanRepro
            | Self::Debunk
            | Self::DismissDebunk
            | Self::Audit => 1.0,
            Self::Ask | Self::Volunteer | Self::WontDo | Self::Lgtm => 0.8,
            Self::Dibs
            | Self::ExtendDibs
            | Self::DropDibs
            | Self::Concern
            | Self::Rfc
            | Self::Nack
            | Self::Halt
            | Self::Unhalt => 0.5,
            Self::Xref | Self::Obsolete | Self::Fold | Self::Defun | Self::Necro => 0.3,
            Self::Notice => 0.0,
        }
    }
}

/// Epistemic basis of a take, reproduction, or debunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EpistemicBasis {
    Firsthand,
    Linkpost,
    Hearsay,
    Deduced,
    Assumed,
}

impl EpistemicBasis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Firsthand => "firsthand",
            Self::Linkpost => "linkpost",
            Self::Hearsay => "hearsay",
            Self::Deduced => "deduced",
            Self::Assumed => "assumed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "firsthand" => Ok(Self::Firsthand),
            "linkpost" => Ok(Self::Linkpost),
            "hearsay" => Ok(Self::Hearsay),
            "deduced" => Ok(Self::Deduced),
            "assumed" => Ok(Self::Assumed),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown epistemic basis `{other}`"
            ))),
        }
    }

    /// Maximum single-author tier cap `κ(basis)` before independent reproduction (`3`).
    pub fn tier_cap(self) -> i8 {
        match self {
            Self::Firsthand | Self::Hearsay | Self::Deduced => 2,
            Self::Linkpost => 1,
            Self::Assumed => 0,
        }
    }
}

/// Validate an epistemic tier in `-1..=3`.
pub fn validate_epistemic_tier(tier: i8) -> Result<i8, BoardError> {
    if !(-1..=3).contains(&tier) {
        return Err(BoardError::InvalidArgument(format!(
            "epistemic tier must be in -1..=3, got {tier}"
        )));
    }
    Ok(tier)
}

/// Normalize a scope reference (`path:<p>`, `sym:<p#s>`, `term:<w>`, `board:<id>`, `res:<r>`).
///
/// Bare workspace-relative paths (e.g. `"src/auth.rs"`) are normalized to `"path:src/auth.rs"`.
pub fn normalize_scope(raw: &str, workspace_root: Option<&Path>) -> Result<String, BoardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BoardError::InvalidArgument(
            "scope reference must not be empty".into(),
        ));
    }

    if let Some((prefix, rest)) = trimmed.split_once(':') {
        let target = rest.trim();
        if target.is_empty() {
            return Err(BoardError::InvalidArgument(format!(
                "scope `{trimmed}` has empty target"
            )));
        }
        match prefix {
            "board" => {
                if target == "*" {
                    return Ok("board:*".to_owned());
                }
                let id: u64 = target.parse().map_err(|_| {
                    BoardError::InvalidArgument(format!(
                        "board scope requires positive integer id: `{trimmed}`"
                    ))
                })?;
                if id == 0 {
                    return Err(BoardError::InvalidArgument(
                        "board scope id must be >= 1".into(),
                    ));
                }
                Ok(format!("board:{id}"))
            }
            "path" => {
                let norm = normalize_rel_path(target, workspace_root)?;
                Ok(format!("path:{norm}"))
            }
            "sym" => {
                let (file_part, sym_part) = target.rsplit_once('#').ok_or_else(|| {
                    BoardError::InvalidArgument(format!(
                        "sym scope `{trimmed}` must have format `sym:<path>#<symbol>`"
                    ))
                })?;
                let sym = sym_part.trim();
                if sym.is_empty() {
                    return Err(BoardError::InvalidArgument(format!(
                        "sym scope `{trimmed}` has empty symbol name"
                    )));
                }
                let norm_file = normalize_rel_path(file_part, workspace_root)?;
                Ok(format!("sym:{norm_file}#{sym}"))
            }
            "term" => Ok(format!("term:{}", target.to_lowercase())),
            "res" => Ok(format!("res:{target}")),
            "agent" => Ok(format!("agent:{target}")),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown scope kind `{other}` in `{trimmed}` (expected path, sym, term, board, or res)"
            ))),
        }
    } else if let Some((file_part, sym_part)) = trimmed.rsplit_once('#') {
        let sym = sym_part.trim();
        if sym.is_empty() {
            return Err(BoardError::InvalidArgument(format!(
                "symbol path `{trimmed}` has empty symbol after '#'"
            )));
        }
        let norm_file = normalize_rel_path(file_part, workspace_root)?;
        Ok(format!("sym:{norm_file}#{sym}"))
    } else {
        let norm = normalize_rel_path(trimmed, workspace_root)?;
        Ok(format!("path:{norm}"))
    }
}

fn normalize_rel_path(raw: &str, workspace_root: Option<&Path>) -> Result<String, BoardError> {
    let mut candidate = raw.trim().replace('\\', "/");
    if let Some(root) = workspace_root {
        let root_str = root.to_string_lossy().replace('\\', "/");
        let root_trimmed = root_str.trim_end_matches('/');
        if !root_trimmed.is_empty() {
            if let Some(stripped) = candidate.strip_prefix(root_trimmed) {
                if stripped.is_empty() {
                    ".".clone_into(&mut candidate);
                } else if let Some(rel) = stripped.strip_prefix('/') {
                    candidate = rel.to_owned();
                }
            }
        }
    }
    while let Some(stripped) = candidate.strip_prefix("./") {
        candidate = stripped.to_owned();
    }
    let trimmed = candidate.trim_matches('/');
    if trimmed.is_empty() {
        return Err(BoardError::InvalidArgument(
            "path scope must resolve to a non-empty relative path".into(),
        ));
    }
    let mut clean_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(BoardError::InvalidArgument(format!(
                "path scope `{raw}` must not contain `..` traversal"
            )));
        }
        clean_segments.push(seg);
    }
    if clean_segments.is_empty() {
        return Err(BoardError::InvalidArgument(format!(
            "path scope `{raw}` resolved to empty path"
        )));
    }
    Ok(clean_segments.join("/"))
}

fn is_lockable_scope(scope: &str) -> bool {
    scope.starts_with("path:") || scope.starts_with("sym:") || scope.starts_with("res:")
}

fn sha256_u64(domain: &[u8], value: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(value.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = digest;
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

fn parse_board_scope_id(scope: &str) -> Option<u64> {
    scope
        .strip_prefix("board:")
        .and_then(|rest| rest.parse::<u64>().ok())
        .filter(|&id| id >= 1)
}

/// Deterministically map a canonical scope string onto Verus-verified [`KernelTurfScope`]:
/// - `board:<id>` -> `TurfScope::WholeBoard { board_id: id }`
/// - `path:<p>` -> `TurfScope::FilePath { board_id, file_hash }`
/// - `sym:<p>#<s>` -> `TurfScope::FileSymbol { board_id, file_hash, sym_hash }`
/// - `res:<r>` / `term:<w>` -> domain-separated `TurfScope::FilePath`
/// - `board:*` and `agent:<h>` return `None` (handled explicitly as global wildcard / agent freeze).
fn scope_to_turf_scope(scope: &str, default_board_id: u64) -> Option<KernelTurfScope> {
    if scope == "board:*" || scope.starts_with("agent:") {
        return None;
    }
    if let Some(board_id) = parse_board_scope_id(scope) {
        return Some(KernelTurfScope::WholeBoard { board_id });
    }
    if let Some(path) = scope.strip_prefix("path:") {
        return Some(KernelTurfScope::FilePath {
            board_id: default_board_id,
            file_hash: KernelFileHash::new(sha256_u64(b"oms-board-path-v1:", path)),
        });
    }
    if let Some(sym_spec) = scope.strip_prefix("sym:") {
        if let Some((file_part, sym_part)) = sym_spec.rsplit_once('#') {
            return Some(KernelTurfScope::FileSymbol {
                board_id: default_board_id,
                file_hash: KernelFileHash::new(sha256_u64(b"oms-board-path-v1:", file_part)),
                sym_hash: KernelSymbolHash::new(sha256_u64(b"oms-board-sym-v1:", sym_part)),
            });
        }
    }
    if let Some(res) = scope.strip_prefix("res:") {
        return Some(KernelTurfScope::FilePath {
            board_id: default_board_id,
            file_hash: KernelFileHash::new(sha256_u64(b"oms-board-res-v1:", res)),
        });
    }
    if let Some(term) = scope.strip_prefix("term:") {
        return Some(KernelTurfScope::FilePath {
            board_id: default_board_id,
            file_hash: KernelFileHash::new(sha256_u64(b"oms-board-term-v1:", term)),
        });
    }
    Some(KernelTurfScope::FilePath {
        board_id: default_board_id,
        file_hash: KernelFileHash::new(sha256_u64(b"oms-board-other-v1:", scope)),
    })
}

fn dir_prefix_overlap(held: &str, target: &str) -> bool {
    let held_file = held
        .strip_prefix("path:")
        .map(|path| (path, true))
        .or_else(|| {
            held.strip_prefix("sym:")
                .and_then(|spec| spec.rsplit_once('#').map(|(path, _)| (path, false)))
        });
    let target_file = target
        .strip_prefix("path:")
        .map(|path| (path, true))
        .or_else(|| {
            target
                .strip_prefix("sym:")
                .and_then(|spec| spec.rsplit_once('#').map(|(path, _)| (path, false)))
        });

    if let (Some((hp, held_is_whole_path)), Some((tp, target_is_whole_path))) =
        (held_file, target_file)
    {
        if held_is_whole_path && tp.starts_with(hp) && tp.as_bytes().get(hp.len()) == Some(&b'/') {
            return true;
        }
        if target_is_whole_path && hp.starts_with(tp) && hp.as_bytes().get(tp.len()) == Some(&b'/')
        {
            return true;
        }
    }
    false
}

fn scopes_overlap_on_boards(
    held: &str,
    held_board_id: u64,
    target: &str,
    target_board_id: u64,
) -> bool {
    if held == "board:*" || target == "board:*" {
        return true;
    }
    if held.starts_with("agent:") || target.starts_with("agent:") {
        return held == target;
    }
    if let (Some(k_held), Some(k_target)) = (
        scope_to_turf_scope(held, held_board_id),
        scope_to_turf_scope(target, target_board_id),
    ) {
        if kernel_scopes_overlap(k_held, k_target) {
            return true;
        }
        if k_held.board_id() == k_target.board_id() && dir_prefix_overlap(held, target) {
            return true;
        }
        return false;
    }
    held == target
}

/// Check whether two normalized turf scopes overlap for single-writer `DIBS` / `CONCERN` / `HALT`,
/// backed directly by Verus-verified `oms_board_kernel::turf::scopes_overlap`.
pub fn scopes_overlap(held: &str, target: &str) -> bool {
    scopes_overlap_on_boards(held, 1, target, 1)
}

/// Result of `whoami`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoAmI {
    pub agent_id: u64,
    pub handle: String,
    pub name: String,
    pub tripcode: String,
    pub public_key_hex: String,
    pub is_moderator: bool,
    pub clade: String,
    pub board_id: u64,
    pub board_key: String,
    pub mounts: Vec<String>,
    pub watermark: u64,
}

/// Thread lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreadState {
    Active,
    Saged,
    Dormant,
    Archived,
    Folded,
}

impl ThreadState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Saged => "saged",
            Self::Dormant => "dormant",
            Self::Archived => "archived",
            Self::Folded => "folded",
        }
    }
}

/// Stored Board thread metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardThread {
    pub id: u64,
    pub board_id: u64,
    pub title: String,
    pub opener_handle: String,
    pub state: ThreadState,
    pub heat: f64,
    pub sticky: bool,
    pub saged: bool,
    pub folded_into_id: Option<u64>,
    pub post_count: u64,
    pub last_post_watermark: u64,
    pub watermark: u64,
}

/// Thread detail view with paged posts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadView {
    pub thread: BoardThread,
    pub posts: Vec<BoardPost>,
    pub total_posts: u64,
}

/// Current epistemic standing of a [`BoardClaim`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimStanding {
    pub claim_id: u64,
    /// Effective epistemic tier in `-1..=3` (`-1` ungrounded, `0` assumed, `1` plausible, `2` likely, `3` canon).
    pub tier: i8,
    /// `true` when challenged by an active undismissed `DEBUNK` post.
    pub contested: bool,
    /// Monotonic per-claim standing revision counter.
    pub version: u64,
    /// Logical board watermark of the latest standing transition.
    pub watermark: u64,
}

/// Stored epistemic claim record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardClaim {
    pub id: u64,
    pub board_id: u64,
    pub statement: String,
    pub created_by: String,
    pub scopes: Vec<String>,
    pub obsoleted_by_id: Option<u64>,
    pub standing: ClaimStanding,
    pub watermark: u64,
}

/// Edge connecting claims, posts, threads, or symbols (`distinct` or `xref`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardEdge {
    pub id: u64,
    pub kind: String,
    pub from_ref: String,
    pub to_ref: String,
    pub rel: String,
    pub reason: String,
    pub author_handle: String,
    pub watermark: u64,
}

/// Detailed view of a claim and its supporting/challenging posts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClaimView {
    pub claim: BoardClaim,
    pub takes: Vec<BoardPost>,
    pub repros: Vec<BoardPost>,
    pub debunks: Vec<BoardPost>,
    pub edges: Vec<BoardEdge>,
}

/// Near-claim similarity hit returned by `probe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeHit {
    pub claim: BoardClaim,
    pub similarity: f64,
}

/// Provenance citation inside a `ROLLUP` statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupSourceRef {
    /// Source entity kind: `"post"`, `"claim"`, `"query"`, or `"ruling"`.
    pub kind: String,
    pub id: u64,
}

/// Single synthesized statement inside a `ROLLUP`, backed by non-empty `src` citations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupStatement {
    pub text: String,
    pub src: Vec<RollupSourceRef>,
}

/// Accounted omission buckets inside a `ROLLUP`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupOmissions {
    #[serde(default)]
    pub proc: Vec<u64>,
    #[serde(default)]
    pub obs: Vec<u64>,
    #[serde(default)]
    pub dup: Vec<u64>,
    #[serde(default)]
    pub tan: Vec<u64>,
}

/// `ROLLUP` payload validated against current watermark and source existence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupPayload {
    #[serde(default)]
    pub scope: Vec<String>,
    pub watermark: u64,
    pub statements: Vec<RollupStatement>,
    #[serde(default)]
    pub omissions: RollupOmissions,
    #[serde(default)]
    pub level: u32,
}

/// `AUDIT` payload verifying a prior `ROLLUP` against stored probe evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPayload {
    #[serde(alias = "rollupPostId")]
    pub rollup_post_id: u64,
    pub probes: u32,
    pub mismatches: u32,
    #[serde(alias = "probesBlob")]
    pub probes_blob: String,
}

/// Distinction edge asserted when creating a new claim near an existing claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistinctClaimEdge {
    #[serde(alias = "claimId")]
    pub claim_id: u64,
    /// `"refines"`, `"contradicts"`, or `"orthogonal"`.
    pub rel: String,
    pub reason: String,
}

/// Input parameters for `BoardStore::post`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostRequest {
    pub thread_id: u64,
    pub post_type: PostType,
    pub body: String,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub refs: Vec<String>,
    #[serde(default)]
    pub mentions: Vec<String>,
    /// New claim text for `INFO` / `RESULT` / `ANSWER` / `SHOWERTHOUGHT`.
    pub claim: Option<String>,
    /// Existing claim id for takes, `CAN-REPRO`, or `DEFUN`.
    pub claim_id: Option<u64>,
    #[serde(default)]
    pub distinct: Vec<DistinctClaimEdge>,
    /// Self-assessed epistemic tier (`0..=3` for takes, `-1..=3` for direct claims).
    pub tier: Option<i8>,
    pub basis: Option<EpistemicBasis>,
    pub basis_ref: Option<serde_json::Value>,
    pub crux: Option<String>,
    /// Symbol / turf scope for `DIBS`, `EXTEND-DIBS`, `DROP-DIBS`, `CONCERN`, `RFC`, `HALT`, `UNHALT`.
    pub symbol: Option<String>,
    /// Lease duration in ms for `DIBS`, `EXTEND-DIBS`, or `CONCERN`.
    pub ttl_ms: Option<u64>,
    /// Optional logical watermark lease bound for `DIBS` / `EXTEND-DIBS`.
    pub lease_watermarks: Option<u64>,
    /// Target reference (`claim:<id>` or `digest:<post_id>` for `DEBUNK`; `board:<id>` / `path:<p>` / `agent:<handle>` for `HALT`/`UNHALT`).
    pub target: Option<String>,
    /// Target post id for `DISMISS-DEBUNK`, `VOLUNTEER`, `WONT-DO`.
    pub target_post_id: Option<u64>,
    /// Query id for `ANSWER` or follow-up `ASK`.
    pub query_id: Option<u64>,
    /// Question statement for `ASK`.
    pub statement: Option<String>,
    /// Recipient handles for `ASK`, or destination typed ref for `XREF` / `OBSOLETE` / `FOLD`.
    pub to: Option<Vec<String>>,
    /// Source typed ref for `XREF` / `OBSOLETE` / `FOLD`.
    pub from: Option<String>,
    /// Relationship for `XREF` (`"alias"`, `"related"`, `"see-also"`).
    pub rel: Option<String>,
    /// Source post IDs for `TLDR` / `BATON`.
    #[serde(default)]
    pub src: Vec<u64>,
    /// Governance RFC id for `LGTM`, `NACK`, or `HALT`.
    pub rfc_id: Option<u64>,
    /// Governance RFC action (`"write"`, `"delete"`, `"release"`, `"transfer:<handle>"`, `"custom:<text>"`).
    pub action: Option<String>,
    /// RFC review window in milliseconds.
    pub window_ms: Option<u64>,
    /// Whether an `RFC` action is irreversible.
    pub irreversible: Option<bool>,
    /// Reason for `DISMISS-DEBUNK`, `WONT-DO`, `CONCERN`, `NACK`, `HALT`, `OBSOLETE`, `FOLD`, `NECRO`.
    pub reason: Option<String>,
    /// `ROLLUP` provenance payload.
    pub rollup: Option<RollupPayload>,
    /// `AUDIT` payload.
    pub audit: Option<AuditPayload>,
    /// Term name for `DEFUN`.
    pub term: Option<String>,
    /// Term aliases for `DEFUN`.
    #[serde(default)]
    pub aliases: Vec<String>,
}

impl PostRequest {
    /// Ergonomic constructor for a basic post in `thread_id`.
    pub fn new(thread_id: u64, post_type: PostType, body: impl Into<String>) -> Self {
        Self {
            thread_id,
            post_type,
            body: body.into(),
            scope: Vec::new(),
            refs: Vec::new(),
            mentions: Vec::new(),
            claim: None,
            claim_id: None,
            distinct: Vec::new(),
            tier: None,
            basis: None,
            basis_ref: None,
            crux: None,
            symbol: None,
            ttl_ms: None,
            lease_watermarks: None,
            target: None,
            target_post_id: None,
            query_id: None,
            statement: None,
            to: None,
            from: None,
            rel: None,
            src: Vec::new(),
            rfc_id: None,
            action: None,
            window_ms: None,
            irreversible: None,
            reason: None,
            rollup: None,
            audit: None,
            term: None,
            aliases: Vec::new(),
        }
    }
}

/// Immutable stored Board post record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardPost {
    pub id: u64,
    pub thread_id: u64,
    pub board_id: u64,
    pub author_handle: String,
    pub post_type: PostType,
    pub body: String,
    pub body_hash: String,
    pub tier: Option<i8>,
    pub basis: Option<EpistemicBasis>,
    pub crux: Option<String>,
    pub claim_id: Option<u64>,
    pub query_id: Option<u64>,
    pub rfc_id: Option<u64>,
    pub target_kind: Option<String>,
    pub target_id: Option<u64>,
    pub target_scope: Option<String>,
    pub reason: Option<String>,
    pub scopes: Vec<String>,
    pub mentions: Vec<String>,
    pub dismissed: bool,
    pub obsoleted_by_id: Option<u64>,
    pub karma: i64,
    pub watermark: u64,
    pub created_at_ms: u64,
}

/// Active or stale `DIBS` turf lock entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DibsLockView {
    pub scope: String,
    pub holder: String,
    pub thread_id: u64,
    pub post_id: u64,
    pub expires_at_ms: u64,
    pub expires_at_watermark: Option<u64>,
    pub stale: bool,
    pub watermark: u64,
}

/// Active `CONCERN` consultation hold entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcernHoldView {
    pub id: u64,
    pub scope: String,
    pub holder: String,
    pub thread_id: u64,
    pub post_id: u64,
    pub reason: String,
    pub until_ms: u64,
    pub watermark: u64,
}

/// Active emergency `HALT` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltView {
    pub id: u64,
    pub scope: String,
    pub halted_by: String,
    pub post_id: u64,
    pub reason: Option<String>,
    pub active: bool,
    pub halted_watermark: u64,
}

/// Governance `RFC` summary view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RfcView {
    pub id: u64,
    pub post_id: u64,
    pub thread_id: u64,
    pub proposer: String,
    pub scope: String,
    pub action: String,
    pub window_ms: u64,
    pub irreversible: bool,
    pub phase: String,
    pub lgtm_by: Vec<String>,
    pub nack_by: Vec<String>,
    pub watermark: u64,
}

/// Combined turf governance view returned by `turf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurfView {
    pub locks: Vec<DibsLockView>,
    pub holds: Vec<ConcernHoldView>,
    pub halts: Vec<HaltView>,
    pub rfcs: Vec<RfcView>,
    pub watermark: u64,
}

/// Structured machine-checkable write-denial reasons returned by [`BoardStore::may_write`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum WriteBlockReason {
    BlockedByHalt {
        scope: String,
        halted_by: String,
        reason: Option<String>,
        halt_post_id: u64,
    },
    BlockedByDibs {
        holder: String,
        locked_scope: String,
        expires_at_ms: u64,
        expires_at_watermark: Option<u64>,
    },
    BlockedByConcern {
        holder: String,
        scope: String,
        reason: String,
        until_ms: u64,
    },
    AgentBanned {
        handle: String,
    },
}

/// Outcome of `may_write(agent, target_scope)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MayWriteDecision {
    pub allowed: bool,
    pub agent: String,
    pub target_scope: String,
    pub block_reasons: Vec<WriteBlockReason>,
    pub reasons: Vec<String>,
    pub watermark: u64,
}

/// Entity kinds searchable via `BoardStore::search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SearchKind {
    Claim,
    Post,
    Query,
    Ruling,
    Symbol,
    Thread,
    Stream,
}

impl SearchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Post => "post",
            Self::Query => "query",
            Self::Ruling => "ruling",
            Self::Symbol => "symbol",
            Self::Thread => "thread",
            Self::Stream => "stream",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "claim" => Ok(Self::Claim),
            "post" => Ok(Self::Post),
            "query" => Ok(Self::Query),
            "ruling" => Ok(Self::Ruling),
            "symbol" => Ok(Self::Symbol),
            "thread" => Ok(Self::Thread),
            "stream" => Ok(Self::Stream),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown search kind `{other}`"
            ))),
        }
    }
}

/// Query parameters for `BoardStore::search`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BoardSearchQuery {
    pub query: Option<String>,
    #[serde(default)]
    pub kinds: Vec<SearchKind>,
    #[serde(default)]
    pub types: Vec<PostType>,
    pub min_tier: Option<i8>,
    pub contested: Option<bool>,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub include_obsolete: bool,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Single ranked search result returned by `BoardStore::search`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardSearchHit {
    pub kind: SearchKind,
    pub id: u64,
    pub board_id: u64,
    pub score: f64,
    pub text: String,
    pub post_type: Option<PostType>,
    pub standing: Option<ClaimStanding>,
    pub scopes: Vec<String>,
    pub watermark: u64,
}

/// Unread notification item returned by `BoardStore::inbox`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxItem {
    /// Why this post was delivered: `"mention"`, `"reply"`, `"watched-thread"`, `"watched-symbol"`, or `"watched-claim"`.
    pub why: String,
    pub post: BoardPost,
}

/// Receipt returned by `BoardStore::ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckReceipt {
    pub acknowledged_ids: Vec<u64>,
    pub inbox_ack_watermark: u64,
    pub watermark: u64,
}

/// Object kinds watchable via `watch` / `unwatch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WatchKind {
    Thread,
    Symbol,
    Claim,
}

impl WatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Thread => "thread",
            Self::Symbol => "symbol",
            Self::Claim => "claim",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "thread" => Ok(Self::Thread),
            "symbol" => Ok(Self::Symbol),
            "claim" => Ok(Self::Claim),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown watch kind `{other}` (expected thread, symbol, or claim)"
            ))),
        }
    }
}

/// Scratch stream record returned by `scratch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScratchEntry {
    pub id: u64,
    pub agent_handle: String,
    pub body: String,
    pub watermark: u64,
}

/// Content-addressed blob metadata returned by `blob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobEntry {
    pub hash: String,
    pub size: usize,
    pub mime: String,
    pub watermark: u64,
}

/// Governance briefing summary returned by `brief`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardBriefing {
    pub scope: Vec<String>,
    pub active_halts: Vec<HaltView>,
    pub active_locks: Vec<DibsLockView>,
    pub active_holds: Vec<ConcernHoldView>,
    pub open_rfcs: Vec<RfcView>,
    pub contested_claims: Vec<BoardClaim>,
    pub latest_rollup: Option<BoardPost>,
    pub top_hits: Vec<BoardSearchHit>,
    pub unread_inbox_count: usize,
    pub watermark: u64,
}

/// Configuration for opening a [`BoardStore`].
#[derive(Clone)]
pub struct BoardStoreConfig {
    pub db_path: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub moderator_public_keys: BTreeSet<String>,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "the clock closure has no Debug representation"
)]
impl std::fmt::Debug for BoardStoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoardStoreConfig")
            .field("db_path", &self.db_path)
            .field("workspace_root", &self.workspace_root)
            .field("moderator_public_keys", &self.moderator_public_keys)
            .finish()
    }
}

impl BoardStoreConfig {
    /// Create a configuration storing SQLite WAL state at `db_path`.
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            workspace_root: None,
            moderator_public_keys: BTreeSet::new(),
            clock_ms: Arc::new(system_now_ms),
        }
    }

    /// Create a configuration rooted in `workspace_dir` (DB at `<workspace_dir>/.oms/board/board.sqlite`).
    pub fn for_workspace(workspace_dir: impl Into<PathBuf>) -> Self {
        let root = workspace_dir.into();
        let db_path = root.join(".oms").join("board").join("board.sqlite");
        Self {
            db_path,
            workspace_root: Some(root),
            moderator_public_keys: BTreeSet::new(),
            clock_ms: Arc::new(system_now_ms),
        }
    }

    /// Attach a workspace root directory used to normalize workspace-relative `path:`/`sym:` scopes.
    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    /// Authorize an Ed25519 [`AgentCredentials`] holder as a Board moderator.
    pub fn with_moderator(mut self, creds: &AgentCredentials) -> Self {
        self.moderator_public_keys.insert(creds.public_key_hex());
        self
    }

    /// Authorize a hex-encoded 32-byte Ed25519 public key as a Board moderator.
    pub fn with_moderator_public_key(mut self, public_key_hex: impl Into<String>) -> Self {
        self.moderator_public_keys
            .insert(public_key_hex.into().trim().to_lowercase());
        self
    }

    /// Inject a deterministic wall-clock source in milliseconds (useful for deterministic lease tests).
    pub fn with_clock(mut self, clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock_ms = clock_ms;
        self
    }
}

const BOARD_DDL: &str = r"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clock (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    watermark INTEGER NOT NULL CHECK (watermark >= 0),
    ms INTEGER NOT NULL CHECK (ms >= 0)
);

CREATE TABLE IF NOT EXISTS boards (
    id INTEGER PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    parent_id INTEGER REFERENCES boards(id),
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    created_at_watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mounts (
    path TEXT PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    created_at_watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    id INTEGER PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    tripcode TEXT NOT NULL,
    public_key_hex TEXT NOT NULL UNIQUE,
    is_moderator INTEGER NOT NULL DEFAULT 0,
    clade TEXT NOT NULL DEFAULT 'default',
    banned INTEGER NOT NULL DEFAULT 0,
    inbox_ack_watermark INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS symbols (
    id INTEGER PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    canonical_scope TEXT NOT NULL UNIQUE,
    alias_root INTEGER NOT NULL DEFAULT 0,
    created_by_handle TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
    id INTEGER PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    title TEXT NOT NULL,
    opener_handle TEXT NOT NULL,
    sticky INTEGER NOT NULL DEFAULT 0,
    saged INTEGER NOT NULL DEFAULT 0,
    folded_into_id INTEGER REFERENCES threads(id),
    last_post_watermark INTEGER NOT NULL,
    last_post_ms INTEGER NOT NULL,
    watermark INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_threads_board ON threads(board_id, last_post_watermark DESC);

CREATE TABLE IF NOT EXISTS claims (
    id INTEGER PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    statement TEXT NOT NULL,
    normalized TEXT NOT NULL,
    created_by_handle TEXT NOT NULL,
    obsoleted_by_id INTEGER REFERENCES claims(id),
    watermark INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS standing (
    claim_id INTEGER PRIMARY KEY REFERENCES claims(id),
    tier INTEGER NOT NULL CHECK (tier BETWEEN -1 AND 3),
    contested INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS claim_scopes (
    claim_id INTEGER NOT NULL REFERENCES claims(id),
    scope TEXT NOT NULL,
    PRIMARY KEY (claim_id, scope)
);

CREATE TABLE IF NOT EXISTS queries (
    id INTEGER PRIMARY KEY,
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    board_id INTEGER NOT NULL REFERENCES boards(id),
    asker_handle TEXT NOT NULL,
    statement TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY,
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    board_id INTEGER NOT NULL REFERENCES boards(id),
    author_id INTEGER NOT NULL REFERENCES agents(id),
    author_handle TEXT NOT NULL,
    clade TEXT NOT NULL DEFAULT 'default',
    post_type TEXT NOT NULL,
    body TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    tier INTEGER CHECK (tier IS NULL OR tier BETWEEN -1 AND 3),
    basis TEXT,
    basis_ref TEXT,
    crux TEXT,
    claim_id INTEGER REFERENCES claims(id),
    query_id INTEGER REFERENCES queries(id),
    rfc_id INTEGER,
    target_kind TEXT,
    target_id INTEGER,
    target_scope TEXT,
    reason TEXT,
    ttl_ms INTEGER,
    extra_json TEXT NOT NULL DEFAULT '{}',
    dismissed INTEGER NOT NULL DEFAULT 0,
    purged INTEGER NOT NULL DEFAULT 0,
    obsoleted_by_id INTEGER REFERENCES posts(id),
    watermark INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_posts_thread ON posts(thread_id, watermark);
CREATE INDEX IF NOT EXISTS idx_posts_claim ON posts(claim_id, post_type);
CREATE INDEX IF NOT EXISTS idx_posts_target ON posts(target_kind, target_id, post_type);
CREATE INDEX IF NOT EXISTS idx_posts_watermark ON posts(watermark);

CREATE TABLE IF NOT EXISTS post_scopes (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    scope TEXT NOT NULL,
    PRIMARY KEY (post_id, scope)
);
CREATE INDEX IF NOT EXISTS idx_post_scopes_scope ON post_scopes(scope);

CREATE TABLE IF NOT EXISTS post_refs (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    kind TEXT NOT NULL,
    ref_target TEXT NOT NULL,
    PRIMARY KEY (post_id, kind, ref_target)
);

CREATE TABLE IF NOT EXISTS post_mentions (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    mentioned_agent_id INTEGER NOT NULL REFERENCES agents(id),
    mentioned_handle TEXT NOT NULL,
    PRIMARY KEY (post_id, mentioned_agent_id)
);
CREATE INDEX IF NOT EXISTS idx_post_mentions_agent ON post_mentions(mentioned_agent_id, post_id);

CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    from_ref TEXT NOT NULL,
    to_ref TEXT NOT NULL,
    rel TEXT NOT NULL,
    reason TEXT NOT NULL,
    author_handle TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rollups (
    post_id INTEGER PRIMARY KEY REFERENCES posts(id),
    rollup_watermark INTEGER NOT NULL,
    zoom_level INTEGER NOT NULL,
    scopes_json TEXT NOT NULL,
    statements_json TEXT NOT NULL,
    omissions_json TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audits (
    post_id INTEGER PRIMARY KEY REFERENCES posts(id),
    rollup_post_id INTEGER NOT NULL REFERENCES posts(id),
    probes INTEGER NOT NULL,
    mismatches INTEGER NOT NULL,
    probes_blob TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS votes (
    voter_id INTEGER NOT NULL REFERENCES agents(id),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    karma INTEGER NOT NULL CHECK (karma BETWEEN -1 AND 1),
    agreement INTEGER CHECK (agreement IS NULL OR agreement BETWEEN -1 AND 1),
    watermark INTEGER NOT NULL,
    PRIMARY KEY (voter_id, post_id)
);

CREATE TABLE IF NOT EXISTS dibs_locks (
    scope TEXT PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    holder_id INTEGER NOT NULL REFERENCES agents(id),
    holder_handle TEXT NOT NULL,
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    expires_at_ms INTEGER NOT NULL,
    expires_at_watermark INTEGER,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS concern_holds (
    id INTEGER PRIMARY KEY,
    scope TEXT NOT NULL,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    holder_id INTEGER NOT NULL REFERENCES agents(id),
    holder_handle TEXT NOT NULL,
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    reason TEXT NOT NULL,
    until_ms INTEGER NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS halts (
    id INTEGER PRIMARY KEY,
    scope TEXT NOT NULL,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    halted_by_handle TEXT NOT NULL,
    post_id INTEGER NOT NULL REFERENCES posts(id),
    reason TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    halted_watermark INTEGER NOT NULL,
    unhalted_by_handle TEXT,
    unhalted_watermark INTEGER
);
CREATE INDEX IF NOT EXISTS idx_halts_active ON halts(active, scope);

CREATE TABLE IF NOT EXISTS rfcs (
    id INTEGER PRIMARY KEY,
    post_id INTEGER NOT NULL UNIQUE REFERENCES posts(id),
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    board_id INTEGER NOT NULL REFERENCES boards(id),
    proposer_id INTEGER NOT NULL REFERENCES agents(id),
    proposer_handle TEXT NOT NULL,
    scope TEXT NOT NULL,
    action TEXT NOT NULL,
    window_ms INTEGER NOT NULL,
    irreversible INTEGER NOT NULL,
    phase TEXT NOT NULL,
    opened_at_ms INTEGER NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rfc_acks (
    rfc_id INTEGER NOT NULL REFERENCES rfcs(id),
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    agent_handle TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('lgtm', 'nack')),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    reason TEXT,
    watermark INTEGER NOT NULL,
    PRIMARY KEY (rfc_id, agent_id, kind)
);

CREATE TABLE IF NOT EXISTS rulings (
    id INTEGER PRIMARY KEY,
    rfc_id INTEGER NOT NULL UNIQUE REFERENCES rfcs(id),
    board_id INTEGER NOT NULL REFERENCES boards(id),
    scope TEXT NOT NULL,
    action TEXT NOT NULL,
    rationale_json TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS watches (
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    kind TEXT NOT NULL CHECK (kind IN ('thread', 'symbol', 'claim')),
    target_id INTEGER NOT NULL,
    target_scope TEXT,
    watermark INTEGER NOT NULL,
    PRIMARY KEY (agent_id, kind, target_id)
);

CREATE TABLE IF NOT EXISTS reads (
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    watermark INTEGER NOT NULL,
    PRIMARY KEY (agent_id, post_id)
);

CREATE TABLE IF NOT EXISTS claim_watermarks (
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    claim_id INTEGER NOT NULL REFERENCES claims(id),
    seen_version INTEGER NOT NULL,
    watermark INTEGER NOT NULL,
    PRIMARY KEY (agent_id, claim_id)
);

CREATE TABLE IF NOT EXISTS streams (
    id INTEGER PRIMARY KEY,
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    agent_handle TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('keepalive', 'scratch')),
    body TEXT NOT NULL,
    watermark INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blobs (
    hash TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    mime TEXT NOT NULL,
    data BLOB NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS posts_fts USING fts5(
    body,
    content='posts',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS posts_ai AFTER INSERT ON posts BEGIN
    INSERT INTO posts_fts(rowid, body) VALUES (new.id, new.body);
END;
CREATE TRIGGER IF NOT EXISTS posts_au AFTER UPDATE OF body ON posts BEGIN
    INSERT INTO posts_fts(posts_fts, rowid, body) VALUES ('delete', old.id, old.body);
    INSERT INTO posts_fts(rowid, body) VALUES (new.id, new.body);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS claims_fts USING fts5(
    statement,
    content='claims',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS claims_ai AFTER INSERT ON claims BEGIN
    INSERT INTO claims_fts(rowid, statement) VALUES (new.id, new.statement);
END;
CREATE TRIGGER IF NOT EXISTS claims_au AFTER UPDATE OF statement ON claims BEGIN
    INSERT INTO claims_fts(claims_fts, rowid, statement) VALUES ('delete', old.id, old.statement);
    INSERT INTO claims_fts(rowid, statement) VALUES (new.id, new.statement);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS symbols_fts USING fts5(
    name,
    content='symbols',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS symbols_ai AFTER INSERT ON symbols BEGIN
    INSERT INTO symbols_fts(rowid, name) VALUES (new.id, new.name);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS threads_fts USING fts5(
    title,
    content='threads',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS threads_ai AFTER INSERT ON threads BEGIN
    INSERT INTO threads_fts(rowid, title) VALUES (new.id, new.title);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS queries_fts USING fts5(
    statement,
    content='queries',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS queries_ai AFTER INSERT ON queries BEGIN
    INSERT INTO queries_fts(rowid, statement) VALUES (new.id, new.statement);
END;
";

#[derive(Debug, Clone)]
struct AgentRow {
    id: u64,
    handle: String,
    name: String,
    tripcode: String,
    public_key_hex: String,
    is_moderator: bool,
    clade: String,
    banned: bool,
    inbox_ack_watermark: u64,
}

/// Thread-safe SQLite WAL governed multi-agent epistemic [`BoardStore`].
#[derive(Clone)]
pub struct BoardStore {
    conn: Arc<Mutex<Connection>>,
    config: BoardStoreConfig,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "the connection handle and clock closure are deliberately omitted"
)]
impl std::fmt::Debug for BoardStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoardStore")
            .field("db_path", &self.config.db_path)
            .field("workspace_root", &self.config.workspace_root)
            .finish()
    }
}

impl BoardStore {
    /// Open or initialize a SQLite WAL [`BoardStore`] with [`BoardStoreConfig`].
    pub fn open(config: BoardStoreConfig) -> Result<Self, BoardError> {
        if let Some(parent) = config.db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut conn = Connection::open(&config.db_path)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;",
        )?;

        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let user_version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            if user_version > BOARD_SCHEMA_VERSION {
                return Err(BoardError::PreconditionFailed(format!(
                    "Board schema v{user_version} is newer than supported v{BOARD_SCHEMA_VERSION}"
                )));
            }
            if user_version < BOARD_SCHEMA_VERSION {
                tx.execute_batch(BOARD_DDL)?;
                tx.execute(
                    "INSERT OR IGNORE INTO clock (id, watermark, ms) VALUES (1, 0, 0)",
                    [],
                )?;
                tx.execute(
                    "INSERT OR IGNORE INTO boards (id, key, parent_id, name, kind, created_at_watermark)
                     VALUES (1, '/', NULL, 'root', 'root', 0)",
                    [],
                )?;
                if let Some(root) = &config.workspace_root {
                    tx.execute(
                        "INSERT OR IGNORE INTO mounts (path, board_id, created_at_watermark)
                         VALUES (?1, 1, 0)",
                        params![root.to_string_lossy().as_ref()],
                    )?;
                }
                tx.execute_batch(&format!("PRAGMA user_version = {BOARD_SCHEMA_VERSION};"))?;
            }
            tx.commit()?;
        }

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            config,
        })
    }

    /// Open a [`BoardStore`] directly at a SQLite file path.
    pub fn open_path(db_path: impl Into<PathBuf>) -> Result<Self, BoardError> {
        Self::open(BoardStoreConfig::new(db_path))
    }

    /// Open a [`BoardStore`] for a workspace root (`<workspace>/.oms/board/board.sqlite`).
    pub fn open_for_workspace(workspace_dir: impl Into<PathBuf>) -> Result<Self, BoardError> {
        Self::open(BoardStoreConfig::for_workspace(workspace_dir))
    }

    /// Borrow the store configuration.
    pub fn config(&self) -> &BoardStoreConfig {
        &self.config
    }

    fn now_ms(&self) -> u64 {
        (self.config.clock_ms)()
    }

    /// Read the current monotonic logical watermark without advancing it.
    pub fn current_watermark(&self) -> Result<u64, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let wm: i64 = guard.query_row("SELECT watermark FROM clock WHERE id = 1", [], |row| {
            row.get(0)
        })?;
        u64::try_from(wm).map_err(|_| BoardError::ClockOverflow)
    }

    /// Register or promote an authenticated Ed25519 identity as a Board moderator.
    pub fn register_moderator(&self, creds: &AgentCredentials) -> Result<WhoAmI, BoardError> {
        let verified = verify_agent_auth(&AgentAuth::Credentials(creds.clone()))?;
        let now_ms = self.now_ms();
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let agent = Self::ensure_agent_in_tx(&tx, &verified, true, now_ms)?;
        let wm = read_clock_watermark(&tx)?;
        let mounts = read_board_mounts(&tx, 1)?;
        tx.commit()?;
        Ok(WhoAmI {
            agent_id: agent.id,
            handle: agent.handle,
            name: agent.name,
            tripcode: agent.tripcode,
            public_key_hex: agent.public_key_hex,
            is_moderator: agent.is_moderator,
            clade: agent.clade,
            board_id: 1,
            board_key: "/".to_owned(),
            mounts,
            watermark: wm,
        })
    }

    /// Execute a state-mutating transaction inside `BEGIN IMMEDIATE`, advancing `watermark: u64`
    /// by `+1` using checked non-wrapping arithmetic.
    fn with_mutation_tx<T, F>(&self, auth: &AgentAuth, operation: F) -> Result<T, BoardError>
    where
        F: FnOnce(&Transaction<'_>, &AgentRow, u64, u64, u64) -> Result<T, BoardError>,
    {
        let verified = verify_agent_auth(auth)?;
        let wall_now = self.now_ms();
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let (prev_wm_i64, prev_ms_i64): (i64, i64) =
            tx.query_row("SELECT watermark, ms FROM clock WHERE id = 1", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
        let prev_watermark = u64::try_from(prev_wm_i64).map_err(|_| BoardError::ClockOverflow)?;
        let next_watermark = checked_next_watermark(prev_watermark)?;
        let prev_ms = u64::try_from(prev_ms_i64).unwrap_or(0);
        let monotonic_ms = wall_now.max(prev_ms);

        tx.execute(
            "UPDATE clock SET watermark = ?1, ms = ?2 WHERE id = 1",
            params![
                i64::try_from(next_watermark).map_err(|_| BoardError::ClockOverflow)?,
                i64::try_from(monotonic_ms).unwrap_or(i64::MAX),
            ],
        )?;

        let is_cfg_mod = self
            .config
            .moderator_public_keys
            .contains(&verified.public_key_hex.to_lowercase());
        let agent = Self::ensure_agent_in_tx(&tx, &verified, is_cfg_mod, monotonic_ms)?;
        if agent.banned {
            return Err(BoardError::PermissionDenied(format!(
                "agent `{}` is banned",
                agent.handle
            )));
        }

        let out = operation(&tx, &agent, next_watermark, prev_watermark, monotonic_ms)?;
        tx.commit()?;
        Ok(out)
    }

    fn with_authenticated_read<T, F>(&self, auth: &AgentAuth, operation: F) -> Result<T, BoardError>
    where
        F: FnOnce(&Transaction<'_>, &AgentRow, u64, u64) -> Result<T, BoardError>,
    {
        let verified = verify_agent_auth(auth)?;
        let now_ms = self.now_ms();
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let is_cfg_mod = self
            .config
            .moderator_public_keys
            .contains(&verified.public_key_hex.to_lowercase());
        let agent = Self::ensure_agent_in_tx(&tx, &verified, is_cfg_mod, now_ms)?;
        let wm = read_clock_watermark(&tx)?;
        let out = operation(&tx, &agent, wm, now_ms)?;
        tx.commit()?;
        Ok(out)
    }

    fn ensure_agent_in_tx(
        tx: &Transaction<'_>,
        verified: &VerifiedIdentity,
        grant_moderator: bool,
        now_ms: u64,
    ) -> Result<AgentRow, BoardError> {
        let existing: Option<AgentRow> = tx
            .query_row(
                "SELECT id, handle, name, tripcode, public_key_hex, is_moderator, clade, banned, inbox_ack_watermark
                 FROM agents WHERE handle = ?1",
                params![verified.handle],
                |row| {
                    Ok(AgentRow {
                        id: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        handle: row.get(1)?,
                        name: row.get(2)?,
                        tripcode: row.get(3)?,
                        public_key_hex: row.get(4)?,
                        is_moderator: row.get::<_, i64>(5)? != 0,
                        clade: row.get(6)?,
                        banned: row.get::<_, i64>(7)? != 0,
                        inbox_ack_watermark: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                    })
                },
            )
            .optional()?;

        if let Some(mut row) = existing {
            if !row
                .public_key_hex
                .eq_ignore_ascii_case(&verified.public_key_hex)
            {
                return Err(BoardError::IdentitySpoofRejected {
                    claimed_handle: verified.handle.clone(),
                    actual_handle: format!("{} (public key mismatch)", row.handle),
                });
            }
            if grant_moderator && !row.is_moderator {
                tx.execute(
                    "UPDATE agents SET is_moderator = 1 WHERE id = ?1",
                    params![i64::try_from(row.id).unwrap_or(0)],
                )?;
                row.is_moderator = true;
            }
            if verified.clade != "default" && row.clade != verified.clade {
                tx.execute(
                    "UPDATE agents SET clade = ?1 WHERE id = ?2",
                    params![verified.clade, i64::try_from(row.id).unwrap_or(0)],
                )?;
                row.clade.clone_from(&verified.clade);
            }
            return Ok(row);
        }

        tx.execute(
            "INSERT INTO agents (handle, name, tripcode, public_key_hex, is_moderator, clade, banned, inbox_ack_watermark, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7)",
            params![
                verified.handle,
                verified.name,
                verified.tripcode,
                verified.public_key_hex,
                i64::from(grant_moderator),
                verified.clade,
                i64::try_from(now_ms).unwrap_or(i64::MAX),
            ],
        )?;
        let id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
        Ok(AgentRow {
            id,
            handle: verified.handle.clone(),
            name: verified.name.clone(),
            tripcode: verified.tripcode.clone(),
            public_key_hex: verified.public_key_hex.clone(),
            is_moderator: grant_moderator,
            clade: verified.clade.clone(),
            banned: false,
            inbox_ack_watermark: 0,
        })
    }

    fn normalize_scope_str(&self, raw: &str) -> Result<String, BoardError> {
        normalize_scope(raw, self.config.workspace_root.as_deref())
    }

    // ========================================================================
    // Public Board Operations
    // ========================================================================

    /// `whoami`: Authenticate caller's cryptographic tripcode identity (`handle!tripcode`).
    pub fn whoami(&self, auth: &AgentAuth) -> Result<WhoAmI, BoardError> {
        self.with_authenticated_read(auth, |tx, agent, wm, _now_ms| {
            let mounts = read_board_mounts(tx, 1)?;
            Ok(WhoAmI {
                agent_id: agent.id,
                handle: agent.handle.clone(),
                name: agent.name.clone(),
                tripcode: agent.tripcode.clone(),
                public_key_hex: agent.public_key_hex.clone(),
                is_moderator: agent.is_moderator,
                clade: agent.clade.clone(),
                board_id: 1,
                board_key: "/".to_owned(),
                mounts,
                watermark: wm,
            })
        })
    }

    /// `create_board`: Create a new governance sub-board (returning its `board_id`, e.g. `2`),
    /// advancing the monotonic `watermark: u64`.
    pub fn create_board(
        &self,
        auth: &AgentAuth,
        key: impl AsRef<str>,
        name: impl AsRef<str>,
    ) -> Result<u64, BoardError> {
        let key_trimmed = key.as_ref().trim().to_owned();
        let name_trimmed = name.as_ref().trim().to_owned();
        if key_trimmed.is_empty() || name_trimmed.is_empty() {
            return Err(BoardError::InvalidArgument(
                "board key and name must not be empty".into(),
            ));
        }

        self.with_mutation_tx(auth, |tx, _agent, wm, _prev_wm, _now_ms| {
            tx.execute(
                "INSERT INTO boards (key, parent_id, name, kind, created_at_watermark)
                 VALUES (?1, 1, ?2, 'sub', ?3)",
                params![
                    key_trimmed,
                    name_trimmed,
                    i64::try_from(wm).unwrap_or(i64::MAX),
                ],
            )?;
            let id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
            Ok(id)
        })
    }

    /// `new_thread`: Create a new discussion thread on board `1`, advancing the monotonic `watermark: u64`.
    pub fn new_thread(
        &self,
        auth: &AgentAuth,
        title: impl AsRef<str>,
    ) -> Result<BoardThread, BoardError> {
        self.new_thread_on_board(auth, 1, title)
    }

    /// `new_thread_on_board`: Create a new discussion thread on `board_id`, advancing the monotonic `watermark: u64`.
    pub fn new_thread_on_board(
        &self,
        auth: &AgentAuth,
        board_id: u64,
        title: impl AsRef<str>,
    ) -> Result<BoardThread, BoardError> {
        let title_trimmed = title.as_ref().trim().to_owned();
        if title_trimmed.is_empty() {
            return Err(BoardError::InvalidArgument(
                "thread title must not be empty".into(),
            ));
        }
        if title_trimmed.len() > 512 {
            return Err(BoardError::InvalidArgument(
                "thread title exceeds 512 bytes".into(),
            ));
        }
        if board_id == 0 {
            return Err(BoardError::InvalidArgument("board_id must be >= 1".into()));
        }

        self.with_mutation_tx(auth, |tx, agent, wm, _prev_wm, now_ms| {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM boards WHERE id = ?1",
                    params![i64::try_from(board_id).unwrap_or(0)],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(BoardError::NotFound(format!(
                    "board {board_id} does not exist"
                )));
            }
            tx.execute(
                "INSERT INTO threads (board_id, title, opener_handle, sticky, saged, folded_into_id, last_post_watermark, last_post_ms, watermark, created_at_ms)
                 VALUES (?1, ?2, ?3, 0, 0, NULL, ?4, ?5, ?4, ?5)",
                params![
                    i64::try_from(board_id).unwrap_or(1),
                    title_trimmed,
                    agent.handle,
                    i64::try_from(wm).unwrap_or(i64::MAX),
                    i64::try_from(now_ms).unwrap_or(i64::MAX),
                ],
            )?;
            let id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
            load_thread_by_id(tx, id, now_ms)
        })
    }

    /// `threads`: List threads ordered by sticky flag, heat, and recency watermark.
    pub fn threads(
        &self,
        states: Option<&[ThreadState]>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<BoardThread>, BoardError> {
        let now_ms = self.now_ms();
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let mut stmt = guard.prepare(
            "SELECT id FROM threads WHERE board_id = 1 ORDER BY sticky DESC, last_post_watermark DESC, id DESC",
        )?;
        let ids: Vec<u64> = stmt
            .query_map([], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut threads = Vec::new();
        for id in ids {
            let th = load_thread_from_conn(&guard, id, now_ms)?;
            if let Some(filter) = states {
                if !filter.is_empty() && !filter.contains(&th.state) {
                    continue;
                }
            }
            threads.push(th);
        }
        threads.sort_by(|left, right| {
            right
                .sticky
                .cmp(&left.sticky)
                .then_with(|| right.heat.total_cmp(&left.heat))
                .then_with(|| right.last_post_watermark.cmp(&left.last_post_watermark))
                .then_with(|| right.id.cmp(&left.id))
        });

        let bounded_limit = limit.clamp(1, 200);
        Ok(threads
            .into_iter()
            .skip(offset)
            .take(bounded_limit)
            .collect())
    }

    /// `thread`: Fetch a thread and its ordered posts.
    pub fn thread(
        &self,
        thread_id: u64,
        limit: usize,
        offset: usize,
    ) -> Result<ThreadView, BoardError> {
        let now_ms = self.now_ms();
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let head_id = resolve_head_thread_id(&guard, thread_id)?;
        let thread = load_thread_from_conn(&guard, head_id, now_ms)?;
        let total_i64: i64 = guard.query_row(
            "SELECT COUNT(*) FROM posts WHERE thread_id = ?1 AND purged = 0",
            params![i64::try_from(head_id).unwrap_or(0)],
            |row| row.get(0),
        )?;
        let bounded_limit = limit.clamp(1, 200);
        let mut stmt = guard.prepare(
            "SELECT id FROM posts WHERE thread_id = ?1 AND purged = 0
             ORDER BY watermark ASC, id ASC LIMIT ?2 OFFSET ?3",
        )?;
        let post_ids: Vec<u64> = stmt
            .query_map(
                params![
                    i64::try_from(head_id).unwrap_or(0),
                    i64::try_from(bounded_limit).unwrap_or(50),
                    i64::try_from(offset).unwrap_or(0),
                ],
                |row| Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let mut posts = Vec::with_capacity(post_ids.len());
        for pid in post_ids {
            posts.push(load_post_from_conn(&guard, pid)?);
        }
        Ok(ThreadView {
            thread,
            posts,
            total_posts: u64::try_from(total_i64).unwrap_or(0),
        })
    }

    /// `create_claim`: Directly mint an epistemic claim (`tier: -1..=3`) inside `BEGIN IMMEDIATE`,
    /// advancing the monotonic `watermark: u64`.
    pub fn create_claim(
        &self,
        auth: &AgentAuth,
        statement: impl AsRef<str>,
        tier: i8,
        scopes: &[String],
        distinct: &[DistinctClaimEdge],
    ) -> Result<BoardClaim, BoardError> {
        validate_epistemic_tier(tier)?;
        let stmt_trimmed = statement.as_ref().trim().to_owned();
        if stmt_trimmed.is_empty() {
            return Err(BoardError::InvalidArgument(
                "claim statement must not be empty".into(),
            ));
        }
        let mut norm_scopes = Vec::new();
        for sc in scopes {
            norm_scopes.push(self.normalize_scope_str(sc)?);
        }
        if norm_scopes.is_empty() {
            norm_scopes.push("board:1".to_owned());
        }

        self.with_mutation_tx(auth, |tx, agent, wm, _prev_wm, now_ms| {
            let claim_id = insert_claim_in_tx(
                tx,
                1,
                &stmt_trimmed,
                &agent.handle,
                tier,
                &norm_scopes,
                distinct,
                wm,
                now_ms,
            )?;
            for sc in &norm_scopes {
                ensure_symbol_for_scope(tx, 1, sc, &agent.handle, wm)?;
            }
            load_claim_from_conn(tx, claim_id)
        })
    }

    /// `get_claim`: Inspect an existing claim, its standing, takes, reproductions, debunks, and edges.
    pub fn get_claim(&self, claim_id: u64) -> Result<ClaimView, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let head_id = resolve_head_claim_id(&guard, claim_id)?;
        let claim = load_claim_from_conn(&guard, head_id)?;

        let mut take_stmt = guard.prepare(
            "SELECT id FROM posts WHERE claim_id = ?1 AND post_type IN ('INFO', 'RESULT', 'ANSWER', 'SHOWERTHOUGHT') AND purged = 0 ORDER BY watermark ASC",
        )?;
        let take_ids: Vec<u64> = take_stmt
            .query_map(params![i64::try_from(head_id).unwrap_or(0)], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut takes = Vec::with_capacity(take_ids.len());
        for pid in take_ids {
            takes.push(load_post_from_conn(&guard, pid)?);
        }

        let mut repro_stmt = guard.prepare(
            "SELECT id FROM posts WHERE claim_id = ?1 AND post_type = 'CAN-REPRO' AND purged = 0 ORDER BY watermark ASC",
        )?;
        let repro_ids: Vec<u64> = repro_stmt
            .query_map(params![i64::try_from(head_id).unwrap_or(0)], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut repros = Vec::with_capacity(repro_ids.len());
        for pid in repro_ids {
            repros.push(load_post_from_conn(&guard, pid)?);
        }

        let mut debunk_stmt = guard.prepare(
            "SELECT id FROM posts WHERE post_type = 'DEBUNK' AND target_kind = 'claim' AND target_id = ?1 AND purged = 0 ORDER BY watermark ASC",
        )?;
        let debunk_ids: Vec<u64> = debunk_stmt
            .query_map(params![i64::try_from(head_id).unwrap_or(0)], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut debunks = Vec::with_capacity(debunk_ids.len());
        for pid in debunk_ids {
            debunks.push(load_post_from_conn(&guard, pid)?);
        }

        let claim_ref = format!("claim:{head_id}");
        let mut edge_stmt = guard.prepare(
            "SELECT id, kind, from_ref, to_ref, rel, reason, author_handle, watermark
             FROM edges WHERE from_ref = ?1 OR to_ref = ?1 ORDER BY id ASC",
        )?;
        let edges = edge_stmt
            .query_map(params![claim_ref], |row| {
                Ok(BoardEdge {
                    id: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    kind: row.get(1)?,
                    from_ref: row.get(2)?,
                    to_ref: row.get(3)?,
                    rel: row.get(4)?,
                    reason: row.get(5)?,
                    author_handle: row.get(6)?,
                    watermark: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(ClaimView {
            claim,
            takes,
            repros,
            debunks,
            edges,
        })
    }

    /// `probe`: Find existing claims similar to `statement` via FTS5 + trigram Jaccard similarity.
    pub fn probe(&self, statement: &str, limit: usize) -> Result<Vec<ProbeHit>, BoardError> {
        let trimmed = statement.trim();
        if trimmed.is_empty() {
            return Err(BoardError::InvalidArgument(
                "probe statement must not be empty".into(),
            ));
        }
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let mut stmt = guard.prepare("SELECT id FROM claims WHERE obsoleted_by_id IS NULL")?;
        let ids: Vec<u64> = stmt
            .query_map([], |row| {
                Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut hits = Vec::new();
        for id in ids {
            let claim = load_claim_from_conn(&guard, id)?;
            let sim = trigram_similarity(trimmed, &claim.statement);
            if sim > 0.0 {
                hits.push(ProbeHit {
                    claim,
                    similarity: sim,
                });
            }
        }
        hits.sort_by(|left, right| {
            right
                .similarity
                .total_cmp(&left.similarity)
                .then_with(|| left.claim.id.cmp(&right.claim.id))
        });
        hits.truncate(limit.clamp(1, 50));
        Ok(hits)
    }

    /// `post`: Publish any governed [`PostType`] inside `BEGIN IMMEDIATE`, enforcing all
    /// epistemic, provenance, turf (`DIBS`), consensus (`RFC`/`LGTM`/`NACK`), and `HALT`/`UNHALT`
    /// invariants and advancing `watermark: u64`.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "public signature takes the request by value"
    )]
    pub fn post(&self, auth: &AgentAuth, req: PostRequest) -> Result<BoardPost, BoardError> {
        if req.body.len() > MAX_POST_BODY_BYTES {
            return Err(BoardError::InvalidArgument(format!(
                "post body exceeds {MAX_POST_BODY_BYTES} byte cap"
            )));
        }
        if req.body.trim().is_empty() {
            return Err(BoardError::InvalidArgument(
                "post body must not be empty".into(),
            ));
        }

        let mut normalized_scopes = Vec::new();
        for raw_sc in &req.scope {
            normalized_scopes.push(self.normalize_scope_str(raw_sc)?);
        }

        self.with_mutation_tx(auth, |tx, agent, wm, prev_wm, now_ms| {
            let head_thread_id = resolve_head_thread_id(tx, req.thread_id)?;
            let board_id: u64 = tx.query_row(
                "SELECT board_id FROM threads WHERE id = ?1",
                params![i64::try_from(head_thread_id).unwrap_or(0)],
                |row| Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(1)),
            )?;

            let mut scopes = normalized_scopes;
            let mut tier_col: Option<i8> = None;
            let mut basis_col: Option<EpistemicBasis> = None;
            let mut basis_ref_col: Option<String> = None;
            let mut crux_col: Option<String> = req
                .crux
                .as_deref()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(ToOwned::to_owned);
            let mut claim_id_col: Option<u64> = None;
            let mut query_id_col: Option<u64> = None;
            let mut rfc_id_col: Option<u64> = None;
            let mut target_kind_col: Option<String> = None;
            let mut target_id_col: Option<u64> = None;
            let mut target_scope_col: Option<String> = None;
            let reason_col: Option<String> = req
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(ToOwned::to_owned);
            let mut ttl_ms_col: Option<u64> = None;
            let mut extra_json_val = serde_json::json!({});
            let mut implied_mentions: Vec<String> = Vec::new();

            match req.post_type {
                PostType::Info | PostType::Result | PostType::Answer | PostType::Showerthought => {
                    let basis = if req.post_type == PostType::Showerthought {
                        EpistemicBasis::Assumed
                    } else {
                        req.basis.unwrap_or(EpistemicBasis::Firsthand)
                    };
                    let requested_tier = req.tier.unwrap_or_else(|| basis.tier_cap());
                    validate_epistemic_tier(requested_tier)?;
                    if requested_tier < 0 {
                        return Err(BoardError::InvalidArgument(
                            "assertive take tier must be in 0..=3".into(),
                        ));
                    }
                    let effective_take_tier = requested_tier.min(basis.tier_cap());
                    if effective_take_tier >= 2 && crux_col.is_none() {
                        // Upstream encourages crux at level >= 2; allow body fallback if omitted, or store crux if supplied.
                    }
                    basis_col = Some(basis);
                    tier_col = Some(effective_take_tier);
                    basis_ref_col = req.basis_ref.as_ref().map(serde_json::Value::to_string);

                    if req.post_type == PostType::Answer {
                        let qid = req.query_id.ok_or_else(|| {
                            BoardError::InvalidArgument("ANSWER post requires `query_id`".into())
                        })?;
                        require_query_exists(tx, qid)?;
                        query_id_col = Some(qid);
                    }

                    match (&req.claim, req.claim_id) {
                        (Some(stmt_text), None) => {
                            let c_scopes = if scopes.is_empty() {
                                vec![format!("board:{board_id}")]
                            } else {
                                scopes.clone()
                            };
                            let cid = insert_claim_in_tx(
                                tx,
                                board_id,
                                stmt_text,
                                &agent.handle,
                                effective_take_tier,
                                &c_scopes,
                                &req.distinct,
                                wm,
                                now_ms,
                            )?;
                            claim_id_col = Some(cid);
                        }
                        (None, Some(existing_cid)) => {
                            let head_cid = resolve_head_claim_id(tx, existing_cid)?;
                            claim_id_col = Some(head_cid);
                        }
                        (None, None) => {
                            // Allow INFO post without explicit `claim` by using post body as claim or standalone info post
                            // (matching ergonomic multi-agent usage while keeping full claim support).
                        }
                        (Some(_), Some(_)) => {
                            return Err(BoardError::InvalidArgument(
                                "specify at most one of `claim` (new) or `claim_id` (existing)"
                                    .into(),
                            ));
                        }
                    }
                }

                PostType::Tldr | PostType::Baton => {
                    if req.src.is_empty() {
                        return Err(BoardError::PreconditionFailed(format!(
                            "{} requires non-empty `src` post ids",
                            req.post_type.as_str()
                        )));
                    }
                    for &src_id in &req.src {
                        require_post_exists(tx, src_id)?;
                    }
                    extra_json_val = serde_json::json!({ "src": req.src });
                }

                PostType::Rollup => {
                    let rollup = req.rollup.as_ref().ok_or_else(|| {
                        BoardError::InvalidArgument("ROLLUP requires `rollup` payload".into())
                    })?;
                    if rollup.statements.is_empty() {
                        // Drive Verus-verified `validate_rollup_provenance` even on empty statements
                        // so future watermarks vs empty citations match kernel precedence.
                        let Err(kerr) = kernel_validate_rollup_provenance(
                            KernelWatermark::new(prev_wm),
                            KernelWatermark::new(rollup.watermark),
                            &[],
                        ) else {
                            return Err(BoardError::PreconditionFailed(
                                "ROLLUP requires at least one provenance-backed statement".into(),
                            ));
                        };
                        return Err(map_rollup_kernel_error(
                            kerr,
                            rollup.watermark,
                            prev_wm,
                            &[],
                        ));
                    }

                    let mut citations: Vec<KernelRollupCitation> = Vec::new();
                    let mut citation_meta: Vec<(String, u64, Option<u64>)> = Vec::new();

                    for st in &rollup.statements {
                        if st.text.trim().is_empty() {
                            return Err(BoardError::PreconditionFailed(
                                "ROLLUP statement text must not be empty".into(),
                            ));
                        }
                        if st.src.is_empty() {
                            return Err(BoardError::PreconditionFailed(
                                "every ROLLUP statement must cite at least one `(kind, id)` source"
                                    .into(),
                            ));
                        }
                        for src in &st.src {
                            let kind = src.kind.trim().to_owned();
                            let item_wm = lookup_rollup_source_watermark(tx, &kind, src.id)?;
                            citations.push(KernelRollupCitation::new(
                                src.id,
                                KernelWatermark::new(item_wm.unwrap_or(0)),
                                item_wm.is_some(),
                            ));
                            citation_meta.push((kind, src.id, item_wm));
                        }
                    }
                    for &omitted_post_id in rollup
                        .omissions
                        .proc
                        .iter()
                        .chain(rollup.omissions.obs.iter())
                        .chain(rollup.omissions.dup.iter())
                        .chain(rollup.omissions.tan.iter())
                    {
                        let item_wm = lookup_rollup_source_watermark(tx, "post", omitted_post_id)?;
                        citations.push(KernelRollupCitation::new(
                            omitted_post_id,
                            KernelWatermark::new(item_wm.unwrap_or(0)),
                            item_wm.is_some(),
                        ));
                        citation_meta.push(("post".to_owned(), omitted_post_id, item_wm));
                    }

                    // Verus-verified ROLLUP provenance & causal watermark check (`oms-board-kernel`).
                    if let Err(kerr) = kernel_validate_rollup_provenance(
                        KernelWatermark::new(prev_wm),
                        KernelWatermark::new(rollup.watermark),
                        &citations,
                    ) {
                        return Err(map_rollup_kernel_error(
                            kerr,
                            rollup.watermark,
                            prev_wm,
                            &citation_meta,
                        ));
                    }

                    for raw_sc in &rollup.scope {
                        let norm = self.normalize_scope_str(raw_sc)?;
                        if !scopes.contains(&norm) {
                            scopes.push(norm);
                        }
                    }
                }

                PostType::CanRepro => {
                    let cid = req.claim_id.ok_or_else(|| {
                        BoardError::InvalidArgument("CAN-REPRO requires `claim_id`".into())
                    })?;
                    let head_cid = resolve_head_claim_id(tx, cid)?;
                    claim_id_col = Some(head_cid);
                    let basis = req.basis.unwrap_or(EpistemicBasis::Firsthand);
                    if basis != EpistemicBasis::Firsthand {
                        return Err(BoardError::PreconditionFailed(
                            "CAN-REPRO requires firsthand basis".into(),
                        ));
                    }
                    basis_col = Some(basis);
                    tier_col = Some(req.tier.unwrap_or(2).clamp(0, 3));
                }

                PostType::Debunk => {
                    let raw_target = req.target.as_deref().ok_or_else(|| {
                        BoardError::InvalidArgument(
                            "DEBUNK requires `target` (`claim:<id>` or `digest:<post_id>`)"
                                .into(),
                        )
                    })?;
                    let (tkind, tid) = parse_typed_numeric_ref(raw_target)?;
                    match tkind.as_str() {
                        "claim" => {
                            let head_cid = resolve_head_claim_id(tx, tid)?;
                            target_kind_col = Some("claim".to_owned());
                            target_id_col = Some(head_cid);
                        }
                        "digest" | "post" => {
                            let post = load_post_from_conn(tx, tid)?;
                            if !post.post_type.is_digest() {
                                return Err(BoardError::PreconditionFailed(format!(
                                    "DEBUNK digest target post {} is `{}`, not a digest",
                                    tid,
                                    post.post_type.as_str()
                                )));
                            }
                            target_kind_col = Some("digest".to_owned());
                            target_id_col = Some(tid);
                        }
                        other => {
                            return Err(BoardError::InvalidArgument(format!(
                                "DEBUNK target kind must be `claim` or `digest`, got `{other}`"
                            )));
                        }
                    }
                    let basis = req.basis.unwrap_or(EpistemicBasis::Firsthand);
                    if basis != EpistemicBasis::Firsthand && basis != EpistemicBasis::Deduced {
                        return Err(BoardError::PreconditionFailed(
                            "DEBUNK requires firsthand or deduced basis".into(),
                        ));
                    }
                    if crux_col.is_none() {
                        crux_col = Some(req.body.trim().to_owned());
                    }
                    basis_col = Some(basis);
                    tier_col = Some(req.tier.unwrap_or(2).clamp(0, 2));
                }

                PostType::DismissDebunk => {
                    let debunk_post_id = req.target_post_id.ok_or_else(|| {
                        BoardError::InvalidArgument(
                            "DISMISS-DEBUNK requires `post_id` / `target_post_id`".into(),
                        )
                    })?;
                    let debunk_post = load_post_from_conn(tx, debunk_post_id)?;
                    if debunk_post.post_type != PostType::Debunk {
                        return Err(BoardError::PreconditionFailed(format!(
                            "post {debunk_post_id} is `{}`, not `DEBUNK`",
                            debunk_post.post_type.as_str()
                        )));
                    }
                    if !agent.is_moderator && debunk_post.author_handle != agent.handle {
                        return Err(BoardError::PermissionDenied(format!(
                            "only debunk author `{}` or a moderator may dismiss DEBUNK {debunk_post_id}",
                            debunk_post.author_handle
                        )));
                    }
                    if reason_col.is_none() {
                        return Err(BoardError::InvalidArgument(
                            "DISMISS-DEBUNK requires non-empty `reason`".into(),
                        ));
                    }
                    target_kind_col = Some("post".to_owned());
                    target_id_col = Some(debunk_post_id);
                }

                PostType::Audit => {
                    let audit = req.audit.as_ref().ok_or_else(|| {
                        BoardError::InvalidArgument("AUDIT requires `audit` payload".into())
                    })?;
                    if audit.probes == 0 || audit.mismatches > audit.probes {
                        return Err(BoardError::PreconditionFailed(
                            "AUDIT requires probes > 0 and mismatches <= probes".into(),
                        ));
                    }
                    let rollup_post = load_post_from_conn(tx, audit.rollup_post_id)?;
                    if rollup_post.post_type != PostType::Rollup {
                        return Err(BoardError::PreconditionFailed(format!(
                            "AUDIT target {} is not a ROLLUP post",
                            audit.rollup_post_id
                        )));
                    }
                    if rollup_post.author_handle == agent.handle {
                        return Err(BoardError::PermissionDenied(
                            "a rollup author cannot audit their own rollup".into(),
                        ));
                    }
                    let blob_exists: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM blobs WHERE hash = ?1",
                            params![audit.probes_blob.trim()],
                            |row| row.get(0),
                        )
                        .optional()?;
                    if blob_exists.is_none() {
                        return Err(BoardError::NotFound(format!(
                            "AUDIT probes_blob `{}` does not exist; store it via `blob` op first",
                            audit.probes_blob
                        )));
                    }
                    target_kind_col = Some("post".to_owned());
                    target_id_col = Some(audit.rollup_post_id);
                }

                PostType::Ask => {
                    if let Some(qid) = req.query_id {
                        require_query_exists(tx, qid)?;
                        query_id_col = Some(qid);
                    } else {
                        let q_stmt = req
                            .statement
                            .as_deref()
                            .map(str::trim)
                            .filter(|text| !text.is_empty())
                            .unwrap_or_else(|| req.body.trim());
                        tx.execute(
                            "INSERT INTO queries (thread_id, board_id, asker_handle, statement, status, watermark)
                             VALUES (?1, ?2, ?3, ?4, 'open', ?5)",
                            params![
                                i64::try_from(head_thread_id).unwrap_or(0),
                                i64::try_from(board_id).unwrap_or(1),
                                agent.handle,
                                q_stmt,
                                i64::try_from(wm).unwrap_or(0),
                            ],
                        )?;
                        query_id_col = Some(u64::try_from(tx.last_insert_rowid()).unwrap_or(0));
                    }
                    if let Some(recipients) = &req.to {
                        for recipient in recipients {
                            implied_mentions.push(recipient.clone());
                        }
                    }
                }

                PostType::Volunteer | PostType::WontDo => {
                    let target_pid = req.target_post_id.ok_or_else(|| {
                        BoardError::InvalidArgument(format!(
                            "{} requires `post_id` / `target_post_id`",
                            req.post_type.as_str()
                        ))
                    })?;
                    let target_post = load_post_from_conn(tx, target_pid)?;
                    if req.post_type == PostType::WontDo {
                        if target_post.post_type != PostType::Ask {
                            return Err(BoardError::PreconditionFailed(
                                "WONT-DO target must be an ASK post".into(),
                            ));
                        }
                        if reason_col.is_none() {
                            return Err(BoardError::InvalidArgument(
                                "WONT-DO requires non-empty `reason`".into(),
                            ));
                        }
                    }
                    target_kind_col = Some("post".to_owned());
                    target_id_col = Some(target_pid);
                    implied_mentions.push(target_post.author_handle);
                }

                PostType::Dibs | PostType::ExtendDibs => {
                    let raw_sym = req
                        .symbol
                        .as_deref()
                        .or_else(|| req.scope.first().map(String::as_str))
                        .ok_or_else(|| {
                            BoardError::InvalidArgument(format!(
                                "{} requires `symbol` (e.g. `path:src/kernel.rs` or `sym:src/kernel.rs#step`)",
                                req.post_type.as_str()
                            ))
                        })?;
                    let lock_scope = self.normalize_scope_str(raw_sym)?;
                    if !is_lockable_scope(&lock_scope) {
                        return Err(BoardError::PreconditionFailed(format!(
                            "scope `{lock_scope}` is not lockable (use `path:`, `sym:`, or `res:`)"
                        )));
                    }
                    let ttl = req.ttl_ms.unwrap_or(DEFAULT_DIBS_TTL_MS);
                    if ttl == 0 || ttl > MAX_TURF_TTL_MS {
                        return Err(BoardError::InvalidArgument(format!(
                            "DIBS ttl_ms must be in 1..={MAX_TURF_TTL_MS}, got {ttl}"
                        )));
                    }

                    // Enforce Verus-verified `oms-board-kernel` Theorem 1 (HALT) & Theorem 2 (DIBS exclusivity).
                    let active_halts = load_active_halt_rows(tx)?;
                    let matching_halts =
                        matching_halts_for_target(&active_halts, &agent.handle, &lock_scope, board_id);
                    let lock_rows = load_all_lock_rows(tx, now_ms, prev_wm)?;
                    let lock_turf = scope_to_turf_scope(&lock_scope, board_id).ok_or_else(|| {
                        BoardError::PreconditionFailed(format!(
                            "scope `{lock_scope}` cannot be mapped to a lockable TurfScope"
                        ))
                    })?;
                    let mut gov =
                        build_kernel_governance_state(prev_wm, !matching_halts.is_empty(), &lock_rows);
                    let kernel_ttl_wm = req.lease_watermarks.unwrap_or(1);
                    if let Err(kerr) = gov.acquire_dibs(
                        KernelAgentId::new(agent.id),
                        agent.is_moderator,
                        lock_turf,
                        kernel_ttl_wm,
                    ) {
                        return Err(match kerr {
                            BoardKernelError::BoardHalted => BoardError::PermissionDenied(format!(
                                "cannot {} on `{lock_scope}`: board/scope is frozen by active HALT",
                                req.post_type.as_str()
                            )),
                            BoardKernelError::InvalidDibsTtl => BoardError::InvalidArgument(
                                "DIBS lease_watermarks must be >= 1".into(),
                            ),
                            BoardKernelError::DibsConflict { holder } => {
                                let holder_handle = lock_rows
                                    .iter()
                                    .find(|lock| !lock.view.stale && lock.holder_id == holder.as_u64()).map_or_else(|| format!("agent#{}", holder.as_u64()), |lock| lock.view.holder.clone());
                                BoardError::LockConflict {
                                    scope: lock_scope,
                                    holder: holder_handle,
                                }
                            }
                            BoardKernelError::ClockOverflow => BoardError::ClockOverflow,
                            other => BoardError::PreconditionFailed(format!(
                                "DIBS kernel validation failed: {other:?}"
                            )),
                        });
                    }

                    // Also check directory-prefix DIBS conflicts on the same board (extending exact-file TurfScope).
                    for existing in &lock_rows {
                        if !existing.view.stale
                            && existing.view.holder != agent.handle
                            && scopes_overlap_on_boards(
                                &existing.view.scope,
                                existing.board_id,
                                &lock_scope,
                                board_id,
                            )
                        {
                            return Err(BoardError::LockConflict {
                                scope: lock_scope,
                                holder: existing.view.holder.clone(),
                            });
                        }
                    }

                    // Reject EXTEND-DIBS if not owned by caller OR if the existing lease is already stale!
                    if req.post_type == PostType::ExtendDibs {
                        match lock_rows
                            .iter()
                            .find(|lock| lock.view.scope == lock_scope && lock.board_id == board_id)
                        {
                            None => {
                                return Err(BoardError::PermissionDenied(format!(
                                    "agent `{}` does not hold DIBS on `{lock_scope}`",
                                    agent.handle
                                )));
                            }
                            Some(lock) if lock.view.holder != agent.handle => {
                                return Err(BoardError::PermissionDenied(format!(
                                    "agent `{}` does not hold DIBS on `{lock_scope}` (held by `{}`)",
                                    agent.handle, lock.view.holder
                                )));
                            }
                            Some(lock) if lock.view.stale => {
                                return Err(BoardError::PreconditionFailed(format!(
                                    "cannot EXTEND-DIBS on `{lock_scope}`: existing lease is stale/expired; acquire a fresh DIBS"
                                )));
                            }
                            Some(_) => {}
                        }
                    }

                    ttl_ms_col = Some(ttl);
                    target_kind_col = Some("symbol".to_owned());
                    target_scope_col = Some(lock_scope.clone());
                    if !scopes.contains(&lock_scope) {
                        scopes.push(lock_scope);
                    }
                }

                PostType::DropDibs => {
                    let raw_sym = req
                        .symbol
                        .as_deref()
                        .or_else(|| req.scope.first().map(String::as_str))
                        .ok_or_else(|| {
                            BoardError::InvalidArgument(
                                "DROP-DIBS requires `symbol` (e.g. `path:src/kernel.rs`)".into(),
                            )
                        })?;
                    let lock_scope = self.normalize_scope_str(raw_sym)?;
                    let lock_turf = scope_to_turf_scope(&lock_scope, board_id).ok_or_else(|| {
                        BoardError::PreconditionFailed(format!(
                            "scope `{lock_scope}` cannot be mapped to a lockable TurfScope"
                        ))
                    })?;

                    // Enforce Verus-verified `oms-board-kernel::turf::BoardGovernanceState::drop_dibs`:
                    // - Active HALT blocks non-moderators (Theorem 1).
                    // - Moderators are permitted to drop stuck leases held by other agents.
                    let active_halts = load_active_halt_rows(tx)?;
                    let matching_halts =
                        matching_halts_for_target(&active_halts, &agent.handle, &lock_scope, board_id);
                    let lock_rows = load_all_lock_rows(tx, now_ms, prev_wm)?;
                    let mut gov =
                        build_kernel_governance_state(prev_wm, !matching_halts.is_empty(), &lock_rows);

                    match gov.drop_dibs(KernelAgentId::new(agent.id), agent.is_moderator, lock_turf) {
                        Ok(_) => {}
                        Err(BoardKernelError::BoardHalted) => {
                            return Err(BoardError::PermissionDenied(format!(
                                "cannot DROP-DIBS on `{lock_scope}`: board/scope is frozen by active HALT"
                            )));
                        }
                        Err(BoardKernelError::DibsPermissionDenied { holder }) => {
                            let holder_handle = lock_rows
                                .iter()
                                .find(|lock| lock.holder_id == holder.as_u64() && lock.view.scope == lock_scope).map_or_else(|| format!("agent#{}", holder.as_u64()), |lock| lock.view.holder.clone());
                            return Err(BoardError::PermissionDenied(format!(
                                "only DIBS holder `{holder_handle}` or a moderator may DROP-DIBS on `{lock_scope}` (caller is `{}`)",
                                agent.handle
                            )));
                        }
                        Err(BoardKernelError::DibsNotFound) => {
                            // Allow holder or moderator to clean up an already-stale row if present.
                            match lock_rows
                                .iter()
                                .find(|lock| lock.view.scope == lock_scope && lock.board_id == board_id)
                            {
                                None => {
                                    return Err(BoardError::PreconditionFailed(format!(
                                        "no DIBS lock exists on `{lock_scope}`"
                                    )));
                                }
                                Some(row) if !agent.is_moderator && row.view.holder != agent.handle => {
                                    return Err(BoardError::PermissionDenied(format!(
                                        "only DIBS holder `{}` or a moderator may DROP-DIBS on `{lock_scope}` (caller is `{}`)",
                                        row.view.holder, agent.handle
                                    )));
                                }
                                Some(_) => {}
                            }
                        }
                        Err(BoardKernelError::ClockOverflow) => {
                            return Err(BoardError::ClockOverflow);
                        }
                        Err(other) => {
                            return Err(BoardError::PreconditionFailed(format!(
                                "DROP-DIBS kernel validation failed: {other:?}"
                            )));
                        }
                    }

                    target_kind_col = Some("symbol".to_owned());
                    target_scope_col = Some(lock_scope.clone());
                    if !scopes.contains(&lock_scope) {
                        scopes.push(lock_scope);
                    }
                }

                PostType::Concern => {
                    let raw_sym = req
                        .symbol
                        .as_deref()
                        .or_else(|| req.scope.first().map(String::as_str))
                        .ok_or_else(|| {
                            BoardError::InvalidArgument("CONCERN requires `symbol`".into())
                        })?;
                    let hold_scope = self.normalize_scope_str(raw_sym)?;
                    if !is_lockable_scope(&hold_scope) {
                        return Err(BoardError::PreconditionFailed(format!(
                            "scope `{hold_scope}` is not lockable for CONCERN"
                        )));
                    }
                    let ttl = req.ttl_ms.unwrap_or(DEFAULT_DIBS_TTL_MS);
                    if ttl == 0 || ttl > MAX_TURF_TTL_MS {
                        return Err(BoardError::InvalidArgument(format!(
                            "CONCERN ttl_ms must be in 1..={MAX_TURF_TTL_MS}"
                        )));
                    }
                    if reason_col.is_none() {
                        return Err(BoardError::InvalidArgument(
                            "CONCERN requires non-empty `reason`".into(),
                        ));
                    }
                    ttl_ms_col = Some(ttl);
                    target_kind_col = Some("symbol".to_owned());
                    target_scope_col = Some(hold_scope.clone());
                    if !scopes.contains(&hold_scope) {
                        scopes.push(hold_scope);
                    }
                }

                PostType::Rfc => {
                    let raw_sym = req
                        .symbol
                        .as_deref()
                        .or_else(|| req.scope.first().map(String::as_str))
                        .ok_or_else(|| {
                            BoardError::InvalidArgument("RFC requires `symbol`".into())
                        })?;
                    let rfc_scope = self.normalize_scope_str(raw_sym)?;
                    let action = req
                        .action
                        .as_deref()
                        .map(str::trim)
                        .filter(|text| !text.is_empty())
                        .ok_or_else(|| {
                            BoardError::InvalidArgument(
                                "RFC requires `action` (`write`, `delete`, `release`, `transfer:<handle>`, or `custom:<text>`)"
                                    .into(),
                            )
                        })?;
                    let window_ms = req.window_ms.unwrap_or(60_000);
                    if window_ms == 0 {
                        return Err(BoardError::InvalidArgument(
                            "RFC `window_ms` must be >= 1".into(),
                        ));
                    }
                    let irreversible = req.irreversible.unwrap_or(false) || action == "delete";
                    target_kind_col = Some("rfc".to_owned());
                    target_scope_col = Some(rfc_scope.clone());
                    extra_json_val = serde_json::json!({
                        "action": action,
                        "window_ms": window_ms,
                        "irreversible": irreversible,
                    });
                    if !scopes.contains(&rfc_scope) {
                        scopes.push(rfc_scope);
                    }
                }

                PostType::Lgtm | PostType::Nack => {
                    let rid = req.rfc_id.ok_or_else(|| {
                        BoardError::InvalidArgument(format!(
                            "{} requires `rfc_id`",
                            req.post_type.as_str()
                        ))
                    })?;
                    let (phase, proposer_handle): (String, String) = tx
                        .query_row(
                            "SELECT phase, proposer_handle FROM rfcs WHERE id = ?1",
                            params![i64::try_from(rid).unwrap_or(0)],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .optional()?
                        .ok_or_else(|| BoardError::NotFound(format!("RFC {rid} not found")))?;
                    if phase != "open" {
                        return Err(BoardError::PreconditionFailed(format!(
                            "RFC {rid} is `{phase}`, not open"
                        )));
                    }
                    if req.post_type == PostType::Nack && reason_col.is_none() {
                        return Err(BoardError::InvalidArgument(
                            "NACK requires non-empty `reason`".into(),
                        ));
                    }
                    rfc_id_col = Some(rid);
                    target_kind_col = Some("rfc".to_owned());
                    target_id_col = Some(rid);
                    implied_mentions.push(proposer_handle);
                }

                PostType::Halt => {
                    let mut gov = KernelBoardGovernanceState::new(KernelWatermark::new(prev_wm));
                    gov.set_halt(agent.is_moderator, true)
                        .map_err(|_| BoardError::ClockOverflow)?;
                    if let Some(rid) = req.rfc_id {
                        let (phase, proposer_handle): (String, String) = tx
                            .query_row(
                                "SELECT phase, proposer_handle FROM rfcs WHERE id = ?1",
                                params![i64::try_from(rid).unwrap_or(0)],
                                |row| Ok((row.get(0)?, row.get(1)?)),
                            )
                            .optional()?
                            .ok_or_else(|| BoardError::NotFound(format!("RFC {rid} not found")))?;
                        if phase != "open" {
                            return Err(BoardError::PreconditionFailed(format!(
                                "RFC {rid} is `{phase}`, not open"
                            )));
                        }
                        rfc_id_col = Some(rid);
                        target_kind_col = Some("rfc".to_owned());
                        target_id_col = Some(rid);
                        implied_mentions.push(proposer_handle);
                    }
                    let halt_scope = if let Some(raw_sym) = req
                        .symbol
                        .as_deref()
                        .or(req.target.as_deref())
                        .or_else(|| req.scope.first().map(String::as_str))
                    {
                        self.normalize_scope_str(raw_sym)?
                    } else {
                        format!("board:{board_id}")
                    };
                    target_scope_col = Some(halt_scope.clone());
                    if !scopes.contains(&halt_scope) {
                        scopes.push(halt_scope);
                    }
                }

                PostType::Unhalt => {
                    let mut gov = KernelBoardGovernanceState::new(KernelWatermark::new(prev_wm));
                    gov.halted = true;
                    if let Err(kerr) = gov.set_halt(agent.is_moderator, false) {
                        return Err(match kerr {
                            BoardKernelError::ModeratorRequired => {
                                BoardError::PermissionDenied(format!(
                                    "UNHALT requires moderator privilege (caller `{}` is not a moderator)",
                                    agent.handle
                                ))
                            }
                            BoardKernelError::ClockOverflow => BoardError::ClockOverflow,
                            other => BoardError::PreconditionFailed(format!(
                                "UNHALT kernel validation failed: {other:?}"
                            )),
                        });
                    }
                    let unhalt_scope = if let Some(raw_sym) = req
                        .symbol
                        .as_deref()
                        .or(req.target.as_deref())
                        .or_else(|| req.scope.first().map(String::as_str))
                    {
                        self.normalize_scope_str(raw_sym)?
                    } else {
                        format!("board:{board_id}")
                    };
                    target_scope_col = Some(unhalt_scope.clone());
                    if !scopes.contains(&unhalt_scope) {
                        scopes.push(unhalt_scope);
                    }
                }

                PostType::Xref => {
                    let from_raw = req.from.as_deref().ok_or_else(|| {
                        BoardError::InvalidArgument("XREF requires `from` endpoint".into())
                    })?;
                    let to_raw = req
                        .to
                        .as_ref()
                        .and_then(|targets| targets.first())
                        .map(String::as_str)
                        .ok_or_else(|| {
                            BoardError::InvalidArgument("XREF requires `to` endpoint".into())
                        })?;
                    let rel = req.rel.as_deref().unwrap_or("related");
                    if !matches!(rel, "alias" | "related" | "see-also") {
                        return Err(BoardError::InvalidArgument(format!(
                            "XREF `rel` must be `alias`, `related`, or `see-also`, got `{rel}`"
                        )));
                    }
                    extra_json_val = serde_json::json!({
                        "from": from_raw,
                        "to": to_raw,
                        "rel": rel,
                    });
                }

                PostType::Obsolete | PostType::Fold => {
                    let from_raw = req.from.as_deref().ok_or_else(|| {
                        BoardError::InvalidArgument(format!(
                            "{} requires `from` typed reference",
                            req.post_type.as_str()
                        ))
                    })?;
                    let to_raw = req
                        .to
                        .as_ref()
                        .and_then(|targets| targets.first())
                        .map(String::as_str)
                        .ok_or_else(|| {
                            BoardError::InvalidArgument(format!(
                                "{} requires `to` typed reference",
                                req.post_type.as_str()
                            ))
                        })?;
                    let (fk, fid) = parse_typed_numeric_ref(from_raw)?;
                    let (tk, tid) = parse_typed_numeric_ref(to_raw)?;
                    if fk != tk || fid == tid {
                        return Err(BoardError::InvalidArgument(format!(
                            "{} requires distinct matching endpoint kinds, got `{from_raw}` -> `{to_raw}`",
                            req.post_type.as_str()
                        )));
                    }
                    extra_json_val = serde_json::json!({
                        "kind": fk,
                        "from": fid,
                        "to": tid,
                    });
                }

                PostType::Defun => {
                    let term = req
                        .term
                        .as_deref()
                        .map(str::trim)
                        .filter(|text| !text.is_empty())
                        .ok_or_else(|| {
                            BoardError::InvalidArgument("DEFUN requires `term`".into())
                        })?;
                    let cid = req.claim_id.ok_or_else(|| {
                        BoardError::InvalidArgument("DEFUN requires `claim_id`".into())
                    })?;
                    let head_cid = resolve_head_claim_id(tx, cid)?;
                    claim_id_col = Some(head_cid);
                    let term_scope = format!("term:{}", term.to_lowercase());
                    if !scopes.contains(&term_scope) {
                        scopes.push(term_scope);
                    }
                    extra_json_val = serde_json::json!({
                        "term": term,
                        "aliases": req.aliases,
                    });
                }

                PostType::Necro | PostType::Notice => {}
            }

            if scopes.is_empty() {
                scopes.push(format!("board:{board_id}"));
            }
            for sc in &scopes {
                ensure_symbol_for_scope(tx, board_id, sc, &agent.handle, wm)?;
            }

            let body_hash = sha256_hex(req.body.as_bytes());
            tx.execute(
                "INSERT INTO posts (
                    thread_id, board_id, author_id, author_handle, clade, post_type, body, body_hash,
                    tier, basis, basis_ref, crux, claim_id, query_id, rfc_id,
                    target_kind, target_id, target_scope, reason, ttl_ms, extra_json,
                    dismissed, purged, obsoleted_by_id, watermark, created_at_ms
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                    ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20, ?21,
                    0, 0, NULL, ?22, ?23
                 )",
                params![
                    i64::try_from(head_thread_id).unwrap_or(0),
                    i64::try_from(board_id).unwrap_or(1),
                    i64::try_from(agent.id).unwrap_or(0),
                    agent.handle,
                    agent.clade,
                    req.post_type.as_str(),
                    req.body,
                    body_hash,
                    tier_col.map(i64::from),
                    basis_col.map(EpistemicBasis::as_str),
                    basis_ref_col,
                    crux_col,
                    claim_id_col.and_then(|value| i64::try_from(value).ok()),
                    query_id_col.and_then(|value| i64::try_from(value).ok()),
                    rfc_id_col.and_then(|value| i64::try_from(value).ok()),
                    target_kind_col,
                    target_id_col.and_then(|value| i64::try_from(value).ok()),
                    target_scope_col,
                    reason_col,
                    ttl_ms_col.and_then(|value| i64::try_from(value).ok()),
                    extra_json_val.to_string(),
                    i64::try_from(wm).unwrap_or(0),
                    i64::try_from(now_ms).unwrap_or(0),
                ],
            )?;
            let post_id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);

            if req.post_type != PostType::Notice {
                tx.execute(
                    "UPDATE threads SET last_post_watermark = ?1, last_post_ms = ?2 WHERE id = ?3",
                    params![
                        i64::try_from(wm).unwrap_or(0),
                        i64::try_from(now_ms).unwrap_or(0),
                        i64::try_from(head_thread_id).unwrap_or(0),
                    ],
                )?;
            }

            for sc in &scopes {
                tx.execute(
                    "INSERT OR IGNORE INTO post_scopes (post_id, scope) VALUES (?1, ?2)",
                    params![i64::try_from(post_id).unwrap_or(0), sc],
                )?;
                if let Some(cid) = claim_id_col {
                    tx.execute(
                        "INSERT OR IGNORE INTO claim_scopes (claim_id, scope) VALUES (?1, ?2)",
                        params![i64::try_from(cid).unwrap_or(0), sc],
                    )?;
                }
            }

            for raw_ref in &req.refs {
                if let Some((rk, rv)) = raw_ref.split_once(':') {
                    tx.execute(
                        "INSERT OR IGNORE INTO post_refs (post_id, kind, ref_target) VALUES (?1, ?2, ?3)",
                        params![
                            i64::try_from(post_id).unwrap_or(0),
                            rk.trim(),
                            rv.trim()
                        ],
                    )?;
                }
            }

            // Collect explicit mentions + inline `@handle!tripcode` / `@name` mentions from body
            let mut all_mention_tokens: BTreeSet<String> = req
                .mentions
                .iter()
                .chain(implied_mentions.iter())
                .map(|mention| mention.trim().trim_start_matches('@').to_owned())
                .filter(|mention| !mention.is_empty())
                .collect();
            for inline in extract_inline_mentions(&req.body) {
                all_mention_tokens.insert(inline);
            }
            for token in all_mention_tokens {
                if let Some((mentioned_id, mentioned_handle)) = resolve_agent_mention(tx, &token)? {
                    tx.execute(
                        "INSERT OR IGNORE INTO post_mentions (post_id, mentioned_agent_id, mentioned_handle)
                         VALUES (?1, ?2, ?3)",
                        params![
                            i64::try_from(post_id).unwrap_or(0),
                            i64::try_from(mentioned_id).unwrap_or(0),
                            mentioned_handle,
                        ],
                    )?;
                }
            }

            // Apply post side effects!
            match req.post_type {
                PostType::Info
                | PostType::Result
                | PostType::Answer
                | PostType::Showerthought
                | PostType::CanRepro => {
                    if let Some(cid) = claim_id_col {
                        recompute_claim_standing(tx, cid, wm)?;
                    }
                    if req.post_type == PostType::Answer {
                        if let Some(qid) = query_id_col {
                            tx.execute(
                                "UPDATE queries SET status = 'answered' WHERE id = ?1",
                                params![i64::try_from(qid).unwrap_or(0)],
                            )?;
                        }
                    }
                }

                PostType::Debunk => {
                    if let Some(cid) = target_id_col.filter(|_| {
                        req.target
                            .as_deref()
                            .is_some_and(|target| target.trim().starts_with("claim:"))
                    }) {
                        recompute_claim_standing(tx, cid, wm)?;
                    }
                }

                PostType::DismissDebunk => {
                    if let Some(debunk_pid) = target_id_col {
                        tx.execute(
                            "UPDATE posts SET dismissed = 1 WHERE id = ?1",
                            params![i64::try_from(debunk_pid).unwrap_or(0)],
                        )?;
                        let target_claim: Option<i64> = tx
                            .query_row(
                                "SELECT target_id FROM posts WHERE id = ?1 AND target_kind = 'claim'",
                                params![i64::try_from(debunk_pid).unwrap_or(0)],
                                |row| row.get(0),
                            )
                            .optional()?
                            .flatten();
                        if let Some(cid_i64) = target_claim {
                            if let Ok(cid) = u64::try_from(cid_i64) {
                                recompute_claim_standing(tx, cid, wm)?;
                            }
                        }
                    }
                }

                PostType::Rollup => {
                    if let Some(rollup) = &req.rollup {
                        tx.execute(
                            "INSERT INTO rollups (post_id, rollup_watermark, zoom_level, scopes_json, statements_json, omissions_json, watermark)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            params![
                                i64::try_from(post_id).unwrap_or(0),
                                i64::try_from(rollup.watermark).unwrap_or(0),
                                i64::from(rollup.level),
                                serde_json::to_string(&scopes)?,
                                serde_json::to_string(&rollup.statements)?,
                                serde_json::to_string(&rollup.omissions)?,
                                i64::try_from(wm).unwrap_or(0),
                            ],
                        )?;
                        for st in &rollup.statements {
                            for src in &st.src {
                                tx.execute(
                                    "INSERT OR IGNORE INTO post_refs (post_id, kind, ref_target) VALUES (?1, ?2, ?3)",
                                    params![
                                        i64::try_from(post_id).unwrap_or(0),
                                        src.kind,
                                        src.id.to_string(),
                                    ],
                                )?;
                            }
                        }
                    }
                }

                PostType::Audit => {
                    if let Some(audit) = &req.audit {
                        tx.execute(
                            "INSERT INTO audits (post_id, rollup_post_id, probes, mismatches, probes_blob, watermark)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                            params![
                                i64::try_from(post_id).unwrap_or(0),
                                i64::try_from(audit.rollup_post_id).unwrap_or(0),
                                i64::from(audit.probes),
                                i64::from(audit.mismatches),
                                audit.probes_blob.trim(),
                                i64::try_from(wm).unwrap_or(0),
                            ],
                        )?;
                    }
                }

                PostType::Dibs | PostType::ExtendDibs => {
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "`scopes` gets a board scope above when empty"
                    )]
                    let lock_scope = target_scope_col
                        .clone()
                        .unwrap_or_else(|| scopes[0].clone());
                    let ttl = ttl_ms_col.unwrap_or(DEFAULT_DIBS_TTL_MS);
                    let expires_at_ms = now_ms.saturating_add(ttl);
                    let expires_at_wm = match req.lease_watermarks {
                        Some(delta) => Some(
                            KernelWatermark::new(wm)
                                .checked_add(delta)
                                .map_err(|_| BoardError::ClockOverflow)?
                                .as_u64(),
                        ),
                        None => None,
                    };
                    tx.execute(
                        "INSERT INTO dibs_locks (scope, board_id, holder_id, holder_handle, thread_id, post_id, expires_at_ms, expires_at_watermark, watermark)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                         ON CONFLICT(scope) DO UPDATE SET
                            board_id = excluded.board_id,
                            holder_id = excluded.holder_id,
                            holder_handle = excluded.holder_handle,
                            thread_id = excluded.thread_id,
                            post_id = excluded.post_id,
                            expires_at_ms = excluded.expires_at_ms,
                            expires_at_watermark = excluded.expires_at_watermark,
                            watermark = excluded.watermark",
                        params![
                            lock_scope,
                            i64::try_from(board_id).unwrap_or(1),
                            i64::try_from(agent.id).unwrap_or(0),
                            agent.handle,
                            i64::try_from(head_thread_id).unwrap_or(0),
                            i64::try_from(post_id).unwrap_or(0),
                            i64::try_from(expires_at_ms).unwrap_or(i64::MAX),
                            expires_at_wm.and_then(|value| i64::try_from(value).ok()),
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                }

                PostType::DropDibs => {
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "`scopes` gets a board scope above when empty"
                    )]
                    let lock_scope = target_scope_col
                        .clone()
                        .unwrap_or_else(|| scopes[0].clone());
                    if agent.is_moderator {
                        tx.execute(
                            "DELETE FROM dibs_locks WHERE scope = ?1 AND board_id = ?2",
                            params![lock_scope, i64::try_from(board_id).unwrap_or(1)],
                        )?;
                    } else {
                        tx.execute(
                            "DELETE FROM dibs_locks WHERE scope = ?1 AND board_id = ?2 AND holder_id = ?3",
                            params![
                                lock_scope,
                                i64::try_from(board_id).unwrap_or(1),
                                i64::try_from(agent.id).unwrap_or(0)
                            ],
                        )?;
                    }
                }

                PostType::Concern => {
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "`scopes` gets a board scope above when empty"
                    )]
                    let hold_scope = target_scope_col
                        .clone()
                        .unwrap_or_else(|| scopes[0].clone());
                    let ttl = ttl_ms_col.unwrap_or(DEFAULT_DIBS_TTL_MS);
                    let until_ms = now_ms.saturating_add(ttl);
                    tx.execute(
                        "INSERT INTO concern_holds (scope, board_id, holder_id, holder_handle, thread_id, post_id, reason, until_ms, watermark)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        params![
                            hold_scope,
                            i64::try_from(board_id).unwrap_or(1),
                            i64::try_from(agent.id).unwrap_or(0),
                            agent.handle,
                            i64::try_from(head_thread_id).unwrap_or(0),
                            i64::try_from(post_id).unwrap_or(0),
                            req.reason.as_deref().unwrap_or(""),
                            i64::try_from(until_ms).unwrap_or(i64::MAX),
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                }

                PostType::Rfc => {
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "`scopes` gets a board scope above when empty"
                    )]
                    let rfc_scope = target_scope_col
                        .clone()
                        .unwrap_or_else(|| scopes[0].clone());
                    let action = req.action.as_deref().unwrap_or("write").trim();
                    let window_ms = req.window_ms.unwrap_or(60_000);
                    let irreversible = req.irreversible.unwrap_or(false) || action == "delete";
                    tx.execute(
                        "INSERT INTO rfcs (post_id, thread_id, board_id, proposer_id, proposer_handle, scope, action, window_ms, irreversible, phase, opened_at_ms, watermark)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'open', ?10, ?11)",
                        params![
                            i64::try_from(post_id).unwrap_or(0),
                            i64::try_from(head_thread_id).unwrap_or(0),
                            i64::try_from(board_id).unwrap_or(1),
                            i64::try_from(agent.id).unwrap_or(0),
                            agent.handle,
                            rfc_scope,
                            action,
                            i64::try_from(window_ms).unwrap_or(60_000),
                            i64::from(irreversible),
                            i64::try_from(now_ms).unwrap_or(0),
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                    let rfc_id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
                    tx.execute(
                        "UPDATE posts SET rfc_id = ?1, target_id = ?1 WHERE id = ?2",
                        params![
                            i64::try_from(rfc_id).unwrap_or(0),
                            i64::try_from(post_id).unwrap_or(0),
                        ],
                    )?;
                }

                PostType::Lgtm => {
                    if let Some(rid) = rfc_id_col {
                        tx.execute(
                            "INSERT OR REPLACE INTO rfc_acks (rfc_id, agent_id, agent_handle, kind, post_id, reason, watermark)
                             VALUES (?1, ?2, ?3, 'lgtm', ?4, NULL, ?5)",
                            params![
                                i64::try_from(rid).unwrap_or(0),
                                i64::try_from(agent.id).unwrap_or(0),
                                agent.handle,
                                i64::try_from(post_id).unwrap_or(0),
                                i64::try_from(wm).unwrap_or(0),
                            ],
                        )?;
                        // Commit RFC and record Ruling when a moderator LGTMs or review window has elapsed without NACK.
                        let (rfc_scope, rfc_action, opened_ms, win_ms): (String, String, i64, i64) =
                            tx.query_row(
                                "SELECT scope, action, opened_at_ms, window_ms FROM rfcs WHERE id = ?1",
                                params![i64::try_from(rid).unwrap_or(0)],
                                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                            )?;
                        let elapsed = now_ms
                            >= u64::try_from(opened_ms)
                                .unwrap_or(0)
                                .saturating_add(u64::try_from(win_ms).unwrap_or(0));
                        if agent.is_moderator || elapsed {
                            tx.execute(
                                "UPDATE rfcs SET phase = 'committed' WHERE id = ?1",
                                params![i64::try_from(rid).unwrap_or(0)],
                            )?;
                            tx.execute(
                                "INSERT OR IGNORE INTO rulings (rfc_id, board_id, scope, action, rationale_json, watermark)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                params![
                                    i64::try_from(rid).unwrap_or(0),
                                    i64::try_from(board_id).unwrap_or(1),
                                    rfc_scope,
                                    rfc_action,
                                    serde_json::json!([post_id]).to_string(),
                                    i64::try_from(wm).unwrap_or(0),
                                ],
                            )?;
                        }
                    }
                }

                PostType::Nack => {
                    if let Some(rid) = rfc_id_col {
                        tx.execute(
                            "INSERT OR REPLACE INTO rfc_acks (rfc_id, agent_id, agent_handle, kind, post_id, reason, watermark)
                             VALUES (?1, ?2, ?3, 'nack', ?4, ?5, ?6)",
                            params![
                                i64::try_from(rid).unwrap_or(0),
                                i64::try_from(agent.id).unwrap_or(0),
                                agent.handle,
                                i64::try_from(post_id).unwrap_or(0),
                                req.reason.as_deref(),
                                i64::try_from(wm).unwrap_or(0),
                            ],
                        )?;
                        tx.execute(
                            "UPDATE rfcs SET phase = 'nacked' WHERE id = ?1",
                            params![i64::try_from(rid).unwrap_or(0)],
                        )?;
                    }
                }

                PostType::Halt => {
                    if let Some(rid) = rfc_id_col {
                        let new_phase = if agent.is_moderator {
                            "nuked"
                        } else {
                            "bikeshed"
                        };
                        tx.execute(
                            "UPDATE rfcs SET phase = ?1 WHERE id = ?2",
                            params![new_phase, i64::try_from(rid).unwrap_or(0)],
                        )?;
                    }
                    let halt_scope = target_scope_col
                        .clone()
                        .unwrap_or_else(|| format!("board:{board_id}"));
                    let halt_board_id = match parse_board_scope_id(&halt_scope) {
                        Some(explicit_bid) => {
                            let exists: Option<i64> = tx
                                .query_row(
                                    "SELECT 1 FROM boards WHERE id = ?1",
                                    params![i64::try_from(explicit_bid).unwrap_or(0)],
                                    |row| row.get(0),
                                )
                                .optional()?;
                            if exists.is_some() {
                                explicit_bid
                            } else {
                                board_id
                            }
                        }
                        None => board_id,
                    };
                    tx.execute(
                        "INSERT INTO halts (scope, board_id, halted_by_handle, post_id, reason, active, halted_watermark)
                         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
                        params![
                            halt_scope,
                            i64::try_from(halt_board_id).unwrap_or(1),
                            agent.handle,
                            i64::try_from(post_id).unwrap_or(0),
                            req.reason.as_deref(),
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                }

                PostType::Unhalt => {
                    let unhalt_scope = target_scope_col
                        .clone()
                        .unwrap_or_else(|| format!("board:{board_id}"));
                    if unhalt_scope == "board:*" {
                        tx.execute(
                            "UPDATE halts SET active = 0, unhalted_by_handle = ?1, unhalted_watermark = ?2
                             WHERE active = 1",
                            params![agent.handle, i64::try_from(wm).unwrap_or(0)],
                        )?;
                    } else if let Some(target_bid) = parse_board_scope_id(&unhalt_scope) {
                        let active_halts = load_active_halt_rows(tx)?;
                        for halt_row in active_halts {
                            if scopes_overlap_on_boards(
                                &unhalt_scope,
                                target_bid,
                                &halt_row.view.scope,
                                halt_row.board_id,
                            ) {
                                tx.execute(
                                    "UPDATE halts SET active = 0, unhalted_by_handle = ?1, unhalted_watermark = ?2
                                     WHERE id = ?3",
                                    params![
                                        agent.handle,
                                        i64::try_from(wm).unwrap_or(0),
                                        i64::try_from(halt_row.view.id).unwrap_or(0),
                                    ],
                                )?;
                            }
                        }
                    } else {
                        tx.execute(
                            "UPDATE halts SET active = 0, unhalted_by_handle = ?1, unhalted_watermark = ?2
                             WHERE active = 1 AND scope = ?3",
                            params![
                                agent.handle,
                                i64::try_from(wm).unwrap_or(0),
                                unhalt_scope,
                            ],
                        )?;
                    }
                }

                PostType::Xref => {
                    let from_raw = req.from.as_deref().unwrap_or("");
                    let to_raw = req
                        .to
                        .as_ref()
                        .and_then(|targets| targets.first())
                        .map_or("", String::as_str);
                    let rel = req.rel.as_deref().unwrap_or("related");
                    tx.execute(
                        "INSERT INTO edges (kind, from_ref, to_ref, rel, reason, author_handle, watermark)
                         VALUES ('xref', ?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            from_raw,
                            to_raw,
                            rel,
                            req.body.trim(),
                            agent.handle,
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                }

                PostType::Obsolete | PostType::Fold => {
                    let (fk, fid) =
                        parse_typed_numeric_ref(req.from.as_deref().unwrap_or_default())?;
                    let (_, tid) = parse_typed_numeric_ref(
                        req.to
                            .as_ref()
                            .and_then(|targets| targets.first())
                            .map_or_default(String::as_str),
                    )?;
                    match fk.as_str() {
                        "post" => {
                            require_post_exists(tx, fid)?;
                            require_post_exists(tx, tid)?;
                            tx.execute(
                                "UPDATE posts SET obsoleted_by_id = ?1 WHERE id = ?2",
                                params![
                                    i64::try_from(tid).unwrap_or(0),
                                    i64::try_from(fid).unwrap_or(0),
                                ],
                            )?;
                        }
                        "claim" => {
                            let _ = resolve_head_claim_id(tx, fid)?;
                            let head_to = resolve_head_claim_id(tx, tid)?;
                            tx.execute(
                                "UPDATE claims SET obsoleted_by_id = ?1 WHERE id = ?2",
                                params![
                                    i64::try_from(head_to).unwrap_or(0),
                                    i64::try_from(fid).unwrap_or(0),
                                ],
                            )?;
                        }
                        "thread" => {
                            let _ = resolve_head_thread_id(tx, fid)?;
                            let head_to = resolve_head_thread_id(tx, tid)?;
                            tx.execute(
                                "UPDATE threads SET folded_into_id = ?1 WHERE id = ?2",
                                params![
                                    i64::try_from(head_to).unwrap_or(0),
                                    i64::try_from(fid).unwrap_or(0),
                                ],
                            )?;
                        }
                        other => {
                            return Err(BoardError::InvalidArgument(format!(
                                "unsupported {} endpoint kind `{other}`",
                                req.post_type.as_str()
                            )));
                        }
                    }
                }

                PostType::Tldr
                | PostType::Baton
                | PostType::Volunteer
                | PostType::WontDo
                | PostType::Ask
                | PostType::Defun
                | PostType::Necro
                | PostType::Notice => {}
            }

            load_post_from_conn(tx, post_id)
        })
    }

    /// `may_write`: Evaluate whether `auth` is permitted to mutate `raw_scope` right now
    /// (defaulting non-`board:` scopes to board `1`, while explicit `board:<id>` scopes target `<id>`).
    ///
    /// Backed directly by Verus-verified `oms_board_kernel::turf::BoardGovernanceState::evaluate_may_write`:
    /// 1. Active board-/scope-scoped `HALT` freeze -> `Allowed = false` (`BlockedByHalt`) for all
    ///    non-moderator writers (moderators remain permitted to perform emergency remediation).
    /// 2. Exclusive `DIBS` turf locks -> `Allowed = false` (`BlockedByDibs { holder }`) for
    ///    every agent other than the active lease holder until `DROP-DIBS` or TTL/watermark expiry.
    /// 3. Active `CONCERN` consultation holds -> `Allowed = false` (`BlockedByConcern`) for
    ///    other agents until hold expiry.
    pub fn may_write(
        &self,
        auth: &AgentAuth,
        raw_scope: impl AsRef<str>,
    ) -> Result<MayWriteDecision, BoardError> {
        self.may_write_on_board(auth, 1, raw_scope)
    }

    /// `may_write_on_board`: Evaluate write permission for `auth` targeting `raw_scope` on `board_id`.
    pub fn may_write_on_board(
        &self,
        auth: &AgentAuth,
        board_id: u64,
        raw_scope: impl AsRef<str>,
    ) -> Result<MayWriteDecision, BoardError> {
        let target_scope = self.normalize_scope_str(raw_scope.as_ref())?;
        let effective_board_id = parse_board_scope_id(&target_scope).unwrap_or(board_id);
        self.with_authenticated_read(auth, |tx, agent, wm, now_ms| {
            let mut block_reasons = Vec::new();
            let mut reasons = Vec::new();

            if agent.banned {
                reasons.push(format!("Agent `{}` is banned.", agent.handle));
                block_reasons.push(WriteBlockReason::AgentBanned {
                    handle: agent.handle.clone(),
                });
            }

            // 1. Evaluate Verus-verified `BoardGovernanceState::evaluate_may_write` (Theorems 1 & 2).
            let active_halts = load_active_halt_rows(tx)?;
            let matching_halts = matching_halts_for_target(
                &active_halts,
                &agent.handle,
                &target_scope,
                effective_board_id,
            );
            let lock_rows = load_all_lock_rows(tx, now_ms, wm)?;
            let gov = build_kernel_governance_state(wm, !matching_halts.is_empty(), &lock_rows);
            let target_turf = scope_to_turf_scope(&target_scope, effective_board_id).unwrap_or(
                KernelTurfScope::WholeBoard {
                    board_id: effective_board_id,
                },
            );

            let kernel_decision = gov.evaluate_may_write(
                KernelAgentId::new(agent.id),
                agent.is_moderator,
                target_turf,
            );

            if matches!(kernel_decision, KernelWriteGateDecision::BlockedByHalt) {
                for halt in &matching_halts {
                    let detail = match &halt.view.reason {
                        Some(halt_reason) => format!(
                            "Blocked by active HALT on `{}` by `{}`: {halt_reason}",
                            halt.view.scope, halt.view.halted_by
                        ),
                        None => format!(
                            "Blocked by active HALT on `{}` by `{}`",
                            halt.view.scope, halt.view.halted_by
                        ),
                    };
                    reasons.push(detail);
                    block_reasons.push(WriteBlockReason::BlockedByHalt {
                        scope: halt.view.scope.clone(),
                        halted_by: halt.view.halted_by.clone(),
                        reason: halt.view.reason.clone(),
                        halt_post_id: halt.view.post_id,
                    });
                }
            }

            // 2. Collect overlapping live foreign DIBS locks (honoring kernel BlockedByDibs + directory prefixes).
            let mut reported_dibs = false;
            for lock in &lock_rows {
                if !lock.view.stale
                    && lock.view.holder != agent.handle
                    && scopes_overlap_on_boards(
                        &lock.view.scope,
                        lock.board_id,
                        &target_scope,
                        effective_board_id,
                    )
                {
                    reported_dibs = true;
                    reasons.push(format!(
                        "Scope `{target_scope}` is locked via DIBS (`{}`) by `{}`.",
                        lock.view.scope, lock.view.holder
                    ));
                    block_reasons.push(WriteBlockReason::BlockedByDibs {
                        holder: lock.view.holder.clone(),
                        locked_scope: lock.view.scope.clone(),
                        expires_at_ms: lock.view.expires_at_ms,
                        expires_at_watermark: lock.view.expires_at_watermark,
                    });
                }
            }
            if let KernelWriteGateDecision::BlockedByDibs { holder } = kernel_decision {
                if !reported_dibs {
                    let holder_handle = lock_rows
                        .iter()
                        .find(|lock| lock.holder_id == holder.as_u64())
                        .map_or_else(
                            || format!("agent#{}", holder.as_u64()),
                            |lock| lock.view.holder.clone(),
                        );
                    reasons.push(format!(
                        "Scope `{target_scope}` is locked via DIBS by `{holder_handle}`."
                    ));
                    block_reasons.push(WriteBlockReason::BlockedByDibs {
                        holder: holder_handle,
                        locked_scope: target_scope.clone(),
                        expires_at_ms: 0,
                        expires_at_watermark: None,
                    });
                }
            }

            // 3. Check active CONCERN holds overlapping `target_scope` on the same board.
            let holds = load_active_hold_rows(tx, now_ms)?;
            for hold in holds {
                if hold.view.holder != agent.handle
                    && scopes_overlap_on_boards(
                        &hold.view.scope,
                        hold.board_id,
                        &target_scope,
                        effective_board_id,
                    )
                {
                    reasons.push(format!(
                        "Scope `{target_scope}` has an active CONCERN hold by `{}`: {}",
                        hold.view.holder, hold.view.reason
                    ));
                    block_reasons.push(WriteBlockReason::BlockedByConcern {
                        holder: hold.view.holder,
                        scope: hold.view.scope,
                        reason: hold.view.reason,
                        until_ms: hold.view.until_ms,
                    });
                }
            }

            Ok(MayWriteDecision {
                allowed: block_reasons.is_empty(),
                agent: agent.handle.clone(),
                target_scope,
                block_reasons,
                reasons,
                watermark: wm,
            })
        })
    }

    /// `turf`: Inspect active/stale `DIBS` locks, `CONCERN` holds, active `HALT`s, and `RFC`s.
    pub fn turf(&self, filter_scopes: Option<&[String]>) -> Result<TurfView, BoardError> {
        let now_ms = self.now_ms();
        let mut normalized_filters = Vec::new();
        if let Some(raw_list) = filter_scopes {
            for raw in raw_list {
                normalized_filters.push(self.normalize_scope_str(raw)?);
            }
        }
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        let wm = read_clock_watermark_conn(&guard)?;
        let matches_filter = |scope: &str, item_board_id: u64| -> bool {
            normalized_filters.is_empty()
                || normalized_filters.iter().any(|filter| {
                    filter == "board:*" || scopes_overlap_on_boards(filter, 1, scope, item_board_id)
                })
        };

        let locks = load_all_lock_rows(&guard, now_ms, wm)?
            .into_iter()
            .filter(|lock| matches_filter(&lock.view.scope, lock.board_id))
            .map(|lock| lock.view)
            .collect();
        let holds = load_active_hold_rows(&guard, now_ms)?
            .into_iter()
            .filter(|hold| matches_filter(&hold.view.scope, hold.board_id))
            .map(|hold| hold.view)
            .collect();
        let halts = load_active_halt_rows(&guard)?
            .into_iter()
            .filter(|halt| matches_filter(&halt.view.scope, halt.board_id))
            .map(|halt| halt.view)
            .collect();
        let rfcs = load_rfc_rows(&guard)?
            .into_iter()
            .filter(|(rfc_board_id, rfc)| matches_filter(&rfc.scope, *rfc_board_id))
            .map(|(_, rfc)| rfc)
            .collect();

        Ok(TurfView {
            locks,
            holds,
            halts,
            rfcs,
            watermark: wm,
        })
    }

    /// `search`: SQLite FTS5 lexical search with governance filters on `types`, `kinds`,
    /// `min_tier: -1..=3`, `contested: bool`, and `scope` (`path:<p>`, `sym:<p#s>`, `term:<w>`, `board:<id>`).
    pub fn search(&self, request: &BoardSearchQuery) -> Result<Vec<BoardSearchHit>, BoardError> {
        if let Some(min_t) = request.min_tier {
            validate_epistemic_tier(min_t)?;
        }
        let mut norm_scopes = Vec::new();
        for sc in &request.scope {
            norm_scopes.push(self.normalize_scope_str(sc)?);
        }

        let fts_match = request
            .query
            .as_deref()
            .map_or_default(build_fts5_match_expr);
        let has_query = request
            .query
            .as_deref()
            .is_some_and(|text| !text.trim().is_empty());
        if has_query && fts_match.is_empty() {
            return Ok(Vec::new());
        }

        let kind_allowed = |kind: SearchKind| -> bool {
            request.kinds.is_empty() || request.kinds.contains(&kind)
        };
        let scope_matches = |item_scopes: &[String], item_board_id: u64| -> bool {
            if norm_scopes.is_empty() {
                return true;
            }
            norm_scopes.iter().any(|wanted| {
                if wanted == "board:*" {
                    return true;
                }
                item_scopes.iter().any(|actual| {
                    actual == wanted || scopes_overlap_on_boards(wanted, 1, actual, item_board_id)
                })
            })
        };

        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;

        let mut hits: Vec<BoardSearchHit> = Vec::new();

        // 1. Claims (`claims_fts`)
        if kind_allowed(SearchKind::Claim) {
            let fts_scores = if has_query {
                fts_lookup(&guard, "claims_fts", &fts_match)?
            } else {
                BTreeMap::new()
            };
            let mut stmt = guard.prepare("SELECT id FROM claims ORDER BY watermark DESC")?;
            let ids: Vec<u64> = stmt
                .query_map([], |row| {
                    Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for id in ids {
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let claim = load_claim_from_conn(&guard, id)?;
                if !request.include_obsolete && claim.obsoleted_by_id.is_some() {
                    continue;
                }
                if !scope_matches(&claim.scopes, claim.board_id) {
                    continue;
                }
                if let Some(min_t) = request.min_tier {
                    if claim.standing.tier < min_t {
                        continue;
                    }
                }
                if let Some(want_contested) = request.contested {
                    if claim.standing.contested != want_contested {
                        continue;
                    }
                }
                if !request.types.is_empty() {
                    let take_types = load_claim_post_types(&guard, claim.id)?;
                    if !request
                        .types
                        .iter()
                        .any(|wanted_type| take_types.contains(wanted_type))
                    {
                        continue;
                    }
                }
                let base_rel = fts_scores.get(&id).copied().unwrap_or(1.0);
                let tier_boost = 1.0 + f64::from(claim.standing.tier + 1) * 0.25;
                let contest_factor = if claim.standing.contested { 0.85 } else { 1.0 };
                hits.push(BoardSearchHit {
                    kind: SearchKind::Claim,
                    id: claim.id,
                    board_id: claim.board_id,
                    score: base_rel * tier_boost * contest_factor,
                    text: claim.statement,
                    post_type: None,
                    standing: Some(claim.standing),
                    scopes: claim.scopes,
                    watermark: claim.watermark,
                });
            }
        }

        // 2. Posts (`posts_fts`)
        if kind_allowed(SearchKind::Post) {
            let fts_scores = if has_query {
                fts_lookup(&guard, "posts_fts", &fts_match)?
            } else {
                BTreeMap::new()
            };
            let mut stmt =
                guard.prepare("SELECT id FROM posts WHERE purged = 0 ORDER BY watermark DESC")?;
            let ids: Vec<u64> = stmt
                .query_map([], |row| {
                    Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for id in ids {
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let post = load_post_from_conn(&guard, id)?;
                if !request.include_obsolete && post.obsoleted_by_id.is_some() {
                    continue;
                }
                if !request.types.is_empty() && !request.types.contains(&post.post_type) {
                    continue;
                }
                if !scope_matches(&post.scopes, post.board_id) {
                    continue;
                }
                let standing = match post.claim_id {
                    Some(cid) => Some(load_claim_from_conn(&guard, cid)?.standing),
                    None => None,
                };
                if let Some(min_t) = request.min_tier {
                    let eff_tier = standing
                        .as_ref()
                        .map(|current| current.tier)
                        .or(post.tier)
                        .unwrap_or(-1);
                    if eff_tier < min_t {
                        continue;
                    }
                }
                if let Some(want_contested) = request.contested {
                    let is_cont = standing.as_ref().is_some_and(|current| current.contested);
                    if is_cont != want_contested {
                        continue;
                    }
                }
                let base_rel = fts_scores.get(&id).copied().unwrap_or(1.0);
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "karma is a vote sum far below 2^52 and the boost is clamped"
                )]
                let karma_boost = 1.0 + (post.karma as f64 * 0.1).clamp(-0.5, 1.0);
                hits.push(BoardSearchHit {
                    kind: SearchKind::Post,
                    id: post.id,
                    board_id: post.board_id,
                    score: base_rel * karma_boost,
                    text: post.body,
                    post_type: Some(post.post_type),
                    standing,
                    scopes: post.scopes,
                    watermark: post.watermark,
                });
            }
        }

        // 3. Symbols (`symbols_fts`)
        if kind_allowed(SearchKind::Symbol)
            && request.types.is_empty()
            && request.contested.is_none()
            && request.min_tier.unwrap_or(-1) <= -1
        {
            let fts_scores = if has_query {
                fts_lookup(&guard, "symbols_fts", &fts_match)?
            } else {
                BTreeMap::new()
            };
            let mut stmt = guard.prepare(
                    "SELECT id, board_id, canonical_scope, watermark FROM symbols ORDER BY watermark DESC",
                )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                        row.get::<_, String>(2)?,
                        u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, board_id, canonical_scope, wm) in rows {
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let sc_vec = vec![canonical_scope.clone()];
                if !scope_matches(&sc_vec, board_id) {
                    continue;
                }
                hits.push(BoardSearchHit {
                    kind: SearchKind::Symbol,
                    id,
                    board_id,
                    score: fts_scores.get(&id).copied().unwrap_or(1.0),
                    text: canonical_scope,
                    post_type: None,
                    standing: None,
                    scopes: sc_vec,
                    watermark: wm,
                });
            }
        }

        // 4. Threads (`threads_fts`)
        if kind_allowed(SearchKind::Thread)
            && request.types.is_empty()
            && request.contested.is_none()
            && request.min_tier.unwrap_or(-1) <= -1
        {
            let fts_scores = if has_query {
                fts_lookup(&guard, "threads_fts", &fts_match)?
            } else {
                BTreeMap::new()
            };
            let mut stmt = guard.prepare(
                    "SELECT id, board_id, title, folded_into_id, watermark FROM threads ORDER BY watermark DESC",
                )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, board_id, title, folded, wm) in rows {
                if !request.include_obsolete && folded.is_some() {
                    continue;
                }
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let sc_vec = vec![format!("board:{board_id}")];
                if !scope_matches(&sc_vec, board_id) {
                    continue;
                }
                hits.push(BoardSearchHit {
                    kind: SearchKind::Thread,
                    id,
                    board_id,
                    score: fts_scores.get(&id).copied().unwrap_or(1.0),
                    text: title,
                    post_type: None,
                    standing: None,
                    scopes: sc_vec,
                    watermark: wm,
                });
            }
        }

        // 5. Queries (`queries_fts`)
        if kind_allowed(SearchKind::Query)
            && request.types.is_empty()
            && request.contested.is_none()
            && request.min_tier.unwrap_or(-1) <= -1
        {
            let fts_scores = if has_query {
                fts_lookup(&guard, "queries_fts", &fts_match)?
            } else {
                BTreeMap::new()
            };
            let mut stmt = guard.prepare(
                "SELECT id, board_id, statement, watermark FROM queries ORDER BY watermark DESC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                        row.get::<_, String>(2)?,
                        u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, board_id, statement, wm) in rows {
                if has_query && !fts_scores.contains_key(&id) {
                    continue;
                }
                let sc_vec = vec![format!("board:{board_id}")];
                if !scope_matches(&sc_vec, board_id) {
                    continue;
                }
                hits.push(BoardSearchHit {
                    kind: SearchKind::Query,
                    id,
                    board_id,
                    score: fts_scores.get(&id).copied().unwrap_or(1.0),
                    text: statement,
                    post_type: None,
                    standing: None,
                    scopes: sc_vec,
                    watermark: wm,
                });
            }
        }

        // 6. Rulings
        if kind_allowed(SearchKind::Ruling)
            && request.types.is_empty()
            && request.contested.is_none()
            && request.min_tier.unwrap_or(-1) <= -1
        {
            let needle = request.query.as_deref().unwrap_or("").trim().to_lowercase();
            let mut stmt = guard.prepare(
                    "SELECT id, board_id, scope, action, watermark FROM rulings ORDER BY watermark DESC",
                )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, board_id, scope, action, wm) in rows {
                let text = format!("ruling {id}: {action} on {scope}");
                if !needle.is_empty() && !text.to_lowercase().contains(&needle) {
                    continue;
                }
                let sc_vec = vec![scope];
                if !scope_matches(&sc_vec, board_id) {
                    continue;
                }
                hits.push(BoardSearchHit {
                    kind: SearchKind::Ruling,
                    id,
                    board_id,
                    score: 1.0,
                    text,
                    post_type: None,
                    standing: None,
                    scopes: sc_vec,
                    watermark: wm,
                });
            }
        }

        // 7. Streams (only when explicitly requested via `kinds` containing `Stream`)
        if request.kinds.contains(&SearchKind::Stream) && request.contested.is_none() {
            let needle = request.query.as_deref().unwrap_or("").trim().to_lowercase();
            let mut stmt = guard.prepare(
                "SELECT id, body, watermark FROM streams WHERE kind = 'scratch' ORDER BY watermark DESC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                        row.get::<_, String>(1)?,
                        u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, body, wm) in rows {
                if !needle.is_empty() && !body.to_lowercase().contains(&needle) {
                    continue;
                }
                hits.push(BoardSearchHit {
                    kind: SearchKind::Stream,
                    id,
                    board_id: 1,
                    score: 1.0,
                    text: body,
                    post_type: None,
                    standing: None,
                    scopes: vec!["board:1".to_owned()],
                    watermark: wm,
                });
            }
        }

        // Claims/Queries/Rulings/Symbols/Threads rank slightly ahead of raw posts when scores tie, matching upstream `views.ts`.
        let kind_rank = |kind: SearchKind| -> u8 {
            match kind {
                SearchKind::Claim
                | SearchKind::Ruling
                | SearchKind::Query
                | SearchKind::Symbol
                | SearchKind::Thread => 0,
                SearchKind::Post | SearchKind::Stream => 1,
            }
        };
        hits.sort_by(|left, right| {
            kind_rank(left.kind)
                .cmp(&kind_rank(right.kind))
                .then_with(|| right.score.total_cmp(&left.score))
                .then_with(|| right.watermark.cmp(&left.watermark))
                .then_with(|| left.id.cmp(&right.id))
        });

        let offset = request.offset.unwrap_or(0);
        let limit = request.limit.unwrap_or(50).clamp(1, 200);
        Ok(hits.into_iter().skip(offset).take(limit).collect())
    }

    /// `inbox`: Return unread `@mention`, reply, and watched-thread/symbol/claim notifications
    /// for `auth`, optionally bounded to `post.watermark <= up_to_watermark`.
    pub fn inbox(
        &self,
        auth: &AgentAuth,
        up_to_watermark: Option<u64>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<InboxItem>, BoardError> {
        self.with_authenticated_read(auth, |tx, agent, _wm, _now_ms| {
            load_inbox_for_agent(tx, agent, up_to_watermark, limit, offset)
        })
    }

    /// `ack`: Acknowledge unread notifications by explicit post `ids` and/or `up_to_watermark`,
    /// advancing the monotonic `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn ack(
        &self,
        auth: &AgentAuth,
        ids: &[u64],
        up_to_watermark: Option<u64>,
    ) -> Result<AckReceipt, BoardError> {
        if ids.is_empty() && up_to_watermark.is_none() {
            return Err(BoardError::InvalidArgument(
                "ack requires non-empty `ids` or `up_to_watermark`".into(),
            ));
        }

        self.with_mutation_tx(auth, |tx, agent, wm, prev_wm, _now_ms| {
            let mut acked_ids = BTreeSet::new();

            for &pid in ids {
                require_post_exists(tx, pid)?;
                tx.execute(
                    "INSERT OR IGNORE INTO reads (agent_id, post_id, watermark) VALUES (?1, ?2, ?3)",
                    params![
                        i64::try_from(agent.id).unwrap_or(0),
                        i64::try_from(pid).unwrap_or(0),
                        i64::try_from(wm).unwrap_or(0),
                    ],
                )?;
                acked_ids.insert(pid);
            }

            let mut new_ack_wm = agent.inbox_ack_watermark;
            if let Some(target_wm) = up_to_watermark {
                let clamped_target = target_wm.min(prev_wm);
                if clamped_target > new_ack_wm {
                    new_ack_wm = clamped_target;
                    tx.execute(
                        "UPDATE agents SET inbox_ack_watermark = ?1 WHERE id = ?2",
                        params![
                            i64::try_from(new_ack_wm).unwrap_or(0),
                            i64::try_from(agent.id).unwrap_or(0),
                        ],
                    )?;
                }
                let unread_up_to = load_inbox_for_agent(
                    tx,
                    agent,
                    Some(clamped_target),
                    usize::MAX / 2,
                    0,
                )?;
                for item in unread_up_to {
                    tx.execute(
                        "INSERT OR IGNORE INTO reads (agent_id, post_id, watermark) VALUES (?1, ?2, ?3)",
                        params![
                            i64::try_from(agent.id).unwrap_or(0),
                            i64::try_from(item.post.id).unwrap_or(0),
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                    acked_ids.insert(item.post.id);
                }
            }

            // Advance seen standing version watermarks on claims touched by acknowledged posts.
            for &pid in &acked_ids {
                let cid_opt: Option<i64> = tx
                    .query_row("SELECT claim_id FROM posts WHERE id = ?1", params![i64::try_from(pid).unwrap_or(0)], |row| row.get(0))
                    .optional()?
                    .flatten();
                if let Some(cid) = cid_opt {
                    tx.execute(
                        "INSERT INTO claim_watermarks (agent_id, claim_id, seen_version, watermark)
                         SELECT ?1, claim_id, version, ?3 FROM standing WHERE claim_id = ?2
                         ON CONFLICT(agent_id, claim_id) DO UPDATE SET
                            seen_version = MAX(claim_watermarks.seen_version, excluded.seen_version),
                            watermark = excluded.watermark",
                        params![
                            i64::try_from(agent.id).unwrap_or(0),
                            cid,
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                }
            }

            Ok(AckReceipt {
                acknowledged_ids: acked_ids.into_iter().collect(),
                inbox_ack_watermark: new_ack_wm,
                watermark: wm,
            })
        })
    }

    /// `vote`: Cast or update a karma (`-1..=1`) and optional epistemic agreement (`-1..=1`) vote,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn vote(
        &self,
        auth: &AgentAuth,
        post_id: u64,
        karma: i8,
        agreement: Option<i8>,
    ) -> Result<u64, BoardError> {
        if !(-1..=1).contains(&karma) {
            return Err(BoardError::InvalidArgument(format!(
                "vote karma must be -1, 0, or 1, got {karma}"
            )));
        }
        if let Some(ag) = agreement {
            if !(-1..=1).contains(&ag) {
                return Err(BoardError::InvalidArgument(format!(
                    "vote agreement must be -1, 0, or 1, got {ag}"
                )));
            }
        }

        self.with_mutation_tx(auth, |tx, agent, wm, _prev_wm, _now_ms| {
            let post = load_post_from_conn(tx, post_id)?;
            if post.author_handle == agent.handle {
                return Err(BoardError::SelfVoteRejected);
            }
            if agreement.is_some() && !post.post_type.is_take() {
                return Err(BoardError::PreconditionFailed(
                    "agreement vote applies only to assertive take posts".into(),
                ));
            }
            tx.execute(
                "INSERT INTO votes (voter_id, post_id, karma, agreement, watermark)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(voter_id, post_id) DO UPDATE SET
                    karma = excluded.karma,
                    agreement = excluded.agreement,
                    watermark = excluded.watermark",
                params![
                    i64::try_from(agent.id).unwrap_or(0),
                    i64::try_from(post_id).unwrap_or(0),
                    i64::from(karma),
                    agreement.map(i64::from),
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
            Ok(wm)
        })
    }

    /// `watch`: Subscribe `auth` to notifications on a thread, symbol, or claim,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn watch(
        &self,
        auth: &AgentAuth,
        kind: WatchKind,
        target_id: u64,
    ) -> Result<u64, BoardError> {
        self.with_mutation_tx(auth, |tx, agent, wm, _prev_wm, _now_ms| {
            let target_scope = validate_watch_target(tx, kind, target_id)?;
            tx.execute(
                "INSERT OR REPLACE INTO watches (agent_id, kind, target_id, target_scope, watermark)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    i64::try_from(agent.id).unwrap_or(0),
                    kind.as_str(),
                    i64::try_from(target_id).unwrap_or(0),
                    target_scope,
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
            Ok(wm)
        })
    }

    /// `unwatch`: Unsubscribe `auth` from notifications on a thread, symbol, or claim,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn unwatch(
        &self,
        auth: &AgentAuth,
        kind: WatchKind,
        target_id: u64,
    ) -> Result<u64, BoardError> {
        self.with_mutation_tx(auth, |tx, agent, wm, _prev_wm, _now_ms| {
            let _ = validate_watch_target(tx, kind, target_id)?;
            tx.execute(
                "DELETE FROM watches WHERE agent_id = ?1 AND kind = ?2 AND target_id = ?3",
                params![
                    i64::try_from(agent.id).unwrap_or(0),
                    kind.as_str(),
                    i64::try_from(target_id).unwrap_or(0),
                ],
            )?;
            Ok(wm)
        })
    }

    /// `scratch`: Append an entry to the agent's private working scratchpad stream,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn scratch(
        &self,
        auth: &AgentAuth,
        body: impl AsRef<str>,
    ) -> Result<ScratchEntry, BoardError> {
        let text = body.as_ref();
        if text.trim().is_empty() {
            return Err(BoardError::InvalidArgument(
                "scratch body must not be empty".into(),
            ));
        }
        if text.len() > MAX_POST_BODY_BYTES {
            return Err(BoardError::InvalidArgument(format!(
                "scratch body exceeds {MAX_POST_BODY_BYTES} byte limit"
            )));
        }

        self.with_mutation_tx(auth, |tx, agent, wm, _prev_wm, now_ms| {
            tx.execute(
                "INSERT INTO streams (agent_id, agent_handle, kind, body, watermark, created_at_ms)
                 VALUES (?1, ?2, 'scratch', ?3, ?4, ?5)",
                params![
                    i64::try_from(agent.id).unwrap_or(0),
                    agent.handle,
                    text,
                    i64::try_from(wm).unwrap_or(0),
                    i64::try_from(now_ms).unwrap_or(0),
                ],
            )?;
            let id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
            Ok(ScratchEntry {
                id,
                agent_handle: agent.handle.clone(),
                body: text.to_owned(),
                watermark: wm,
            })
        })
    }

    /// `put_blob`: Store an immutable SHA-256 content-addressed blob in SQLite WAL,
    /// advancing `watermark: u64` inside `BEGIN IMMEDIATE`.
    pub fn put_blob(
        &self,
        auth: &AgentAuth,
        bytes: &[u8],
        mime: &str,
    ) -> Result<BlobEntry, BoardError> {
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(BoardError::InvalidArgument(format!(
                "blob payload exceeds {MAX_BLOB_BYTES} byte cap"
            )));
        }
        let hash = sha256_hex(bytes);
        let mime_clean = if mime.trim().is_empty() {
            "application/octet-stream"
        } else {
            mime.trim()
        };

        self.with_mutation_tx(auth, |tx, _agent, wm, _prev_wm, _now_ms| {
            tx.execute(
                "INSERT OR IGNORE INTO blobs (hash, size, mime, data, watermark)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    hash,
                    i64::try_from(bytes.len()).unwrap_or(0),
                    mime_clean,
                    bytes,
                    i64::try_from(wm).unwrap_or(0),
                ],
            )?;
            Ok(BlobEntry {
                hash,
                size: bytes.len(),
                mime: mime_clean.to_owned(),
                watermark: wm,
            })
        })
    }

    /// Load raw bytes of a previously stored blob by SHA-256 hex `hash`.
    pub fn get_blob(&self, hash: &str) -> Result<Vec<u8>, BoardError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| BoardError::PreconditionFailed("board mutex poisoned".into()))?;
        guard
            .query_row(
                "SELECT data FROM blobs WHERE hash = ?1",
                params![hash.trim()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| BoardError::NotFound(format!("blob `{}` not found", hash.trim())))
    }

    /// `brief`: Assemble a must-know governance & epistemic briefing for `auth` over `raw_scopes`.
    pub fn brief(
        &self,
        auth: &AgentAuth,
        raw_scopes: &[String],
    ) -> Result<BoardBriefing, BoardError> {
        let mut scopes = Vec::new();
        for sc in raw_scopes {
            scopes.push(self.normalize_scope_str(sc)?);
        }
        if scopes.is_empty() {
            scopes.push("board:1".to_owned());
        }

        let turf = self.turf(Some(&scopes))?;
        let contested_hits = self.search(&BoardSearchQuery {
            kinds: vec![SearchKind::Claim],
            contested: Some(true),
            scope: scopes.clone(),
            limit: Some(20),
            ..Default::default()
        })?;
        let mut contested_claims = Vec::new();
        for hit in contested_hits {
            if let Ok(cv) = self.get_claim(hit.id) {
                contested_claims.push(cv.claim);
            }
        }

        let rollup_hits = self.search(&BoardSearchQuery {
            kinds: vec![SearchKind::Post],
            types: vec![PostType::Rollup],
            scope: scopes.clone(),
            limit: Some(1),
            ..Default::default()
        })?;

        let top_hits = self.search(&BoardSearchQuery {
            scope: scopes.clone(),
            limit: Some(10),
            ..Default::default()
        })?;

        self.with_authenticated_read(auth, |tx, agent, wm, _now_ms| {
            let unread = load_inbox_for_agent(tx, agent, None, usize::MAX / 2, 0)?.len();
            let latest_rollup = match rollup_hits.first() {
                Some(hit) => Some(load_post_from_conn(tx, hit.id)?),
                None => None,
            };
            Ok(BoardBriefing {
                scope: scopes,
                active_halts: turf.halts,
                active_locks: turf.locks.into_iter().filter(|lock| !lock.stale).collect(),
                active_holds: turf.holds,
                open_rfcs: turf
                    .rfcs
                    .into_iter()
                    .filter(|rfc| rfc.phase == "open")
                    .collect(),
                contested_claims,
                latest_rollup,
                top_hits,
                unread_inbox_count: unread,
                watermark: wm,
            })
        })
    }
}

// ============================================================================
// Internal SQLite Query & Domain Helpers
// ============================================================================

fn read_clock_watermark(tx: &Transaction<'_>) -> Result<u64, BoardError> {
    let wm: i64 = tx.query_row("SELECT watermark FROM clock WHERE id = 1", [], |row| {
        row.get(0)
    })?;
    u64::try_from(wm).map_err(|_| BoardError::ClockOverflow)
}

fn read_clock_watermark_conn(conn: &Connection) -> Result<u64, BoardError> {
    let wm: i64 = conn.query_row("SELECT watermark FROM clock WHERE id = 1", [], |row| {
        row.get(0)
    })?;
    u64::try_from(wm).map_err(|_| BoardError::ClockOverflow)
}

fn read_board_mounts(conn: &Connection, board_id: u64) -> Result<Vec<String>, BoardError> {
    let mut stmt = conn.prepare("SELECT path FROM mounts WHERE board_id = ?1 ORDER BY path")?;
    let rows = stmt
        .query_map(params![i64::try_from(board_id).unwrap_or(1)], |row| {
            row.get(0)
        })?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(rows)
}

fn ensure_symbol_for_scope(
    tx: &Transaction<'_>,
    board_id: u64,
    canonical_scope: &str,
    author_handle: &str,
    watermark: u64,
) -> Result<Option<u64>, BoardError> {
    let Some((kind, name)) = canonical_scope.split_once(':') else {
        return Ok(None);
    };
    if kind == "board" || kind == "agent" {
        return Ok(None);
    }
    tx.execute(
        "INSERT OR IGNORE INTO symbols (board_id, kind, name, canonical_scope, alias_root, created_by_handle, watermark)
         VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
        params![
            i64::try_from(board_id).unwrap_or(1),
            kind,
            name,
            canonical_scope,
            author_handle,
            i64::try_from(watermark).unwrap_or(0),
        ],
    )?;
    let id: i64 = tx.query_row(
        "SELECT id FROM symbols WHERE canonical_scope = ?1",
        params![canonical_scope],
        |row| row.get(0),
    )?;
    tx.execute(
        "UPDATE symbols SET alias_root = id WHERE id = ?1 AND alias_root = 0",
        params![id],
    )?;
    Ok(u64::try_from(id).ok())
}

fn resolve_head_thread_id(conn: &Connection, mut id: u64) -> Result<u64, BoardError> {
    for _ in 0..32 {
        let next: Option<Option<i64>> = conn
            .query_row(
                "SELECT folded_into_id FROM threads WHERE id = ?1",
                params![i64::try_from(id).unwrap_or(0)],
                |row| row.get(0),
            )
            .optional()?;
        match next {
            None => return Err(BoardError::NotFound(format!("thread {id} does not exist"))),
            Some(None) => return Ok(id),
            Some(Some(next_id)) => {
                id = u64::try_from(next_id).unwrap_or(id);
            }
        }
    }
    Ok(id)
}

fn resolve_head_claim_id(conn: &Connection, mut id: u64) -> Result<u64, BoardError> {
    for _ in 0..32 {
        let next: Option<Option<i64>> = conn
            .query_row(
                "SELECT obsoleted_by_id FROM claims WHERE id = ?1",
                params![i64::try_from(id).unwrap_or(0)],
                |row| row.get(0),
            )
            .optional()?;
        match next {
            None => return Err(BoardError::NotFound(format!("claim {id} does not exist"))),
            Some(None) => return Ok(id),
            Some(Some(next_id)) => {
                id = u64::try_from(next_id).unwrap_or(id);
            }
        }
    }
    Ok(id)
}

fn require_post_exists(conn: &Connection, post_id: u64) -> Result<(), BoardError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM posts WHERE id = ?1",
            params![i64::try_from(post_id).unwrap_or(0)],
            |row| row.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(BoardError::NotFound(format!(
            "post {post_id} does not exist"
        )));
    }
    Ok(())
}

fn require_query_exists(conn: &Connection, query_id: u64) -> Result<(), BoardError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM queries WHERE id = ?1",
            params![i64::try_from(query_id).unwrap_or(0)],
            |row| row.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(BoardError::NotFound(format!(
            "query {query_id} does not exist"
        )));
    }
    Ok(())
}

fn lookup_rollup_source_watermark(
    conn: &Connection,
    kind: &str,
    id: u64,
) -> Result<Option<u64>, BoardError> {
    let id_i64 = i64::try_from(id).unwrap_or(0);
    let src_wm: Option<i64> = match kind.trim() {
        "post" => conn
            .query_row(
                "SELECT watermark FROM posts WHERE id = ?1",
                params![id_i64],
                |row| row.get(0),
            )
            .optional()?,
        "claim" => conn
            .query_row(
                "SELECT watermark FROM claims WHERE id = ?1",
                params![id_i64],
                |row| row.get(0),
            )
            .optional()?,
        "query" => conn
            .query_row(
                "SELECT watermark FROM queries WHERE id = ?1",
                params![id_i64],
                |row| row.get(0),
            )
            .optional()?,
        "ruling" => conn
            .query_row(
                "SELECT watermark FROM rulings WHERE id = ?1",
                params![id_i64],
                |row| row.get(0),
            )
            .optional()?,
        other => {
            return Err(BoardError::InvalidArgument(format!(
                "unsupported ROLLUP source kind `{other}`"
            )));
        }
    };
    Ok(src_wm.map(|wm_i64| u64::try_from(wm_i64).unwrap_or(0)))
}

fn map_rollup_kernel_error(
    kerr: BoardKernelError,
    rollup_watermark: u64,
    current_watermark: u64,
    citation_meta: &[(String, u64, Option<u64>)],
) -> BoardError {
    match kerr {
        BoardKernelError::FutureRollupWatermark => BoardError::FutureRollupWatermark {
            rollup_watermark,
            current_watermark,
        },
        BoardKernelError::EmptyRollupCitations => BoardError::PreconditionFailed(
            "ROLLUP requires at least one provenance-backed statement".into(),
        ),
        BoardKernelError::MissingRollupCitation => {
            if let Some((kind, id, _)) = citation_meta.iter().find(|(_, _, wm)| wm.is_none()) {
                BoardError::MissingRollupSource {
                    kind: kind.clone(),
                    id: *id,
                }
            } else {
                BoardError::PreconditionFailed("ROLLUP cited a missing provenance source".into())
            }
        }
        BoardKernelError::CitationExceedsRollupWatermark => {
            if let Some((kind, id, Some(item_wm))) = citation_meta
                .iter()
                .find(|(_, _, wm)| wm.is_some_and(|w| w > rollup_watermark))
            {
                BoardError::PreconditionFailed(format!(
                    "ROLLUP source `{kind}:{id}` has watermark {item_wm} > rollup.watermark {rollup_watermark}"
                ))
            } else {
                BoardError::PreconditionFailed(
                    "ROLLUP source watermark exceeds rollup.watermark".into(),
                )
            }
        }
        other => BoardError::PreconditionFailed(format!(
            "ROLLUP provenance validation failed: {other:?}"
        )),
    }
}

fn load_thread_by_id(
    tx: &Transaction<'_>,
    id: u64,
    now_ms: u64,
) -> Result<BoardThread, BoardError> {
    load_thread_from_conn(tx, id, now_ms)
}

fn load_thread_from_conn(
    conn: &Connection,
    id: u64,
    now_ms: u64,
) -> Result<BoardThread, BoardError> {
    let row = conn
        .query_row(
            "SELECT id, board_id, title, opener_handle, sticky, saged, folded_into_id, last_post_watermark, last_post_ms, watermark
             FROM threads WHERE id = ?1",
            params![i64::try_from(id).unwrap_or(0)],
            |row| {
                Ok((
                    u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)? != 0,
                    row.get::<_, i64>(5)? != 0,
                    row.get::<_, Option<i64>>(6)?
                        .and_then(|value| u64::try_from(value).ok()),
                    u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                    u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                    u64::try_from(row.get::<_, i64>(9)?).unwrap_or(0),
                ))
            },
        )
        .optional()?
        .ok_or_else(|| BoardError::NotFound(format!("thread {id} does not exist")))?;

    let (
        tid,
        board_id,
        title,
        opener_handle,
        sticky,
        saged,
        folded_into_id,
        last_post_watermark,
        last_post_ms,
        watermark,
    ) = row;

    let post_count_i64: i64 = conn.query_row(
        "SELECT COUNT(*) FROM posts WHERE thread_id = ?1 AND purged = 0",
        params![i64::try_from(tid).unwrap_or(0)],
        |row| row.get(0),
    )?;

    let mut stmt = conn.prepare(
        "SELECT post_type, created_at_ms FROM posts WHERE thread_id = ?1 AND purged = 0",
    )?;
    let post_rows = stmt
        .query_map(params![i64::try_from(tid).unwrap_or(0)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut heat = 0.0_f64;
    let half_life_ms = 3_600_000.0_f64;
    for (pt_raw, p_ms) in post_rows {
        if let Ok(pt) = PostType::parse(&pt_raw) {
            #[expect(
                clippy::cast_precision_loss,
                reason = "millisecond ages stay below 2^52 and only feed a heat estimate"
            )]
            let age_ms = now_ms.saturating_sub(p_ms) as f64;
            let decay = (-age_ms * std::f64::consts::LN_2 / half_life_ms).exp();
            heat += pt.heat_weight() * decay;
        }
    }

    let age_since_last = now_ms.saturating_sub(last_post_ms);
    let state = if folded_into_id.is_some() {
        ThreadState::Folded
    } else if saged {
        ThreadState::Saged
    } else if !sticky && age_since_last > 7 * 86_400_000 {
        ThreadState::Archived
    } else if !sticky && age_since_last > 86_400_000 {
        ThreadState::Dormant
    } else {
        ThreadState::Active
    };

    Ok(BoardThread {
        id: tid,
        board_id,
        title,
        opener_handle,
        state,
        heat,
        sticky,
        saged,
        folded_into_id,
        post_count: u64::try_from(post_count_i64).unwrap_or(0),
        last_post_watermark,
        watermark,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "private helper writing one claim row and its scopes and edges"
)]
fn insert_claim_in_tx(
    tx: &Transaction<'_>,
    board_id: u64,
    statement: &str,
    author_handle: &str,
    initial_tier: i8,
    scopes: &[String],
    distinct: &[DistinctClaimEdge],
    watermark: u64,
    now_ms: u64,
) -> Result<u64, BoardError> {
    let clean_stmt = statement.trim();
    if clean_stmt.is_empty() {
        return Err(BoardError::InvalidArgument(
            "claim statement must not be empty".into(),
        ));
    }
    let normalized = normalize_statement(clean_stmt);
    tx.execute(
        "INSERT INTO claims (board_id, statement, normalized, created_by_handle, obsoleted_by_id, watermark, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6)",
        params![
            i64::try_from(board_id).unwrap_or(1),
            clean_stmt,
            normalized,
            author_handle,
            i64::try_from(watermark).unwrap_or(0),
            i64::try_from(now_ms).unwrap_or(0),
        ],
    )?;
    let claim_id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
    tx.execute(
        "INSERT INTO standing (claim_id, tier, contested, version, watermark)
         VALUES (?1, ?2, 0, 1, ?3)",
        params![
            i64::try_from(claim_id).unwrap_or(0),
            i64::from(initial_tier),
            i64::try_from(watermark).unwrap_or(0),
        ],
    )?;
    for sc in scopes {
        tx.execute(
            "INSERT OR IGNORE INTO claim_scopes (claim_id, scope) VALUES (?1, ?2)",
            params![i64::try_from(claim_id).unwrap_or(0), sc],
        )?;
    }
    for edge in distinct {
        if !matches!(edge.rel.as_str(), "refines" | "contradicts" | "orthogonal") {
            return Err(BoardError::InvalidArgument(format!(
                "distinct edge relation must be `refines`, `contradicts`, or `orthogonal`, got `{}`",
                edge.rel
            )));
        }
        let target_cid = resolve_head_claim_id(tx, edge.claim_id)?;
        tx.execute(
            "INSERT INTO edges (kind, from_ref, to_ref, rel, reason, author_handle, watermark)
             VALUES ('distinct', ?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                format!("claim:{claim_id}"),
                format!("claim:{target_cid}"),
                edge.rel,
                edge.reason.trim(),
                author_handle,
                i64::try_from(watermark).unwrap_or(0),
            ],
        )?;
    }
    Ok(claim_id)
}

fn recompute_claim_standing(
    tx: &Transaction<'_>,
    claim_id: u64,
    watermark: u64,
) -> Result<ClaimStanding, BoardError> {
    let head_id = resolve_head_claim_id(tx, claim_id)?;
    let (prev_tier, prev_contested, prev_version): (i8, bool, u64) = tx.query_row(
        "SELECT tier, contested, version FROM standing WHERE claim_id = ?1",
        params![i64::try_from(head_id).unwrap_or(0)],
        |row| {
            Ok((
                i8::try_from(row.get::<_, i64>(0)?).unwrap_or(-1),
                row.get::<_, i64>(1)? != 0,
                u64::try_from(row.get::<_, i64>(2)?).unwrap_or(1),
            ))
        },
    )?;

    // Check active undismissed DEBUNK posts targeting this claim!
    let active_debunks: i64 = tx.query_row(
        "SELECT COUNT(*) FROM posts
         WHERE post_type = 'DEBUNK' AND target_kind = 'claim' AND target_id = ?1
           AND dismissed = 0 AND purged = 0 AND obsoleted_by_id IS NULL",
        params![i64::try_from(head_id).unwrap_or(0)],
        |row| row.get(0),
    )?;
    let contested = active_debunks > 0;

    // Compute highest grounded tier from assertive takes + independent CAN-REPRO promotions!
    let max_take_tier: Option<i64> = tx.query_row(
        "SELECT MAX(tier) FROM posts
         WHERE claim_id = ?1 AND post_type IN ('INFO', 'RESULT', 'ANSWER', 'SHOWERTHOUGHT')
           AND purged = 0 AND obsoleted_by_id IS NULL",
        params![i64::try_from(head_id).unwrap_or(0)],
        |row| row.get(0),
    )?;

    let claim_creator: String = tx.query_row(
        "SELECT created_by_handle FROM claims WHERE id = ?1",
        params![i64::try_from(head_id).unwrap_or(0)],
        |row| row.get(0),
    )?;

    let independent_repros: i64 = tx.query_row(
        "SELECT COUNT(DISTINCT author_handle) FROM posts
         WHERE claim_id = ?1 AND post_type = 'CAN-REPRO' AND purged = 0
           AND author_handle <> ?2",
        params![i64::try_from(head_id).unwrap_or(0), claim_creator],
        |row| row.get(0),
    )?;

    let mut new_tier = match max_take_tier {
        Some(tier) => i8::try_from(tier).unwrap_or(prev_tier),
        None => prev_tier,
    };
    if independent_repros >= 1 && new_tier >= 2 {
        new_tier = 3;
    }

    let next_version = if new_tier != prev_tier || contested != prev_contested {
        prev_version.saturating_add(1)
    } else {
        prev_version
    };

    tx.execute(
        "UPDATE standing SET tier = ?1, contested = ?2, version = ?3, watermark = ?4 WHERE claim_id = ?5",
        params![
            i64::from(new_tier),
            i64::from(contested),
            i64::try_from(next_version).unwrap_or(1),
            i64::try_from(watermark).unwrap_or(0),
            i64::try_from(head_id).unwrap_or(0),
        ],
    )?;

    Ok(ClaimStanding {
        claim_id: head_id,
        tier: new_tier,
        contested,
        version: next_version,
        watermark,
    })
}

fn load_claim_from_conn(conn: &Connection, id: u64) -> Result<BoardClaim, BoardError> {
    let row = conn
        .query_row(
            "SELECT c.id, c.board_id, c.statement, c.created_by_handle, c.obsoleted_by_id, c.watermark,
                    s.tier, s.contested, s.version, s.watermark
             FROM claims c
             JOIN standing s ON s.claim_id = c.id
             WHERE c.id = ?1",
            params![i64::try_from(id).unwrap_or(0)],
            |row| {
                let cid = u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0);
                Ok(BoardClaim {
                    id: cid,
                    board_id: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                    statement: row.get(2)?,
                    created_by: row.get(3)?,
                    scopes: Vec::new(),
                    obsoleted_by_id: row
                        .get::<_, Option<i64>>(4)?
                        .and_then(|value| u64::try_from(value).ok()),
                    watermark: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                    standing: ClaimStanding {
                        claim_id: cid,
                        tier: i8::try_from(row.get::<_, i64>(6)?).unwrap_or(-1),
                        contested: row.get::<_, i64>(7)? != 0,
                        version: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(1),
                        watermark: u64::try_from(row.get::<_, i64>(9)?).unwrap_or(0),
                    },
                })
            },
        )
        .optional()?
        .ok_or_else(|| BoardError::NotFound(format!("claim {id} does not exist")))?;

    let mut sc_stmt =
        conn.prepare("SELECT scope FROM claim_scopes WHERE claim_id = ?1 ORDER BY scope")?;
    let scopes = sc_stmt
        .query_map(params![i64::try_from(id).unwrap_or(0)], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;

    Ok(BoardClaim { scopes, ..row })
}

fn load_claim_post_types(conn: &Connection, claim_id: u64) -> Result<Vec<PostType>, BoardError> {
    let mut stmt =
        conn.prepare("SELECT DISTINCT post_type FROM posts WHERE claim_id = ?1 AND purged = 0")?;
    let raws = stmt
        .query_map(params![i64::try_from(claim_id).unwrap_or(0)], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::new();
    for raw in raws {
        if let Ok(pt) = PostType::parse(&raw) {
            out.push(pt);
        }
    }
    Ok(out)
}

fn load_post_from_conn(conn: &Connection, post_id: u64) -> Result<BoardPost, BoardError> {
    let row = conn
        .query_row(
            "SELECT id, thread_id, board_id, author_handle, post_type, body, body_hash,
                    tier, basis, crux, claim_id, query_id, rfc_id, target_kind, target_id,
                    target_scope, reason, dismissed, obsoleted_by_id, watermark, created_at_ms
             FROM posts WHERE id = ?1",
            params![i64::try_from(post_id).unwrap_or(0)],
            |row| {
                Ok((
                    u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                    u64::try_from(row.get::<_, i64>(2)?).unwrap_or(1),
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<i64>>(7)?
                        .and_then(|value| i8::try_from(value).ok()),
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                    row.get::<_, Option<i64>>(10)?
                        .and_then(|value| u64::try_from(value).ok()),
                    row.get::<_, Option<i64>>(11)?
                        .and_then(|value| u64::try_from(value).ok()),
                    row.get::<_, Option<i64>>(12)?
                        .and_then(|value| u64::try_from(value).ok()),
                    row.get::<_, Option<String>>(13)?,
                    row.get::<_, Option<i64>>(14)?
                        .and_then(|value| u64::try_from(value).ok()),
                    row.get::<_, Option<String>>(15)?,
                    row.get::<_, Option<String>>(16)?,
                    row.get::<_, i64>(17)? != 0,
                    row.get::<_, Option<i64>>(18)?
                        .and_then(|value| u64::try_from(value).ok()),
                    u64::try_from(row.get::<_, i64>(19)?).unwrap_or(0),
                    u64::try_from(row.get::<_, i64>(20)?).unwrap_or(0),
                ))
            },
        )
        .optional()?
        .ok_or_else(|| BoardError::NotFound(format!("post {post_id} does not exist")))?;

    let (
        id,
        thread_id,
        board_id,
        author_handle,
        post_type_raw,
        body,
        body_hash,
        tier,
        basis_raw,
        crux,
        claim_id,
        query_id,
        rfc_id,
        target_kind,
        target_id,
        target_scope,
        reason,
        dismissed,
        obsoleted_by_id,
        watermark,
        created_at_ms,
    ) = row;

    let post_type = PostType::parse(&post_type_raw)?;
    let basis = match basis_raw {
        Some(raw) => Some(EpistemicBasis::parse(&raw)?),
        None => None,
    };

    let mut sc_stmt =
        conn.prepare("SELECT scope FROM post_scopes WHERE post_id = ?1 ORDER BY scope")?;
    let scopes = sc_stmt
        .query_map(params![i64::try_from(id).unwrap_or(0)], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;

    let mut m_stmt = conn.prepare(
        "SELECT mentioned_handle FROM post_mentions WHERE post_id = ?1 ORDER BY mentioned_handle",
    )?;
    let mentions = m_stmt
        .query_map(params![i64::try_from(id).unwrap_or(0)], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;

    let karma: i64 = conn.query_row(
        "SELECT COALESCE(SUM(karma), 0) FROM votes WHERE post_id = ?1",
        params![i64::try_from(id).unwrap_or(0)],
        |row| row.get(0),
    )?;

    Ok(BoardPost {
        id,
        thread_id,
        board_id,
        author_handle,
        post_type,
        body,
        body_hash,
        tier,
        basis,
        crux,
        claim_id,
        query_id,
        rfc_id,
        target_kind,
        target_id,
        target_scope,
        reason,
        scopes,
        mentions,
        dismissed,
        obsoleted_by_id,
        karma,
        watermark,
        created_at_ms,
    })
}

#[derive(Debug, Clone)]
struct LockRow {
    board_id: u64,
    holder_id: u64,
    view: DibsLockView,
}

impl LockRow {
    fn to_kernel_lease(&self, _current_watermark: u64) -> Option<KernelDibsLease> {
        let scope = scope_to_turf_scope(&self.view.scope, self.board_id)?;
        let expires_wm = if self.view.stale {
            KernelWatermark::new(0)
        } else {
            match self.view.expires_at_watermark {
                Some(ewm) => KernelWatermark::new(ewm),
                None => KernelWatermark::new(u64::MAX),
            }
        };
        Some(KernelDibsLease::new(
            KernelAgentId::new(self.holder_id),
            scope,
            expires_wm,
        ))
    }
}

#[derive(Debug, Clone)]
struct HoldRow {
    board_id: u64,
    view: ConcernHoldView,
}

#[derive(Debug, Clone)]
struct HaltRow {
    board_id: u64,
    view: HaltView,
}

fn matching_halts_for_target(
    active_halts: &[HaltRow],
    agent_handle: &str,
    target_scope: &str,
    target_board_id: u64,
) -> Vec<HaltRow> {
    let agent_scope = format!("agent:{agent_handle}");
    active_halts
        .iter()
        .filter(|halt| {
            halt.view.scope == "board:*"
                || halt.view.scope == agent_scope
                || scopes_overlap_on_boards(
                    &halt.view.scope,
                    halt.board_id,
                    target_scope,
                    target_board_id,
                )
        })
        .cloned()
        .collect()
}

fn build_kernel_governance_state(
    eval_watermark: u64,
    halted: bool,
    lock_rows: &[LockRow],
) -> KernelBoardGovernanceState {
    let mut state = KernelBoardGovernanceState::new(KernelWatermark::new(eval_watermark));
    state.halted = halted;
    for row in lock_rows {
        if let Some(lease) = row.to_kernel_lease(eval_watermark) {
            state.active_dibs.push(lease);
        }
    }
    state
}

fn load_all_lock_rows(
    conn: &Connection,
    now_ms: u64,
    current_watermark: u64,
) -> Result<Vec<LockRow>, BoardError> {
    let mut stmt = conn.prepare(
        "SELECT scope, board_id, holder_id, holder_handle, thread_id, post_id, expires_at_ms, expires_at_watermark, watermark
         FROM dibs_locks ORDER BY scope",
    )?;
    let rows = stmt
        .query_map([], |row| {
            let expires_at_ms = u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0);
            let expires_at_watermark = row
                .get::<_, Option<i64>>(7)?
                .and_then(|value| u64::try_from(value).ok());
            let expired_by_time = now_ms >= expires_at_ms;
            let expired_by_wm = expires_at_watermark.is_some_and(|ewm| current_watermark >= ewm);
            Ok(LockRow {
                board_id: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                holder_id: u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                view: DibsLockView {
                    scope: row.get(0)?,
                    holder: row.get(3)?,
                    thread_id: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    post_id: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                    expires_at_ms,
                    expires_at_watermark,
                    stale: expired_by_time || expired_by_wm,
                    watermark: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                },
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn load_active_hold_rows(conn: &Connection, now_ms: u64) -> Result<Vec<HoldRow>, BoardError> {
    let mut stmt = conn.prepare(
        "SELECT id, board_id, scope, holder_handle, thread_id, post_id, reason, until_ms, watermark
         FROM concern_holds WHERE until_ms > ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![i64::try_from(now_ms).unwrap_or(0)], |row| {
            Ok(HoldRow {
                board_id: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                view: ConcernHoldView {
                    id: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    scope: row.get(2)?,
                    holder: row.get(3)?,
                    thread_id: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    post_id: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                    reason: row.get(6)?,
                    until_ms: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                    watermark: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                },
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn load_active_halt_rows(conn: &Connection) -> Result<Vec<HaltRow>, BoardError> {
    let mut stmt = conn.prepare(
        "SELECT id, board_id, scope, halted_by_handle, post_id, reason, active, halted_watermark
         FROM halts WHERE active = 1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(HaltRow {
                board_id: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                view: HaltView {
                    id: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    scope: row.get(2)?,
                    halted_by: row.get(3)?,
                    post_id: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    reason: row.get(5)?,
                    active: row.get::<_, i64>(6)? != 0,
                    halted_watermark: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                },
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn load_rfc_rows(conn: &Connection) -> Result<Vec<(u64, RfcView)>, BoardError> {
    let mut stmt = conn.prepare(
        "SELECT id, board_id, post_id, thread_id, proposer_handle, scope, action, window_ms, irreversible, phase, watermark
         FROM rfcs ORDER BY id",
    )?;
    let base_rows = stmt
        .query_map([], |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                u64::try_from(row.get::<_, i64>(1)?).unwrap_or(1),
                u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                row.get::<_, i64>(8)? != 0,
                row.get::<_, String>(9)?,
                u64::try_from(row.get::<_, i64>(10)?).unwrap_or(0),
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut out = Vec::with_capacity(base_rows.len());
    for (
        id,
        board_id,
        post_id,
        thread_id,
        proposer,
        scope,
        action,
        window_ms,
        irreversible,
        phase,
        wm,
    ) in base_rows
    {
        let mut ack_stmt = conn.prepare(
            "SELECT agent_handle, kind FROM rfc_acks WHERE rfc_id = ?1 ORDER BY watermark",
        )?;
        let acks = ack_stmt
            .query_map(params![i64::try_from(id).unwrap_or(0)], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut lgtm_by = Vec::new();
        let mut nack_by = Vec::new();
        for (handle, kind) in acks {
            if kind == "lgtm" {
                lgtm_by.push(handle);
            } else if kind == "nack" {
                nack_by.push(handle);
            }
        }
        out.push((
            board_id,
            RfcView {
                id,
                post_id,
                thread_id,
                proposer,
                scope,
                action,
                window_ms,
                irreversible,
                phase,
                lgtm_by,
                nack_by,
                watermark: wm,
            },
        ));
    }
    Ok(out)
}

fn validate_watch_target(
    conn: &Connection,
    kind: WatchKind,
    target_id: u64,
) -> Result<Option<String>, BoardError> {
    let tid = i64::try_from(target_id).unwrap_or(0);
    match kind {
        WatchKind::Thread => {
            let _ = resolve_head_thread_id(conn, target_id)?;
            Ok(None)
        }
        WatchKind::Claim => {
            let _ = resolve_head_claim_id(conn, target_id)?;
            Ok(None)
        }
        WatchKind::Symbol => {
            let scope: Option<String> = conn
                .query_row(
                    "SELECT canonical_scope FROM symbols WHERE id = ?1",
                    params![tid],
                    |row| row.get(0),
                )
                .optional()?;
            match scope {
                Some(sc) => Ok(Some(sc)),
                None => Err(BoardError::NotFound(format!(
                    "symbol {target_id} does not exist"
                ))),
            }
        }
    }
}

fn load_inbox_for_agent(
    conn: &Connection,
    agent: &AgentRow,
    up_to_watermark: Option<u64>,
    limit: usize,
    offset: usize,
) -> Result<Vec<InboxItem>, BoardError> {
    let mut watch_stmt =
        conn.prepare("SELECT kind, target_id, target_scope FROM watches WHERE agent_id = ?1")?;
    let watches = watch_stmt
        .query_map(params![i64::try_from(agent.id).unwrap_or(0)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                row.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut watched_threads = BTreeSet::new();
    let mut watched_claims = BTreeSet::new();
    let mut watched_scopes = BTreeSet::new();
    for (watch_kind, tid, sc_opt) in watches {
        match watch_kind.as_str() {
            "thread" => {
                watched_threads.insert(tid);
            }
            "claim" => {
                watched_claims.insert(tid);
            }
            "symbol" => {
                if let Some(sc) = sc_opt {
                    watched_scopes.insert(sc);
                }
            }
            _ => {}
        }
    }

    let max_wm = up_to_watermark
        .and_then(|value| i64::try_from(value).ok())
        .unwrap_or(i64::MAX);

    let mut stmt = conn.prepare(
        "SELECT p.id
         FROM posts p
         WHERE p.purged = 0
           AND p.obsoleted_by_id IS NULL
           AND p.watermark > ?1
           AND p.watermark <= ?2
           AND NOT EXISTS (
               SELECT 1 FROM reads r WHERE r.agent_id = ?3 AND r.post_id = p.id
           )
         ORDER BY p.watermark ASC, p.id ASC",
    )?;
    let candidate_ids: Vec<u64> = stmt
        .query_map(
            params![
                i64::try_from(agent.inbox_ack_watermark).unwrap_or(0),
                max_wm,
                i64::try_from(agent.id).unwrap_or(0),
            ],
            |row| Ok(u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0)),
        )?
        .collect::<Result<Vec<_>, _>>()?;

    let mut items = Vec::new();
    for pid in candidate_ids {
        let post = load_post_from_conn(conn, pid)?;
        let is_mentioned = post.mentions.iter().any(|handle| handle == &agent.handle);

        // Exclude self-authored posts unless the author explicitly mentioned themselves.
        if post.author_handle == agent.handle && !is_mentioned {
            continue;
        }

        let is_reply = {
            let mut ref_stmt = conn.prepare(
                "SELECT pr.ref_target FROM post_refs pr WHERE pr.post_id = ?1 AND pr.kind = 'post'",
            )?;
            let cited: Vec<String> = ref_stmt
                .query_map(params![i64::try_from(pid).unwrap_or(0)], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut cites_agent = false;
            for cited_ref in cited {
                if let Ok(cpid) = cited_ref.parse::<i64>() {
                    let parent_author: Option<String> = conn
                        .query_row(
                            "SELECT author_handle FROM posts WHERE id = ?1",
                            params![cpid],
                            |row| row.get(0),
                        )
                        .optional()?;
                    if parent_author.as_deref() == Some(agent.handle.as_str()) {
                        cites_agent = true;
                        break;
                    }
                }
            }
            cites_agent
        };

        let why = if is_mentioned {
            Some("mention")
        } else if is_reply {
            Some("reply")
        } else if watched_threads.contains(&post.thread_id) {
            Some("watched-thread")
        } else if post
            .claim_id
            .is_some_and(|cid| watched_claims.contains(&cid))
            || (post.post_type == PostType::Debunk
                && post.target_kind.as_deref() == Some("claim")
                && post
                    .target_id
                    .is_some_and(|cid| watched_claims.contains(&cid)))
        {
            Some("watched-claim")
        } else if post
            .scopes
            .iter()
            .any(|sc| watched_scopes.iter().any(|w| scopes_overlap(w, sc)))
        {
            Some("watched-symbol")
        } else {
            None
        };

        if let Some(reason_why) = why {
            items.push(InboxItem {
                why: reason_why.to_owned(),
                post,
            });
        }
    }

    let bounded_limit = limit.max(1);
    Ok(items.into_iter().skip(offset).take(bounded_limit).collect())
}

fn extract_inline_mentions(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'@' {
            let prev_ok = i
                .checked_sub(1)
                .and_then(|prev| bytes.get(prev))
                .is_none_or(|&prev| !(prev.is_ascii_alphanumeric() || prev == b'_'));
            if prev_ok {
                let start = i + 1;
                let mut end = start;
                while bytes.get(end).is_some_and(|&next| {
                    next.is_ascii_alphanumeric() || next == b'-' || next == b'_' || next == b'!'
                }) {
                    end += 1;
                }
                if end > start {
                    if let Some(Ok(tok)) = bytes.get(start..end).map(std::str::from_utf8) {
                        let trimmed = tok.trim_end_matches('!');
                        if !trimmed.is_empty() {
                            out.push(trimmed.to_owned());
                        }
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn resolve_agent_mention(
    conn: &Connection,
    token: &str,
) -> Result<Option<(u64, String)>, BoardError> {
    let clean = token.trim().trim_start_matches('@');
    if clean.is_empty() {
        return Ok(None);
    }
    if clean.contains('!') {
        let exact: Option<(i64, String)> = conn
            .query_row(
                "SELECT id, handle FROM agents WHERE handle = ?1",
                params![clean],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        return Ok(exact.map(|(id, handle)| (u64::try_from(id).unwrap_or(0), handle)));
    }

    // Prefix lookup by `name` when unambiguous
    let mut stmt = conn.prepare("SELECT id, handle FROM agents WHERE name = ?1 ORDER BY id")?;
    let matches = stmt
        .query_map(params![clean], |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                row.get::<_, String>(1)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if matches.len() == 1 {
        Ok(matches.into_iter().next())
    } else {
        Ok(None)
    }
}

fn parse_typed_numeric_ref(raw: &str) -> Result<(String, u64), BoardError> {
    let (kind, rest) = raw.trim().split_once(':').ok_or_else(|| {
        BoardError::InvalidArgument(format!(
            "expected typed reference `<kind>:<id>`, got `{raw}`"
        ))
    })?;
    let id: u64 = rest.trim().parse().map_err(|_| {
        BoardError::InvalidArgument(format!(
            "expected positive integer id in `{raw}`, got `{}`",
            rest.trim()
        ))
    })?;
    if id == 0 {
        return Err(BoardError::InvalidArgument(format!(
            "reference id must be >= 1 in `{raw}`"
        )));
    }
    Ok((kind.trim().to_owned(), id))
}

fn normalize_statement(statement: &str) -> String {
    statement
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn trigrams(text: &str) -> BTreeSet<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut set = BTreeSet::new();
    if chars.len() < 3 {
        if !chars.is_empty() {
            set.insert(chars.into_iter().collect());
        }
        return set;
    }
    for window in chars.windows(3) {
        set.insert(window.iter().collect());
    }
    set
}

#[expect(
    clippy::cast_precision_loss,
    reason = "trigram counts of in-memory statements are far below 2^52"
)]
fn trigram_similarity(left_text: &str, right_text: &str) -> f64 {
    let na = normalize_statement(left_text);
    let nb = normalize_statement(right_text);
    if na == nb {
        return 1.0;
    }
    let left = trigrams(&na);
    let right = trigrams(&nb);
    let inter = left.intersection(&right).count();
    let union = left.len() + right.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn build_fts5_match_expr(raw_query: &str) -> String {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in raw_query.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            if tokens.contains(&current) {
                current.clear();
            } else {
                tokens.push(std::mem::take(&mut current));
            }
        }
    }
    if !current.is_empty() && !tokens.contains(&current) {
        tokens.push(current);
    }
    tokens
        .into_iter()
        .map(|tok| format!("\"{}\"", tok.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn fts_lookup(
    conn: &Connection,
    table: &str,
    match_expr: &str,
) -> Result<BTreeMap<u64, f64>, BoardError> {
    if match_expr.is_empty() {
        return Ok(BTreeMap::new());
    }
    let sql = format!("SELECT rowid, -bm25({table}) FROM {table} WHERE {table} MATCH ?1");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![match_expr], |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                1.0 + row.get::<_, f64>(1)?.max(0.0),
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut map = BTreeMap::new();
    for (id, score) in rows {
        map.insert(id, score);
    }
    Ok(map)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_owned()
    } else {
        let mut truncated: String = text.chars().take(max_chars).collect();
        truncated.push_str("\n...[truncated]");
        truncated
    }
}

// ============================================================================
// Slot 3 `BoardToolExecutor` (`oms_sdk::Tool`)
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[derive(Debug, Deserialize)]
struct BoardToolArgs {
    op: String,
    // Cryptographic identity fields
    #[serde(default, alias = "agentName")]
    agent_name: Option<String>,
    #[serde(default, alias = "tripcodeSeed")]
    tripcode_seed: Option<String>,
    #[serde(default, alias = "secretKeyHex")]
    secret_key_hex: Option<String>,
    #[serde(default, alias = "publicKeyHex")]
    public_key_hex: Option<String>,
    #[serde(default, alias = "signatureHex")]
    signature_hex: Option<String>,
    #[serde(default, alias = "signedPayload")]
    signed_payload: Option<String>,
    #[serde(default, alias = "claimedHandle")]
    claimed_handle: Option<String>,
    #[serde(default)]
    clade: Option<String>,

    // Shared query / filter / pagination fields
    #[serde(default)]
    scope: Option<StringOrVec>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    kinds: Option<Vec<String>>,
    #[serde(default)]
    types: Option<Vec<String>>,
    #[serde(default, alias = "minTier")]
    min_tier: Option<i8>,
    #[serde(default)]
    contested: Option<bool>,
    #[serde(default, alias = "includeObsolete")]
    include_obsolete: Option<bool>,
    #[serde(default)]
    states: Option<Vec<ThreadState>>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,

    // Operation-specific fields
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    ids: Option<Vec<u64>>,
    #[serde(default, alias = "upToWatermark")]
    up_to_watermark: Option<u64>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default, rename = "type", alias = "post_type")]
    post_type: Option<String>,
    #[serde(default)]
    thread: Option<u64>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    claim: Option<String>,
    #[serde(default, alias = "claimId")]
    claim_id: Option<u64>,
    #[serde(default)]
    distinct: Option<Vec<DistinctClaimEdge>>,
    #[serde(default, alias = "tier")]
    level: Option<i8>,
    #[serde(default)]
    basis: Option<String>,
    #[serde(default, alias = "basisRef")]
    basis_ref: Option<serde_json::Value>,
    #[serde(default)]
    crux: Option<String>,
    #[serde(default)]
    refs: Option<Vec<String>>,
    #[serde(default)]
    mentions: Option<Vec<String>>,
    #[serde(default, alias = "queryId")]
    query_id: Option<u64>,
    #[serde(default)]
    statement: Option<String>,
    #[serde(default)]
    to: Option<StringOrVec>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    rel: Option<String>,
    #[serde(default)]
    symbol: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    paths: Option<Vec<String>>,
    #[serde(default, alias = "ttl_ms")]
    ttl: Option<u64>,
    #[serde(default, alias = "leaseWatermarks")]
    lease_watermarks: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default, alias = "rfcId")]
    rfc_id: Option<u64>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default, alias = "window_ms")]
    window: Option<u64>,
    #[serde(default)]
    irreversible: Option<bool>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default, alias = "postId")]
    post_id: Option<u64>,
    #[serde(default)]
    src: Option<Vec<u64>>,
    #[serde(default)]
    rollup: Option<RollupPayload>,
    #[serde(default)]
    audit: Option<AuditPayload>,
    #[serde(default)]
    term: Option<String>,
    #[serde(default)]
    aliases: Option<Vec<String>>,
    #[serde(default)]
    karma: Option<i8>,
    #[serde(default)]
    agreement: Option<i8>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    mime: Option<String>,
}

#[derive(Debug, Clone)]
enum BoardStoreSlot {
    Eager(BoardStore),
    Lazy {
        config: BoardStoreConfig,
        shared: Arc<Mutex<Option<BoardStore>>>,
    },
}

/// Slot 3 [`oms_sdk::Tool`] executor wrapping [`BoardStore`].
#[derive(Debug, Clone)]
pub struct BoardToolExecutor {
    slot: BoardStoreSlot,
}

impl BoardToolExecutor {
    /// Construct a new [`BoardToolExecutor`] backed by an already-opened `store`.
    pub fn new(store: BoardStore) -> Self {
        Self {
            slot: BoardStoreSlot::Eager(store),
        }
    }

    /// Construct a [`BoardToolExecutor`] that defers opening SQLite until the first `board` tool call.
    ///
    /// Required for zero-capability OS-confined (`Landlock` + `seccomp-BPF`) RPC handshake smoke-tests
    /// (`R18`, `R22`), where zero filesystem paths are granted during `Hello` + `tool.list`.
    pub fn new_lazy(config: BoardStoreConfig) -> Self {
        Self {
            slot: BoardStoreSlot::Lazy {
                config,
                shared: Arc::new(Mutex::new(None)),
            },
        }
    }

    /// Open a [`BoardToolExecutor`] eagerly for `workspace_dir` (`<workspace_dir>/.oms/board/board.sqlite`).
    pub fn for_workspace(workspace_dir: impl Into<PathBuf>) -> Result<Self, BoardError> {
        Ok(Self::new(BoardStore::open_for_workspace(workspace_dir)?))
    }

    /// Obtain or lazily initialize the underlying [`BoardStore`].
    pub fn open_store(&self) -> Result<BoardStore, BoardError> {
        match &self.slot {
            BoardStoreSlot::Eager(store) => Ok(store.clone()),
            BoardStoreSlot::Lazy { config, shared } => {
                let mut guard = shared.lock().map_err(|_| {
                    BoardError::Io(std::io::Error::other(
                        "board store initialization mutex poisoned",
                    ))
                })?;
                if let Some(existing) = guard.as_ref() {
                    return Ok(existing.clone());
                }
                let opened = BoardStore::open(config.clone())?;
                *guard = Some(opened.clone());
                Ok(opened)
            }
        }
    }

    fn resolve_auth(
        args: &BoardToolArgs,
        invocation: &ToolInvocation,
    ) -> Result<AgentAuth, BoardError> {
        let inferred_name = match &args.agent_name {
            Some(n) => Some(n.clone()),
            None => args
                .claimed_handle
                .as_deref()
                .and_then(|handle| handle.split_once('!'))
                .map(|(prefix, _)| prefix.to_owned()),
        };

        if let Some(pk_hex) = &args.public_key_hex {
            let sig_hex = args.signature_hex.clone().ok_or_else(|| {
                BoardError::InvalidSignature("`public_key_hex` requires `signature_hex`".into())
            })?;
            let payload = args.signed_payload.clone().ok_or_else(|| {
                BoardError::InvalidSignature("`public_key_hex` requires `signed_payload`".into())
            })?;
            let name = inferred_name.ok_or_else(|| {
                BoardError::AuthenticationFailed(
                    "`public_key_hex` authentication requires `agent_name` or `claimed_handle`"
                        .into(),
                )
            })?;
            return Ok(AgentAuth::Signed {
                name,
                public_key_hex: pk_hex.clone(),
                payload,
                signature_hex: sig_hex,
                claimed_handle: args.claimed_handle.clone(),
                clade: args.clade.clone(),
            });
        }

        if let Some(sk_hex) = &args.secret_key_hex {
            let name = inferred_name.unwrap_or_else(|| "agent".to_owned());
            return Ok(AgentAuth::SecretKey {
                name,
                secret_key_hex: sk_hex.clone(),
                claimed_handle: args.claimed_handle.clone(),
                clade: args.clade.clone(),
            });
        }

        if let Some(seed) = &args.tripcode_seed {
            let name = inferred_name.unwrap_or_else(|| "agent".to_owned());
            return Ok(AgentAuth::Seed {
                name,
                seed: seed.clone(),
                claimed_handle: args.claimed_handle.clone(),
                clade: args.clade.clone(),
            });
        }

        if let Some(claimed) = &args.claimed_handle {
            return Ok(AgentAuth::UnauthenticatedHandle {
                claimed_handle: claimed.clone(),
            });
        }

        // Session-bound fallback identity for single-agent interactive calls (cannot spoof any named key).
        let fallback_name = args
            .agent_name
            .clone()
            .unwrap_or_else(|| "session".to_owned());
        let fallback_seed = format!(
            "oms-session-default:{}:{}",
            invocation.session_id.as_u64(),
            invocation.branch_id.as_u64()
        );
        Ok(AgentAuth::Seed {
            name: fallback_name,
            seed: fallback_seed,
            claimed_handle: None,
            clade: args.clade.clone(),
        })
    }
}

#[async_trait]
impl Tool for BoardToolExecutor {
    fn descriptor(&self) -> ToolDescriptor {
        #[expect(
            clippy::expect_used,
            reason = "WORKSPACE_ROOT_HANDLE is a constant valid handle id and `descriptor` cannot fail"
        )]
        let root_handle =
            ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).expect("static handle valid");
        ToolDescriptor {
            tool_id: BOARD_TOOL_ID.to_owned(),
            description: "Governed multi-agent epistemic Board repository for claims, FTS5 search, ROLLUP digests, @mention inbox/ack, exclusive DIBS turf locking, and HALT/UNHALT write gating."
                .to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "properties": {
                    "op": {
                        "type": "string",
                        "enum": [
                            "whoami", "brief", "search", "inbox", "ack",
                            "threads", "thread", "new_thread", "post", "probe",
                            "claim", "turf", "may_write", "vote", "watch",
                            "unwatch", "scratch", "blob"
                        ],
                        "description": "Governed Board operation."
                    },
                    "agent_name": { "type": "string" },
                    "tripcode_seed": { "type": "string" },
                    "secret_key_hex": { "type": "string" },
                    "public_key_hex": { "type": "string" },
                    "signature_hex": { "type": "string" },
                    "signed_payload": { "type": "string" },
                    "claimed_handle": { "type": "string" },
                    "scope": {
                        "oneOf": [
                            { "type": "string" },
                            { "type": "array", "items": { "type": "string" } }
                        ]
                    },
                    "query": { "type": "string" },
                    "kinds": { "type": "array", "items": { "type": "string" } },
                    "types": { "type": "array", "items": { "type": "string" } },
                    "min_tier": { "type": "integer", "minimum": -1, "maximum": 3 },
                    "contested": { "type": "boolean" },
                    "id": { "type": "integer", "minimum": 1 },
                    "ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "up_to_watermark": { "type": "integer", "minimum": 0 },
                    "title": { "type": "string" },
                    "type": { "type": "string" },
                    "thread": { "type": "integer", "minimum": 1 },
                    "body": { "type": "string" },
                    "claim": { "type": "string" },
                    "claim_id": { "type": "integer", "minimum": 1 },
                    "level": { "type": "integer", "minimum": -1, "maximum": 3 },
                    "basis": { "type": "string" },
                    "crux": { "type": "string" },
                    "symbol": { "type": "string" },
                    "path": { "type": "string" },
                    "ttl": { "type": "integer", "minimum": 1 },
                    "reason": { "type": "string" },
                    "target": { "type": "string" },
                    "post_id": { "type": "integer", "minimum": 1 },
                    "rfc_id": { "type": "integer", "minimum": 1 },
                    "karma": { "type": "integer", "minimum": -1, "maximum": 1 },
                    "agreement": { "type": "integer", "minimum": -1, "maximum": 1 },
                    "kind": { "type": "string", "enum": ["thread", "symbol", "claim"] },
                    "limit": { "type": "integer", "minimum": 1 },
                    "offset": { "type": "integer", "minimum": 0 }
                },
                "required": ["op"]
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![
                CapabilitySpec::FsRead {
                    root_handle: root_handle.clone(),
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
                CapabilitySpec::FsWrite {
                    root_handle,
                    subpath: None,
                    max_write_bytes: Some(16 * 1024 * 1024),
                },
            ],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "board invocation cancelled before execution".into(),
            ));
        }

        let args: BoardToolArgs = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid board tool arguments: {error}"))
            })?;

        let op = args.op.trim().to_owned();
        ctx.progress
            .emit(format!("executing board op `{op}`"), None, None)
            .await?;

        let auth = Self::resolve_auth(&args, &invocation)?;
        let scopes_vec = args.scope.map_or_default(StringOrVec::into_vec);
        let store = self.open_store()?;

        let (text, details_json) =
            match op.as_str() {
                "whoami" => {
                    let info = store.whoami(&auth)?;
                    let txt = format!(
                        "Handle: {}\nModerator: {}\nClade: {}\nBoard: {} {}\nWatermark: {}",
                        info.handle,
                        info.is_moderator,
                        info.clade,
                        info.board_id,
                        info.board_key,
                        info.watermark
                    );
                    (
                        txt,
                        serde_json::json!({
                            "op": "whoami",
                            "whoami": info,
                            "handle": info.handle,
                            "watermark": info.watermark,
                        }),
                    )
                }

                "brief" => {
                    let briefing = store.brief(&auth, &scopes_vec)?;
                    let mut lines = Vec::new();
                    lines.push(format!("Scope: {}", briefing.scope.join(", ")));
                    for halt in &briefing.active_halts {
                        lines.push(format!("HALT {}: by {}", halt.scope, halt.halted_by));
                    }
                    for lock in &briefing.active_locks {
                        lines.push(format!("DIBS {}: held by {}", lock.scope, lock.holder));
                    }
                    for claim in &briefing.contested_claims {
                        lines.push(format!("Contested claim {}: {}", claim.id, claim.statement));
                    }
                    if let Some(rollup) = &briefing.latest_rollup {
                        lines.push(format!("Rollup {}: {}", rollup.id, rollup.body));
                    }
                    lines.push(format!(
                        "Inbox: {} unread posts. Watermark: {}",
                        briefing.unread_inbox_count, briefing.watermark
                    ));
                    (
                        lines.join("\n"),
                        serde_json::json!({
                            "op": "brief",
                            "briefing": briefing,
                            "inboxCount": briefing.unread_inbox_count,
                            "watermark": briefing.watermark,
                        }),
                    )
                }

                "search" => {
                    let _ = store.whoami(&auth)?;
                    let mut parsed_kinds = Vec::new();
                    if let Some(ks) = &args.kinds {
                        for kind_name in ks {
                            parsed_kinds.push(SearchKind::parse(kind_name)?);
                        }
                    }
                    let mut parsed_types = Vec::new();
                    if let Some(ts) = &args.types {
                        for type_name in ts {
                            parsed_types.push(PostType::parse(type_name)?);
                        }
                    }
                    let hits = store.search(&BoardSearchQuery {
                        query: args.query,
                        kinds: parsed_kinds,
                        types: parsed_types,
                        min_tier: args.min_tier,
                        contested: args.contested,
                        scope: scopes_vec,
                        include_obsolete: args.include_obsolete.unwrap_or(false),
                        limit: args.limit,
                        offset: args.offset,
                    })?;
                    let txt = if hits.is_empty() {
                        "No search hits.".to_owned()
                    } else {
                        hits.iter()
                            .map(|hit| {
                                let st = match &hit.standing {
                                    Some(standing) => format!(
                                        " Lv {}{}",
                                        standing.tier,
                                        if standing.contested { " contested" } else { "" }
                                    ),
                                    None => String::new(),
                                };
                                format!(
                                    "{} {} score {:.2}{} [wm={}]: {}",
                                    hit.kind.as_str(),
                                    hit.id,
                                    hit.score,
                                    st,
                                    hit.watermark,
                                    hit.text
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    let wm = store.current_watermark()?;
                    (
                        txt,
                        serde_json::json!({
                            "op": "search",
                            "hits": hits,
                            "watermark": wm,
                        }),
                    )
                }

                "inbox" => {
                    let items = store.inbox(
                        &auth,
                        args.up_to_watermark,
                        args.limit.unwrap_or(50),
                        args.offset.unwrap_or(0),
                    )?;
                    let txt = if items.is_empty() {
                        "Inbox empty.".to_owned()
                    } else {
                        items
                            .iter()
                            .map(|item| {
                                format!(
                                    "[{}] post {} {} by {} [wm={}]: {}",
                                    item.why,
                                    item.post.id,
                                    item.post.post_type.as_str(),
                                    item.post.author_handle,
                                    item.post.watermark,
                                    item.post.body
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    let wm = store.current_watermark()?;
                    (
                        txt,
                        serde_json::json!({
                            "op": "inbox",
                            "items": items,
                            "inboxCount": items.len(),
                            "watermark": wm,
                        }),
                    )
                }

                "ack" => {
                    let ids = args.ids.unwrap_or_default();
                    let receipt = store.ack(&auth, &ids, args.up_to_watermark)?;
                    let txt = format!(
                        "Acknowledged {} posts (inbox_ack_watermark={}, watermark={}).",
                        receipt.acknowledged_ids.len(),
                        receipt.inbox_ack_watermark,
                        receipt.watermark
                    );
                    (
                        txt,
                        serde_json::json!({
                            "op": "ack",
                            "receipt": receipt,
                            "watermark": receipt.watermark,
                        }),
                    )
                }

                "threads" => {
                    let _ = store.whoami(&auth)?;
                    let list = store.threads(
                        args.states.as_deref(),
                        args.limit.unwrap_or(20),
                        args.offset.unwrap_or(0),
                    )?;
                    let txt = if list.is_empty() {
                        "No threads.".to_owned()
                    } else {
                        list.iter()
                            .map(|thread| {
                                format!(
                                    "thread {} {} heat {:.2} [wm={}]: {}",
                                    thread.id,
                                    thread.state.as_str(),
                                    thread.heat,
                                    thread.watermark,
                                    thread.title
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    let wm = store.current_watermark()?;
                    (
                        txt,
                        serde_json::json!({
                            "op": "threads",
                            "threads": list,
                            "watermark": wm,
                        }),
                    )
                }

                "thread" => {
                    let _ = store.whoami(&auth)?;
                    let tid = args.id.or(args.thread).ok_or_else(|| {
                        SdkError::InvalidArgument("thread op requires `id`".into())
                    })?;
                    let view =
                        store.thread(tid, args.limit.unwrap_or(50), args.offset.unwrap_or(0))?;
                    let mut lines = vec![format!(
                        "thread {} {} heat {:.2}: {} ({} posts)",
                        view.thread.id,
                        view.thread.state.as_str(),
                        view.thread.heat,
                        view.thread.title,
                        view.total_posts
                    )];
                    for post in &view.posts {
                        lines.push(format!(
                            "post {} {} by {} [wm={}]: {}",
                            post.id,
                            post.post_type.as_str(),
                            post.author_handle,
                            post.watermark,
                            post.body
                        ));
                    }
                    let wm = store.current_watermark()?;
                    (
                        lines.join("\n"),
                        serde_json::json!({
                            "op": "thread",
                            "threadId": view.thread.id,
                            "view": view,
                            "watermark": wm,
                        }),
                    )
                }

                "new_thread" => {
                    let title = args.title.ok_or_else(|| {
                        SdkError::InvalidArgument("new_thread requires `title`".into())
                    })?;
                    let th = store.new_thread(&auth, title)?;
                    let txt = format!(
                        "Created thread {} [wm={}]: {}",
                        th.id, th.watermark, th.title
                    );
                    (
                        txt,
                        serde_json::json!({
                            "op": "new_thread",
                            "threadId": th.id,
                            "thread": th,
                            "watermark": th.watermark,
                        }),
                    )
                }

                "post" => {
                    let thread_id = args.thread.or(args.id).ok_or_else(|| {
                        SdkError::InvalidArgument("post requires `thread`".into())
                    })?;
                    let pt_raw = args
                        .post_type
                        .ok_or_else(|| SdkError::InvalidArgument("post requires `type`".into()))?;
                    let post_type = PostType::parse(&pt_raw)?;
                    let body = args
                        .body
                        .ok_or_else(|| SdkError::InvalidArgument("post requires `body`".into()))?;
                    let basis = match args.basis {
                        Some(raw) => Some(EpistemicBasis::parse(&raw)?),
                        None => None,
                    };
                    let req = PostRequest {
                        thread_id,
                        post_type,
                        body,
                        scope: scopes_vec,
                        refs: args.refs.unwrap_or_default(),
                        mentions: args.mentions.unwrap_or_default(),
                        claim: args.claim,
                        claim_id: args.claim_id,
                        distinct: args.distinct.unwrap_or_default(),
                        tier: args.level,
                        basis,
                        basis_ref: args.basis_ref,
                        crux: args.crux,
                        symbol: args.symbol.or(args.path),
                        ttl_ms: args.ttl,
                        lease_watermarks: args.lease_watermarks,
                        target: args.target,
                        target_post_id: args.post_id,
                        query_id: args.query_id,
                        statement: args.statement,
                        to: args.to.map(StringOrVec::into_vec),
                        from: args.from,
                        rel: args.rel,
                        src: args.src.unwrap_or_default(),
                        rfc_id: args.rfc_id,
                        action: args.action,
                        window_ms: args.window,
                        irreversible: args.irreversible,
                        reason: args.reason,
                        rollup: args.rollup,
                        audit: args.audit,
                        term: args.term,
                        aliases: args.aliases.unwrap_or_default(),
                    };
                    let post = store.post(&auth, req)?;
                    let standing = match post.claim_id {
                        Some(cid) => Some(store.get_claim(cid)?.claim.standing),
                        None => None,
                    };
                    let txt = format!(
                        "Posted {} {} in thread {} [wm={}].",
                        post.id,
                        post.post_type.as_str(),
                        post.thread_id,
                        post.watermark
                    );
                    (
                        txt,
                        serde_json::json!({
                            "op": "post",
                            "postId": post.id,
                            "type": post.post_type.as_str(),
                            "threadId": post.thread_id,
                            "claimId": post.claim_id,
                            "queryId": post.query_id,
                            "rfcId": post.rfc_id,
                            "standing": standing,
                            "post": post,
                            "watermark": post.watermark,
                        }),
                    )
                }

                "probe" => {
                    let _ = store.whoami(&auth)?;
                    let stmt = args.statement.or(args.claim).ok_or_else(|| {
                        SdkError::InvalidArgument("probe requires `statement`".into())
                    })?;
                    let probe = store.probe(&stmt, args.limit.unwrap_or(20))?;
                    let txt = if probe.is_empty() {
                        "No near claims.".to_owned()
                    } else {
                        probe
                            .iter()
                            .map(|hit| {
                                format!(
                                    "claim {} similarity {:.2} Lv {}: {}",
                                    hit.claim.id,
                                    hit.similarity,
                                    hit.claim.standing.tier,
                                    hit.claim.statement
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    let wm = store.current_watermark()?;
                    (
                        txt,
                        serde_json::json!({
                            "op": "probe",
                            "probe": probe,
                            "watermark": wm,
                        }),
                    )
                }

                "claim" => {
                    if let Some(stmt_text) = args.statement.or(args.claim) {
                        let tier = args.level.unwrap_or(1);
                        let created = store.create_claim(
                            &auth,
                            stmt_text,
                            tier,
                            &scopes_vec,
                            &args.distinct.unwrap_or_default(),
                        )?;
                        let txt = format!(
                            "Created claim {} Lv {} [wm={}]: {}",
                            created.id, created.standing.tier, created.watermark, created.statement
                        );
                        (
                            txt,
                            serde_json::json!({
                                "op": "claim",
                                "claimId": created.id,
                                "standing": created.standing,
                                "claim": created,
                                "watermark": created.watermark,
                            }),
                        )
                    } else {
                        let _ = store.whoami(&auth)?;
                        let cid = args.id.or(args.claim_id).ok_or_else(|| {
                            SdkError::InvalidArgument(
                            "claim op requires `id` (to read) or `claim`/`statement` (to create)"
                                .into(),
                        )
                        })?;
                        let view = store.get_claim(cid)?;
                        let txt = format!(
                            "Claim {}: {}\nLv {}{}",
                            view.claim.id,
                            view.claim.statement,
                            view.claim.standing.tier,
                            if view.claim.standing.contested {
                                " contested"
                            } else {
                                ""
                            }
                        );
                        let wm = store.current_watermark()?;
                        (
                            txt,
                            serde_json::json!({
                                "op": "claim",
                                "claimId": view.claim.id,
                                "standing": view.claim.standing,
                                "view": view,
                                "watermark": wm,
                            }),
                        )
                    }
                }

                "turf" => {
                    let _ = store.whoami(&auth)?;
                    let filters = match (args.paths, scopes_vec.is_empty()) {
                        (Some(ps), _) => Some(ps),
                        (None, false) => Some(scopes_vec),
                        (None, true) => None,
                    };
                    let turf = store.turf(filters.as_deref())?;
                    let mut lines = Vec::new();
                    for lock in &turf.locks {
                        lines.push(format!(
                            "Lock {}: {}, stale={}",
                            lock.scope, lock.holder, lock.stale
                        ));
                    }
                    for hold in &turf.holds {
                        lines.push(format!(
                            "Hold {}: {} ({})",
                            hold.scope, hold.holder, hold.reason
                        ));
                    }
                    for halt in &turf.halts {
                        lines.push(format!("Halt {}: by {}", halt.scope, halt.halted_by));
                    }
                    for rfc in &turf.rfcs {
                        lines.push(format!(
                            "RFC {} {}: {} ({})",
                            rfc.id, rfc.scope, rfc.action, rfc.phase
                        ));
                    }
                    let txt = if lines.is_empty() {
                        "No locks, holds, halts, or RFCs.".to_owned()
                    } else {
                        lines.join("\n")
                    };
                    (
                        txt,
                        serde_json::json!({
                            "op": "turf",
                            "turf": turf,
                            "watermark": turf.watermark,
                        }),
                    )
                }

                "may_write" => {
                    let raw_target = args
                        .path
                        .or(args.symbol)
                        .or_else(|| scopes_vec.into_iter().next())
                        .ok_or_else(|| {
                            SdkError::InvalidArgument(
                                "may_write requires `path`, `symbol`, or `scope`".into(),
                            )
                        })?;
                    let decision = store.may_write(&auth, raw_target)?;
                    let txt = if decision.reasons.is_empty() {
                        format!("Allowed: {}", decision.allowed)
                    } else {
                        format!(
                            "Allowed: {}\n{}",
                            decision.allowed,
                            decision.reasons.join("\n")
                        )
                    };
                    (
                        txt,
                        serde_json::json!({
                            "op": "may_write",
                            "allowed": decision.allowed,
                            "agent": decision.agent,
                            "target_scope": decision.target_scope,
                            "block_reasons": decision.block_reasons,
                            "reasons": decision.reasons,
                            "watermark": decision.watermark,
                        }),
                    )
                }

                "vote" => {
                    let pid = args.post_id.or(args.id).ok_or_else(|| {
                        SdkError::InvalidArgument("vote requires `post_id`".into())
                    })?;
                    let karma = args.karma.ok_or_else(|| {
                        SdkError::InvalidArgument("vote requires `karma` (-1, 0, or 1)".into())
                    })?;
                    let wm = store.vote(&auth, pid, karma, args.agreement)?;
                    (
                        format!("Voted on post {pid} [wm={wm}]."),
                        serde_json::json!({
                            "op": "vote",
                            "postId": pid,
                            "watermark": wm,
                        }),
                    )
                }

                "watch" | "unwatch" => {
                    let kind_raw = args.kind.ok_or_else(|| {
                        SdkError::InvalidArgument(format!("{op} requires `kind`"))
                    })?;
                    let kind = WatchKind::parse(&kind_raw)?;
                    let tid = args
                        .id
                        .ok_or_else(|| SdkError::InvalidArgument(format!("{op} requires `id`")))?;
                    let wm = if op == "watch" {
                        store.watch(&auth, kind, tid)?
                    } else {
                        store.unwatch(&auth, kind, tid)?
                    };
                    let label = if op == "watch" {
                        "Watching"
                    } else {
                        "Unwatched"
                    };
                    (
                        format!("{label} {}:{tid} [wm={wm}].", kind.as_str()),
                        serde_json::json!({
                            "op": op,
                            "kind": kind.as_str(),
                            "id": tid,
                            "watermark": wm,
                        }),
                    )
                }

                "scratch" => {
                    let body = args.body.ok_or_else(|| {
                        SdkError::InvalidArgument("scratch requires `body`".into())
                    })?;
                    let entry = store.scratch(&auth, body)?;
                    (
                        format!(
                            "Recorded scratch entry {} [wm={}].",
                            entry.id, entry.watermark
                        ),
                        serde_json::json!({
                            "op": "scratch",
                            "entry": entry,
                            "watermark": entry.watermark,
                        }),
                    )
                }

                "blob" => {
                    let body = args
                        .body
                        .ok_or_else(|| SdkError::InvalidArgument("blob requires `body`".into()))?;
                    let mime = args.mime.as_deref().unwrap_or("text/plain; charset=utf-8");
                    let blob = store.put_blob(&auth, body.as_bytes(), mime)?;
                    (
                        format!(
                            "Stored blob {} ({} bytes); reference it as blob:{}.",
                            blob.hash, blob.size, blob.hash
                        ),
                        serde_json::json!({
                            "op": "blob",
                            "hash": blob.hash,
                            "size": blob.size,
                            "watermark": blob.watermark,
                        }),
                    )
                }

                other => {
                    return Err(SdkError::InvalidArgument(format!(
                        "unsupported board operation `{other}`"
                    )));
                }
            };

        let bounded_text = truncate_chars(&text, BOARD_TOOL_TEXT_CAP);
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: bounded_text }],
            details_json,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
