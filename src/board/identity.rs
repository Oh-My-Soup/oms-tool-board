//! Agent identities: Ed25519 credentials, tripcode handles and request-bound signature checks.

mod binding;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use oms_contracts::{BranchId, SessionId};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use self::binding::{
    MAX_SIGNED_PAYLOAD_BYTES, SIGNED_AUTH_DOMAIN, SignedRequestBinding, SignedSurface,
    format_signed_payload,
};
use self::binding::{TOOL_AUTH_FIELDS, parse_signed_payload_seq};
use crate::board::error::BoardError;

/// Maximum UTF-8 byte length of an agent clade tag.
const MAX_CLADE_BYTES: usize = 64;

/// Domain tag separating session-fallback Ed25519 derivation from caller-supplied `tripcode_seed`.
const SESSION_FALLBACK_DOMAIN: &[u8] = b"oms-board-session-fallback-v1:";

/// Decode an exact `LEN`-byte hex string (trimmed of surrounding whitespace) into a stack array
/// without allocating heap memory on oversized or malformed inputs.
fn decode_hex_array<const LEN: usize>(
    raw: &str,
    label: &str,
    make_err: fn(String) -> BoardError,
) -> Result<[u8; LEN], BoardError> {
    let trimmed = raw.trim();
    let expected_hex_len = LEN
        .checked_mul(2)
        .ok_or_else(|| make_err(format!("{label} expected hex length overflow")))?;
    if trimmed.len() != expected_hex_len {
        return Err(make_err(format!(
            "{label} must be exactly {expected_hex_len} hex characters ({LEN} bytes)"
        )));
    }
    let mut bytes = [0u8; LEN];
    hex::decode_to_slice(trimmed, &mut bytes)
        .map_err(|error| make_err(format!("invalid {label}: {error}")))?;
    Ok(bytes)
}

fn parse_verifying_key(public_key_hex: &str) -> Result<VerifyingKey, BoardError> {
    let pk_arr: [u8; 32] = decode_hex_array(
        public_key_hex,
        "public_key_hex",
        BoardError::InvalidSignature,
    )?;
    VerifyingKey::from_bytes(&pk_arr)
        .map_err(|error| BoardError::InvalidSignature(error.to_string()))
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

pub(super) fn normalize_public_key_hex(public_key_hex: &str) -> Result<String, BoardError> {
    let verifying_key = parse_verifying_key(public_key_hex)?;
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
        session_id: SessionId,
        branch_id: BranchId,
        clade: Option<&str>,
    ) -> Result<Self, BoardError> {
        let mut hasher = Sha256::new();
        hasher.update(SESSION_FALLBACK_DOMAIN);
        hasher.update(fallback_secret);
        hasher.update(session_id.as_u64().to_le_bytes());
        hasher.update(branch_id.as_u64().to_le_bytes());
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
    let sig_arr: [u8; 64] =
        decode_hex_array(&sig_hex, "signature_hex", BoardError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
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
            let secret: [u8; 32] = decode_hex_array(
                secret_key_hex,
                "secret_key_hex",
                BoardError::AuthenticationFailed,
            )?;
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
            let verifying_key = parse_verifying_key(public_key_hex)?;
            let sig_arr: [u8; 64] =
                decode_hex_array(signature_hex, "signature_hex", BoardError::InvalidSignature)?;
            let sig = Signature::from_bytes(&sig_arr);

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
    fn malformed_or_oversized_signed_payloads_are_rejected() {
        let instance_id = "11".repeat(32);
        let binding = SignedRequestBinding::whoami().unwrap();
        let creds = AgentCredentials::from_seed("alice", "alice-unit-seed").unwrap();

        // Non-canonical seq values fail closed.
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
    }

    #[test]
    fn session_fallback_distinguishes_swapped_session_and_branch_ids() {
        let secret = [0x42u8; 32];
        let first = AgentCredentials::from_session_fallback(
            "worker",
            &secret,
            SessionId::new(1),
            BranchId::new(2),
            None,
        )
        .unwrap();
        let swapped = AgentCredentials::from_session_fallback(
            "worker",
            &secret,
            SessionId::new(2),
            BranchId::new(1),
            None,
        )
        .unwrap();
        let same = AgentCredentials::from_session_fallback(
            "worker",
            &secret,
            SessionId::new(1),
            BranchId::new(2),
            None,
        )
        .unwrap();

        assert_ne!(first.public_key_hex(), swapped.public_key_hex());
        assert_ne!(first.handle(), swapped.handle());
        assert_eq!(first.public_key_hex(), same.public_key_hex());
        assert_eq!(first.handle(), same.handle());
    }

    #[test]
    fn oversized_or_malformed_hex_credentials_fail_closed() {
        let instance_id = "22".repeat(32);
        let binding = SignedRequestBinding::whoami().unwrap();
        let creds = AgentCredentials::from_seed("alice", "alice-hex-bounds-seed").unwrap();
        let valid_payload =
            format_signed_payload(&instance_id, &binding, 1, creds.handle(), "default").unwrap();
        let valid_sig = creds.sign_payload(&valid_payload);

        let oversized_hex = "a".repeat(1024 * 1024);
        let short_pk = "aa".repeat(31);
        let odd_pk = "a".repeat(63);
        let non_hex_pk = "zz".repeat(32);
        let multibyte_utf8_pk = "é".repeat(32);

        for bad_pk in [
            oversized_hex.as_str(),
            short_pk.as_str(),
            odd_pk.as_str(),
            non_hex_pk.as_str(),
            multibyte_utf8_pk.as_str(),
            "",
        ] {
            assert!(matches!(
                normalize_public_key_hex(bad_pk),
                Err(BoardError::InvalidSignature(_))
            ));
            let signed_auth = AgentAuth::Signed {
                name: creds.name().to_owned(),
                public_key_hex: bad_pk.to_owned(),
                payload: valid_payload.clone(),
                signature_hex: valid_sig.clone(),
                claimed_handle: Some(creds.handle().to_owned()),
                clade: Some("default".to_owned()),
            };
            assert!(matches!(
                verify_agent_auth(&signed_auth, &instance_id, &binding),
                Err(BoardError::InvalidSignature(_))
            ));
        }

        // Valid uppercase padded public key normalizes to canonical lowercase.
        let padded_upper_pk = format!("  {}  ", creds.public_key_hex().to_uppercase());
        assert_eq!(
            normalize_public_key_hex(&padded_upper_pk).unwrap(),
            creds.public_key_hex()
        );

        let short_sig = "bb".repeat(32);
        let non_hex_sig = "gg".repeat(64);
        for bad_sig in [
            oversized_hex.as_str(),
            short_sig.as_str(),
            non_hex_sig.as_str(),
            "",
        ] {
            let signed_auth = AgentAuth::Signed {
                name: creds.name().to_owned(),
                public_key_hex: creds.public_key_hex(),
                payload: valid_payload.clone(),
                signature_hex: bad_sig.to_owned(),
                claimed_handle: Some(creds.handle().to_owned()),
                clade: Some("default".to_owned()),
            };
            assert!(matches!(
                verify_agent_auth(&signed_auth, &instance_id, &binding),
                Err(BoardError::InvalidSignature(_))
            ));
        }

        for bad_sk in [
            oversized_hex.as_str(),
            short_pk.as_str(),
            non_hex_pk.as_str(),
            "",
        ] {
            let secret_auth = AgentAuth::SecretKey {
                name: "alice".to_owned(),
                secret_key_hex: bad_sk.to_owned(),
                claimed_handle: None,
                clade: None,
            };
            assert!(matches!(
                verify_agent_auth(&secret_auth, &instance_id, &binding),
                Err(BoardError::AuthenticationFailed(_))
            ));
        }
    }
}
