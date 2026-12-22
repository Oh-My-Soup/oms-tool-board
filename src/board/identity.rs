//! Agent identities: Ed25519 credentials, tripcode handles and signature checks.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::board::error::BoardError;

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

pub(super) fn verify_agent_auth(auth: &AgentAuth) -> Result<VerifiedIdentity, BoardError> {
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
