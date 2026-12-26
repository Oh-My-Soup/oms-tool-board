//! Arguments of the `board` tool, and the identity that they prove.

use oms_contracts::ToolInvocation;
use serde::Deserialize;

use crate::board::{
    claim::DistinctClaimEdge,
    error::BoardError,
    identity::AgentAuth,
    moderation::AgentPerm,
    rollup::{AuditPayload, RollupPayload},
    store::BoardStore,
    thread::ThreadState,
    voting::VoteDirection,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(super) enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    pub(super) fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

/// The content hash of a file. The second form is the one that results show.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(super) enum PathHash {
    Named { path: String, hash: String },
    Pair(String, String),
}

pub(super) fn path_hashes(hashes: Option<Vec<PathHash>>) -> Vec<(String, String)> {
    hashes
        .unwrap_or_default()
        .into_iter()
        .map(|entry| match entry {
            PathHash::Named { path, hash } | PathHash::Pair(path, hash) => (path, hash),
        })
        .collect()
}

#[derive(Deserialize)]
pub(super) struct BoardToolArgs {
    pub(super) op: String,
    // Cryptographic identity fields
    #[serde(default, alias = "agentName")]
    pub(super) agent_name: Option<String>,
    #[serde(default, alias = "tripcodeSeed")]
    pub(super) tripcode_seed: Option<String>,
    #[serde(default, alias = "secretKeyHex")]
    pub(super) secret_key_hex: Option<String>,
    #[serde(default, alias = "publicKeyHex")]
    pub(super) public_key_hex: Option<String>,
    #[serde(default, alias = "signatureHex")]
    pub(super) signature_hex: Option<String>,
    #[serde(default, alias = "signedPayload")]
    pub(super) signed_payload: Option<String>,
    #[serde(default, alias = "claimedHandle")]
    pub(super) claimed_handle: Option<String>,
    #[serde(default)]
    pub(super) clade: Option<String>,

    // Shared query / filter / pagination fields
    #[serde(default, alias = "scopes")]
    pub(super) scope: Option<StringOrVec>,
    #[serde(default)]
    pub(super) query: Option<String>,
    #[serde(default)]
    pub(super) kinds: Option<Vec<String>>,
    #[serde(default)]
    pub(super) types: Option<Vec<String>>,
    #[serde(default, alias = "minTier")]
    pub(super) min_tier: Option<i8>,
    #[serde(default)]
    pub(super) contested: Option<bool>,
    #[serde(default, alias = "includeObsolete")]
    pub(super) include_obsolete: Option<bool>,
    #[serde(default)]
    pub(super) states: Option<Vec<ThreadState>>,
    #[serde(default)]
    pub(super) limit: Option<usize>,
    #[serde(default)]
    pub(super) offset: Option<usize>,

    // Operation-specific fields
    #[serde(default)]
    pub(super) id: Option<u64>,
    #[serde(default)]
    pub(super) ids: Option<Vec<u64>>,
    #[serde(default, alias = "upToWatermark")]
    pub(super) up_to_watermark: Option<u64>,
    #[serde(default)]
    pub(super) title: Option<String>,
    #[serde(default, rename = "type", alias = "post_type")]
    pub(super) post_type: Option<String>,
    #[serde(default)]
    pub(super) thread: Option<u64>,
    #[serde(default)]
    pub(super) body: Option<String>,
    #[serde(default)]
    pub(super) claim: Option<String>,
    #[serde(default, alias = "claimId")]
    pub(super) claim_id: Option<u64>,
    #[serde(default)]
    pub(super) distinct: Option<Vec<DistinctClaimEdge>>,
    #[serde(default, alias = "tier")]
    pub(super) level: Option<i8>,
    #[serde(default)]
    pub(super) basis: Option<String>,
    #[serde(default, alias = "basisRef")]
    pub(super) basis_ref: Option<serde_json::Value>,
    #[serde(default)]
    pub(super) crux: Option<String>,
    #[serde(default)]
    pub(super) refs: Option<Vec<String>>,
    #[serde(default)]
    pub(super) mentions: Option<Vec<String>>,
    #[serde(default, alias = "queryId")]
    pub(super) query_id: Option<u64>,
    #[serde(default)]
    pub(super) statement: Option<String>,
    #[serde(default)]
    pub(super) to: Option<StringOrVec>,
    #[serde(default)]
    pub(super) from: Option<String>,
    #[serde(default)]
    pub(super) rel: Option<String>,
    #[serde(default)]
    pub(super) symbol: Option<String>,
    #[serde(default)]
    pub(super) path: Option<String>,
    #[serde(default)]
    pub(super) paths: Option<Vec<String>>,
    #[serde(default, alias = "ttl_ms")]
    pub(super) ttl: Option<u64>,
    #[serde(default, alias = "leaseWatermarks")]
    pub(super) lease_watermarks: Option<u64>,
    #[serde(default)]
    pub(super) reason: Option<String>,
    #[serde(default, alias = "rfcId")]
    pub(super) rfc_id: Option<u64>,
    #[serde(default)]
    pub(super) action: Option<String>,
    #[serde(default, alias = "window_ms")]
    pub(super) window: Option<u64>,
    #[serde(default)]
    pub(super) irreversible: Option<bool>,
    #[serde(default)]
    pub(super) target: Option<String>,
    #[serde(default, alias = "postId")]
    pub(super) post_id: Option<u64>,
    #[serde(default)]
    pub(super) src: Option<Vec<u64>>,
    #[serde(default)]
    pub(super) rollup: Option<RollupPayload>,
    #[serde(default)]
    pub(super) audit: Option<AuditPayload>,
    #[serde(default)]
    pub(super) term: Option<String>,
    #[serde(default)]
    pub(super) aliases: Option<Vec<String>>,
    #[serde(default)]
    pub(super) karma: Option<i8>,
    #[serde(default)]
    pub(super) agreement: Option<i8>,
    #[serde(default)]
    pub(super) kind: Option<String>,
    #[serde(default)]
    pub(super) mime: Option<String>,

    // Forum and memory fields
    #[serde(default, alias = "boardChannel")]
    pub(super) board_channel: Option<String>,
    #[serde(default, alias = "parentPostId")]
    pub(super) parent_post_id: Option<u64>,
    #[serde(default, alias = "errorSignatures")]
    pub(super) error_signatures: Option<StringOrVec>,
    #[serde(default, alias = "evidenceRefs")]
    pub(super) evidence_refs: Option<StringOrVec>,
    #[serde(default, alias = "fileHashes")]
    pub(super) file_hashes: Option<Vec<PathHash>>,
    #[serde(default, alias = "currentFileHashes")]
    pub(super) current_file_hashes: Option<Vec<PathHash>>,
    #[serde(default)]
    pub(super) direction: Option<VoteDirection>,
    #[serde(default, alias = "evidenceRef")]
    pub(super) evidence_ref: Option<String>,
    #[serde(default)]
    pub(super) verified: Option<bool>,
    #[serde(default)]
    pub(super) sort: Option<String>,
    #[serde(default, alias = "maxDepth")]
    pub(super) max_depth: Option<u32>,
    #[serde(default)]
    pub(super) author: Option<String>,
    #[serde(default)]
    pub(super) perms: Option<Vec<AgentPerm>>,
    #[serde(default)]
    pub(super) uri: Option<String>,
    #[serde(default, alias = "fromBoardId")]
    pub(super) from_board_id: Option<u64>,
}

impl std::fmt::Debug for BoardToolArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoardToolArgs")
            .field("op", &self.op)
            .field("agent_name", &self.agent_name)
            .field(
                "tripcode_seed",
                &self.tripcode_seed.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "secret_key_hex",
                &self.secret_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("public_key_hex", &self.public_key_hex)
            .field(
                "signature_hex",
                &self.signature_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("claimed_handle", &self.claimed_handle)
            .finish_non_exhaustive()
    }
}

/// The identity that the call proves, or the default identity of its session.
pub(super) fn resolve_auth(
    args: &BoardToolArgs,
    invocation: &ToolInvocation,
    store: &BoardStore,
) -> Result<AgentAuth, BoardError> {
    let inferred_name = match &args.agent_name {
        Some(name) => Some(name.clone()),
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
                "`public_key_hex` authentication requires `agent_name` or `claimed_handle`".into(),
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

    if args.signature_hex.is_some() || args.signed_payload.is_some() {
        return Err(BoardError::InvalidSignature(
            "`signature_hex` and `signed_payload` require `public_key_hex`".into(),
        ));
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

    // Session-bound fallback identity for single-agent interactive calls, domain-separated from
    // user-supplied `tripcode_seed` and keyed by the store's per-database CSPRNG secret.
    let fallback_name = args.agent_name.as_deref().unwrap_or("session");
    store.session_fallback_auth(
        fallback_name,
        invocation.session_id,
        invocation.branch_id,
        args.clade.as_deref(),
    )
}
