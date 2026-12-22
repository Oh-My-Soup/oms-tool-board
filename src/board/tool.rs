//! The `board` tool: arguments, descriptor and dispatch.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, FsConstraints, MountMode, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;

use crate::board::{
    claim::DistinctClaimEdge,
    error::BoardError,
    identity::AgentAuth,
    inbox::WatchKind,
    post::PostRequest,
    post_type::{EpistemicBasis, PostType},
    rollup::{AuditPayload, RollupPayload},
    search::{BoardSearchQuery, SearchKind, truncate_chars},
    store::{BoardStore, BoardStoreConfig},
    thread::ThreadState,
};

/// Canonical tool identifier advertised by [`BoardToolExecutor`].
pub const BOARD_TOOL_ID: &str = "board";

/// Default workspace root handle advertised in static [`ToolDescriptor`] capabilities.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Bounded prompt/tool text output cap in characters (64 KiB).
pub const BOARD_TOOL_TEXT_CAP: usize = 64_000;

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
