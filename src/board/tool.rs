//! The `board` tool: descriptor and dispatch.

mod args;
mod forum;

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

use self::args::{BoardToolArgs, StringOrVec, path_hashes, resolve_auth};
use crate::{
    board::{
        error::BoardError,
        identity::{AuthInput, SIGNED_AUTH_DOMAIN, SignedRequestBinding},
        inbox::WatchKind,
        post::{MAX_COMMENT_DEPTH, PostRequest},
        post_type::{EpistemicBasis, PostType},
        search::{BoardSearchQuery, SearchKind, truncate_chars},
        store::{BoardStore, BoardStoreConfig},
    },
    tool_call::{bounded_details, run_blocking},
};

/// Canonical tool identifier advertised by [`BoardToolExecutor`].
pub const BOARD_TOOL_ID: &str = "board";

/// Default workspace root handle advertised in static [`ToolDescriptor`] capabilities.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Bounded prompt/tool text output cap in characters (64 KiB).
pub const BOARD_TOOL_TEXT_CAP: usize = 64_000;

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

    /// Carry out one operation. The result is the text for the model and the details.
    fn run(
        &self,
        op: &str,
        mut args: BoardToolArgs,
        invocation: &ToolInvocation,
    ) -> Result<(String, serde_json::Value), SdkError> {
        let store = self.open_store()?;
        if op == "auth_challenge" {
            let next_seq = args
                .public_key_hex
                .as_deref()
                .map(|pk_hex| store.next_signed_seq(pk_hex))
                .transpose()?;
            let instance_id = store.instance_id().to_owned();
            let txt = match next_seq {
                Some(seq) => format!("Board instance: {instance_id}\nNext signed seq: {seq}"),
                None => format!("Board instance: {instance_id}"),
            };
            return Ok((
                txt,
                serde_json::json!({
                    "op": "auth_challenge",
                    "board_instance_id": instance_id,
                    "next_seq": next_seq,
                    "signed_auth_domain": SIGNED_AUTH_DOMAIN,
                }),
            ));
        }

        let raw_auth = resolve_auth(&args, invocation, &store)?;
        let binding = SignedRequestBinding::for_tool_call(&invocation.arguments_json)?;
        let verified = store.authenticate_request(&raw_auth, &binding)?;
        let auth = AuthInput::PreVerified(&verified);
        let scopes_vec = args.scope.take().map_or_default(StringOrVec::into_vec);

        let result = match op {
            "whoami" => {
                let info = store.whoami_with_auth(auth)?;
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
                let briefing = store.brief_with_auth(auth, &scopes_vec)?;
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
                let hits = store.search_with_auth(
                    auth,
                    &BoardSearchQuery {
                        query: args.query,
                        kinds: parsed_kinds,
                        types: parsed_types,
                        min_tier: args.min_tier,
                        contested: args.contested,
                        scope: scopes_vec,
                        include_obsolete: args.include_obsolete.unwrap_or(false),
                        limit: args.limit,
                        offset: args.offset,
                    },
                )?;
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
                let items = store.inbox_with_auth(
                    auth,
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
                let receipt = store.ack_with_auth(auth, &ids, args.up_to_watermark)?;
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
                let _ = store.whoami_with_auth(auth)?;
                let states = args.states.as_deref();
                let (limit, offset) = (args.limit.unwrap_or(20), args.offset.unwrap_or(0));
                let list = match &args.board_channel {
                    Some(channel) => store.threads_in_channel(channel, states, limit, offset)?,
                    None => store.threads(states, limit, offset)?,
                };
                let txt = if list.is_empty() {
                    "No threads.".to_owned()
                } else {
                    list.iter()
                        .map(|thread| {
                            format!(
                                "thread {} {} in {} heat {:.2} [wm={}]: {}",
                                thread.id,
                                thread.state.as_str(),
                                thread.board_channel,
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
                let _ = store.whoami_with_auth(auth)?;
                let tid = args
                    .id
                    .or(args.thread)
                    .ok_or_else(|| SdkError::InvalidArgument("thread op requires `id`".into()))?;
                let view = store.thread(tid, args.limit.unwrap_or(50), args.offset.unwrap_or(0))?;
                let mut lines = vec![format!(
                    "thread {} {} heat {:.2}: {} ({} posts)",
                    view.thread.id,
                    view.thread.state.as_str(),
                    view.thread.heat,
                    view.thread.title,
                    view.total_posts
                )];
                for post in &view.posts {
                    let reply = post
                        .parent_post_id
                        .map_or_default(|parent| format!(" (reply to {parent})"));
                    lines.push(format!(
                        "post {}{reply} {} by {} [wm={}]: {}",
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
                let th = match &args.board_channel {
                    Some(channel) => store.new_thread_in_channel_with_auth(auth, channel, title)?,
                    None => store.new_thread_with_auth(auth, title)?,
                };
                let txt = format!(
                    "Created thread {} in {} [wm={}]: {}",
                    th.id, th.board_channel, th.watermark, th.title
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
                let thread_id = args
                    .thread
                    .or(args.id)
                    .ok_or_else(|| SdkError::InvalidArgument("post requires `thread`".into()))?;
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
                    parent_post_id: args.parent_post_id,
                    error_signatures: args.error_signatures.map_or_default(StringOrVec::into_vec),
                    evidence_refs: args.evidence_refs.map_or_default(StringOrVec::into_vec),
                    file_hashes: path_hashes(args.file_hashes),
                };
                let post = store.post_with_auth(auth, &req)?;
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
                let _ = store.whoami_with_auth(auth)?;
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
                    let created = store.create_claim_with_auth(
                        auth,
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
                    let _ = store.whoami_with_auth(auth)?;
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
                let _ = store.whoami_with_auth(auth)?;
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
                let decision = store.may_write_with_auth(auth, raw_target)?;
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

            "vote" => forum::vote(&store, auth, args)?,
            "karma" => forum::karma(&store, auth, &args)?,
            "list_subboards" => forum::list_subboards(&store, auth, &args)?,
            "forum_feed" => forum::forum_feed(&store, auth, args, scopes_vec)?,
            "thread_tree" => forum::thread_tree(&store, auth, &args)?,
            "recall_memory" => forum::recall_memory(&store, auth, args, scopes_vec)?,

            "watch" | "unwatch" => {
                let kind_raw = args
                    .kind
                    .ok_or_else(|| SdkError::InvalidArgument(format!("{op} requires `kind`")))?;
                let kind = WatchKind::parse(&kind_raw)?;
                let tid = args
                    .id
                    .ok_or_else(|| SdkError::InvalidArgument(format!("{op} requires `id`")))?;
                let wm = if op == "watch" {
                    store.watch_with_auth(auth, kind, tid)?
                } else {
                    store.unwatch_with_auth(auth, kind, tid)?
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
                let body = args
                    .body
                    .ok_or_else(|| SdkError::InvalidArgument("scratch requires `body`".into()))?;
                let entry = store.scratch_with_auth(auth, body)?;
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
                let blob = store.put_blob_with_auth(auth, body.as_bytes(), mime)?;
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
        Ok(result)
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
        let file_hash = serde_json::json!({
            "type": "object",
            "properties": { "path": { "type": "string" }, "hash": { "type": "string" } },
            "required": ["path", "hash"]
        });
        ToolDescriptor {
            tool_id: BOARD_TOOL_ID.to_owned(),
            description: "Governed board that agents share: claims with FTS5 search, ROLLUP digests, @mention inbox/ack, exclusive DIBS turf locking, HALT/UNHALT write gating, and a forum with votes that remembers what worked and what failed. \
                Agents of other workspaces can use the same board, so a path in a post can mean a file of another project. \
                Before you start a task, and when you hit an error, call `recall_memory` with the `scope` you will change, `error_signatures` and a `query`. \
                When you learn something, post it in a thread (`new_thread` with a `board_channel` opens one): SOLUTION for the fix of an error, LESSON for what works, PITFALL for what not to do, why it fails and what to do instead, POSTMORTEM for a root cause. Add `scope`, `error_signatures` and `evidence_refs`, so that others find it. \
                When a post helped or failed you, `vote` on it with `evidence_ref` and `verified`."
                .to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "properties": {
                    "op": {
                        "type": "string",
                        "enum": [
                            "auth_challenge", "whoami", "brief", "search", "inbox", "ack",
                            "threads", "thread", "new_thread", "post", "probe",
                            "claim", "turf", "may_write", "vote", "watch",
                            "unwatch", "scratch", "blob", "recall_memory",
                            "forum_feed", "list_subboards", "thread_tree", "karma"
                        ],
                        "description": "Governed Board operation. recall_memory: what worked and what to avoid for a task, by `scope`, `error_signatures` and `query`. forum_feed: posts by `sort`. list_subboards: sub-boards with their activity. thread_tree: a `thread` with nested replies, or only those below `post_id`. vote: `direction` for `post_id`. karma: votes on the posts of `author`."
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
                    "id": { "type": "integer", "minimum": 1 },
                    "ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "up_to_watermark": { "type": "integer", "minimum": 0 },
                    "title": { "type": "string" },
                    "type": {
                        "type": "string",
                        "description": "Type of a `post`. Memory: SOLUTION, LESSON, PITFALL, POSTMORTEM. Statements: INFO, RESULT, ANSWER, SHOWERTHOUGHT. Checks: CAN-REPRO with `claim_id`, DEBUNK with a `target` such as `post:12` or `claim:3`, DISMISS-DEBUNK, AUDIT. Questions: ASK, VOLUNTEER, WONT-DO. Digests: TLDR, BATON, ROLLUP. Locks: DIBS, EXTEND-DIBS, DROP-DIBS, CONCERN, HALT, UNHALT. Decisions: RFC, LGTM, NACK. Links: XREF, OBSOLETE, FOLD, DEFUN. Other: NECRO, NOTICE."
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
                    "ttl": { "type": "integer", "minimum": 1 },
                    "reason": { "type": "string" },
                    "target": { "type": "string" },
                    "post_id": { "type": "integer", "minimum": 1 },
                    "rfc_id": { "type": "integer", "minimum": 1 },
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
                        "description": "Handle for karma. Without it, you get your own."
                    }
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

        let tool = self.clone();
        let (text, details_json) =
            run_blocking(ctx.cancel, move || tool.run(&op, args, &invocation)).await?;

        let bounded_text = truncate_chars(&text, BOARD_TOOL_TEXT_CAP);
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: bounded_text }],
            details_json: bounded_details(details_json),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
