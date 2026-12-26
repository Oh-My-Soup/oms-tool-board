//! `oms-tool-board` (`oms/tool-board`) — Governed multi-agent epistemic **Board** (`board` tool)
//! and native **Beads** project issue/dependency-DAG tracker (`beads` tool) pack for OMS v2
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3).
//!
//! # Public Components
//! - [`BoardStore`] & [`BoardToolExecutor`] (`src/board/`): SQLite WAL epistemic multi-agent
//!   governance board with checked monotonic `watermark: u64` clock, Ed25519 cryptographic
//!   tripcode identities (`handle!tripcode`), FTS5 search, contested `DEBUNK`/`DISMISS-DEBUNK`
//!   standing, `ROLLUP` provenance verification, `@mention`/watched-thread `inbox` & `ack`, and
//!   exclusive `DIBS` turf locking + emergency `HALT`/`UNHALT` write gating (`may_write`). It is
//!   also a forum with sub-boards, replies, votes and feeds, and [`BoardStore::recall_subagent_memory`]
//!   tells an agent what worked and what failed before.
//! - [`BeadsRepository`] & [`BeadsToolExecutor`] (`src/beads/`): Native SQLite WAL issue,
//!   strictly acyclic blocking dependency-DAG, atomic `claim = true` contention guard, and
//!   persistent paged project memory store.
//! - [`GovernancePackRouter`] & [`serve_tool_stdio`]: Combined Slot 3 router & Protobuf stdio
//!   RPC server hosting both `board` and `beads`.

#![forbid(unsafe_code)]
#![recursion_limit = "256"]

pub mod beads;
pub mod board;
mod database;
mod tool_call;

use std::{path::PathBuf, sync::Arc};

pub use beads::{
    BEADS_BATCH_ID_CAP, BEADS_CONFIG_FILES, BEADS_DATABASE_FILE, BEADS_DETAIL_FIELD_CAP,
    BEADS_DIR_NAME, BEADS_GIT_PROGRAM_HANDLE, BEADS_INTERCHANGE_JOURNAL_FILE,
    BEADS_ISSUES_JSONL_FILE, BEADS_LIST_RESULT_CAP, BEADS_MEMORIES_JSONL_FILE, BEADS_SHOW_ID_CAP,
    BEADS_SYNC_REF, BEADS_TOOL_ID, BLOCKING_DEPENDENCY_TYPES, BeadsBlockerSummary,
    BeadsCodeGraphIndexer, BeadsCodeGraphStore, BeadsConfig, BeadsDependency, BeadsError,
    BeadsInterchangeSnapshot, BeadsIssue, BeadsIssueStatus, BeadsIssueType, BeadsMemory,
    BeadsMergeReport, BeadsRepository, BeadsShowField, BeadsStats, BeadsSyncOptions,
    BeadsSyncReport, BeadsToolExecutor, CODE_GRAPH_DATABASE_FILE, CODE_GRAPH_SCHEMA_VERSION,
    CodeGraphChange, CodeGraphChangeKind, CodeGraphConfig, CodeGraphEdge, CodeGraphEdgeKind,
    CodeGraphError, CodeGraphFile, CodeGraphIndexReport, CodeGraphIndexRun, CodeGraphMode,
    CodeGraphQuery, CodeGraphQueryKind, CodeGraphQueryResult, CodeGraphStatusReport,
    CodeGraphSymbol, CodeGraphSymbolKind, CreateIssueInput, DEFAULT_BEADS_SYNC_BRANCH,
    DEFAULT_BEADS_SYNC_REMOTE, MAX_ANCESTOR_SEARCH_DEPTH, MAX_BEADS_CONFIG_BYTES,
    MAX_BEADS_SYNC_ATTEMPTS, MAX_INTERCHANGE_BYTES, MAX_INTERCHANGE_RECORDS, PagedText,
    UpdateIssueInput, discover_beads_init_root, discover_beads_root, load_beads_config,
    page_characters, parse_beads_config_yaml, sanitize_issue_prefix,
};
pub use board::{
    ALL_AGENT_PERMS, AckReceipt, AgentAuth, AgentCredentials, AgentPerm, AuditPayload, AuthorKarma,
    BOARD_TOOL_ID, BlobEntry, BoardBriefing, BoardClaim, BoardEdge, BoardError, BoardIdentity,
    BoardKind, BoardMountTable, BoardNode, BoardPost, BoardSearchHit, BoardSearchQuery, BoardStore,
    BoardStoreConfig, BoardThread, BoardToolExecutor, BoardUri, BoardWriteGuard, CastVote,
    ClaimStanding, ClaimView, CommentNode, CommentSort, ConcernEnforcementMode, ConcernHoldView,
    DEFAULT_BOARD_CHANNEL, DEFAULT_DIBS_TTL_MS, DEFAULT_GRANT_VALIDITY_MS, DEFAULT_HALT_TTL_MS,
    DEFAULT_RATE_LIMIT_MAX_POSTS, DEFAULT_RATE_LIMIT_WINDOW_MS, DEFAULT_RECALL_LIMIT, DibsLockView,
    DistinctClaimEdge, EpistemicBasis, FeedSort, ForumFeedEntry, ForumFeedQuery, HaltView,
    InboxItem, MAX_BOARD_TREE_DEPTH, MAX_BOARD_URI_BYTES, MAX_COMMENT_DEPTH,
    MAX_RATE_LIMIT_EVENTS_PER_AGENT, MAX_RECALL_LIMIT, MAX_SIGNED_PAYLOAD_BYTES, MAX_TURF_TTL_MS,
    MayWriteDecision, MemoryRecallQuery, PostRequest, PostScore, PostType, ProbeHit,
    RecalledMemory, ResolvedBoardUri, RfcGrant, RfcView, RollupOmissions, RollupPayload,
    RollupSourceRef, RollupStatement, SIGNED_AUTH_DOMAIN, ScratchEntry, SearchKind,
    SignedRequestBinding, SignedSurface, SubBoard, SubagentMemoryRecall, ThreadState, ThreadTree,
    ThreadTreeQuery, ThreadView, TripcodeBudget, TripcodeRateLimitConfig, TurfView, VoteDirection,
    VoteReceipt, VoteRequest, VoteTally, WELL_KNOWN_BOARD_CHANNELS, WORKSPACE_ROOT_HANDLE,
    WatchKind, Watermark, WhoAmI, WriteBlockReason, WriteGuardDecision, WriteGuardOutcome,
    WriteGuardWarning, checked_next_watermark, controversy_score, derive_tripcode_handle,
    derive_tripcode_suffix, format_agent_perms, format_board_thread_uri, format_signed_payload,
    hot_score, identify_board, normalize_board_channel, normalize_error_signature,
    normalize_remote_url, normalize_scope, parse_agent_perms, parse_board_uri, pitfall_alert_score,
    scopes_overlap, validate_epistemic_tier, wilson_lower_bound,
};
use oms_contracts::{
    ConnectionEpoch, ContractSlot, ToolDescriptor, ToolInvocation, ToolOutput, TrustClass,
};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, Tool, ToolExecutionContext, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-board";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-board`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this governance tool pack.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-board`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Configuration for [`GovernancePackRouter`].
#[derive(Debug, Clone)]
pub struct GovernancePackConfig {
    /// Workspace root directory (anchors `.beads/oms-beads.sqlite` and default `.oms/board/board.sqlite`).
    pub workspace_dir: PathBuf,
    /// Optional explicit SQLite database path override for [`BoardStore`].
    pub board_db_path: Option<PathBuf>,
    /// Optional hex-encoded Ed25519 public keys pre-authorized as Board moderators.
    pub moderator_public_keys: Vec<String>,
}

impl GovernancePackConfig {
    /// Create a [`GovernancePackConfig`] rooted at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            board_db_path: None,
            moderator_public_keys: Vec::new(),
        }
    }

    /// Override the [`BoardStore`] SQLite database file path.
    pub fn with_board_db_path(mut self, db_path: impl Into<PathBuf>) -> Self {
        self.board_db_path = Some(db_path.into());
        self
    }

    /// Pre-authorize an [`AgentCredentials`] public key as a Board moderator.
    pub fn with_moderator(mut self, creds: &AgentCredentials) -> Self {
        self.moderator_public_keys.push(creds.public_key_hex());
        self
    }

    /// Pre-authorize a hex-encoded 32-byte Ed25519 public key as a Board moderator.
    pub fn with_moderator_public_key(mut self, public_key_hex: impl Into<String>) -> Self {
        self.moderator_public_keys.push(public_key_hex.into());
        self
    }
}

/// Combined Slot 3 governance pack router multiplexing [`BoardToolExecutor`] (`board`)
/// and [`BeadsToolExecutor`] (`beads`) in-process and over confined Protobuf stdio RPC.
#[derive(Debug, Clone)]
pub struct GovernancePackRouter {
    board: Arc<BoardToolExecutor>,
    beads: Arc<BeadsToolExecutor>,
}

impl GovernancePackRouter {
    fn build_board_config(config: &GovernancePackConfig) -> BoardStoreConfig {
        let mut board_cfg = match &config.board_db_path {
            Some(db_path) => {
                BoardStoreConfig::new(db_path).with_workspace_root(&config.workspace_dir)
            }
            None => BoardStoreConfig::for_workspace(&config.workspace_dir),
        };
        for pk in &config.moderator_public_keys {
            board_cfg = board_cfg.with_moderator_public_key(pk.clone());
        }
        board_cfg
    }

    /// Initialize [`GovernancePackRouter`] eagerly from [`GovernancePackConfig`].
    pub fn new(config: GovernancePackConfig) -> Result<Self, BoardError> {
        let board_cfg = Self::build_board_config(&config);
        let board_store = BoardStore::open(board_cfg)?;
        let board_exec = BoardToolExecutor::new(board_store);
        let beads_exec = BeadsToolExecutor::new(config.workspace_dir);
        Ok(Self::from_executors(board_exec, beads_exec))
    }

    /// Construct [`GovernancePackRouter`] with zero startup filesystem I/O, deferring SQLite
    /// initialization until the first `board` or `beads` tool execution.
    ///
    /// Used by the confined stdio RPC binary (`oms-tool-board`) so zero-capability `Landlock` +
    /// `seccomp-BPF` handshake smoke-tests (`Hello` + `tool.list`, RFC-0001 `R18`/`R22`) succeed
    /// with zero granted filesystem paths.
    pub fn new_lazy(config: GovernancePackConfig) -> Self {
        let board_cfg = Self::build_board_config(&config);
        let board_exec = BoardToolExecutor::new_lazy(board_cfg);
        let beads_exec = BeadsToolExecutor::new(config.workspace_dir);
        Self::from_executors(board_exec, beads_exec)
    }

    /// Construct a [`GovernancePackRouter`] from pre-built [`BoardToolExecutor`] and [`BeadsToolExecutor`].
    pub fn from_executors(board: BoardToolExecutor, beads: BeadsToolExecutor) -> Self {
        Self {
            board: Arc::new(board),
            beads: Arc::new(beads),
        }
    }

    /// Access the underlying [`BoardToolExecutor`].
    pub fn board_executor(&self) -> &Arc<BoardToolExecutor> {
        &self.board
    }

    /// Access the underlying [`BeadsToolExecutor`].
    pub fn beads_executor(&self) -> &Arc<BeadsToolExecutor> {
        &self.beads
    }

    /// Return static [`ToolDescriptor`]s for both tools (`beads`, `board`) in deterministic order.
    pub fn descriptors(&self) -> Vec<ToolDescriptor> {
        vec![self.beads.descriptor(), self.board.descriptor()]
    }

    /// Dispatch a [`ToolInvocation`] in-process to `board` or `beads`.
    pub async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        match invocation.tool_id.as_str() {
            BOARD_TOOL_ID => self.board.execute(invocation, ctx).await,
            BEADS_TOOL_ID => self.beads.execute(invocation, ctx).await,
            other => Err(SdkError::NotFound(format!(
                "unknown governance pack tool_id `{other}` (expected `board` or `beads`)"
            ))),
        }
    }

    /// Build a multiplexed [`RpcToolServer`] hosting both `board` and `beads`.
    pub fn build_rpc_server(&self) -> RpcToolServer {
        let limits = WireLimits::default();
        RpcToolServer::new(handshake_info(&limits))
            .with_limits(limits)
            .with_tool(Arc::clone(&self.board) as Arc<dyn Tool>)
            .with_tool(Arc::clone(&self.beads) as Arc<dyn Tool>)
    }

    /// Serve both `board` and `beads` over Protobuf stdio RPC (`stdin` / `stdout`).
    pub async fn serve_stdio(&self, connection_epoch: ConnectionEpoch) -> Result<(), SdkError> {
        self.build_rpc_server().serve_stdio(connection_epoch).await
    }
}

/// Build a ready-to-serve [`RpcToolServer`] for `config`.
pub fn build_rpc_server(config: GovernancePackConfig) -> Result<RpcToolServer, BoardError> {
    Ok(GovernancePackRouter::new(config)?.build_rpc_server())
}

/// Serve a [`GovernancePackRouter`] over confined Protobuf stdio RPC (`oms_sdk::RpcToolServer::serve_stdio`).
pub async fn serve_tool_stdio(
    router: &GovernancePackRouter,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    router.serve_stdio(connection_epoch).await
}
