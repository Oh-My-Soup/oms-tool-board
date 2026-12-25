//! Comprehensive integration tests for `oms-tool-board` (`oms/tool-board`):
//! Governed multi-agent epistemic `BoardStore` + `BoardToolExecutor` AND native
//! `BeadsRepository` + `BeadsToolExecutor` + OS-confined Protobuf stdio RPC server
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §7 Phase 3).

#![forbid(unsafe_code)]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use oms_confinement::{ConfinementPolicy, spawn_confined};
#[cfg(unix)]
use oms_contracts::ContentBlock;
use oms_contracts::{
    BranchId, CapabilitySpec, ConnectionEpoch, ContractSlot, LogicalCallId, ModuleId,
    ModuleManifest, ModuleTransport, MountMode, PublisherId, SessionId, SpeculationClass,
    ToolInvocation, TrustClass, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, RpcToolClient, SdkError,
    ToolExecutionContext, default_handshake_info,
};
use oms_tool_board::{
    AgentAuth, AgentCredentials, AuditPayload, BEADS_DATABASE_FILE, BEADS_DIR_NAME, BEADS_TOOL_ID,
    BOARD_TOOL_ID, BeadsError, BeadsIssueStatus, BeadsIssueType, BeadsRepository, BeadsShowField,
    BeadsToolExecutor, BoardError, BoardSearchQuery, BoardStore, BoardStoreConfig,
    BoardToolExecutor, CreateIssueInput, EpistemicBasis, GovernancePackConfig,
    GovernancePackRouter, MODULE_ID, PostRequest, PostType, RollupOmissions, RollupPayload,
    RollupSourceRef, RollupStatement, SearchKind, SignedRequestBinding, ToolExecutor,
    UpdateIssueInput, WatchKind, WriteBlockReason, checked_next_watermark, format_signed_payload,
    module_manifest_toml, page_characters, scopes_overlap,
};
use oms_wire::{WireDeadlines, WireLimits};

fn make_invocation(call_id: u64, tool_id: &str, args: serde_json::Value) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: tool_id.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    }
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in board test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

// ============================================================================
// Test 1: Board Monotonic Watermark Clock & Cryptographic Tripcode Anti-Spoofing
// ============================================================================

#[test]
fn test_1_board_monotonic_watermark_clock_and_tripcode_anti_spoofing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = BoardStore::open_for_workspace(tmp.path()).expect("open board store");
    assert_eq!(store.current_watermark().unwrap(), 0);

    // Checked overflow guard
    assert!(matches!(
        checked_next_watermark(u64::MAX),
        Err(BoardError::ClockOverflow)
    ));
    assert!(matches!(
        checked_next_watermark(i64::MAX as u64),
        Err(BoardError::ClockOverflow)
    ));

    // Deterministic tripcode identity derivation
    let arch_creds = AgentCredentials::from_seed("arch", "arch-secret-ed25519-seed").unwrap();
    let arch_creds_again = AgentCredentials::from_seed("arch", "arch-secret-ed25519-seed").unwrap();
    assert_eq!(arch_creds.handle(), arch_creds_again.handle());
    assert!(arch_creds.handle().starts_with("arch!"));
    assert_eq!(arch_creds.tripcode().len(), 8);

    let attacker_same_prefix =
        AgentCredentials::from_seed("arch", "attacker-different-seed").unwrap();
    assert_ne!(
        arch_creds.handle(),
        attacker_same_prefix.handle(),
        "same handle prefix with different seed must produce distinct tripcode"
    );

    let who = store.whoami(&arch_creds.clone().into()).unwrap();
    assert_eq!(who.handle, arch_creds.handle());
    assert_eq!(
        who.watermark, 0,
        "read-only whoami does not advance watermark"
    );

    // Anti-spoof 1: claiming arch's handle with a different seed fails closed
    let spoof_seed = AgentAuth::Seed {
        name: "arch".to_owned(),
        seed: "wrong-seed".to_owned(),
        claimed_handle: Some(arch_creds.handle().to_owned()),
        clade: None,
    };
    assert!(matches!(
        store.whoami(&spoof_seed),
        Err(BoardError::IdentitySpoofRejected { .. })
    ));

    // Anti-spoof 2: forged Ed25519 signature under arch's public key fails closed
    let forged_sig_auth = AgentAuth::Signed {
        name: "arch".to_owned(),
        public_key_hex: arch_creds.public_key_hex(),
        payload: "tampered-message".to_owned(),
        signature_hex: attacker_same_prefix.sign_payload("tampered-message"),
        claimed_handle: Some(arch_creds.handle().to_owned()),
        clade: None,
    };
    assert!(matches!(
        store.whoami(&forged_sig_auth),
        Err(BoardError::InvalidSignature(_))
    ));

    // Anti-spoof 3: unauthenticated handle rejected
    let unauth = AgentAuth::UnauthenticatedHandle {
        claimed_handle: arch_creds.handle().to_owned(),
    };
    assert!(matches!(
        store.whoami(&unauth),
        Err(BoardError::AuthenticationFailed(_))
    ));

    // Unbound detached Ed25519 signature fails closed
    let unbound_signed = arch_creds.to_signed_auth("board-op:new_thread");
    assert!(matches!(
        store.new_thread(&unbound_signed, "Architecture Governance"),
        Err(BoardError::InvalidSignature(_))
    ));
    assert_eq!(store.current_watermark().unwrap(), 0);

    // Valid request-bound detached Ed25519 signature succeeds once and rejects replay
    let new_thread_binding = SignedRequestBinding::new_thread("Architecture Governance").unwrap();
    let seq = store.next_signed_seq(&arch_creds.public_key_hex()).unwrap();
    assert_eq!(seq, 1);
    let valid_signed = arch_creds
        .sign_request(store.instance_id(), seq, &new_thread_binding)
        .unwrap();
    let t1 = store
        .new_thread(&valid_signed, "Architecture Governance")
        .unwrap();
    assert_eq!(t1.watermark, 1);
    assert_eq!(store.current_watermark().unwrap(), 1);
    assert!(matches!(
        store.new_thread(&valid_signed, "Architecture Governance"),
        Err(BoardError::InvalidSignature(_))
    ));

    // Every mutation advances watermark strictly monotonically (+1 inside BEGIN IMMEDIATE)
    let p1 = store
        .post(
            &arch_creds.clone().into(),
            PostRequest::new(t1.id, PostType::Info, "Initial invariant note"),
        )
        .unwrap();
    assert_eq!(p1.watermark, 2);

    let c1 = store
        .create_claim(
            &arch_creds.clone().into(),
            "Watermarks never decrease or wrap",
            2,
            &["term:watermark".to_owned()],
            &[],
        )
        .unwrap();
    assert_eq!(c1.watermark, 3);

    // Peer vote advances watermark to 4 (self-vote rejected without advancing committed watermark!)
    assert!(matches!(
        store.vote(&arch_creds.clone().into(), p1.id, 1, None),
        Err(BoardError::SelfVoteRejected)
    ));
    assert_eq!(
        store.current_watermark().unwrap(),
        3,
        "rolled-back transaction must not advance persisted watermark"
    );

    let peer = AgentCredentials::generate("reviewer").unwrap();
    let vote_wm = store.vote(&peer.clone().into(), p1.id, 1, Some(1)).unwrap();
    assert_eq!(vote_wm, 4);

    let watch_wm = store
        .watch(&peer.clone().into(), WatchKind::Thread, t1.id)
        .unwrap();
    assert_eq!(watch_wm, 5);

    let ack_receipt = store.ack(&peer.clone().into(), &[p1.id], Some(5)).unwrap();
    assert_eq!(ack_receipt.watermark, 6);

    let scratch = store
        .scratch(&arch_creds.clone().into(), "private hypothesis")
        .unwrap();
    assert_eq!(scratch.watermark, 7);

    let blob = store
        .put_blob(&arch_creds.into(), b"proof-log-bytes", "text/plain")
        .unwrap();
    assert_eq!(blob.watermark, 8);
    assert_eq!(store.get_blob(&blob.hash).unwrap(), b"proof-log-bytes");
}

// ============================================================================
// Test 2: Board DIBS Turf Locking & HALT / UNHALT Emergency Freeze
// ============================================================================

#[test]
fn test_2_board_dibs_turf_locking_and_halt_unhalt_freeze() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let now_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clock_ref = Arc::clone(&now_ms);

    let mod_creds = AgentCredentials::from_seed("govmod", "moderator-master-seed").unwrap();
    let agent_a = AgentCredentials::from_seed("agentA", "seed-agent-a").unwrap();
    let agent_b = AgentCredentials::from_seed("agentB", "seed-agent-b").unwrap();

    let cfg = BoardStoreConfig::for_workspace(tmp.path())
        .with_moderator(&mod_creds)
        .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
    let store = BoardStore::open(cfg).unwrap();

    let thread = store
        .new_thread(&agent_a.clone().into(), "Auth Refactor Turf")
        .unwrap();

    // 1. Agent A claims DIBS on `path:src/auth.rs`
    let mut dibs_req = PostRequest::new(thread.id, PostType::Dibs, "Claiming src/auth.rs");
    dibs_req.symbol = Some("path:src/auth.rs".to_owned());
    dibs_req.ttl_ms = Some(60_000);
    store.post(&agent_a.clone().into(), dibs_req).unwrap();

    // Agent A is allowed to write `path:src/auth.rs` and `sym:src/auth.rs#login`
    let a_perm = store
        .may_write(&agent_a.clone().into(), "path:src/auth.rs")
        .unwrap();
    assert!(a_perm.allowed);
    assert_eq!(a_perm.block_reasons, [] as [WriteBlockReason; 0]);

    // Agent B is blocked on both `path:src/auth.rs` and sub-symbol `sym:src/auth.rs#login`
    let b_perm = store
        .may_write(&agent_b.clone().into(), "path:src/auth.rs")
        .unwrap();
    assert!(!b_perm.allowed);
    assert!(b_perm.block_reasons.iter().any(|reason| matches!(
        reason,
        WriteBlockReason::BlockedByDibs { holder, .. } if holder == agent_a.handle()
    )));

    let b_sym_perm = store
        .may_write(&agent_b.clone().into(), "sym:src/auth.rs#login")
        .unwrap();
    assert!(!b_sym_perm.allowed);

    // Agent B attempting conflicting DIBS or unauthorized DROP-DIBS fails closed!
    let mut conflict_dibs =
        PostRequest::new(thread.id, PostType::Dibs, "Trying to steal src/auth.rs");
    conflict_dibs.symbol = Some("path:src/auth.rs".to_owned());
    conflict_dibs.ttl_ms = Some(30_000);
    assert!(matches!(
        store.post(&agent_b.clone().into(), conflict_dibs),
        Err(BoardError::LockConflict { .. })
    ));

    let mut spoof_drop = PostRequest::new(thread.id, PostType::DropDibs, "Trying to drop A's lock");
    spoof_drop.symbol = Some("path:src/auth.rs".to_owned());
    assert!(matches!(
        store.post(&agent_b.clone().into(), spoof_drop),
        Err(BoardError::PermissionDenied(_))
    ));

    // Agent A posts `DROP-DIBS` -> unlocks Agent B!
    let mut drop_req = PostRequest::new(thread.id, PostType::DropDibs, "Done editing src/auth.rs");
    drop_req.symbol = Some("path:src/auth.rs".to_owned());
    store.post(&agent_a.clone().into(), drop_req).unwrap();

    let b_after_drop = store
        .may_write(&agent_b.clone().into(), "path:src/auth.rs")
        .unwrap();
    assert!(b_after_drop.allowed, "DROP-DIBS must unlock agent B");

    // 2. Symbol-level DIBS (`sym:src/kernel.rs#step`) blocks whole-file `path:src/kernel.rs` for others,
    //    and expires cleanly once TTL elapses!
    let mut sym_dibs = PostRequest::new(thread.id, PostType::Dibs, "Locking step() symbol");
    sym_dibs.symbol = Some("sym:src/kernel.rs#step".to_owned());
    sym_dibs.ttl_ms = Some(10_000);
    store.post(&agent_a.clone().into(), sym_dibs).unwrap();

    let b_kernel = store
        .may_write(&agent_b.clone().into(), "path:src/kernel.rs")
        .unwrap();
    assert!(!b_kernel.allowed);
    assert!(b_kernel.block_reasons.iter().any(|reason| matches!(
        reason,
        WriteBlockReason::BlockedByDibs { holder, .. } if holder == agent_a.handle()
    )));

    // Advance deterministic clock past 10s TTL -> lock becomes stale and B may write!
    now_ms.fetch_add(15_000, Ordering::SeqCst);
    let b_kernel_expired = store
        .may_write(&agent_b.clone().into(), "path:src/kernel.rs")
        .unwrap();
    assert!(b_kernel_expired.allowed, "expired DIBS lease must unlock");

    // 3. Emergency `HALT` blocks all non-moderator writers until moderator `UNHALT`!
    let mut halt_req = PostRequest::new(
        thread.id,
        PostType::Halt,
        "Emergency freeze: unexpected invariant drift",
    );
    halt_req.reason = Some("Investigating production auth regression".to_owned());
    store.post(&agent_a.clone().into(), halt_req).unwrap();

    for worker in [&agent_a, &agent_b] {
        let dec = store
            .may_write(&worker.clone().into(), "path:src/auth.rs")
            .unwrap();
        assert!(!dec.allowed);
        assert!(
            dec.block_reasons
                .iter()
                .any(|reason| matches!(reason, WriteBlockReason::BlockedByHalt { .. }))
        );
    }

    // Moderator is NOT blocked by HALT
    let mod_dec = store
        .may_write(&mod_creds.clone().into(), "path:src/auth.rs")
        .unwrap();
    assert!(mod_dec.allowed);

    // Non-moderator cannot UNHALT
    let unhalt_by_worker = PostRequest::new(thread.id, PostType::Unhalt, "Worker trying to unhalt");
    assert!(matches!(
        store.post(&agent_b.clone().into(), unhalt_by_worker),
        Err(BoardError::PermissionDenied(_))
    ));

    // Moderator posts UNHALT -> lifts freeze for all workers!
    let unhalt_by_mod = PostRequest::new(
        thread.id,
        PostType::Unhalt,
        "Regression resolved; lifting HALT",
    );
    store.post(&mod_creds.into(), unhalt_by_mod).unwrap();

    assert!(
        store
            .may_write(&agent_a.into(), "path:src/auth.rs")
            .unwrap()
            .allowed
    );
    assert!(
        store
            .may_write(&agent_b.into(), "path:src/auth.rs")
            .unwrap()
            .allowed
    );
}

// ============================================================================
// Test 3: Epistemic Claims, DEBUNK -> Contested Search -> DISMISS-DEBUNK, FTS5 & ROLLUP
// ============================================================================

#[test]
fn test_3_epistemic_claims_debunk_contested_fts5_search_and_rollup_provenance() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mod_creds = AgentCredentials::from_seed("mod", "mod-seed").unwrap();
    let alice = AgentCredentials::from_seed("alice", "alice-seed")
        .unwrap()
        .with_clade("claude");
    let bob = AgentCredentials::from_seed("bob", "bob-seed")
        .unwrap()
        .with_clade("gemini");

    let store =
        BoardStore::open(BoardStoreConfig::for_workspace(tmp.path()).with_moderator(&mod_creds))
            .unwrap();

    let thread = store
        .new_thread(&alice.clone().into(), "SQLite WAL Epistemics")
        .unwrap();

    // Alice posts a firsthand Lv 2 claim scoped to `path:src/storage.rs`
    let mut take_req = PostRequest::new(
        thread.id,
        PostType::Info,
        "Measured zero lock timeouts with SQLite WAL immediate transactions under 16 writers.",
    );
    take_req.claim =
        Some("SQLite WAL BEGIN IMMEDIATE prevents deadlocks across concurrent writers".to_owned());
    take_req.tier = Some(2);
    take_req.basis = Some(EpistemicBasis::Firsthand);
    take_req.crux = Some("Falsified if SQLITE_BUSY surfaces within 5000ms busy_timeout".to_owned());
    take_req.scope = vec!["path:src/storage.rs".to_owned(), "term:wal".to_owned()];
    let take_post = store.post(&alice.clone().into(), take_req).unwrap();
    let claim_id = take_post.claim_id.expect("claim created");

    // Also create a low-tier (Lv 0 assumed) ungrounded spitball claim
    let low_claim = store
        .create_claim(
            &alice.clone().into(),
            "Maybe mmap size alone eliminates SQLite writer contention",
            0,
            &["term:wal".to_owned()],
            &[],
        )
        .unwrap();
    assert_eq!(low_claim.standing.tier, 0);

    // Bob independently reproduces Alice's claim via CAN-REPRO -> promotes tier from 2 to 3 (Canon)!
    let mut repro_req = PostRequest::new(
        thread.id,
        PostType::CanRepro,
        "Reproduced 16-writer benchmark independently; 0 deadlocks.",
    );
    repro_req.claim_id = Some(claim_id);
    repro_req.basis = Some(EpistemicBasis::Firsthand);
    store.post(&bob.clone().into(), repro_req).unwrap();

    let view_canon = store.get_claim(claim_id).unwrap();
    assert_eq!(view_canon.claim.standing.tier, 3);
    assert!(!view_canon.claim.standing.contested);

    // FTS5 search with `min_tier: Some(2)` returns only the Lv 3 claim, excluding Lv 0 claim
    let high_hits = store
        .search(&BoardSearchQuery {
            query: Some("SQLite writers".to_owned()),
            kinds: vec![SearchKind::Claim],
            min_tier: Some(2),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(high_hits.len(), 1);
    assert_eq!(high_hits[0].id, claim_id);

    // Bob posts a DEBUNK challenging the claim -> standing becomes `contested = true`!
    let mut debunk_req = PostRequest::new(
        thread.id,
        PostType::Debunk,
        "Observed SQLITE_BUSY when busy_timeout pragma was omitted on secondary connection.",
    );
    debunk_req.target = Some(format!("claim:{claim_id}"));
    debunk_req.basis = Some(EpistemicBasis::Firsthand);
    debunk_req.crux = Some("Secondary connection lacked busy_timeout = 5000".to_owned());
    let debunk_post = store.post(&bob.clone().into(), debunk_req).unwrap();

    let contested_hits = store
        .search(&BoardSearchQuery {
            query: Some("SQLite".to_owned()),
            kinds: vec![SearchKind::Claim],
            contested: Some(true),
            scope: vec!["path:src/storage.rs".to_owned()],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(contested_hits.len(), 1);
    assert_eq!(contested_hits[0].id, claim_id);
    assert!(contested_hits[0].standing.as_ref().unwrap().contested);

    // Uncontested filter must exclude it while DEBUNK is active
    let uncontested_during_debunk = store
        .search(&BoardSearchQuery {
            query: Some("IMMEDIATE deadlocks".to_owned()),
            kinds: vec![SearchKind::Claim],
            contested: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        uncontested_during_debunk,
        [] as [oms_tool_board::BoardSearchHit; 0]
    );

    // Alice (neither debunk author nor moderator) cannot DISMISS-DEBUNK Bob's challenge
    let mut unauthorized_dismiss = PostRequest::new(
        thread.id,
        PostType::DismissDebunk,
        "Trying to dismiss Bob's debunk",
    );
    unauthorized_dismiss.target_post_id = Some(debunk_post.id);
    unauthorized_dismiss.reason = Some("Not a valid config".to_owned());
    assert!(matches!(
        store.post(&alice.clone().into(), unauthorized_dismiss),
        Err(BoardError::PermissionDenied(_))
    ));

    // Bob (or moderator) dismisses the DEBUNK after confirming busy_timeout is mandatory in open_sqlite_wal
    let mut dismiss_req = PostRequest::new(
        thread.id,
        PostType::DismissDebunk,
        "Withdrawing debunk: open_sqlite_wal always sets busy_timeout = 5000.",
    );
    dismiss_req.target_post_id = Some(debunk_post.id);
    dismiss_req.reason = Some("Harness bug in secondary connection setup".to_owned());
    store.post(&bob.clone().into(), dismiss_req).unwrap();

    let resolved_view = store.get_claim(claim_id).unwrap();
    assert!(!resolved_view.claim.standing.contested);
    assert_eq!(resolved_view.claim.standing.tier, 3);

    let uncontested_after = store
        .search(&BoardSearchQuery {
            query: Some("IMMEDIATE deadlocks".to_owned()),
            kinds: vec![SearchKind::Claim],
            contested: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(uncontested_after.len(), 1);
    assert_eq!(uncontested_after[0].id, claim_id);

    // ROLLUP provenance & watermark validation:
    let cur_wm = store.current_watermark().unwrap();

    // 1) Rollup with future watermark fails closed
    let mut future_rollup = PostRequest::new(thread.id, PostType::Rollup, "Invalid future rollup");
    future_rollup.rollup = Some(RollupPayload {
        scope: vec!["path:src/storage.rs".to_owned()],
        watermark: cur_wm + 50,
        statements: vec![RollupStatement {
            text: "Summary".to_owned(),
            src: vec![RollupSourceRef {
                kind: "post".to_owned(),
                id: take_post.id,
            }],
        }],
        omissions: RollupOmissions::default(),
        level: 0,
    });
    assert!(matches!(
        store.post(&alice.clone().into(), future_rollup),
        Err(BoardError::FutureRollupWatermark { .. })
    ));

    // 2) Rollup citing nonexistent claim/post fails closed
    let mut missing_src_rollup =
        PostRequest::new(thread.id, PostType::Rollup, "Rollup with phantom citation");
    missing_src_rollup.rollup = Some(RollupPayload {
        scope: vec!["path:src/storage.rs".to_owned()],
        watermark: cur_wm,
        statements: vec![RollupStatement {
            text: "Summary".to_owned(),
            src: vec![RollupSourceRef {
                kind: "claim".to_owned(),
                id: 99_999,
            }],
        }],
        omissions: RollupOmissions::default(),
        level: 0,
    });
    assert!(matches!(
        store.post(&alice.clone().into(), missing_src_rollup),
        Err(BoardError::MissingRollupSource { .. })
    ));

    // 3) Valid ROLLUP at `cur_wm` citing real post & claim succeeds, and can be audited!
    let mut valid_rollup = PostRequest::new(
        thread.id,
        PostType::Rollup,
        "Canonical WAL storage rollup: BEGIN IMMEDIATE + 5s busy_timeout verified Lv 3.",
    );
    valid_rollup.rollup = Some(RollupPayload {
        scope: vec!["path:src/storage.rs".to_owned()],
        watermark: cur_wm,
        statements: vec![RollupStatement {
            text: "SQLite WAL with BEGIN IMMEDIATE and busy_timeout=5000 is deadlock-free."
                .to_owned(),
            src: vec![
                RollupSourceRef {
                    kind: "post".to_owned(),
                    id: take_post.id,
                },
                RollupSourceRef {
                    kind: "claim".to_owned(),
                    id: claim_id,
                },
            ],
        }],
        omissions: RollupOmissions::default(),
        level: 0,
    });
    let rollup_post = store.post(&alice.clone().into(), valid_rollup).unwrap();
    assert_eq!(rollup_post.post_type, PostType::Rollup);

    // Bob stores probe blob and posts AUDIT on Alice's ROLLUP
    let probe_blob = store
        .put_blob(
            &bob.clone().into(),
            b"{\"probes\":3,\"mismatches\":0}",
            "application/json",
        )
        .unwrap();
    let mut audit_req = PostRequest::new(
        thread.id,
        PostType::Audit,
        "Audited all 3 rollup claims against raw posts; 0 mismatches.",
    );
    audit_req.audit = Some(AuditPayload {
        rollup_post_id: rollup_post.id,
        probes: 3,
        mismatches: 0,
        probes_blob: probe_blob.hash,
    });
    let audit_post = store.post(&bob.clone().into(), audit_req).unwrap();
    assert_eq!(audit_post.post_type, PostType::Audit);

    // Briefing includes latest rollup
    let briefing = store
        .brief(&bob.into(), &["path:src/storage.rs".to_owned()])
        .unwrap();
    assert_eq!(
        briefing.latest_rollup.as_ref().map(|post| post.id),
        Some(rollup_post.id)
    );
}

// ============================================================================
// Test 4: Board @mention / Watched-Thread Inbox Delivery & Watermark Ack
// ============================================================================

#[test]
fn test_4_board_mentions_watched_thread_inbox_and_watermark_ack() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = BoardStore::open_for_workspace(tmp.path()).unwrap();

    let sender = AgentCredentials::from_seed("lead", "lead-seed").unwrap();
    let watcher = AgentCredentials::from_seed("worker", "worker-seed").unwrap();

    // Register watcher so inline `@worker!tripcode` and `@worker` resolve
    let watcher_info = store.whoami(&watcher.clone().into()).unwrap();

    let watched_thread = store
        .new_thread(&sender.clone().into(), "Kernel Pipeline")
        .unwrap();
    let other_thread = store
        .new_thread(&sender.clone().into(), "Side Channel")
        .unwrap();

    // Watcher subscribes to `watched_thread`
    store
        .watch(
            &watcher.clone().into(),
            WatchKind::Thread,
            watched_thread.id,
        )
        .unwrap();

    // 1. Post in watched thread -> delivered with why = "watched-thread"
    let p_watch = store
        .post(
            &sender.clone().into(),
            PostRequest::new(
                watched_thread.id,
                PostType::Info,
                "Stage 1 landed in watched thread",
            ),
        )
        .unwrap();

    // 2. Post in unwatched thread with inline `@handle!tripcode` mention -> delivered with why = "mention"
    let p_mention = store
        .post(
            &sender.clone().into(),
            PostRequest::new(
                other_thread.id,
                PostType::Info,
                format!(
                    "Hey @{} please review the fence epochs!",
                    watcher_info.handle
                ),
            ),
        )
        .unwrap();

    // 3. Unrelated post in unwatched thread -> NOT delivered
    let _p_unrelated = store
        .post(
            &sender.clone().into(),
            PostRequest::new(other_thread.id, PostType::Info, "Unrelated note"),
        )
        .unwrap();

    let inbox_all = store.inbox(&watcher.clone().into(), None, 50, 0).unwrap();
    assert_eq!(inbox_all.len(), 2);
    assert_eq!(inbox_all[0].post.id, p_watch.id);
    assert_eq!(inbox_all[0].why, "watched-thread");
    assert_eq!(inbox_all[1].post.id, p_mention.id);
    assert_eq!(inbox_all[1].why, "mention");

    // Filtered inbox up to `p_watch.watermark` returns only the first notification
    let inbox_bounded = store
        .inbox(&watcher.clone().into(), Some(p_watch.watermark), 50, 0)
        .unwrap();
    assert_eq!(inbox_bounded.len(), 1);
    assert_eq!(inbox_bounded[0].post.id, p_watch.id);

    // Watermark `ack` up to `p_watch.watermark` clears `p_watch` while preserving newer `p_mention`!
    let ack1 = store
        .ack(&watcher.clone().into(), &[], Some(p_watch.watermark))
        .unwrap();
    assert_eq!(ack1.acknowledged_ids, vec![p_watch.id]);

    let remaining = store.inbox(&watcher.clone().into(), None, 50, 0).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].post.id, p_mention.id);

    // Explicit ID `ack` clears the remaining mention
    store
        .ack(&watcher.clone().into(), &[p_mention.id], None)
        .unwrap();
    assert_eq!(
        store.inbox(&watcher.into(), None, 50, 0).unwrap(),
        [] as [oms_tool_board::InboxItem; 0]
    );
}

// ============================================================================
// Test 5: Board RFC Consensus, Rulings, Queries (ASK/ANSWER), XREF & OBSOLETE
// ============================================================================

#[test]
fn test_5_board_rfc_rulings_queries_xref_and_obsolete() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mod_creds = AgentCredentials::from_seed("mod", "mod-seed-5").unwrap();
    let proposer = AgentCredentials::from_seed("prop", "prop-seed-5").unwrap();
    let responder = AgentCredentials::from_seed("resp", "resp-seed-5").unwrap();

    let store =
        BoardStore::open(BoardStoreConfig::for_workspace(tmp.path()).with_moderator(&mod_creds))
            .unwrap();
    let _ = store.whoami(&responder.clone().into()).unwrap();

    let th = store
        .new_thread(&proposer.clone().into(), "API Governance RFCs")
        .unwrap();

    // Open RFC1 -> moderator LGTM commits it and creates a Ruling searchable via `SearchKind::Ruling`
    let mut rfc1 = PostRequest::new(th.id, PostType::Rfc, "Propose trait stabilization");
    rfc1.symbol = Some("path:src/api.rs".to_owned());
    rfc1.action = Some("write".to_owned());
    rfc1.window_ms = Some(10_000);
    rfc1.irreversible = Some(false);
    let rfc1_post = store.post(&proposer.clone().into(), rfc1).unwrap();
    let rfc1_id = rfc1_post.rfc_id.expect("rfc_id assigned");

    let mut lgtm = PostRequest::new(th.id, PostType::Lgtm, "LGTM, ship it");
    lgtm.rfc_id = Some(rfc1_id);
    store.post(&mod_creds.into(), lgtm).unwrap();

    let ruling_hits = store
        .search(&BoardSearchQuery {
            kinds: vec![SearchKind::Ruling],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ruling_hits.len(), 1);

    // Open RFC2 -> responder NACKs it
    let mut rfc2 = PostRequest::new(th.id, PostType::Rfc, "Delete legacy adapter");
    rfc2.symbol = Some("path:src/legacy.rs".to_owned());
    rfc2.action = Some("delete".to_owned());
    let rfc2_id = store
        .post(&proposer.clone().into(), rfc2)
        .unwrap()
        .rfc_id
        .unwrap();

    let mut nack = PostRequest::new(
        th.id,
        PostType::Nack,
        "Downstream still depends on legacy.rs",
    );
    nack.rfc_id = Some(rfc2_id);
    nack.reason = Some("Active callers in CLI".to_owned());
    store.post(&responder.clone().into(), nack).unwrap();

    let turf = store.turf(None).unwrap();
    assert!(
        turf.rfcs
            .iter()
            .any(|rfc| rfc.id == rfc2_id && rfc.phase == "nacked")
    );

    // ASK -> VOLUNTEER -> ANSWER lifecycle
    let mut ask = PostRequest::new(th.id, PostType::Ask, "What is max frame cap in oms-wire?");
    ask.statement = Some("Max frame size in oms-wire?".to_owned());
    ask.to = Some(vec![responder.handle().to_owned()]);
    let ask_post = store.post(&proposer.clone().into(), ask).unwrap();
    let qid = ask_post.query_id.expect("query created");

    let mut vol = PostRequest::new(th.id, PostType::Volunteer, "Checking oms-wire constants");
    vol.target_post_id = Some(ask_post.id);
    store.post(&responder.clone().into(), vol).unwrap();

    let mut ans = PostRequest::new(th.id, PostType::Answer, "Default max_frame_bytes is 1 MiB.");
    ans.query_id = Some(qid);
    ans.claim = Some("oms-wire default max_frame_bytes is 1048576 bytes".to_owned());
    ans.tier = Some(2);
    ans.basis = Some(EpistemicBasis::Firsthand);
    let ans_post = store.post(&responder.clone().into(), ans).unwrap();

    // XREF & OBSOLETE
    let replacement = store
        .post(
            &responder.clone().into(),
            PostRequest::new(
                th.id,
                PostType::Info,
                "Updated max_frame_bytes documentation",
            ),
        )
        .unwrap();

    let mut xref = PostRequest::new(th.id, PostType::Xref, "Cross-linking answer and update");
    xref.from = Some(format!("post:{}", ans_post.id));
    xref.to = Some(vec![format!("post:{}", replacement.id)]);
    xref.rel = Some("related".to_owned());
    store.post(&responder.clone().into(), xref).unwrap();

    let mut obs = PostRequest::new(th.id, PostType::Obsolete, "Superseding initial answer post");
    obs.from = Some(format!("post:{}", ans_post.id));
    obs.to = Some(vec![format!("post:{}", replacement.id)]);
    store.post(&responder.into(), obs).unwrap();

    let active_posts = store
        .search(&BoardSearchQuery {
            query: Some("max_frame_bytes".to_owned()),
            kinds: vec![SearchKind::Post],
            include_obsolete: false,
            ..Default::default()
        })
        .unwrap();
    assert!(active_posts.iter().all(|header| header.id != ans_post.id));
    assert!(
        active_posts
            .iter()
            .any(|header| header.id == replacement.id)
    );
}

// ============================================================================
// Test 6: Beads Lifecycle — Epic, 3 Tasks w/ Deps, Ready vs Blocked & Promotion
// ============================================================================

#[test]
fn test_6_beads_lifecycle_ready_vs_blocked_auto_promotion_memory_and_paging() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Before `init`, opening fails closed with NotInitialized
    assert!(matches!(
        BeadsRepository::open(tmp.path()),
        Err(BeadsError::NotInitialized(_))
    ));

    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).expect("init beads");
    assert_eq!(repo.prefix().unwrap(), "bd");

    // Create Epic (`bd-1`) + 3 Tasks (`bd-2`, `bd-3`, `bd-4`) with blocking chain:
    //   bd-3 (P0) -> depends on bd-2 (P2)
    //   bd-4 (P1) -> depends on bd-3 (P0)
    let epic = repo
        .create(CreateIssueInput {
            title: "Governance Store Pack".to_owned(),
            description: Some("Implement Board and Beads stores".to_owned()),
            issue_type: Some(BeadsIssueType::Epic),
            priority: Some(1),
            parent: None,
            deps: Vec::new(),
            design: Some("SQLite WAL + confined Protobuf RPC".repeat(250)),
            acceptance: Some("Zero warnings, 100% deterministic tests".to_owned()),
            actor: "arch".to_owned(),
        })
        .unwrap();
    assert_eq!(epic.id, "bd-1");

    let t1 = repo
        .create(CreateIssueInput {
            title: "Schema & WAL setup".to_owned(),
            description: None,
            issue_type: Some(BeadsIssueType::Task),
            priority: Some(2),
            parent: Some(epic.id.clone()),
            deps: Vec::new(),
            design: None,
            acceptance: None,
            actor: "arch".to_owned(),
        })
        .unwrap();
    assert_eq!(t1.id, "bd-2");

    let t2 = repo
        .create(CreateIssueInput {
            title: "DAG cycle checker".to_owned(),
            description: None,
            issue_type: Some(BeadsIssueType::Task),
            priority: Some(0),
            parent: Some(epic.id.clone()),
            deps: vec![t1.id.clone()],
            design: None,
            acceptance: None,
            actor: "arch".to_owned(),
        })
        .unwrap();
    assert_eq!(t2.id, "bd-3");

    let t3 = repo
        .create(CreateIssueInput {
            title: "Confined stdio RPC binary".to_owned(),
            description: None,
            issue_type: Some(BeadsIssueType::Feature),
            priority: Some(1),
            parent: Some(epic.id.clone()),
            deps: vec![format!("blocks:{}", t2.id)],
            design: None,
            acceptance: None,
            actor: "arch".to_owned(),
        })
        .unwrap();
    assert_eq!(t3.id, "bd-4");

    // Check `ready` vs `blocked` frontier:
    // Epic (bd-1, P1, eff P1) and Task 1 (bd-2, P2, eff P0 via blocking P0 bd-3) have no unclosed blockers -> READY.
    // Under verified critical-path priority inheritance, bd-2 sorts AHEAD of bd-1!
    // Task 2 (bd-3, P0) and Task 3 (bd-4, P1) have unclosed blockers -> BLOCKED (ordered P0, P1).
    let ready_initial = repo.ready(50, 0).unwrap();
    let ready_ids: Vec<&str> = ready_initial.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ready_ids, vec!["bd-2", "bd-1"]);
    assert_eq!(ready_initial[0].effective_priority, Some(0));
    assert_eq!(ready_initial[1].effective_priority, Some(1));

    let blocked_initial = repo.blocked(50, 0).unwrap();
    let blocked_ids: Vec<&str> = blocked_initial.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(blocked_ids, vec!["bd-3", "bd-4"]);
    assert_eq!(blocked_initial[0].blocked_by[0].id, "bd-2");
    assert_eq!(blocked_initial[1].blocked_by[0].id, "bd-3");

    // Close blocker `bd-2` -> automatically promotes `bd-3` (P0!) to the front of `ready`!
    repo.close(std::slice::from_ref(&t1.id), Some("WAL schema verified"))
        .unwrap();

    let ready_after_t1 = repo.ready(50, 0).unwrap();
    let ready_ids_after_t1: Vec<&str> = ready_after_t1.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(
        ready_ids_after_t1,
        vec!["bd-3", "bd-1"],
        "P0 bd-3 must automatically enter ready ahead of P1 bd-1 once bd-2 closes"
    );

    let blocked_after_t1 = repo.blocked(50, 0).unwrap();
    assert_eq!(blocked_after_t1.len(), 1);
    assert_eq!(blocked_after_t1[0].id, "bd-4");

    // Close `bd-3` -> promotes `bd-4` into `ready`, leaving `blocked` empty!
    repo.close(std::slice::from_ref(&t2.id), Some("DFS cycle check landed"))
        .unwrap();
    assert_eq!(
        repo.blocked(50, 0).unwrap(),
        [] as [oms_tool_board::BeadsIssue; 0]
    );
    let ready_after_t2: Vec<String> = repo
        .ready(50, 0)
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(ready_after_t2, vec!["bd-1", "bd-4"]);

    // Verify `dep_tree`, `remember` + paged `memory(offset)`, paged `show(field, offset)`, `prime`, and `stats`
    let tree = repo.dep_tree(&t3.id).unwrap();
    assert!(tree.contains("bd-4"));
    assert!(tree.contains("blocks -> bd-3"));
    assert!(tree.contains("blocks -> bd-2"));

    let long_insight =
        "Always set PRAGMA temp_store = MEMORY under Landlock confinement. ".repeat(200);
    let mem = repo.remember(&long_insight, None).unwrap();
    let (_, page1) = repo.memory_paged(&mem.key, 0).unwrap();
    assert_eq!(page1.offset, 0);
    assert!(page1.next_offset.is_some());
    let (_, page2) = repo
        .memory_paged(&mem.key, page1.next_offset.unwrap())
        .unwrap();
    assert_eq!(
        format!("{}{}", page1.slice, page2.slice),
        long_insight.trim()
    );

    let (_, design_page) = repo
        .show_field_paged(&epic.id, BeadsShowField::Design, 0)
        .unwrap();
    assert!(design_page.total_chars > 8_000);
    assert_eq!(design_page.next_offset, Some(8_000));

    let prime_summary = repo.prime(Some("Landlock"), 0, 10).unwrap();
    assert!(prime_summary.contains("## In-progress work"));
    assert!(prime_summary.contains("## Ready work"));
    assert!(prime_summary.contains("bd-4"));
    assert!(prime_summary.contains(&mem.key));

    let stats = repo.stats().unwrap();
    assert_eq!(stats.total, 4);
    assert_eq!(stats.open, 2);
    assert_eq!(stats.closed, 2);
    assert_eq!(stats.ready, 2);
    assert_eq!(stats.blocked, 0);
    assert_eq!(stats.memories, 1);
    assert_eq!(stats.cycles, 0);
}

// ============================================================================
// Test 7: Beads Atomic `claim = true` Contention Across Concurrent Workers
// ============================================================================

#[test]
fn test_7_beads_atomic_claim_contention_fails_closed_without_overwriting_assignee() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();

    let bd1 = repo
        .create(CreateIssueInput::new(
            "Implement atomic claim guard",
            "lead",
        ))
        .unwrap();
    assert_eq!(bd1.id, "bd-1");

    // 1. Agent A claims `bd-1` -> succeeds, setting status = in_progress & assignee = agent-A
    let claimed_a = repo
        .update(UpdateIssueInput {
            id: "bd-1".to_owned(),
            claim: Some(true),
            actor: "agent-A".to_owned(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(claimed_a.status, BeadsIssueStatus::InProgress);
    assert_eq!(claimed_a.assignee.as_deref(), Some("agent-A"));

    // Idempotent re-claim by the SAME owner (`agent-A`) is permitted
    let reclaim_same = repo
        .update(UpdateIssueInput {
            id: "bd-1".to_owned(),
            claim: Some(true),
            notes: Some("Still actively working".to_owned()),
            actor: "agent-A".to_owned(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(reclaim_same.assignee.as_deref(), Some("agent-A"));

    // Agent B attempting `claim = true` on `bd-1` via a separate SQLite WAL connection fails closed!
    let repo_conn_b = BeadsRepository::open(tmp.path()).unwrap();
    let err_b = repo_conn_b
        .update(UpdateIssueInput {
            id: "bd-1".to_owned(),
            claim: Some(true),
            title: Some("Hijacked title that must roll back!".to_owned()),
            actor: "agent-B".to_owned(),
            ..Default::default()
        })
        .expect_err("concurrent claim by agent-B must fail closed");
    assert!(
        matches!(
            &err_b,
            BeadsError::AlreadyClaimed { id, holder } if id == "bd-1" && holder == "agent-A"
        ),
        "unexpected error: {err_b:?}"
    );

    // Verify neither assignee nor title was overwritten!
    let shown = repo.show(&["bd-1".to_owned()]).unwrap();
    assert_eq!(shown[0].assignee.as_deref(), Some("agent-A"));
    assert_eq!(shown[0].title, "Implement atomic claim guard");

    // 2. True multi-thread barrier race across 8 independent SQLite WAL connections on `bd-2`!
    let bd2 = repo
        .create(CreateIssueInput::new("Contended parallel bead", "lead"))
        .unwrap();
    assert_eq!(bd2.id, "bd-2");

    let barrier = Arc::new(Barrier::new(8));
    let mut winners = Vec::new();
    let mut rejections = 0_usize;

    thread::scope(|scope| {
        let mut handles = Vec::new();
        for idx in 0..8 {
            let root = tmp.path().to_path_buf();
            let bar = Arc::clone(&barrier);
            handles.push(scope.spawn(move || {
                let worker_repo = BeadsRepository::open(root).unwrap();
                let actor = format!("worker-{idx}");
                bar.wait();
                worker_repo.update(UpdateIssueInput {
                    id: "bd-2".to_owned(),
                    claim: Some(true),
                    actor,
                    ..Default::default()
                })
            }));
        }
        for handle in handles {
            match handle.join().expect("worker thread panicked") {
                Ok(issue) => winners.push(issue.assignee.unwrap()),
                Err(BeadsError::AlreadyClaimed { id, .. }) => {
                    assert_eq!(id, "bd-2");
                    rejections += 1;
                }
                Err(other) => panic!("unexpected contention error: {other:?}"),
            }
        }
    });

    assert_eq!(winners.len(), 1, "exactly 1 worker must win atomic claim");
    assert_eq!(rejections, 7, "all 7 contenders must fail closed");
    let final_bd2 = repo.show(&["bd-2".to_owned()]).unwrap();
    assert_eq!(final_bd2[0].assignee.as_deref(), Some(winners[0].as_str()));
}

// ============================================================================
// Test 8: Beads Strict DAG Cycle Detection (Self-Loops & Multi-Hop Cycles)
// ============================================================================

#[test]
fn test_8_beads_dag_cycle_detection_rejects_self_loops_and_cycles_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();

    let task_a = repo
        .create(CreateIssueInput::new("Task A", "arch"))
        .unwrap();
    let task_b = repo
        .create(CreateIssueInput::new("Task B", "arch"))
        .unwrap();
    let task_c = repo
        .create(CreateIssueInput::new("Task C", "arch"))
        .unwrap();

    // Self-loop `A -> A` rejected fail-closed
    let self_loop = repo
        .dep_add(&task_a.id, &task_a.id, "blocks", "arch")
        .expect_err("self-loop must fail closed");
    assert!(matches!(
        self_loop,
        BeadsError::DependencyCycleDetected { .. }
    ));

    // Build chain `A -> B` and `B -> C`
    assert!(
        repo.dep_add(&task_a.id, &task_b.id, "blocks", "arch")
            .unwrap()
    );
    assert!(
        repo.dep_add(&task_b.id, &task_c.id, "blocks", "arch")
            .unwrap()
    );

    // Attempting `dep_add(C -> A)` closes cycle `C -> A -> B -> C` -> rejected fail-closed!
    let cycle_err = repo
        .dep_add(&task_c.id, &task_a.id, "blocks", "arch")
        .expect_err("3-node cycle C -> A -> B -> C must fail closed");
    match cycle_err {
        BeadsError::DependencyCycleDetected {
            child_id,
            blocker_id,
            cycle_path,
        } => {
            assert_eq!(child_id, task_c.id);
            assert_eq!(blocker_id, task_a.id);
            assert_eq!(
                cycle_path,
                vec![
                    task_c.id.clone(),
                    task_a.id.clone(),
                    task_b.id.clone(),
                    task_c.id.clone()
                ]
            );
        }
        other => panic!("expected DependencyCycleDetected, got {other:?}"),
    }

    // Verify `C` remains completely unblocked and ready (`stats.cycles == 0`)
    let c_hydrated = repo.show(std::slice::from_ref(&task_c.id)).unwrap();
    assert_eq!(
        c_hydrated[0].dependencies,
        [] as [oms_tool_board::BeadsDependency; 0]
    );
    assert_eq!(repo.stats().unwrap().cycles, 0);
}

// ============================================================================
// Test 9: Manifest Contract Validation & In-Process `GovernancePackRouter`
// ============================================================================

#[tokio::test]
async fn test_9_manifest_contract_and_in_process_governance_pack_router() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml())
        .expect("oms-module.toml must parse and validate");
    assert_eq!(manifest.module_id, ModuleId::new(MODULE_ID).unwrap());
    assert_eq!(manifest.publisher_id, PublisherId::new("oms-dev").unwrap());
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.interfaces.len(), 1);
    let iface = &manifest.interfaces[0];
    assert_eq!(iface.slot, ContractSlot::Tool);
    assert!(
        iface
            .capabilities
            .iter()
            .any(|capability| matches!(capability, CapabilitySpec::FsRead { .. }))
    );
    assert!(
        iface
            .capabilities
            .iter()
            .any(|capability| matches!(capability, CapabilitySpec::FsWrite { .. }))
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let router =
        GovernancePackRouter::new(GovernancePackConfig::new(tmp.path())).expect("new router");
    let descriptors = router.descriptors();
    assert_eq!(descriptors.len(), 2);
    assert_eq!(descriptors[0].tool_id, BEADS_TOOL_ID);
    assert_eq!(descriptors[1].tool_id, BOARD_TOOL_ID);
    for descriptor in &descriptors {
        assert_eq!(descriptor.mount_mode, MountMode::TopLevel);
        assert_eq!(descriptor.speculation_class, SpeculationClass::None);
    }

    // Verify ToolExecutor trait objects work directly for both BoardToolExecutor and BeadsToolExecutor
    let board_exec: &dyn ToolExecutor = router.board_executor().as_ref();
    let beads_exec: &dyn ToolExecutor = router.beads_executor().as_ref();

    let who_out = board_exec
        .execute(
            make_invocation(
                1,
                BOARD_TOOL_ID,
                serde_json::json!({
                    "op": "whoami",
                    "agent_name": "router",
                    "tripcode_seed": "router-seed"
                }),
            ),
            make_ctx(1),
        )
        .await
        .unwrap();
    assert!(!who_out.is_error);
    assert!(
        who_out.details_json["handle"]
            .as_str()
            .unwrap()
            .starts_with("router!")
    );

    let init_out = beads_exec
        .execute(
            make_invocation(
                2,
                BEADS_TOOL_ID,
                serde_json::json!({ "op": "init", "prefix": "oms" }),
            ),
            make_ctx(2),
        )
        .await
        .unwrap();
    assert!(!init_out.is_error);
    assert_eq!(init_out.details_json["prefix"], "oms");
}

// ============================================================================
// Test 10: OS-Confined Protobuf Stdio RPC Server Round-Trip (Board + Beads!)
// ============================================================================

#[cfg(unix)] // The sandbox of Windows refuses a writable workspace.
#[tokio::test]
async fn test_10_confined_protobuf_stdio_rpc_server_roundtrip_board_and_beads() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-board"));
    let mod_creds = AgentCredentials::from_seed("rpcmod", "rpc-mod-secret").unwrap();

    // Launch `oms-tool-board` inside real Linux Landlock + seccomp-BPF OS confinement!
    let policy = ConfinementPolicy::new(&bin, "oms-tool-board:confined-rpc-e2e")
        .with_read_write_path(tmp.path())
        .with_working_dir(tmp.path())
        .with_allow_network(false)
        .with_allow_subprocess(false);

    let mut confined_child = spawn_confined(
        &policy,
        [
            "--connection-epoch",
            "7",
            "--workspace-dir",
            &tmp.path().to_string_lossy(),
            "--moderator-pubkey",
            &mod_creds.public_key_hex(),
            "--confined",
        ],
    )
    .expect("spawn confined oms-tool-board RPC server");

    let stdout = confined_child.take_stdout().expect("piped stdout");
    let stdin = confined_child.take_stdin().expect("piped stdin");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-board-e2e-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    let client = RpcToolClient::connect(
        stdout,
        stdin,
        ConnectionEpoch::new(7),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in board test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("Protobuf stdio RPC handshake with confined oms-tool-board must succeed");

    assert_eq!(client.peer_info().module_id, MODULE_ID);

    // 1. `tool.list` returns BOTH `beads` and `board`
    let tools = client.list_tools().await.expect("list_tools over RPC");
    let tool_ids: Vec<&str> = tools.iter().map(|tool| tool.tool_id.as_str()).collect();
    assert_eq!(tool_ids, vec![BEADS_TOOL_ID, BOARD_TOOL_ID]);

    // 2. Execute `board` operations over confined RPC (`whoami`, `new_thread`, `DIBS`, `may_write`, `search`)
    let who_a = client
        .invoke_tool(make_invocation(
            10,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "whoami",
                "agent_name": "alice",
                "tripcode_seed": "alice-rpc-seed"
            }),
        ))
        .await
        .expect("RPC board whoami");
    let alice_handle = who_a.details_json["handle"].as_str().unwrap().to_owned();
    assert!(alice_handle.starts_with("alice!"));

    // Spoofing alice's handle over RPC fails closed with CapabilityDenied!
    let spoof_err = client
        .invoke_tool(make_invocation(
            11,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "whoami",
                "agent_name": "alice",
                "tripcode_seed": "bob-wrong-seed",
                "claimed_handle": alice_handle
            }),
        ))
        .await
        .expect_err("handle spoofing over RPC must fail closed");
    assert!(matches!(spoof_err, SdkError::CapabilityDenied(_)));

    let new_th = client
        .invoke_tool(make_invocation(
            12,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "new_thread",
                "agent_name": "alice",
                "tripcode_seed": "alice-rpc-seed",
                "title": "Confined RPC Governance Thread"
            }),
        ))
        .await
        .expect("RPC board new_thread");
    let thread_id = new_th.details_json["threadId"].as_u64().unwrap();

    // Alice claims DIBS on `path:src/rpc.rs`
    client
        .invoke_tool(make_invocation(
            13,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "post",
                "agent_name": "alice",
                "tripcode_seed": "alice-rpc-seed",
                "thread": thread_id,
                "type": "DIBS",
                "symbol": "path:src/rpc.rs",
                "ttl": 60000,
                "body": "Locking src/rpc.rs over confined RPC"
            }),
        ))
        .await
        .expect("RPC board DIBS");

    let bob_may_write = client
        .invoke_tool(make_invocation(
            14,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "may_write",
                "agent_name": "bob",
                "tripcode_seed": "bob-rpc-seed",
                "path": "path:src/rpc.rs"
            }),
        ))
        .await
        .expect("RPC board may_write");
    assert_eq!(bob_may_write.details_json["allowed"], false);

    // 3. Execute `beads` operations over the SAME confined RPC connection (`init`, `create`, `ready`, atomic `claim`, `close`, `stats`)
    client
        .invoke_tool(make_invocation(
            20,
            BEADS_TOOL_ID,
            serde_json::json!({
                "op": "init",
                "prefix": "bd"
            }),
        ))
        .await
        .expect("RPC beads init");

    let created_bead = client
        .invoke_tool(make_invocation(
            21,
            BEADS_TOOL_ID,
            serde_json::json!({
                "op": "create",
                "title": "Verify confined RPC roundtrip",
                "issue_type": "task",
                "priority": 0,
                "actor": alice_handle
            }),
        ))
        .await
        .expect("RPC beads create");
    assert_eq!(created_bead.details_json["issue"]["id"], "bd-1");

    let ready_out = client
        .invoke_tool(make_invocation(
            22,
            BEADS_TOOL_ID,
            serde_json::json!({ "op": "ready" }),
        ))
        .await
        .expect("RPC beads ready");
    assert_eq!(
        ready_out.details_json["issues"].as_array().unwrap().len(),
        1
    );

    // Alice claims `bd-1`, Bob's competing claim over RPC fails closed!
    client
        .invoke_tool(make_invocation(
            23,
            BEADS_TOOL_ID,
            serde_json::json!({
                "op": "update",
                "id": "bd-1",
                "claim": true,
                "actor": "alice"
            }),
        ))
        .await
        .expect("RPC beads atomic claim by alice");

    let double_claim_err = client
        .invoke_tool(make_invocation(
            24,
            BEADS_TOOL_ID,
            serde_json::json!({
                "op": "update",
                "id": "bd-1",
                "claim": true,
                "actor": "bob"
            }),
        ))
        .await
        .expect_err("competing claim over RPC must fail closed");
    assert!(matches!(double_claim_err, SdkError::InvalidArgument(_)));

    let close_out = client
        .invoke_tool(make_invocation(
            25,
            BEADS_TOOL_ID,
            serde_json::json!({
                "op": "close",
                "id": "bd-1",
                "reason": "Confined RPC roundtrip verified"
            }),
        ))
        .await
        .expect("RPC beads close");
    assert!(matches!(
        &close_out.content_blocks[0],
        ContentBlock::Text { text } if text.contains("Closed X bd-1")
    ));

    let stats_out = client
        .invoke_tool(make_invocation(
            26,
            BEADS_TOOL_ID,
            serde_json::json!({ "op": "stats" }),
        ))
        .await
        .expect("RPC beads stats");
    assert_eq!(stats_out.details_json["stats"]["closed"], 1);

    // Clean shutdown and exit verification
    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), confined_child.wait())
        .await
        .expect("confined oms-tool-board exited promptly")
        .expect("wait confined child");
    assert!(status.success(), "expected clean exit 0, got {status}");
}

// ============================================================================
// Test 11: Zero-Capability Landlock + seccomp-BPF Store Handshake (R18, R22)
// ============================================================================

#[tokio::test]
async fn test_11_zero_capability_landlock_seccomp_handshake_succeeds() {
    // Wine has no sandbox.
    if cfg!(windows) && Path::new(r"C:\windows\system32\winecfg.exe").exists() {
        return;
    }
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-board"));

    // Match `oms store install` zero-capability handshake smoke-test:
    // ZERO CLI args, ZERO workspace read/write paths, allow_network = false, allow_subprocess = false.
    let policy = ConfinementPolicy::new(&bin, "oms-tool-board:zero-cap-handshake")
        .with_allow_network(false)
        .with_allow_subprocess(false);

    let mut confined_child =
        spawn_confined(&policy, std::iter::empty::<&str>()).expect("spawn zero-cap confined child");

    let stdout = confined_child.take_stdout().expect("piped stdout");
    let stdin = confined_child.take_stdin().expect("piped stdin");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-store-handshake-verifier",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    let client = RpcToolClient::connect(
        stdout,
        stdin,
        ConnectionEpoch::initial(),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in board test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("zero-capability Landlock + seccomp-BPF RPC handshake must succeed");

    assert_eq!(client.peer_info().module_id, MODULE_ID);
    let tools = client.list_tools().await.expect("zero-cap tool.list");
    let tool_ids: Vec<&str> = tools.iter().map(|tool| tool.tool_id.as_str()).collect();
    assert_eq!(tool_ids, vec![BEADS_TOOL_ID, BOARD_TOOL_ID]);

    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), confined_child.wait())
        .await
        .expect("zero-cap confined oms-tool-board exited promptly")
        .expect("wait confined child");
    assert!(status.success(), "expected clean exit 0, got {status}");
}

// ============================================================================
// Test 12: Board-Scoped HALT Isolation & HALT on DIBS/DROP
// ============================================================================

#[test]
fn test_12_board_scoped_halt_isolates_boards_and_blocks_dibs_on_halted_board() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mod_creds = AgentCredentials::from_seed("govmod", "mod-seed-12").unwrap();
    let agent_a = AgentCredentials::from_seed("agentA", "seed-a-12").unwrap();
    let agent_b = AgentCredentials::from_seed("agentB", "seed-b-12").unwrap();

    // Verify Verus-backed `scopes_overlap` board isolation directly.
    assert!(scopes_overlap("board:2", "board:2"));
    assert!(!scopes_overlap("board:2", "board:1"));
    assert!(!scopes_overlap("board:1", "board:2"));
    assert!(scopes_overlap("board:1", "path:src/x.rs"));
    assert!(!scopes_overlap("board:2", "path:src/x.rs"));

    let store =
        BoardStore::open(BoardStoreConfig::for_workspace(tmp.path()).with_moderator(&mod_creds))
            .unwrap();

    let board2_id = store
        .create_board(&mod_creds.clone().into(), "/board-two", "Board Two")
        .unwrap();
    assert_eq!(board2_id, 2);

    let t1 = store
        .new_thread(&agent_a.clone().into(), "Board 1 Thread")
        .unwrap();
    assert_eq!(t1.board_id, 1);

    let t2 = store
        .new_thread_on_board(&agent_a.clone().into(), board2_id, "Board 2 Thread")
        .unwrap();
    assert_eq!(t2.board_id, 2);

    // Pre-acquire a live DIBS on board 2 before HALT to verify EXTEND-DIBS and DROP-DIBS are blocked during HALT.
    let mut pre_dibs_b2 = PostRequest::new(t2.id, PostType::Dibs, "Claiming board 2 file");
    pre_dibs_b2.symbol = Some("path:src/b2_existing.rs".to_owned());
    pre_dibs_b2.ttl_ms = Some(60_000);
    store.post(&agent_a.clone().into(), pre_dibs_b2).unwrap();

    // Post HALT scoped to `board:2`!
    let mut halt_b2 = PostRequest::new(t2.id, PostType::Halt, "Freeze board:2 only");
    halt_b2.target = Some("board:2".to_owned());
    halt_b2.reason = Some("board:2 incident".to_owned());
    store.post(&agent_a.clone().into(), halt_b2).unwrap();

    // 1. Writes on `board:2` (whole-board AND file-level) MUST be blocked by HALT.
    let b2_whole = store.may_write(&agent_b.clone().into(), "board:2").unwrap();
    assert!(!b2_whole.allowed);
    assert!(b2_whole.block_reasons.iter().any(|reason| matches!(
        reason,
        WriteBlockReason::BlockedByHalt { scope, .. } if scope == "board:2"
    )));

    let b2_file = store
        .may_write_on_board(&agent_b.clone().into(), 2, "path:src/b2_other.rs")
        .unwrap();
    assert!(!b2_file.allowed);
    assert!(
        b2_file
            .block_reasons
            .iter()
            .any(|reason| matches!(reason, WriteBlockReason::BlockedByHalt { .. }))
    );

    // 2. Writes on `board:1` (whole-board AND file-level) MUST NOT be falsely blocked!
    let b1_whole = store.may_write(&agent_b.clone().into(), "board:1").unwrap();
    assert!(
        b1_whole.allowed,
        "HALT on board:2 must NOT block board:1, got: {:?}",
        b1_whole.block_reasons
    );
    let b1_file = store
        .may_write(&agent_b.clone().into(), "path:src/b1_file.rs")
        .unwrap();
    assert!(
        b1_file.allowed,
        "HALT on board:2 must NOT block path writes on board:1, got: {:?}",
        b1_file.block_reasons
    );

    // 3. DIBS, EXTEND-DIBS, and DROP-DIBS on halted `board:2` MUST fail closed for non-moderators (Theorem 1!).
    let mut blocked_dibs_b2 =
        PostRequest::new(t2.id, PostType::Dibs, "Attempt DIBS on halted board:2");
    blocked_dibs_b2.symbol = Some("path:src/b2_new.rs".to_owned());
    assert!(matches!(
        store.post(&agent_b.clone().into(), blocked_dibs_b2),
        Err(BoardError::PermissionDenied(_))
    ));

    let mut blocked_ext_b2 = PostRequest::new(
        t2.id,
        PostType::ExtendDibs,
        "Attempt EXTEND-DIBS on halted board:2",
    );
    blocked_ext_b2.symbol = Some("path:src/b2_existing.rs".to_owned());
    assert!(matches!(
        store.post(&agent_a.clone().into(), blocked_ext_b2),
        Err(BoardError::PermissionDenied(_))
    ));

    let mut blocked_drop_b2 = PostRequest::new(
        t2.id,
        PostType::DropDibs,
        "Attempt DROP-DIBS on halted board:2",
    );
    blocked_drop_b2.symbol = Some("path:src/b2_existing.rs".to_owned());
    assert!(matches!(
        store.post(&agent_a.clone().into(), blocked_drop_b2),
        Err(BoardError::PermissionDenied(_))
    ));

    // 4. DIBS on unhalted `board:1` MUST still succeed!
    let mut allowed_dibs_b1 =
        PostRequest::new(t1.id, PostType::Dibs, "Acquire DIBS on unhalted board:1");
    allowed_dibs_b1.symbol = Some("path:src/b1_file.rs".to_owned());
    allowed_dibs_b1.ttl_ms = Some(60_000);
    store
        .post(&agent_a.clone().into(), allowed_dibs_b1)
        .unwrap();

    // 5. Moderator UNHALT on `board:2` restores `board:2` writes & DIBS.
    let mut unhalt_b2 = PostRequest::new(t2.id, PostType::Unhalt, "Lifting board:2 halt");
    unhalt_b2.target = Some("board:2".to_owned());
    store.post(&mod_creds.into(), unhalt_b2).unwrap();

    // Agent A (holder of `path:src/b2_existing.rs`) is now allowed on `board:2`.
    assert!(
        store
            .may_write(&agent_a.clone().into(), "board:2")
            .unwrap()
            .allowed
    );
    // Agent B is allowed on an unlocked file on `board:2`, while whole-board `board:2`
    // is blocked ONLY by Agent A's live DIBS (NOT by HALT!), proving WholeBoard/FilePath overlap!
    assert!(
        store
            .may_write_on_board(&agent_b.clone().into(), 2, "path:src/b2_new.rs")
            .unwrap()
            .allowed
    );
    let b2_whole_after_unhalt = store.may_write(&agent_b.clone().into(), "board:2").unwrap();
    assert!(!b2_whole_after_unhalt.allowed);
    assert!(b2_whole_after_unhalt
        .block_reasons
        .iter()
        .all(|reason| matches!(reason, WriteBlockReason::BlockedByDibs { holder, .. } if holder == agent_a.handle())));

    let mut dibs_after_unhalt =
        PostRequest::new(t2.id, PostType::Dibs, "Acquire DIBS after board:2 unhalt");
    dibs_after_unhalt.symbol = Some("path:src/b2_new.rs".to_owned());
    store
        .post(&agent_b.clone().into(), dibs_after_unhalt)
        .unwrap();

    // Once Agent A drops `path:src/b2_existing.rs`, Agent B is allowed on `board:2` as a whole!
    let mut drop_b2 = PostRequest::new(t2.id, PostType::DropDibs, "Drop board:2 DIBS after unhalt");
    drop_b2.symbol = Some("path:src/b2_existing.rs".to_owned());
    store.post(&agent_a.into(), drop_b2).unwrap();
    assert!(store.may_write(&agent_b.into(), "board:2").unwrap().allowed);
}

// ============================================================================
// Test 13: Moderator DROP-DIBS, Stale EXTEND-DIBS & Rollup Causal Check
// ============================================================================

#[test]
fn test_13_board_moderator_drop_dibs_stale_extend_rejection_and_rollup_kernel() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let now_ms = Arc::new(AtomicU64::new(1_800_000_000_000));
    let clock_ref = Arc::clone(&now_ms);

    let mod_creds = AgentCredentials::from_seed("govmod", "mod-seed-13").unwrap();
    let agent_a = AgentCredentials::from_seed("agentA", "seed-a-13").unwrap();
    let agent_b = AgentCredentials::from_seed("agentB", "seed-b-13").unwrap();

    let cfg = BoardStoreConfig::for_workspace(tmp.path())
        .with_moderator(&mod_creds)
        .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
    let store = BoardStore::open(cfg).unwrap();

    let thread = store
        .new_thread(&agent_a.clone().into(), "Stuck & Stale Leases")
        .unwrap();

    // 1. Agent A acquires a DIBS lease on `path:src/stuck.rs`, then goes silent.
    let mut stuck_dibs = PostRequest::new(thread.id, PostType::Dibs, "Holding stuck lock");
    stuck_dibs.symbol = Some("path:src/stuck.rs".to_owned());
    stuck_dibs.ttl_ms = Some(300_000);
    store.post(&agent_a.clone().into(), stuck_dibs).unwrap();

    assert!(
        !store
            .may_write(&agent_b.clone().into(), "path:src/stuck.rs")
            .unwrap()
            .allowed
    );

    // Non-moderator Agent B cannot drop Agent A's lease.
    let mut bad_drop = PostRequest::new(thread.id, PostType::DropDibs, "Non-mod drop");
    bad_drop.symbol = Some("path:src/stuck.rs".to_owned());
    assert!(matches!(
        store.post(&agent_b.clone().into(), bad_drop),
        Err(BoardError::PermissionDenied(_))
    ));

    // Moderator CAN drop Agent A's stuck lease (matching `oms-board-kernel::turf::drop_dibs`).
    let mut mod_drop = PostRequest::new(
        thread.id,
        PostType::DropDibs,
        "Moderator clearing stuck lease",
    );
    mod_drop.symbol = Some("path:src/stuck.rs".to_owned());
    store.post(&mod_creds.clone().into(), mod_drop).unwrap();

    assert!(
        store
            .may_write(&agent_b.clone().into(), "path:src/stuck.rs")
            .unwrap()
            .allowed,
        "moderator DROP-DIBS must release stuck lock for other agents"
    );

    // 2. Live EXTEND-DIBS succeeds, but stale EXTEND-DIBS MUST be rejected!
    let mut short_dibs = PostRequest::new(thread.id, PostType::Dibs, "Short 10s lease");
    short_dibs.symbol = Some("path:src/expiring.rs".to_owned());
    short_dibs.ttl_ms = Some(10_000);
    store.post(&agent_a.clone().into(), short_dibs).unwrap();

    // While live (5s elapsed), EXTEND-DIBS succeeds.
    now_ms.fetch_add(5_000, Ordering::SeqCst);
    let mut live_ext = PostRequest::new(thread.id, PostType::ExtendDibs, "Extend live lease");
    live_ext.symbol = Some("path:src/expiring.rs".to_owned());
    live_ext.ttl_ms = Some(10_000);
    store.post(&agent_a.clone().into(), live_ext).unwrap();

    // Advance past 10s TTL -> lease becomes stale (`l.stale == true`) -> EXTEND-DIBS fails closed!
    now_ms.fetch_add(15_000, Ordering::SeqCst);
    let mut stale_ext = PostRequest::new(
        thread.id,
        PostType::ExtendDibs,
        "Attempt extending stale lease",
    );
    stale_ext.symbol = Some("path:src/expiring.rs".to_owned());
    stale_ext.ttl_ms = Some(10_000);
    assert!(
        matches!(
            store.post(&agent_a.clone().into(), stale_ext),
            Err(BoardError::PreconditionFailed(_))
        ),
        "EXTEND-DIBS on a stale/expired lease must fail closed"
    );

    // 3. Watermark-expired lease ALSO rejects EXTEND-DIBS fail-closed!
    let mut wm_dibs = PostRequest::new(thread.id, PostType::Dibs, "Watermark-bounded lease");
    wm_dibs.symbol = Some("path:src/wm_lease.rs".to_owned());
    wm_dibs.ttl_ms = Some(300_000);
    wm_dibs.lease_watermarks = Some(1);
    store.post(&agent_a.clone().into(), wm_dibs).unwrap();

    // Advance watermark by 1 mutation -> lease expires by watermark!
    let later_post = store
        .post(
            &agent_b.clone().into(),
            PostRequest::new(thread.id, PostType::Info, "Advance board clock"),
        )
        .unwrap();
    let mut stale_wm_ext = PostRequest::new(
        thread.id,
        PostType::ExtendDibs,
        "Attempt extending watermark-stale lease",
    );
    stale_wm_ext.symbol = Some("path:src/wm_lease.rs".to_owned());
    stale_wm_ext.ttl_ms = Some(300_000);
    assert!(matches!(
        store.post(&agent_a.clone().into(), stale_wm_ext),
        Err(BoardError::PreconditionFailed(_))
    ));

    // 4. ROLLUP citing an item stamped AFTER `rollup.watermark` fails closed via `validate_rollup_provenance`.
    let mut causal_violation_rollup = PostRequest::new(
        thread.id,
        PostType::Rollup,
        "Rollup with post-watermark citation",
    );
    causal_violation_rollup.rollup = Some(RollupPayload {
        scope: vec!["board:1".to_owned()],
        watermark: later_post.watermark - 1,
        statements: vec![RollupStatement {
            text: "Citing future post relative to rollup watermark".to_owned(),
            src: vec![RollupSourceRef {
                kind: "post".to_owned(),
                id: later_post.id,
            }],
        }],
        omissions: RollupOmissions::default(),
        level: 0,
    });
    assert!(matches!(
        store.post(&agent_a.into(), causal_violation_rollup),
        Err(BoardError::PreconditionFailed(_))
    ));
}

// ============================================================================
// Test 14: Foreign Claim Hijacking Prevention & Legacy v4 `rev` Migration
// ============================================================================

#[test]
fn test_14_beads_prevents_foreign_claim_hijacking_and_auto_migrates_rev() {
    // Part A: Create a legacy v4 Beads SQLite DB WITHOUT the `rev` column and verify `open` auto-migrates it!
    let legacy_tmp = tempfile::tempdir().expect("legacy tempdir");
    let beads_dir = legacy_tmp.path().join(BEADS_DIR_NAME);
    std::fs::create_dir_all(&beads_dir).unwrap();
    let db_path = beads_dir.join(BEADS_DATABASE_FILE);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r"
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO meta (key, value) VALUES ('issue_prefix', 'bd'), ('next_issue_seq', '2');
            CREATE TABLE issues (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                design TEXT NOT NULL DEFAULT '',
                acceptance_criteria TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                priority INTEGER NOT NULL,
                issue_type TEXT NOT NULL,
                assignee TEXT NOT NULL DEFAULT '',
                parent_id TEXT,
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                started_at TEXT,
                closed_at TEXT,
                close_reason TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE dependencies (
                issue_id TEXT NOT NULL REFERENCES issues(id),
                depends_on_id TEXT NOT NULL REFERENCES issues(id),
                type TEXT NOT NULL,
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (issue_id, depends_on_id, type)
            );
            CREATE TABLE memories (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT INTO issues (id, title, status, priority, issue_type, created_at, created_by, updated_at)
            VALUES ('bd-1', 'Legacy v4 issue', 'open', 1, 'task', '2026-01-01T00:00:00.000Z', 'lead', '2026-01-01T00:00:00.000Z');
            PRAGMA user_version = 4;
            ",
        )
        .unwrap();
    }

    // Opening legacy v4 DB MUST auto-migrate `rev INTEGER NOT NULL DEFAULT 1` cleanly!
    let repo = BeadsRepository::open(legacy_tmp.path()).expect("open & migrate legacy v4 DB");
    let migrated = &repo.show(&["bd-1".to_owned()]).unwrap()[0];
    assert_eq!(migrated.rev, 1);

    // Part B: Agent A atomically claims `bd-1` (`rev`: 1 -> 2).
    let claimed = repo
        .update(UpdateIssueInput {
            id: "bd-1".to_owned(),
            claim: Some(true),
            actor: "agent-A".to_owned(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(claimed.status, BeadsIssueStatus::InProgress);
    assert_eq!(claimed.assignee.as_deref(), Some("agent-A"));
    assert_eq!(claimed.rev, 2);

    // Foreign actor Agent B attempting to reset `status = open` MUST fail closed with `AlreadyClaimed`!
    let hijack_open = repo
        .update(UpdateIssueInput {
            id: "bd-1".to_owned(),
            status: Some(BeadsIssueStatus::Open),
            title: Some("Hijacked title must not persist".to_owned()),
            actor: "agent-B".to_owned(),
            ..Default::default()
        })
        .expect_err("foreign actor status=open overwrite on in_progress bead must fail closed");
    assert!(matches!(
        hijack_open,
        BeadsError::AlreadyClaimed { ref id, ref holder } if id == "bd-1" && holder == "agent-A"
    ));

    // Foreign actor attempting `status = deferred`, `status = closed`, or `claim = false` MUST also fail closed!
    for attempt in [
        UpdateIssueInput {
            id: "bd-1".to_owned(),
            status: Some(BeadsIssueStatus::Deferred),
            actor: "agent-B".to_owned(),
            ..Default::default()
        },
        UpdateIssueInput {
            id: "bd-1".to_owned(),
            status: Some(BeadsIssueStatus::Closed),
            actor: "agent-B".to_owned(),
            ..Default::default()
        },
        UpdateIssueInput {
            id: "bd-1".to_owned(),
            claim: Some(false),
            actor: "agent-B".to_owned(),
            ..Default::default()
        },
    ] {
        assert!(matches!(
            repo.update(attempt),
            Err(BeadsError::AlreadyClaimed { ref id, ref holder }) if id == "bd-1" && holder == "agent-A"
        ));
    }

    // Verify bead remained untouched (`in_progress`, `agent-A`, `rev == 2`, original title).
    let untouched = &repo.show(&["bd-1".to_owned()]).unwrap()[0];
    assert_eq!(untouched.status, BeadsIssueStatus::InProgress);
    assert_eq!(untouched.assignee.as_deref(), Some("agent-A"));
    assert_eq!(untouched.rev, 2);
    assert_eq!(untouched.title, "Legacy v4 issue");

    // Holder Agent A releases claim via `status = open` (`release_claim`, `rev`: 2 -> 3).
    let released = repo
        .update(UpdateIssueInput {
            id: "bd-1".to_owned(),
            status: Some(BeadsIssueStatus::Open),
            actor: "agent-A".to_owned(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(released.status, BeadsIssueStatus::Open);
    assert_eq!(released.assignee, None);
    assert_eq!(released.rev, 3);

    // Now Agent B can legitimately claim (`rev`: 3 -> 4), close (`rev`: 4 -> 5), and reopen (`rev`: 5 -> 6)!
    let claimed_b = repo
        .update(UpdateIssueInput {
            id: "bd-1".to_owned(),
            claim: Some(true),
            actor: "agent-B".to_owned(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(claimed_b.assignee.as_deref(), Some("agent-B"));
    assert_eq!(claimed_b.rev, 4);

    let closed = &repo.close(&["bd-1".to_owned()], Some("done")).unwrap()[0];
    assert_eq!(closed.status, BeadsIssueStatus::Closed);
    assert_eq!(closed.assignee, None);
    assert_eq!(closed.rev, 5);

    let reopened = repo
        .update(UpdateIssueInput {
            id: "bd-1".to_owned(),
            status: Some(BeadsIssueStatus::Open),
            actor: "agent-B".to_owned(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(reopened.status, BeadsIssueStatus::Open);
    assert_eq!(reopened.assignee, None);
    assert_eq!(reopened.closed_at, None);
    assert_eq!(reopened.rev, 6);
}

// ============================================================================
// Test 15: Verus DAG Cycle Check, Ready/Blocked Partition & Paging Bounds
// ============================================================================

#[test]
fn test_15_beads_kernel_dag_cycles_ready_blocked_partition_and_paging_bounds() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();

    let node_a = repo
        .create(CreateIssueInput::new("Node A", "arch"))
        .unwrap();
    let node_b = repo
        .create(CreateIssueInput::new("Node B", "arch"))
        .unwrap();
    let node_c = repo
        .create(CreateIssueInput::new("Node C", "arch"))
        .unwrap();
    let node_d = repo
        .create(CreateIssueInput::new("Node D", "arch"))
        .unwrap();
    let node_e = repo
        .create(CreateIssueInput::new("Node E (independent)", "arch"))
        .unwrap();
    let deferred = repo
        .create(CreateIssueInput::new("Deferred item", "arch"))
        .unwrap();
    repo.update(UpdateIssueInput {
        id: deferred.id.clone(),
        status: Some(BeadsIssueStatus::Deferred),
        actor: "arch".to_owned(),
        ..Default::default()
    })
    .unwrap();

    // Build chain A -> B -> C -> D plus diamond edge A -> C (valid DAG).
    assert!(
        repo.dep_add(&node_a.id, &node_b.id, "blocks", "arch")
            .unwrap()
    );
    assert!(
        repo.dep_add(&node_b.id, &node_c.id, "blocks", "arch")
            .unwrap()
    );
    assert!(
        repo.dep_add(&node_c.id, &node_d.id, "blocks", "arch")
            .unwrap()
    );
    assert!(
        repo.dep_add(&node_a.id, &node_c.id, "blocks", "arch")
            .unwrap()
    );

    // Self-loop and 4-hop cycle D -> A -> B -> C -> D rejected by Verus `check_edge_would_create_cycle`.
    assert!(matches!(
        repo.dep_add(&node_d.id, &node_d.id, "blocks", "arch"),
        Err(BeadsError::DependencyCycleDetected { .. })
    ));
    let long_cycle = repo
        .dep_add(&node_d.id, &node_a.id, "blocks", "arch")
        .expect_err("4-hop cycle D -> A must fail closed");
    match long_cycle {
        BeadsError::DependencyCycleDetected {
            child_id,
            blocker_id,
            cycle_path,
        } => {
            assert_eq!(child_id, node_d.id);
            assert_eq!(blocker_id, node_a.id);
            assert_eq!(cycle_path.first(), Some(&node_d.id));
            assert_eq!(cycle_path.last(), Some(&node_d.id));
            assert!(cycle_path.len() >= 4);
        }
        other => panic!("expected DependencyCycleDetected, got {other:?}"),
    }

    // Verify exact Ready ⊔ Blocked partition of Open beads (Deferred excluded from both!).
    let ready: Vec<String> = repo
        .ready(50, 0)
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    let blocked: Vec<String> = repo
        .blocked(50, 0)
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(ready, vec![node_d.id.clone(), node_e.id.clone()]);
    assert_eq!(
        blocked,
        vec![node_a.id.clone(), node_b.id.clone(), node_c.id.clone()]
    );
    assert!(!ready.contains(&deferred.id));
    assert!(!blocked.contains(&deferred.id));
    for ready_id in &ready {
        assert!(
            !blocked.contains(ready_id),
            "ready and blocked must be strictly disjoint"
        );
    }

    // Close D -> promotes C to ready, while A and B stay blocked!
    repo.close(std::slice::from_ref(&node_d.id), Some("done D"))
        .unwrap();
    let ready_2: Vec<String> = repo
        .ready(50, 0)
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    let blocked_2: Vec<String> = repo
        .blocked(50, 0)
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(ready_2, vec![node_c.id.clone(), node_e.id.clone()]);
    assert_eq!(blocked_2, vec![node_a.id.clone(), node_b.id.clone()]);

    // Verify Verus `compute_page_bounds` end-to-end via `page_characters`, `show_field_paged`, and `memory_paged`.
    let empty_page = page_characters("empty", "", 0, 8_000).unwrap();
    assert_eq!(empty_page.offset, 0);
    assert_eq!(empty_page.end_offset, 0);
    assert_eq!(empty_page.next_offset, None);

    let exact_end = page_characters("abc", "abcdef", 6, 8_000).unwrap();
    assert_eq!(exact_end.slice, "");
    assert_eq!(exact_end.next_offset, None);

    let max_cap = page_characters("maxcap", "hello world", 3, usize::MAX).unwrap();
    assert_eq!(max_cap.slice, "lo world");
    assert_eq!(max_cap.end_offset, 11);
    assert_eq!(max_cap.next_offset, None);

    assert!(matches!(
        page_characters("oob", "abc", 4, 8_000),
        Err(BeadsError::InvalidArgument(_))
    ));

    let big_body = "x".repeat(16_005);
    repo.update(UpdateIssueInput {
        id: node_e.id.clone(),
        description: Some(big_body.clone()),
        actor: "arch".to_owned(),
        ..Default::default()
    })
    .unwrap();
    let (_, p1) = repo
        .show_field_paged(&node_e.id, BeadsShowField::Description, 0)
        .unwrap();
    assert_eq!(
        (p1.offset, p1.end_offset, p1.next_offset),
        (0, 8_000, Some(8_000))
    );
    let (_, p2) = repo
        .show_field_paged(&node_e.id, BeadsShowField::Description, 8_000)
        .unwrap();
    assert_eq!(
        (p2.offset, p2.end_offset, p2.next_offset),
        (8_000, 16_000, Some(16_000))
    );
    let (_, p3) = repo
        .show_field_paged(&node_e.id, BeadsShowField::Description, 16_000)
        .unwrap();
    assert_eq!(
        (p3.offset, p3.end_offset, p3.next_offset),
        (16_000, 16_005, None)
    );
    assert_eq!(format!("{}{}{}", p1.slice, p2.slice, p3.slice), big_body);

    let mem = repo.remember(&big_body, Some("verus-paging-mem")).unwrap();
    let (_, mp3) = repo.memory_paged(&mem.key, 16_000).unwrap();
    assert_eq!(mp3.slice, "xxxxx");
    assert_eq!(mp3.next_offset, None);
}

// ============================================================================
// Test 16: Ready Frontier Sorted by Verified `compute_effective_priorities()`
// ============================================================================

#[test]
fn ready_frontier_orders_by_verified_effective_priority() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();

    // Unrelated P2 ready bead created FIRST (lowest seq/earliest created_at).
    let unrelated_p2 = repo
        .create(CreateIssueInput {
            priority: Some(2),
            ..CreateIssueInput::new("Unrelated P2 task", "lead")
        })
        .unwrap();

    // Low-priority P4 blocker created AFTER unrelated P2.
    let low_blocker_p4 = repo
        .create(CreateIssueInput {
            priority: Some(4),
            ..CreateIssueInput::new("Low-priority P4 foundation chore", "lead")
        })
        .unwrap();

    // Urgent P0 dependent blocked by the P4 blocker!
    let urgent_p0 = repo
        .create(CreateIssueInput {
            priority: Some(0),
            deps: vec![format!("blocks:{}", low_blocker_p4.id)],
            ..CreateIssueInput::new("Urgent P0 incident fix", "lead")
        })
        .unwrap();

    // Multi-hop transitive chain: P1 leaf -> P3 mid -> P4 root_chain.
    let chain_root_p4 = repo
        .create(CreateIssueInput {
            priority: Some(4),
            ..CreateIssueInput::new("Chain root P4", "lead")
        })
        .unwrap();
    let chain_mid_p3 = repo
        .create(CreateIssueInput {
            priority: Some(3),
            deps: vec![format!("blocks:{}", chain_root_p4.id)],
            ..CreateIssueInput::new("Chain mid P3", "lead")
        })
        .unwrap();
    let _chain_leaf_p1 = repo
        .create(CreateIssueInput {
            priority: Some(1),
            deps: vec![format!("blocks:{}", chain_mid_p3.id)],
            ..CreateIssueInput::new("Chain leaf P1", "lead")
        })
        .unwrap();

    // Native P0 ready bead (same effective_priority = 0 as low_blocker_p4, but tighter original priority 0 < 4).
    let native_p0 = repo
        .create(CreateIssueInput {
            priority: Some(0),
            ..CreateIssueInput::new("Direct P0 ready task", "lead")
        })
        .unwrap();

    // Ready frontier order MUST be:
    // 1. native_p0       (eff P0, orig P0)
    // 2. low_blocker_p4  (eff P0 inherited from urgent_p0, orig P4) -> AHEAD of unrelated_p2!
    // 3. chain_root_p4   (eff P1 transitively inherited from chain_leaf_p1, orig P4) -> AHEAD of unrelated_p2!
    // 4. unrelated_p2    (eff P2, orig P2)
    let ready = repo.ready(50, 0).unwrap();
    let ready_ids: Vec<&str> = ready.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(
        ready_ids,
        vec![
            native_p0.id.as_str(),
            low_blocker_p4.id.as_str(),
            chain_root_p4.id.as_str(),
            unrelated_p2.id.as_str(),
        ],
        "low-priority blocker blocking P0 dependent must sort ahead of unrelated P2 ready bead"
    );
    assert_eq!(ready[0].effective_priority, Some(0));
    assert_eq!(ready[1].effective_priority, Some(0));
    assert_eq!(ready[2].effective_priority, Some(1));
    assert_eq!(ready[3].effective_priority, Some(2));
    assert_eq!(ready[1].priority, 4);

    // Ensure `show()` keeps `effective_priority: None` omitted from JSON serialization.
    let shown = &repo.show(std::slice::from_ref(&urgent_p0.id)).unwrap()[0];
    assert_eq!(shown.effective_priority, None);
    let shown_json = serde_json::to_value(shown).unwrap();
    assert!(shown_json.get("effective_priority").is_none());

    let ready_json = serde_json::to_value(&ready[1]).unwrap();
    assert_eq!(
        ready_json.get("effective_priority"),
        Some(&serde_json::json!(0))
    );
}

// ============================================================================
// Test 17: Caller-Visible Optimistic CAS (`expected_rev`)
// ============================================================================

#[tokio::test]
async fn optimistic_cas_rejects_stale_caller_expected_rev() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();

    let created = repo
        .create(CreateIssueInput::new("CAS-protected bead", "lead"))
        .unwrap();
    assert_eq!(created.rev, 1);

    // Two concurrent readers both observe revision `r = 1`.
    let reader_a = &repo.show(std::slice::from_ref(&created.id)).unwrap()[0];
    let reader_b = &repo.show(std::slice::from_ref(&created.id)).unwrap()[0];
    let base_rev = reader_a.rev;
    assert_eq!(base_rev, 1);
    assert_eq!(reader_b.rev, base_rev);

    // Reader A updates title with matching `expected_rev: Some(r)` -> succeeds, rev becomes r + 1.
    let updated_a = repo
        .update(UpdateIssueInput {
            id: created.id.clone(),
            title: Some("Reader A committed update".to_owned()),
            expected_rev: Some(base_rev),
            actor: "reader-A".to_owned(),
            ..Default::default()
        })
        .expect("matching expected_rev must succeed");
    assert_eq!(updated_a.rev, base_rev + 1);
    assert_eq!(updated_a.title, "Reader A committed update");

    // Reader B submits a field update with stale `expected_rev: Some(r)` -> rejected with StaleRevision!
    let stale_field = repo
        .update(UpdateIssueInput {
            id: created.id.clone(),
            title: Some("Stale Reader B overwrite MUST NOT persist".to_owned()),
            notes: Some("Stale note MUST NOT persist".to_owned()),
            expected_rev: Some(base_rev),
            actor: "reader-B".to_owned(),
            ..Default::default()
        })
        .expect_err("stale expected_rev on field update must fail closed");
    assert!(
        matches!(
            stale_field,
            BeadsError::StaleRevision { ref id, expected, actual }
                if id == &created.id && expected == base_rev && actual == base_rev + 1
        ),
        "expected StaleRevision, got {stale_field:?}"
    );

    // Verify DB was NOT mutated by Reader B!
    let after_stale = &repo.show(std::slice::from_ref(&created.id)).unwrap()[0];
    assert_eq!(after_stale.rev, base_rev + 1);
    assert_eq!(after_stale.title, "Reader A committed update");
    assert_eq!(after_stale.notes, None);

    // Reader B attempts atomic `claim: Some(true)` with stale `expected_rev: Some(r)` -> rejected via Verus kernel!
    let stale_claim = repo
        .update(UpdateIssueInput {
            id: created.id.clone(),
            claim: Some(true),
            expected_rev: Some(base_rev),
            actor: "reader-B".to_owned(),
            ..Default::default()
        })
        .expect_err("stale expected_rev on claim must fail closed");
    assert!(matches!(
        stale_claim,
        BeadsError::StaleRevision { ref id, expected, actual }
            if id == &created.id && expected == base_rev && actual == base_rev + 1
    ));

    // Reader A claims with current rev `r + 1` -> succeeds (`r + 2`).
    let claimed = repo
        .update(UpdateIssueInput {
            id: created.id.clone(),
            claim: Some(true),
            expected_rev: Some(base_rev + 1),
            actor: "reader-A".to_owned(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(claimed.rev, base_rev + 2);
    assert_eq!(claimed.status, BeadsIssueStatus::InProgress);

    // Stale `expected_rev` on release (`claim: Some(false)`), close (`status: Closed`), and reopen (`status: Open`) all fail closed!
    let stale_release = repo
        .update(UpdateIssueInput {
            id: created.id.clone(),
            claim: Some(false),
            expected_rev: Some(base_rev + 1),
            actor: "reader-A".to_owned(),
            ..Default::default()
        })
        .expect_err("stale expected_rev on release must fail closed");
    assert!(matches!(
        stale_release,
        BeadsError::StaleRevision { expected, actual, .. } if expected == base_rev + 1 && actual == base_rev + 2
    ));

    let stale_close = repo
        .update(UpdateIssueInput {
            id: created.id.clone(),
            status: Some(BeadsIssueStatus::Closed),
            expected_rev: Some(base_rev + 1),
            actor: "reader-A".to_owned(),
            ..Default::default()
        })
        .expect_err("stale expected_rev on close must fail closed");
    assert!(matches!(
        stale_close,
        BeadsError::StaleRevision { expected, actual, .. } if expected == base_rev + 1 && actual == base_rev + 2
    ));

    // Matching rev close (`r + 2 -> r + 3`) succeeds, then stale reopen (`r + 2`) fails, matching reopen (`r + 3 -> r + 4`) succeeds.
    let closed = repo
        .update(UpdateIssueInput {
            id: created.id.clone(),
            status: Some(BeadsIssueStatus::Closed),
            expected_rev: Some(base_rev + 2),
            actor: "reader-A".to_owned(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(closed.rev, base_rev + 3);
    assert_eq!(closed.status, BeadsIssueStatus::Closed);

    let stale_reopen = repo
        .update(UpdateIssueInput {
            id: created.id.clone(),
            status: Some(BeadsIssueStatus::Open),
            expected_rev: Some(base_rev + 2),
            actor: "reader-A".to_owned(),
            ..Default::default()
        })
        .expect_err("stale expected_rev on reopen must fail closed");
    assert!(matches!(
        stale_reopen,
        BeadsError::StaleRevision { expected, actual, .. } if expected == base_rev + 2 && actual == base_rev + 3
    ));

    let reopened = repo
        .update(UpdateIssueInput {
            id: created.id.clone(),
            status: Some(BeadsIssueStatus::Open),
            expected_rev: Some(base_rev + 3),
            actor: "reader-A".to_owned(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(reopened.rev, base_rev + 4);
    assert_eq!(reopened.status, BeadsIssueStatus::Open);

    // Verify `BeadsToolExecutor` advertises `expected_rev` in JSON schema and returns `SdkError::FenceConflict` on stale rev!
    let exec = BeadsToolExecutor::from_repository(repo);
    let schema = exec.descriptor().input_schema_json;
    assert!(
        schema["properties"].get("expected_rev").is_some(),
        "beads tool JSON schema must expose optional expected_rev parameter"
    );

    let tool_stale = exec
        .execute(
            make_invocation(
                900,
                BEADS_TOOL_ID,
                serde_json::json!({
                    "op": "update",
                    "id": created.id,
                    "title": "Stale tool update",
                    "expected_rev": base_rev + 3,
                    "actor": "reader-B"
                }),
            ),
            make_ctx(900),
        )
        .await
        .expect_err("beads tool update with stale expected_rev must fail with FenceConflict");
    assert!(
        matches!(tool_stale, SdkError::FenceConflict(_)),
        "expected SdkError::FenceConflict, got {tool_stale:?}"
    );

    let tool_ok = exec
        .execute(
            make_invocation(
                901,
                BEADS_TOOL_ID,
                serde_json::json!({
                    "op": "update",
                    "id": created.id,
                    "title": "Fresh tool CAS update",
                    "expected_rev": base_rev + 4,
                    "actor": "reader-B"
                }),
            ),
            make_ctx(901),
        )
        .await
        .expect("beads tool update with matching expected_rev must succeed");
    assert_eq!(tool_ok.details_json["issue"]["rev"], base_rev + 5);
    assert_eq!(
        tool_ok.details_json["issue"]["title"],
        "Fresh tool CAS update"
    );
}

// ============================================================================
// Issue changes that contradict themselves or leave an issue without a holder
// ============================================================================

#[test]
fn a_claim_with_another_status_is_refused() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();
    let issue = repo.create(CreateIssueInput::new("Task", "lead")).unwrap();
    let update = |claim: bool, status: BeadsIssueStatus| {
        repo.update(UpdateIssueInput {
            id: issue.id.clone(),
            claim: Some(claim),
            status: Some(status),
            actor: "agent-A".to_owned(),
            ..Default::default()
        })
    };

    assert!(matches!(
        update(true, BeadsIssueStatus::Closed),
        Err(BeadsError::InvalidArgument(_))
    ));
    let claimed = update(true, BeadsIssueStatus::InProgress).unwrap();
    assert_eq!(claimed.assignee.as_deref(), Some("agent-A"));

    assert!(matches!(
        update(false, BeadsIssueStatus::Deferred),
        Err(BeadsError::InvalidArgument(_))
    ));
    let released = update(false, BeadsIssueStatus::Open).unwrap();
    assert_eq!(released.status, BeadsIssueStatus::Open);
}

#[test]
fn a_deferred_issue_that_is_started_belongs_to_the_actor() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();
    let issue = repo.create(CreateIssueInput::new("Task", "lead")).unwrap();
    let set_status = |status: BeadsIssueStatus| {
        repo.update(UpdateIssueInput {
            id: issue.id.clone(),
            status: Some(status),
            actor: "agent-A".to_owned(),
            ..Default::default()
        })
    };

    set_status(BeadsIssueStatus::Deferred).unwrap();
    let started = set_status(BeadsIssueStatus::InProgress).unwrap();
    assert_eq!(started.assignee.as_deref(), Some("agent-A"));
    assert!(started.started_at.is_some());
    assert_eq!(
        set_status(BeadsIssueStatus::Open).unwrap().status,
        BeadsIssueStatus::Open
    );
}

// ============================================================================
// Numbers that do not fit into the database
// ============================================================================

#[test]
fn an_offset_beyond_every_row_gives_an_empty_page() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();
    repo.create(CreateIssueInput::new("Task", "lead")).unwrap();
    repo.remember("The build needs protoc", None).unwrap();
    let agent = AgentCredentials::from_seed("agent", "agent-seed").unwrap();
    let store = BoardStore::open_for_workspace(tmp.path()).unwrap();
    let thread = store.new_thread(&(&agent).into(), "Thread").unwrap();
    store
        .post(
            &(&agent).into(),
            PostRequest::new(thread.id, PostType::Info, "First post"),
        )
        .unwrap();

    for (offset, rows) in [(0, 1), (1, 0), (usize::MAX, 0)] {
        assert_eq!(repo.list(None, 10, offset).unwrap().len(), rows);
        assert_eq!(repo.memories(None, 10, offset).unwrap().len(), rows);
        assert_eq!(
            repo.memories(Some("protoc"), 10, offset).unwrap().len(),
            rows
        );
        assert_eq!(
            store.thread(thread.id, 10, offset).unwrap().posts.len(),
            rows
        );
    }
}

#[test]
fn an_issue_counter_at_its_limit_is_an_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();
    rusqlite::Connection::open(repo.db_path())
        .unwrap()
        .execute(
            "UPDATE meta SET value = ?1 WHERE key = 'next_issue_seq'",
            [u64::MAX.to_string()],
        )
        .unwrap();
    assert!(matches!(
        repo.create(CreateIssueInput::new("Task", "lead")),
        Err(BeadsError::InvalidArgument(_))
    ));
}

// ============================================================================
// Board rules that hold in unusual orders of events
// ============================================================================

fn dibs_on(thread_id: u64, scope: &str, ttl_ms: u64) -> PostRequest {
    let mut request = PostRequest::new(thread_id, PostType::Dibs, "Working on it");
    request.symbol = Some(scope.to_owned());
    request.ttl_ms = Some(ttl_ms);
    request
}

/// A board store with a clock that the test sets, and two agents without special rights.
struct ClockedBoard {
    _dir: tempfile::TempDir,
    now_ms: Arc<AtomicU64>,
    store: BoardStore,
    alice: AgentAuth,
    bob: AgentAuth,
}

impl ClockedBoard {
    fn open() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let now_ms = Arc::new(AtomicU64::new(1_800_000_000_000));
        let clock = Arc::clone(&now_ms);
        let config = BoardStoreConfig::for_workspace(dir.path())
            .with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        Self {
            _dir: dir,
            now_ms,
            store: BoardStore::open(config).unwrap(),
            alice: AgentCredentials::from_seed("alice", "alice-clocked")
                .unwrap()
                .into(),
            bob: AgentCredentials::from_seed("bob", "bob-clocked")
                .unwrap()
                .into(),
        }
    }
}

#[test]
fn an_expired_lock_stays_expired_after_the_clock_is_set_back() {
    let board = ClockedBoard::open();
    let thread = board.store.new_thread(&board.alice, "Locks").unwrap();
    board
        .store
        .post(&board.alice, dibs_on(thread.id, "path:src/a.rs", 1_000))
        .unwrap();

    board.now_ms.fetch_add(2_000, Ordering::SeqCst);
    let note = PostRequest::new(thread.id, PostType::Info, "The lock has expired");
    board.store.post(&board.alice, note).unwrap();
    board.now_ms.fetch_sub(1_500, Ordering::SeqCst);

    let decision = board.store.may_write(&board.bob, "path:src/a.rs").unwrap();
    assert!(decision.allowed, "{:?}", decision.reasons);
    assert!(
        board
            .store
            .turf(None)
            .unwrap()
            .locks
            .iter()
            .all(|lock| lock.stale)
    );
}

#[test]
fn a_lock_on_one_board_does_not_replace_a_live_lock_on_another() {
    let board = ClockedBoard::open();
    let second_board = board
        .store
        .create_board(&board.alice, "two", "Two")
        .unwrap();
    let first = board.store.new_thread(&board.alice, "First").unwrap();
    let second = board
        .store
        .new_thread_on_board(&board.bob, second_board, "Second")
        .unwrap();
    board
        .store
        .post(&board.alice, dibs_on(first.id, "path:src/a.rs", 1_000))
        .unwrap();

    assert!(matches!(
        board
            .store
            .post(&board.bob, dibs_on(second.id, "path:src/a.rs", 1_000)),
        Err(BoardError::LockConflict { .. })
    ));
    assert!(
        !board
            .store
            .may_write(&board.bob, "path:src/a.rs")
            .unwrap()
            .allowed
    );

    board.now_ms.fetch_add(2_000, Ordering::SeqCst);
    board
        .store
        .post(&board.bob, dibs_on(second.id, "path:src/a.rs", 1_000))
        .unwrap();
}

#[test]
fn an_rfc_window_beyond_the_database_range_does_not_become_short() {
    let board = ClockedBoard::open();
    let thread = board.store.new_thread(&board.alice, "Delete").unwrap();
    let mut rfc = PostRequest::new(thread.id, PostType::Rfc, "Delete the module");
    rfc.symbol = Some("path:src/a.rs".to_owned());
    rfc.action = Some("delete".to_owned());
    rfc.window_ms = Some(u64::MAX);
    let rfc_id = board.store.post(&board.alice, rfc).unwrap().rfc_id;

    board.now_ms.fetch_add(120_000, Ordering::SeqCst);
    let mut lgtm = PostRequest::new(thread.id, PostType::Lgtm, "Looks good");
    lgtm.rfc_id = rfc_id;
    board.store.post(&board.bob, lgtm).unwrap();
    assert_eq!(
        board.store.turf(None).unwrap().rfcs.first().unwrap().phase,
        "open"
    );
}

#[test]
fn a_briefing_shows_the_newest_rollup_and_not_the_most_popular_one() {
    let board = ClockedBoard::open();
    let thread = board.store.new_thread(&board.alice, "Rollups").unwrap();
    let source = board
        .store
        .post(
            &board.alice,
            PostRequest::new(thread.id, PostType::Info, "A fact"),
        )
        .unwrap();
    let rollup = || {
        let mut request = PostRequest::new(thread.id, PostType::Rollup, "Summary");
        request.rollup = Some(RollupPayload {
            scope: Vec::new(),
            watermark: board.store.current_watermark().unwrap(),
            level: 1,
            statements: vec![RollupStatement {
                text: "A fact".to_owned(),
                src: vec![RollupSourceRef {
                    kind: "post".to_owned(),
                    id: source.id,
                }],
            }],
            omissions: RollupOmissions::default(),
        });
        board.store.post(&board.alice, request).unwrap()
    };
    let old = rollup();
    let new = rollup();
    board.store.vote(&board.bob, old.id, 1, None).unwrap();

    let briefing = board.store.brief(&board.alice, &[]).unwrap();
    assert_eq!(briefing.latest_rollup.unwrap().id, new.id);
}

fn supersede(thread_id: u64, post_type: PostType, from: String, to: String) -> PostRequest {
    let mut request = PostRequest::new(thread_id, post_type, "Superseded");
    request.from = Some(from);
    request.to = Some(vec![to]);
    request
}

#[test]
fn a_watch_follows_a_folded_thread_and_an_obsoleted_claim() {
    let board = ClockedBoard::open();
    let old = board.store.new_thread(&board.alice, "Old").unwrap();
    let new = board.store.new_thread(&board.alice, "New").unwrap();
    let other = board.store.new_thread(&board.alice, "Other").unwrap();
    let claim = |text: &str| {
        board
            .store
            .create_claim(&board.alice, text, 1, &[], &[])
            .unwrap()
            .id
    };
    let (old_claim, new_claim) = (claim("The cache is slow"), claim("The disk is slow"));
    board
        .store
        .watch(&board.bob, WatchKind::Thread, old.id)
        .unwrap();
    board
        .store
        .watch(&board.bob, WatchKind::Claim, old_claim)
        .unwrap();
    for (post_type, kind, from, to) in [
        (PostType::Fold, "thread", old.id, new.id),
        (PostType::Obsolete, "claim", old_claim, new_claim),
    ] {
        board
            .store
            .post(
                &board.alice,
                supersede(
                    other.id,
                    post_type,
                    format!("{kind}:{from}"),
                    format!("{kind}:{to}"),
                ),
            )
            .unwrap();
    }

    let in_thread = PostRequest::new(new.id, PostType::Info, "News");
    let in_thread = board.store.post(&board.alice, in_thread).unwrap();
    let mut on_claim = PostRequest::new(other.id, PostType::Debunk, "Not so");
    on_claim.target = Some(format!("claim:{new_claim}"));
    on_claim.crux = Some("Measured".to_owned());
    let on_claim = board.store.post(&board.alice, on_claim).unwrap();

    let delivered: Vec<(String, u64)> = board
        .store
        .inbox(&board.bob, None, 10, 0)
        .unwrap()
        .into_iter()
        .map(|item| (item.why, item.post.id))
        .collect();
    assert_eq!(
        delivered,
        [
            ("watched-thread".to_owned(), in_thread.id),
            ("watched-claim".to_owned(), on_claim.id),
        ]
    );
}

#[test]
fn an_item_cannot_be_replaced_by_one_that_it_replaces() {
    let board = ClockedBoard::open();
    let thread = board.store.new_thread(&board.alice, "Main").unwrap();
    let claim = |text: &str| {
        board
            .store
            .create_claim(&board.alice, text, 1, &[], &[])
            .unwrap()
            .id
    };
    let open = |title: &str| board.store.new_thread(&board.alice, title).unwrap().id;
    let post = |body: &str| {
        board
            .store
            .post(
                &board.alice,
                PostRequest::new(thread.id, PostType::Info, body),
            )
            .unwrap()
            .id
    };
    for (post_type, kind, first, second) in [
        (PostType::Obsolete, "claim", claim("One"), claim("Two")),
        (PostType::Fold, "thread", open("One"), open("Two")),
        (PostType::Obsolete, "post", post("One"), post("Two")),
    ] {
        let replace = |from: u64, to: u64| {
            board.store.post(
                &board.alice,
                supersede(
                    thread.id,
                    post_type,
                    format!("{kind}:{from}"),
                    format!("{kind}:{to}"),
                ),
            )
        };
        replace(first, second).unwrap();
        assert!(
            matches!(
                replace(second, first),
                Err(BoardError::PreconditionFailed(_))
            ),
            "{kind}"
        );
    }
    let texts: Vec<String> = board
        .store
        .search(&BoardSearchQuery {
            kinds: vec![SearchKind::Claim],
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|hit| hit.text)
        .collect();
    assert_eq!(texts, ["Two"]);
}

#[test]
fn a_long_chain_of_replaced_claims_leads_to_the_last_one() {
    let board = ClockedBoard::open();
    let thread = board.store.new_thread(&board.alice, "Main").unwrap();
    let claim = |number: usize| {
        board
            .store
            .create_claim(&board.alice, format!("Version {number}"), 1, &[], &[])
            .unwrap()
            .id
    };
    let first = claim(0);
    let mut last = first;
    for number in 1..=40 {
        let next = claim(number);
        let request = supersede(
            thread.id,
            PostType::Obsolete,
            format!("claim:{last}"),
            format!("claim:{next}"),
        );
        board.store.post(&board.alice, request).unwrap();
        last = next;
    }
    assert_eq!(board.store.get_claim(first).unwrap().claim.id, last);
}

#[test]
fn only_its_author_or_a_moderator_can_make_a_debunk_obsolete() {
    let board = ClockedBoard::open();
    let thread = board.store.new_thread(&board.alice, "Main").unwrap();
    let claim_id = board
        .store
        .create_claim(&board.alice, "It is safe", 1, &[], &[])
        .unwrap()
        .id;
    let mut debunk = PostRequest::new(thread.id, PostType::Debunk, "It is not");
    debunk.target = Some(format!("claim:{claim_id}"));
    debunk.crux = Some("It crashed".to_owned());
    let debunk = board.store.post(&board.bob, debunk).unwrap();
    let note = PostRequest::new(thread.id, PostType::Info, "Never mind");
    let note = board.store.post(&board.alice, note).unwrap();
    let is_contested = || {
        board
            .store
            .get_claim(claim_id)
            .unwrap()
            .claim
            .standing
            .contested
    };
    let replace = |agent: &AgentAuth| {
        let request = supersede(
            thread.id,
            PostType::Obsolete,
            format!("post:{}", debunk.id),
            format!("post:{}", note.id),
        );
        board.store.post(agent, request)
    };

    assert!(matches!(
        replace(&board.alice),
        Err(BoardError::PermissionDenied(_))
    ));
    assert!(is_contested());

    replace(&board.bob).unwrap();
    assert!(!is_contested());
}

// ============================================================================
// Limits of a tool call
// ============================================================================

#[tokio::test]
async fn a_large_issue_gives_a_result_that_fits_into_a_frame() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();
    let tool = BeadsToolExecutor::from_repository(repo.clone());
    let description = "\u{e9}".repeat(400_000);
    let arguments =
        serde_json::json!({ "op": "create", "title": "Large", "description": description });

    let output = tool
        .execute(make_invocation(1, BEADS_TOOL_ID, arguments), make_ctx(1))
        .await
        .unwrap();
    let details = output.details_json;
    assert!(details.to_string().len() <= 512 * 1024);
    let issue = details.get("issue").unwrap();
    assert_eq!(issue.get("id").unwrap(), "bd-1");
    let shown = issue.get("description").unwrap().as_str().unwrap();
    assert!(shown.ends_with("[...392000ch elided...]"));

    let stored = repo.show(&["bd-1".to_owned()]).unwrap();
    assert_eq!(stored.first().unwrap().description, Some(description));
}

#[tokio::test]
async fn a_call_that_waits_for_the_database_does_not_stop_other_tasks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();
    let store = BoardStore::open_for_workspace(tmp.path()).unwrap();
    let board_db = store.config().db_path.clone();
    let beads = BeadsToolExecutor::from_repository(repo.clone());
    let board = BoardToolExecutor::new(store);

    let create = serde_json::json!({ "op": "create", "title": "Task" });
    let open = serde_json::json!({ "op": "new_thread", "title": "Thread" });
    for (tool, db_path, tool_id, arguments) in [
        (
            &beads as &dyn ToolExecutor,
            repo.db_path().to_path_buf(),
            BEADS_TOOL_ID,
            create,
        ),
        (&board, board_db, BOARD_TOOL_ID, open),
    ] {
        let other_process = rusqlite::Connection::open(db_path).unwrap();
        other_process.execute_batch("BEGIN IMMEDIATE").unwrap();
        // The call can only end after the other task, which runs on the same thread.
        let (output, ()) = tokio::join!(
            tool.execute(make_invocation(1, tool_id, arguments), make_ctx(1)),
            async { other_process.execute_batch("COMMIT").unwrap() }
        );
        assert!(output.is_ok(), "{tool_id}: {output:?}");
    }
}

#[test]
fn a_call_that_is_cancelled_while_it_waits_for_a_thread_does_not_run() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = BeadsRepository::initialize(tmp.path(), Some("bd")).unwrap();
    let tool = BeadsToolExecutor::from_repository(repo.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (cancel_tx, cancel) = CancelSignal::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let arguments = serde_json::json!({ "op": "create", "title": "Task" });

    let output = runtime.block_on(async {
        let busy = tokio::task::spawn_blocking(move || released.recv());
        let ctx = ToolExecutionContext {
            cancel,
            ..make_ctx(1)
        };
        let (output, ()) = tokio::join!(
            tool.execute(make_invocation(1, BEADS_TOOL_ID, arguments), ctx),
            async {
                cancel_tx.send_replace(true);
                release.send(()).unwrap();
            }
        );
        busy.await.unwrap().unwrap();
        output
    });
    assert!(matches!(output, Err(SdkError::Cancelled(_))), "{output:?}");
    assert_eq!(repo.stats().unwrap().total, 0);
}

#[test]
fn debug_output_of_agent_auth_redacts_secrets() {
    let seed_auth = AgentAuth::Seed {
        name: "alice".to_owned(),
        seed: "top-secret-tripcode-seed-999".to_owned(),
        claimed_handle: None,
        clade: None,
    };
    let seed_dbg = format!("{seed_auth:?}");
    assert!(
        !seed_dbg.contains("top-secret-tripcode-seed-999"),
        "{seed_dbg}"
    );
    assert!(seed_dbg.contains("[REDACTED]"), "{seed_dbg}");

    let sk_auth = AgentAuth::SecretKey {
        name: "alice".to_owned(),
        secret_key_hex: "deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_owned(),
        claimed_handle: None,
        clade: None,
    };
    let sk_dbg = format!("{sk_auth:?}");
    assert!(!sk_dbg.contains("deadbeefcafebabe"), "{sk_dbg}");
    assert!(sk_dbg.contains("[REDACTED]"), "{sk_dbg}");
}

/// SQLite does not wait for other connections when it switches a new database to WAL mode.
#[test]
fn a_new_board_can_be_opened_many_times_at_once() {
    let tmp = tempfile::tempdir().unwrap();
    let start = Barrier::new(8);
    for round in 0..50 {
        let path = tmp.path().join(round.to_string());
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    BoardStore::open_for_workspace(&path).unwrap();
                });
            }
        });
    }
}

#[test]
fn a_new_issue_database_can_be_opened_many_times_at_once() {
    let tmp = tempfile::tempdir().unwrap();
    let start = Barrier::new(8);
    for round in 0..50 {
        let path = tmp.path().join(round.to_string());
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    BeadsRepository::initialize(&path, None).unwrap();
                });
            }
        });
    }
}

// ============================================================================
// Private scratchpad search isolation
// ============================================================================

#[tokio::test]
async fn private_scratch_entries_are_isolated_per_agent_in_search() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mod_creds = AgentCredentials::from_seed("govmod", "mod-scratch-seed").unwrap();
    let alice_creds = AgentCredentials::from_seed("alice", "alice-scratch-seed").unwrap();
    let bob_creds = AgentCredentials::from_seed("bob", "bob-scratch-seed").unwrap();
    let store =
        BoardStore::open(BoardStoreConfig::for_workspace(tmp.path()).with_moderator(&mod_creds))
            .unwrap();
    let tool = BoardToolExecutor::new(store.clone());

    let run = |call_id: u64, args: serde_json::Value| {
        let tool = tool.clone();
        async move {
            tool.execute(
                make_invocation(call_id, BOARD_TOOL_ID, args),
                make_ctx(call_id),
            )
            .await
        }
    };

    run(
        1,
        serde_json::json!({
            "op": "scratch",
            "agent_name": "alice",
            "tripcode_seed": "alice-scratch-seed",
            "body": "alice-private-key-hypothesis"
        }),
    )
    .await
    .unwrap();

    run(
        2,
        serde_json::json!({
            "op": "scratch",
            "agent_name": "bob",
            "tripcode_seed": "bob-scratch-seed",
            "body": "bob-own-scratch-note"
        }),
    )
    .await
    .unwrap();

    // Agent A can search her own scratchpad entries (proving stream search works for the owner),
    // and never sees Agent B's entries.
    let alice_hits = run(
        3,
        serde_json::json!({
            "op": "search",
            "agent_name": "alice",
            "tripcode_seed": "alice-scratch-seed",
            "kinds": ["stream"]
        }),
    )
    .await
    .unwrap();
    let alice_texts: Vec<&str> = alice_hits.details_json["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| hit["text"].as_str().unwrap())
        .collect();
    assert_eq!(alice_texts, vec!["alice-private-key-hypothesis"]);

    // Agent B searching stream entries (unfiltered or targeting Alice's text) must never see Alice's notes.
    let bob_hits = run(
        4,
        serde_json::json!({
            "op": "search",
            "agent_name": "bob",
            "tripcode_seed": "bob-scratch-seed",
            "kinds": ["stream"]
        }),
    )
    .await
    .unwrap();
    let bob_texts: Vec<&str> = bob_hits.details_json["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| hit["text"].as_str().unwrap())
        .collect();
    assert_eq!(bob_texts, vec!["bob-own-scratch-note"]);

    let bob_targeted = run(
        5,
        serde_json::json!({
            "op": "search",
            "agent_name": "bob",
            "tripcode_seed": "bob-scratch-seed",
            "kinds": ["stream"],
            "query": "alice-private-key-hypothesis"
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        bob_targeted.details_json["hits"].as_array().unwrap().len(),
        0
    );

    // Direct `BoardStore::search_as` isolates scratch entries per agent (even for moderators).
    let stream_query = BoardSearchQuery {
        kinds: vec![SearchKind::Stream],
        ..Default::default()
    };
    let alice_direct = store.search_as(&alice_creds.into(), &stream_query).unwrap();
    assert_eq!(alice_direct.len(), 1);
    assert_eq!(alice_direct[0].text, "alice-private-key-hypothesis");

    let bob_direct = store.search_as(&bob_creds.into(), &stream_query).unwrap();
    assert_eq!(bob_direct.len(), 1);
    assert_eq!(bob_direct[0].text, "bob-own-scratch-note");

    let mod_direct = store.search_as(&mod_creds.into(), &stream_query).unwrap();
    assert_eq!(mod_direct.len(), 0);

    // Query filters (`types`, `min_tier`, `scope`) must apply consistently to stream hits.
    for filtered_args in [
        serde_json::json!({
            "op": "search",
            "agent_name": "alice",
            "tripcode_seed": "alice-scratch-seed",
            "kinds": ["stream"],
            "types": ["INFO"]
        }),
        serde_json::json!({
            "op": "search",
            "agent_name": "alice",
            "tripcode_seed": "alice-scratch-seed",
            "kinds": ["stream"],
            "min_tier": 0
        }),
        serde_json::json!({
            "op": "search",
            "agent_name": "alice",
            "tripcode_seed": "alice-scratch-seed",
            "kinds": ["stream"],
            "scope": ["board:2"]
        }),
    ] {
        let filtered = run(6, filtered_args).await.unwrap();
        assert_eq!(filtered.details_json["hits"].as_array().unwrap().len(), 0);
    }

    // Unauthenticated BoardStore::search must fail closed when requesting private streams
    // (even with punctuation-only query).
    for query in [None, Some("!!!".to_owned())] {
        assert!(matches!(
            store.search(&BoardSearchQuery {
                query,
                kinds: vec![SearchKind::Stream],
                ..Default::default()
            }),
            Err(BoardError::AuthenticationFailed(_))
        ));
    }
}

// ============================================================================
// Request-bound detached Ed25519 auth & session-fallback isolation
// ============================================================================

#[tokio::test]
async fn signed_auth_prevents_unbound_cross_op_tampered_cross_board_and_concurrent_replay() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mod_creds = AgentCredentials::from_seed("govmod", "mod-replay-secret").unwrap();
    let alice = AgentCredentials::from_seed("alice", "alice-replay-secret").unwrap();
    let bob = AgentCredentials::from_seed("bob", "bob-replay-secret").unwrap();

    let store =
        BoardStore::open(BoardStoreConfig::for_workspace(tmp.path()).with_moderator(&mod_creds))
            .unwrap();
    let tool = BoardToolExecutor::new(store.clone());

    let thread = store
        .new_thread(&alice.clone().into(), "Emergency Freeze Thread")
        .unwrap();
    let mut dibs_a = PostRequest::new(thread.id, PostType::Dibs, "Locking a.rs");
    dibs_a.symbol = Some("path:src/a.rs".to_owned());
    store.post(&alice.clone().into(), dibs_a).unwrap();
    let mut dibs_b = PostRequest::new(thread.id, PostType::Dibs, "Locking b.rs");
    dibs_b.symbol = Some("path:src/b.rs".to_owned());
    store.post(&bob.clone().into(), dibs_b).unwrap();

    let claim = store
        .create_claim(&alice.clone().into(), "WAL is safe", 2, &[], &[])
        .unwrap();
    let mut debunk_req = PostRequest::new(thread.id, PostType::Debunk, "Saw busy error");
    debunk_req.target = Some(format!("claim:{}", claim.id));
    let debunk_post = store.post(&bob.clone().into(), debunk_req).unwrap();

    let mut halt_req = PostRequest::new(thread.id, PostType::Halt, "Freeze workspace");
    halt_req.reason = Some("Investigating bug".to_owned());
    store.post(&alice.clone().into(), halt_req).unwrap();
    assert!(
        !store
            .may_write(&alice.clone().into(), "path:src/lib.rs")
            .unwrap()
            .allowed
    );

    // 1. Unbound signed payload fails closed on both BoardStore and BoardToolExecutor.
    let unbound = mod_creds.to_signed_auth("benign-whoami-challenge");
    assert!(matches!(
        store.post(
            &unbound,
            PostRequest::new(thread.id, PostType::Unhalt, "Unbound unhalt"),
        ),
        Err(BoardError::InvalidSignature(_))
    ));
    let unbound_tool_err = tool
        .execute(
            make_invocation(
                1,
                BOARD_TOOL_ID,
                serde_json::json!({
                    "op": "post",
                    "thread": thread.id,
                    "type": "UNHALT",
                    "body": "Unbound tool unhalt",
                    "agent_name": mod_creds.name(),
                    "public_key_hex": mod_creds.public_key_hex(),
                    "signed_payload": "benign-whoami-challenge",
                    "signature_hex": mod_creds.sign_payload("benign-whoami-challenge"),
                    "claimed_handle": mod_creds.handle()
                }),
            ),
            make_ctx(1),
        )
        .await
        .expect_err("unbound signature must be rejected");
    assert!(matches!(unbound_tool_err, SdkError::CapabilityDenied(_)));

    // 2. Positive baseline: moderator performs a bound `whoami` via `BoardToolExecutor` using
    //    `auth_challenge` -> succeeds!
    let challenge = tool
        .execute(
            make_invocation(
                2,
                BOARD_TOOL_ID,
                serde_json::json!({
                    "op": "auth_challenge",
                    "public_key_hex": mod_creds.public_key_hex()
                }),
            ),
            make_ctx(2),
        )
        .await
        .unwrap();
    let instance_id = challenge.details_json["board_instance_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(instance_id, store.instance_id());
    assert_eq!(challenge.details_json["next_seq"].as_u64(), Some(1));

    let signed_whoami_args = mod_creds
        .sign_tool_arguments(&instance_id, 1, &serde_json::json!({ "op": "whoami" }))
        .unwrap();
    let who_out = tool
        .execute(
            make_invocation(3, BOARD_TOOL_ID, signed_whoami_args.clone()),
            make_ctx(3),
        )
        .await
        .unwrap();
    assert_eq!(who_out.details_json["handle"], mod_creds.handle());

    // 3. Exact replay of the accepted `whoami` call fails closed (and persists across DB reopen).
    let exact_replay_err = tool
        .execute(
            make_invocation(4, BOARD_TOOL_ID, signed_whoami_args.clone()),
            make_ctx(4),
        )
        .await
        .expect_err("exact replay must be rejected");
    assert!(matches!(exact_replay_err, SdkError::CapabilityDenied(_)));

    let reopened_store =
        BoardStore::open(BoardStoreConfig::for_workspace(tmp.path()).with_moderator(&mod_creds))
            .unwrap();
    let reopened_tool = BoardToolExecutor::new(reopened_store.clone());
    assert_eq!(
        reopened_store
            .next_signed_seq(&mod_creds.public_key_hex())
            .unwrap(),
        2
    );
    let persisted_replay_err = reopened_tool
        .execute(
            make_invocation(5, BOARD_TOOL_ID, signed_whoami_args.clone()),
            make_ctx(5),
        )
        .await
        .expect_err("replay must stay rejected after reopening SQLite");
    assert!(matches!(
        persisted_replay_err,
        SdkError::CapabilityDenied(_)
    ));

    // 4. Cross-operation replay: reuse moderator's observed `whoami` signature tuple for UNHALT
    //    and DISMISS-DEBUNK -> must fail closed!
    let mut replayed_unhalt = serde_json::json!({
        "op": "post",
        "thread": thread.id,
        "type": "UNHALT",
        "body": "Cross-op replay unhalt"
    });
    for field in [
        "agent_name",
        "public_key_hex",
        "signed_payload",
        "signature_hex",
        "claimed_handle",
        "clade",
    ] {
        replayed_unhalt[field] = signed_whoami_args[field].clone();
    }
    assert!(matches!(
        tool.execute(
            make_invocation(6, BOARD_TOOL_ID, replayed_unhalt),
            make_ctx(6)
        )
        .await,
        Err(SdkError::CapabilityDenied(_))
    ));

    // Also test cross-op replay on direct BoardStore with an UNUSED fresh `seq = 2` signed for `whoami`:
    let fresh_whoami_auth = mod_creds
        .sign_request(&instance_id, 2, &SignedRequestBinding::whoami().unwrap())
        .unwrap();
    let mut dismiss_req = PostRequest::new(thread.id, PostType::DismissDebunk, "Cross-op dismiss");
    dismiss_req.target_post_id = Some(debunk_post.id);
    dismiss_req.reason = Some("stolen signature".to_owned());
    assert!(matches!(
        store.post(&fresh_whoami_auth, dismiss_req),
        Err(BoardError::InvalidSignature(_))
    ));
    // Rejected mismatched payload must NOT advance the moderator's sequence counter.
    assert_eq!(
        store.next_signed_seq(&mod_creds.public_key_hex()).unwrap(),
        2
    );

    // 5. Same-operation argument tampering: sign DROP-DIBS for `path:src/a.rs` at seq=2,
    //    tamper target symbol to `path:src/b.rs` -> rejected without consuming seq=2!
    let mut drop_a = PostRequest::new(thread.id, PostType::DropDibs, "Drop A");
    drop_a.symbol = Some("path:src/a.rs".to_owned());
    let drop_a_auth = mod_creds
        .sign_request(
            &instance_id,
            2,
            &SignedRequestBinding::post(&drop_a).unwrap(),
        )
        .unwrap();
    let mut drop_b = drop_a.clone();
    drop_b.symbol = Some("path:src/b.rs".to_owned());
    assert!(matches!(
        store.post(&drop_a_auth, drop_b),
        Err(BoardError::InvalidSignature(_))
    ));
    assert_eq!(
        store.next_signed_seq(&mod_creds.public_key_hex()).unwrap(),
        2
    );

    // 6. Forged signature claiming a huge sequence number must NOT DoS the legitimate key.
    let forged_high_seq_payload = format_signed_payload(
        &instance_id,
        &SignedRequestBinding::whoami().unwrap(),
        999_999,
        mod_creds.handle(),
        mod_creds.clade(),
    )
    .unwrap();
    let forged_high_seq = AgentAuth::Signed {
        name: mod_creds.name().to_owned(),
        public_key_hex: mod_creds.public_key_hex(),
        payload: forged_high_seq_payload.clone(),
        signature_hex: alice.sign_payload(&forged_high_seq_payload),
        claimed_handle: Some(mod_creds.handle().to_owned()),
        clade: Some(mod_creds.clade().to_owned()),
    };
    assert!(matches!(
        store.whoami(&forged_high_seq),
        Err(BoardError::InvalidSignature(_))
    ));
    assert_eq!(
        store.next_signed_seq(&mod_creds.public_key_hex()).unwrap(),
        2
    );

    // 7. Cross-board replay: signature bound to a second BoardStore instance fails on the first.
    let other_tmp = tempfile::tempdir().expect("other tempdir");
    let other_store = BoardStore::open(
        BoardStoreConfig::for_workspace(other_tmp.path()).with_moderator(&mod_creds),
    )
    .unwrap();
    assert_ne!(other_store.instance_id(), store.instance_id());
    let cross_board_auth = mod_creds
        .sign_request(
            other_store.instance_id(),
            2,
            &SignedRequestBinding::post(&drop_a).unwrap(),
        )
        .unwrap();
    assert!(matches!(
        store.post(&cross_board_auth, drop_a.clone()),
        Err(BoardError::InvalidSignature(_))
    ));

    // 8. Positive verification: the real bound `drop_a_auth` (seq=2) succeeds, AND valid signed
    //    UNHALT via tool (seq=3) succeeds!
    store.post(&drop_a_auth, drop_a).unwrap();
    assert_eq!(
        store.next_signed_seq(&mod_creds.public_key_hex()).unwrap(),
        3
    );

    let signed_unhalt_args = mod_creds
        .sign_tool_arguments(
            &instance_id,
            3,
            &serde_json::json!({
                "op": "post",
                "thread": thread.id,
                "type": "UNHALT",
                "body": "Legitimate moderator unhalt"
            }),
        )
        .unwrap();
    tool.execute(
        make_invocation(7, BOARD_TOOL_ID, signed_unhalt_args),
        make_ctx(7),
    )
    .await
    .unwrap();
    assert!(
        store
            .may_write(&alice.clone().into(), "path:src/lib.rs")
            .unwrap()
            .allowed
    );

    // 9. A valid signed request whose operation rolls back (SelfVoteRejected) still consumes its
    //    sequence without advancing watermark, preventing delayed replay.
    let mod_post = store
        .post(
            &mod_creds.clone().into(),
            PostRequest::new(thread.id, PostType::Info, "Moderator note"),
        )
        .unwrap();
    let wm_before_self_vote = store.current_watermark().unwrap();
    let self_vote_binding = SignedRequestBinding::vote(mod_post.id, 1, None).unwrap();
    let self_vote_auth = mod_creds
        .sign_request(&instance_id, 4, &self_vote_binding)
        .unwrap();
    assert!(matches!(
        store.vote(&self_vote_auth, mod_post.id, 1, None),
        Err(BoardError::SelfVoteRejected)
    ));
    assert_eq!(store.current_watermark().unwrap(), wm_before_self_vote);
    assert_eq!(
        store.next_signed_seq(&mod_creds.public_key_hex()).unwrap(),
        5
    );
    assert!(matches!(
        store.vote(&self_vote_auth, mod_post.id, 1, None),
        Err(BoardError::InvalidSignature(_))
    ));

    // 10. Concurrent exact replay race: 8 threads submit the identical fresh signed request at
    //     seq=5 simultaneously -> strictly 1 succeeds, 7 fail with InvalidSignature.
    let race_binding = SignedRequestBinding::new_thread("Concurrent Replay Race").unwrap();
    let race_auth = mod_creds
        .sign_request(&instance_id, 5, &race_binding)
        .unwrap();
    let barrier = Barrier::new(8);
    let results: Vec<Result<_, BoardError>> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(scope.spawn(|| {
                barrier.wait();
                store.new_thread(&race_auth, "Concurrent Replay Race")
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    let successes = results.iter().filter(|res| res.is_ok()).count();
    let sig_rejections = results
        .iter()
        .filter(|res| matches!(res, Err(BoardError::InvalidSignature(_))))
        .count();
    assert_eq!(successes, 1, "exactly one concurrent replay must succeed");
    assert_eq!(sig_rejections, 7);
}

#[tokio::test]
async fn predictable_session_default_seed_cannot_impersonate_fallback_identity() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = BoardStore::open_for_workspace(tmp.path()).unwrap();
    let tool = BoardToolExecutor::new(store.clone());

    let make_session_inv =
        |call_id: u64, session: u64, branch: u64, args: serde_json::Value| ToolInvocation {
            logical_call_id: LogicalCallId::new(call_id),
            tool_id: BOARD_TOOL_ID.to_owned(),
            arguments_json: args,
            session_id: SessionId::new(session),
            branch_id: BranchId::new(branch),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: Vec::new(),
        };

    // Session (1, 1) authenticates with default fallback identity (no explicit credentials).
    let who1 = tool
        .execute(
            make_session_inv(1, 1, 1, serde_json::json!({ "op": "whoami" })),
            make_ctx(1),
        )
        .await
        .unwrap();
    let session_handle = who1.details_json["handle"].as_str().unwrap().to_owned();

    // Repeated calls (and reopened stores on the same DB) keep the same fallback identity.
    let reopened = BoardToolExecutor::new(BoardStore::open_for_workspace(tmp.path()).unwrap());
    let who1_again = reopened
        .execute(
            make_session_inv(2, 1, 1, serde_json::json!({ "op": "whoami" })),
            make_ctx(2),
        )
        .await
        .unwrap();
    assert_eq!(
        who1_again.details_json["handle"].as_str().unwrap(),
        session_handle
    );

    // A distinct branch or distinct database derives a distinct fallback identity.
    let who_branch2 = tool
        .execute(
            make_session_inv(3, 1, 2, serde_json::json!({ "op": "whoami" })),
            make_ctx(3),
        )
        .await
        .unwrap();
    assert_ne!(
        who_branch2.details_json["handle"].as_str().unwrap(),
        session_handle
    );

    let other_tmp = tempfile::tempdir().expect("other tempdir");
    let other_tool =
        BoardToolExecutor::new(BoardStore::open_for_workspace(other_tmp.path()).unwrap());
    let other_who1 = other_tool
        .execute(
            make_session_inv(4, 1, 1, serde_json::json!({ "op": "whoami" })),
            make_ctx(4),
        )
        .await
        .unwrap();
    assert_ne!(
        other_who1.details_json["handle"].as_str().unwrap(),
        session_handle
    );

    // Session (1, 1) acquires DIBS on `path:src/session.rs` and writes private scratch notes.
    let thread_out = tool
        .execute(
            make_session_inv(
                5,
                1,
                1,
                serde_json::json!({ "op": "new_thread", "title": "Session Turf" }),
            ),
            make_ctx(5),
        )
        .await
        .unwrap();
    let thread_id = thread_out.details_json["threadId"].as_u64().unwrap();
    tool.execute(
        make_session_inv(
            6,
            1,
            1,
            serde_json::json!({
                "op": "post",
                "thread": thread_id,
                "type": "DIBS",
                "symbol": "path:src/session.rs",
                "body": "Session 1 exclusive lock"
            }),
        ),
        make_ctx(6),
    )
    .await
    .unwrap();
    tool.execute(
        make_session_inv(
            7,
            1,
            1,
            serde_json::json!({
                "op": "scratch",
                "body": "session-1-private-secret"
            }),
        ),
        make_ctx(7),
    )
    .await
    .unwrap();

    // Attacker supplies the old predictable `oms-session-default:1:1` seed -> distinct identity,
    // cannot spoof claimed_handle, cannot DROP-DIBS, and cannot read Session 1's scratchpad!
    let attacker_who = tool
        .execute(
            make_session_inv(
                8,
                99,
                1,
                serde_json::json!({
                    "op": "whoami",
                    "agent_name": "session",
                    "tripcode_seed": "oms-session-default:1:1"
                }),
            ),
            make_ctx(8),
        )
        .await
        .unwrap();
    assert_ne!(
        attacker_who.details_json["handle"].as_str().unwrap(),
        session_handle,
        "caller-supplied tripcode_seed must never derive the session fallback keypair"
    );

    let spoof_err = tool
        .execute(
            make_session_inv(
                9,
                99,
                1,
                serde_json::json!({
                    "op": "whoami",
                    "agent_name": "session",
                    "tripcode_seed": "oms-session-default:1:1",
                    "claimed_handle": session_handle
                }),
            ),
            make_ctx(9),
        )
        .await
        .expect_err("claiming session fallback handle with predictable seed must fail");
    assert!(matches!(spoof_err, SdkError::CapabilityDenied(_)));

    let drop_err = tool
        .execute(
            make_session_inv(
                10,
                99,
                1,
                serde_json::json!({
                    "op": "post",
                    "thread": thread_id,
                    "type": "DROP-DIBS",
                    "symbol": "path:src/session.rs",
                    "body": "Attempting unauthorized lock drop",
                    "agent_name": "session",
                    "tripcode_seed": "oms-session-default:1:1"
                }),
            ),
            make_ctx(10),
        )
        .await
        .expect_err("attacker with predictable seed must not drop session 1's DIBS lock");
    assert!(matches!(drop_err, SdkError::CapabilityDenied(_)));

    let attacker_scratch = tool
        .execute(
            make_session_inv(
                11,
                99,
                1,
                serde_json::json!({
                    "op": "search",
                    "kinds": ["stream"],
                    "agent_name": "session",
                    "tripcode_seed": "oms-session-default:1:1"
                }),
            ),
            make_ctx(11),
        )
        .await
        .unwrap();
    assert_eq!(
        attacker_scratch.details_json["hits"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Debug output of BoardStore must not expose the fallback secret stored in `meta`.
    let db_secret: String = rusqlite::Connection::open(&store.config().db_path)
        .unwrap()
        .query_row(
            "SELECT value FROM meta WHERE key = 'session_fallback_secret_v1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let store_dbg = format!("{store:?}");
    assert!(!store_dbg.contains(&db_secret), "{store_dbg}");
}

#[tokio::test]
async fn rpc_client_authenticates_with_auth_challenge_and_rejects_replay() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mod_creds = AgentCredentials::from_seed("rpcmod", "rpc-signed-mod-secret").unwrap();
    let alice = AgentCredentials::from_seed("alice", "rpc-signed-alice-secret").unwrap();

    let cfg = GovernancePackConfig::new(tmp.path()).with_moderator(&mod_creds);
    let router = GovernancePackRouter::new(cfg).unwrap();
    let (host_stream, module_stream) = tokio::io::duplex(1024 * 1024);
    let (module_reader, module_writer) = tokio::io::split(module_stream);
    let server = router.build_rpc_server();
    tokio::spawn(server.serve(module_reader, module_writer, ConnectionEpoch::initial()));

    let (host_reader, host_writer) = tokio::io::split(host_stream);
    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-signed-rpc-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );
    let client = RpcToolClient::connect(
        host_reader,
        host_writer,
        ConnectionEpoch::initial(),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in signed rpc test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .unwrap();

    // Alice opens a thread and triggers HALT.
    let th = client
        .invoke_tool(make_invocation(
            1,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "new_thread",
                "agent_name": alice.name(),
                "tripcode_seed": "rpc-signed-alice-secret",
                "title": "RPC Signed Governance"
            }),
        ))
        .await
        .unwrap();
    let thread_id = th.details_json["threadId"].as_u64().unwrap();
    client
        .invoke_tool(make_invocation(
            2,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "post",
                "agent_name": alice.name(),
                "tripcode_seed": "rpc-signed-alice-secret",
                "thread": thread_id,
                "type": "HALT",
                "reason": "Freeze for RPC signed auth check",
                "body": "Halting board"
            }),
        ))
        .await
        .unwrap();

    // Moderator obtains board instance ID and next_seq via `auth_challenge` over RPC.
    let challenge = client
        .invoke_tool(make_invocation(
            3,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "auth_challenge",
                "public_key_hex": mod_creds.public_key_hex()
            }),
        ))
        .await
        .unwrap();
    let instance_id = challenge.details_json["board_instance_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let seq1 = challenge.details_json["next_seq"].as_u64().unwrap();
    assert_eq!(seq1, 1);

    // Moderator signs and executes a benign `whoami` over RPC.
    let signed_whoami = mod_creds
        .sign_tool_arguments(&instance_id, seq1, &serde_json::json!({ "op": "whoami" }))
        .unwrap();
    let who = client
        .invoke_tool(make_invocation(4, BOARD_TOOL_ID, signed_whoami.clone()))
        .await
        .unwrap();
    assert_eq!(who.details_json["handle"], mod_creds.handle());

    // Replaying the observed `whoami` credentials to execute UNHALT over RPC fails closed!
    let mut replay_unhalt = serde_json::json!({
        "op": "post",
        "thread": thread_id,
        "type": "UNHALT",
        "body": "Replayed moderator signature"
    });
    for key in [
        "agent_name",
        "public_key_hex",
        "signed_payload",
        "signature_hex",
        "claimed_handle",
        "clade",
    ] {
        replay_unhalt[key] = signed_whoami[key].clone();
    }
    let replay_err = client
        .invoke_tool(make_invocation(5, BOARD_TOOL_ID, replay_unhalt))
        .await
        .expect_err("replayed moderator signature must be rejected over RPC");
    assert!(matches!(replay_err, SdkError::CapabilityDenied(_)));

    // Moderator queries next_seq (now 2), signs the real UNHALT request, and lifts the HALT!
    let challenge2 = client
        .invoke_tool(make_invocation(
            6,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "auth_challenge",
                "public_key_hex": mod_creds.public_key_hex()
            }),
        ))
        .await
        .unwrap();
    assert_eq!(challenge2.details_json["next_seq"].as_u64(), Some(2));
    let signed_unhalt = mod_creds
        .sign_tool_arguments(
            &instance_id,
            2,
            &serde_json::json!({
                "op": "post",
                "thread": thread_id,
                "type": "UNHALT",
                "body": "Authorized moderator unhalt"
            }),
        )
        .unwrap();
    client
        .invoke_tool(make_invocation(7, BOARD_TOOL_ID, signed_unhalt))
        .await
        .unwrap();

    let may_write_after = client
        .invoke_tool(make_invocation(
            8,
            BOARD_TOOL_ID,
            serde_json::json!({
                "op": "may_write",
                "agent_name": alice.name(),
                "tripcode_seed": "rpc-signed-alice-secret",
                "path": "path:src/lib.rs"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(may_write_after.details_json["allowed"], true);
    client.shutdown();
}

#[tokio::test]
async fn auth_challenge_and_signed_ops_reject_oversized_hex_inputs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = BoardStore::open_for_workspace(tmp.path()).unwrap();
    let tool = BoardToolExecutor::new(store.clone());
    let creds = AgentCredentials::from_seed("alice", "alice-oversized-hex-seed").unwrap();
    let instance_id = store.instance_id().to_owned();
    let oversized_hex = "a".repeat(1024 * 1024);

    // Unauthenticated `auth_challenge` and `next_signed_seq` reject oversized or short keys.
    for bad_pk in [oversized_hex.as_str(), "deadbeef", "zz".repeat(32).as_str()] {
        assert!(matches!(
            store.next_signed_seq(bad_pk),
            Err(BoardError::InvalidSignature(_))
        ));
        let challenge_err = tool
            .execute(
                make_invocation(
                    1,
                    BOARD_TOOL_ID,
                    serde_json::json!({
                        "op": "auth_challenge",
                        "public_key_hex": bad_pk
                    }),
                ),
                make_ctx(1),
            )
            .await
            .expect_err("auth_challenge must reject invalid or oversized public_key_hex");
        assert!(matches!(challenge_err, SdkError::CapabilityDenied(_)));
    }

    // Signed tool call with oversized `signature_hex` fails closed without consuming a sequence.
    let binding = SignedRequestBinding::for_tool_call(&serde_json::json!({ "op": "whoami" }))
        .expect("whoami tool binding");
    let valid_payload =
        format_signed_payload(&instance_id, &binding, 1, creds.handle(), creds.clade()).unwrap();
    let sig_err = tool
        .execute(
            make_invocation(
                2,
                BOARD_TOOL_ID,
                serde_json::json!({
                    "op": "whoami",
                    "agent_name": creds.name(),
                    "public_key_hex": creds.public_key_hex(),
                    "signed_payload": valid_payload,
                    "signature_hex": oversized_hex,
                    "claimed_handle": creds.handle(),
                    "clade": creds.clade(),
                }),
            ),
            make_ctx(2),
        )
        .await
        .expect_err("signed op must reject oversized signature_hex");
    assert!(matches!(sig_err, SdkError::CapabilityDenied(_)));
    assert_eq!(store.next_signed_seq(&creds.public_key_hex()).unwrap(), 1);
}
