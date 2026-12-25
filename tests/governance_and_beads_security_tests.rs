//! Behavior-named security, governance, and cross-platform regression tests for `oms-tool-board`.

#![forbid(unsafe_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use oms_contracts::{
    BranchId, CapabilitySpec, FsConstraints, LogicalCallId, ModuleManifest, ResourceHandleId,
    SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, SdkError, ToolExecutionContext,
};
use oms_tool_board::{
    AgentAuth, AgentCredentials, AgentPerm, BEADS_GIT_PROGRAM_HANDLE,
    BEADS_INTERCHANGE_JOURNAL_FILE, BEADS_ISSUES_JSONL_FILE, BEADS_MEMORIES_JSONL_FILE,
    BEADS_TOOL_ID, BOARD_TOOL_ID, BeadsError, BeadsInterchangeSnapshot, BeadsRepository,
    BeadsSyncOptions, BeadsToolExecutor, BoardError, BoardKind, BoardSearchQuery, BoardStore,
    BoardStoreConfig, BoardToolExecutor, BoardWriteGuard, ConcernEnforcementMode, CreateIssueInput,
    MAX_RATE_LIMIT_EVENTS_PER_AGENT, MemoryRecallQuery, PostRequest, PostType, SearchKind,
    SignedRequestBinding, ToolExecutor, VoteDirection, VoteRequest, WORKSPACE_ROOT_HANDLE,
    WatchKind, WriteBlockReason, WriteGuardOutcome, discover_beads_init_root, module_manifest_toml,
};
#[cfg(unix)]
use oms_tool_board::{BEADS_DATABASE_FILE, discover_beads_root, load_beads_config};
use rusqlite::Connection;
use serde_json::json;

fn git(cwd: &Path, args: &[&str]) -> String {
    let empty_global_cfg =
        tempfile::NamedTempFile::new().expect("create isolated global gitconfig");
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_GLOBAL", empty_global_cfg.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("LANG", "C")
        .env("LC_MESSAGES", "C")
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {:?} in {} failed:\nstdout: {}\nstderr: {}",
        args,
        cwd.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn init_local_git_pair(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let bare = root.join("remote.git");
    let clone_a = root.join("clone-a");
    let clone_b = root.join("clone-b");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&clone_a).unwrap();

    git(&bare, &["init", "--bare", "--initial-branch=main"]);
    git(&clone_a, &["init", "--initial-branch=main"]);
    git(&clone_a, &["config", "user.name", "Tester"]);
    git(&clone_a, &["config", "user.email", "tester@example.com"]);
    git(&clone_a, &["config", "commit.gpgSign", "false"]);
    fs::write(clone_a.join("README.md"), "initial\n").unwrap();
    git(&clone_a, &["add", "README.md"]);
    git(&clone_a, &["commit", "-m", "init"]);
    git(
        &clone_a,
        &["remote", "add", "origin", &bare.to_string_lossy()],
    );
    git(&clone_a, &["push", "-u", "origin", "main"]);

    git(
        root,
        &["clone", &bare.to_string_lossy(), &clone_b.to_string_lossy()],
    );
    git(&clone_b, &["config", "user.name", "Tester B"]);
    git(&clone_b, &["config", "user.email", "testerb@example.com"]);
    git(&clone_b, &["config", "commit.gpgSign", "false"]);

    (bare, clone_a, clone_b)
}

fn sign_post(store: &BoardStore, creds: &AgentCredentials, req: &PostRequest) -> AgentAuth {
    let seq = store.next_signed_seq(&creds.public_key_hex()).unwrap();
    let binding = SignedRequestBinding::post(req).unwrap();
    creds
        .sign_request(store.instance_id(), seq, &binding)
        .unwrap()
}

fn tool_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in security test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

#[test]
fn rfc_self_lgtm_and_unprivileged_lgtm_cannot_steal_dibs_or_mint_grants() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_800_000_000_000));
    let clock_ref = Arc::clone(&now_ms);

    let mod_creds = AgentCredentials::from_seed("janny", "rfc-mod-seed").unwrap();
    let alice = AgentCredentials::from_seed("alice", "rfc-alice-seed").unwrap();
    let attacker = AgentCredentials::from_seed("attacker", "rfc-attacker-seed").unwrap();
    let accomplice = AgentCredentials::from_seed("accomplice", "rfc-accomplice-seed").unwrap();
    let carol = AgentCredentials::from_seed("carol", "rfc-carol-seed").unwrap();

    let mod_auth: AgentAuth = mod_creds.clone().into();
    let alice_auth: AgentAuth = alice.clone().into();
    let attacker_auth: AgentAuth = attacker.clone().into();
    let accomplice_auth: AgentAuth = accomplice.clone().into();
    let carol_auth: AgentAuth = carol.clone().into();

    {
        let cfg = BoardStoreConfig::for_workspace(tmp.path())
            .with_moderator(&mod_creds)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let strict_guard = BoardWriteGuard::new(store.clone())
            .with_concern_mode(ConcernEnforcementMode::RequireGrant);
        let thread = store.new_thread(&alice_auth, "RFC Security").unwrap();

        // Alice acquires DIBS on `path:src/vault.rs`; Carol places a CONCERN hold on it.
        let mut dibs = PostRequest::new(thread.id, PostType::Dibs, "Locking vault");
        dibs.symbol = Some("path:src/vault.rs".to_owned());
        store.post(&alice_auth, dibs).unwrap();

        let mut concern = PostRequest::new(thread.id, PostType::Concern, "Require review");
        concern.symbol = Some("path:src/vault.rs".to_owned());
        concern.reason = Some("Security review required".to_owned());
        store.post(&carol_auth, concern).unwrap();

        // Attacker opens 1ms-window RFCs for every privileged action.
        let transfer_action = format!("transfer:{}", attacker.handle());
        let mut rfc_ids = Vec::new();
        for action in ["write", "delete", "release", transfer_action.as_str()] {
            let mut rfc = PostRequest::new(thread.id, PostType::Rfc, format!("RFC {action}"));
            rfc.symbol = Some("path:src/vault.rs".to_owned());
            rfc.action = Some(action.to_owned());
            rfc.window_ms = Some(1);
            rfc_ids.push(
                store
                    .post(&attacker_auth, rfc)
                    .unwrap()
                    .rfc_id
                    .expect("rfc id"),
            );
        }

        // Advance past the 1ms window.
        now_ms.fetch_add(10, Ordering::SeqCst);

        // 1. Proposer self-LGTM is rejected fail-closed on every RFC.
        for &rid in &rfc_ids {
            let mut self_lgtm = PostRequest::new(thread.id, PostType::Lgtm, "Self approve");
            self_lgtm.rfc_id = Some(rid);
            assert!(matches!(
                store.post(&attacker_auth, self_lgtm),
                Err(BoardError::PermissionDenied(_))
            ));
        }

        // 2. Non-moderator accomplice LGTM after elapsed window NEVER commits write/delete/release/transfer.
        for &rid in &rfc_ids {
            let mut peer_lgtm = PostRequest::new(thread.id, PostType::Lgtm, "Peer approve");
            peer_lgtm.rfc_id = Some(rid);
            store.post(&accomplice_auth, peer_lgtm).unwrap();
        }
        let turf = store.turf(None).unwrap();
        for &rid in &rfc_ids {
            let rfc = turf.rfcs.iter().find(|entry| entry.id == rid).unwrap();
            assert_eq!(
                rfc.phase, "open",
                "unprivileged LGTM must not commit RFC {rid}"
            );
        }
        assert_eq!(
            store
                .list_grants(Some(attacker.handle()), true)
                .unwrap()
                .len(),
            0
        );
        assert_eq!(turf.locks.len(), 1);
        assert_eq!(turf.locks[0].holder, alice.handle());
        assert!(
            strict_guard
                .may_write("src/vault.rs", attacker.handle())
                .unwrap()
                .is_denied()
        );

        // 3. Moderator LGTM does NOT commit delete/release/transfer (explicit SIGNOFF required).
        for &rid in &rfc_ids[1..] {
            let mut mod_lgtm = PostRequest::new(thread.id, PostType::Lgtm, "Mod ack");
            mod_lgtm.rfc_id = Some(rid);
            store.post(&mod_auth, mod_lgtm).unwrap();
        }
        let turf_after_mod_lgtm = store.turf(None).unwrap();
        for &rid in &rfc_ids[1..] {
            let rfc = turf_after_mod_lgtm
                .rfcs
                .iter()
                .find(|entry| entry.id == rid)
                .unwrap();
            assert_eq!(
                rfc.phase, "open",
                "privileged RFC {rid} must stay open until explicit SIGNOFF"
            );
        }
        assert_eq!(turf_after_mod_lgtm.locks[0].holder, alice.handle());

        // 4. Active HALT blocks non-moderator LGTM on reversible custom RFCs.
        let mut custom_rfc = PostRequest::new(thread.id, PostType::Rfc, "Custom proposal");
        custom_rfc.symbol = Some("path:src/custom.rs".to_owned());
        custom_rfc.action = Some("custom:align-style".to_owned());
        custom_rfc.window_ms = Some(1);
        let custom_rfc_id = store
            .post(&attacker_auth, custom_rfc)
            .unwrap()
            .rfc_id
            .unwrap();
        now_ms.fetch_add(10, Ordering::SeqCst);

        let mut halt = PostRequest::new(thread.id, PostType::Halt, "Freeze board");
        halt.reason = Some("Incident freeze".to_owned());
        store.post(&mod_auth, halt).unwrap();

        let mut halted_lgtm = PostRequest::new(thread.id, PostType::Lgtm, "LGTM during halt");
        halted_lgtm.rfc_id = Some(custom_rfc_id);
        assert!(matches!(
            store.post(&accomplice_auth, halted_lgtm),
            Err(BoardError::PermissionDenied(_))
        ));

        store
            .post(
                &mod_auth,
                PostRequest::new(thread.id, PostType::Unhalt, "Lift halt"),
            )
            .unwrap();

        // 5. Moderator SIGNOFF on `transfer:` still respects overlapping foreign DIBS exclusivity.
        let mut dir_dibs = PostRequest::new(thread.id, PostType::Dibs, "Carol locks sub-dir");
        dir_dibs.symbol = Some("path:src/nested".to_owned());
        store.post(&carol_auth, dir_dibs).unwrap();

        let mut conflict_transfer =
            PostRequest::new(thread.id, PostType::Rfc, "Transfer nested file");
        conflict_transfer.symbol = Some("path:src/nested/file.rs".to_owned());
        conflict_transfer.action = Some(format!("transfer:{}", attacker.handle()));
        let conflict_rfc_id = store
            .post(&attacker_auth, conflict_transfer)
            .unwrap()
            .rfc_id
            .unwrap();
        let mut signoff_conflict =
            PostRequest::new(thread.id, PostType::Signoff, "Attempt conflicting transfer");
        signoff_conflict.rfc_id = Some(conflict_rfc_id);
        let signed_conflict = sign_post(&store, &mod_creds, &signoff_conflict);
        assert!(matches!(
            store.post(&signed_conflict, signoff_conflict),
            Err(BoardError::LockConflict { .. })
        ));

        // 6. Moderator SIGNOFF on `release` succeeds and releases Alice's lock.
        let release_rfc_id = rfc_ids[2];
        let mut signoff_release = PostRequest::new(thread.id, PostType::Signoff, "Release lock");
        signoff_release.rfc_id = Some(release_rfc_id);
        let signed_release = sign_post(&store, &mod_creds, &signoff_release);
        store.post(&signed_release, signoff_release).unwrap();
        assert!(
            store
                .turf(None)
                .unwrap()
                .locks
                .iter()
                .all(|lock| lock.scope != "path:src/vault.rs")
        );
    }
}

#[test]
fn signoff_beneficiary_sage_lock_freeze_and_purge_memory_redaction() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_810_000_000_000));
    let clock_ref = Arc::clone(&now_ms);
    let db_path = tmp.path().join(".oms").join("board").join("board.sqlite");

    let mod_creds = AgentCredentials::from_seed("janny", "mod2-seed").unwrap();
    let proposer = AgentCredentials::from_seed("proposer", "prop2-seed").unwrap();
    let beneficiary = AgentCredentials::from_seed("beneficiary", "ben2-seed").unwrap();
    let reviewer = AgentCredentials::from_seed("reviewer", "rev2-seed").unwrap();

    let prop_auth: AgentAuth = proposer.clone().into();
    let ben_auth: AgentAuth = beneficiary.clone().into();
    let rev_auth: AgentAuth = reviewer.clone().into();

    {
        let cfg = BoardStoreConfig::for_workspace(tmp.path())
            .with_moderator(&mod_creds)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let mounts = store.mount_table();
        let strict_guard = BoardWriteGuard::new(store.clone())
            .with_concern_mode(ConcernEnforcementMode::RequireGrant);
        let _ = store.whoami(&ben_auth).unwrap();

        let thread = store.new_thread(&prop_auth, "Moderation checks").unwrap();

        // 1. SIGNOFF beneficiary override grants to `beneficiary`, not `proposer`.
        let mut concern = PostRequest::new(thread.id, PostType::Concern, "Hold target");
        concern.symbol = Some("path:src/payout.rs".to_owned());
        concern.reason = Some("Needs dedicated owner".to_owned());
        store.post(&rev_auth, concern).unwrap();

        let mut rfc = PostRequest::new(thread.id, PostType::Rfc, "Delegate write access");
        rfc.symbol = Some("path:src/payout.rs".to_owned());
        rfc.action = Some("write".to_owned());
        let rfc_id = store.post(&prop_auth, rfc).unwrap().rfc_id.unwrap();

        let mut signoff = PostRequest::new(thread.id, PostType::Signoff, "Grant to beneficiary");
        signoff.rfc_id = Some(rfc_id);
        signoff.target = Some(beneficiary.handle().to_owned());
        let signed_signoff = sign_post(&store, &mod_creds, &signoff);
        store.post(&signed_signoff, signoff).unwrap();

        let ben_grants = store.list_grants(Some(beneficiary.handle()), true).unwrap();
        assert_eq!(ben_grants.len(), 1);
        assert_eq!(ben_grants[0].agent_handle, beneficiary.handle());
        assert_eq!(
            store
                .list_grants(Some(proposer.handle()), true)
                .unwrap()
                .len(),
            0
        );
        assert!(
            strict_guard
                .may_write("src/payout.rs", beneficiary.handle())
                .unwrap()
                .is_allowed()
        );
        assert!(
            strict_guard
                .may_write("src/payout.rs", proposer.handle())
                .unwrap()
                .is_denied()
        );

        // 2. PURGE clears memory tables & post_memory_fts and hides post from resolve_uri.
        let mut mem_post_req =
            PostRequest::new(thread.id, PostType::Pitfall, "Secret leak token xyzzy999");
        mem_post_req.error_signatures = vec![
            "ERR_SECRET_SIG_42".to_owned(),
            "err_secret_sig_42".to_owned(),
            "ERR_SECOND_SIG_88".to_owned(),
        ];
        mem_post_req.evidence_refs = vec!["commit:deadbeef99".to_owned()];
        mem_post_req.file_hashes = vec![("src/secret_mod.rs".to_owned(), "abc123def".to_owned())];
        let mem_post = store.post(&prop_auth, mem_post_req).unwrap();

        let mut purge_req = PostRequest::new(thread.id, PostType::Purge, "Redact leaked post");
        purge_req.target_post_id = Some(mem_post.id);
        purge_req.reason = Some("Sensitive token redaction".to_owned());
        let signed_purge = sign_post(&store, &mod_creds, &purge_req);
        store.post(&signed_purge, purge_req).unwrap();

        assert!(matches!(
            mounts.resolve_uri(&format!("board://post/{}", mem_post.id)),
            Err(BoardError::NotFound(_))
        ));
        assert!(matches!(
            mounts.resolve_uri(&format!("board://1/{}/{}", thread.id, mem_post.id)),
            Err(BoardError::NotFound(_))
        ));
        let search_hits = store
            .search(&BoardSearchQuery {
                query: Some("ERR_SECRET_SIG_42".to_owned()),
                kinds: vec![SearchKind::Post],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(search_hits.len(), 0);
        let recalled = store
            .recall_subagent_memory(&MemoryRecallQuery {
                error_signatures: vec!["ERR_SECRET_SIG_42".to_owned()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(recalled.pitfall_warnings.len(), 0);
        assert_eq!(recalled.recommended_solutions.len(), 0);

        // 3. SAGE-LOCK blocks non-moderators and suppresses last_post_watermark / last_post_ms bump.
        let before_sage = store.thread(thread.id, 50, 0).unwrap().thread;
        let last_wm_before = before_sage.last_post_watermark;
        now_ms.fetch_add(60_000, Ordering::SeqCst);

        let sage_req = PostRequest::new(thread.id, PostType::SageLock, "Freeze discussion");
        let signed_sage = sign_post(&store, &mod_creds, &sage_req);
        store.post(&signed_sage, sage_req).unwrap();

        let after_sage = store.thread(thread.id, 50, 0).unwrap().thread;
        assert!(after_sage.saged);
        assert_eq!(after_sage.last_post_watermark, last_wm_before);

        assert!(matches!(
            store.post(
                &prop_auth,
                PostRequest::new(thread.id, PostType::Info, "Should fail on saged thread")
            ),
            Err(BoardError::PermissionDenied(_))
        ));

        now_ms.fetch_add(60_000, Ordering::SeqCst);
        let mod_note = PostRequest::new(thread.id, PostType::Info, "Moderator closing remark");
        let signed_mod_note = sign_post(&store, &mod_creds, &mod_note);
        store.post(&signed_mod_note, mod_note).unwrap();
        let after_mod_note = store.thread(thread.id, 50, 0).unwrap().thread;
        assert_eq!(
            after_mod_note.last_post_watermark, last_wm_before,
            "moderator posts on saged threads must not bump last_post_watermark"
        );
    }

    // Verify directly in SQLite that purged memory rows and FTS5 index are completely clean.
    let conn = Connection::open(&db_path).unwrap();
    let sig_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM post_error_signatures", [], |row| {
            row.get(0)
        })
        .unwrap();
    let ev_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM post_evidence_refs", [], |row| {
            row.get(0)
        })
        .unwrap();
    let fh_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM post_file_hashes", [], |row| {
            row.get(0)
        })
        .unwrap();
    let fts_hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM post_memory_fts WHERE post_memory_fts MATCH 'ERR_SECRET_SIG_42'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(sig_count, 0);
    assert_eq!(ev_count, 0);
    assert_eq!(fh_count, 0);
    assert_eq!(fts_hits, 0);
    conn.execute(
        "INSERT INTO post_memory_fts(post_memory_fts) VALUES('integrity-check')",
        [],
    )
    .unwrap();
    let (saged_last_ms, created_ms): (i64, i64) = conn
        .query_row(
            "SELECT last_post_ms, created_at_ms FROM threads WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        saged_last_ms, created_ms,
        "SAGE-LOCK and post-sage moderator posts must not advance last_post_ms"
    );
}

#[test]
fn chmod_and_tripcode_budgets_enforce_all_mutations_and_cap_rate_window() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_820_000_000_000));
    let clock_ref = Arc::clone(&now_ms);
    let mod_creds = AgentCredentials::from_seed("janny", "chmod-mod-seed").unwrap();
    let worker = AgentCredentials::from_seed("worker", "chmod-worker-seed").unwrap();
    let restricted = AgentCredentials::from_seed("readonly", "chmod-ro-seed").unwrap();
    let mod_auth: AgentAuth = mod_creds.clone().into();
    let worker_auth: AgentAuth = worker.clone().into();
    let restricted_auth: AgentAuth = restricted.clone().into();

    let mount_a = tmp.path().join("dir-a");
    let mount_b = tmp.path().join("dir-b");
    fs::create_dir_all(&mount_a).unwrap();
    fs::create_dir_all(&mount_b).unwrap();

    // Direct struct configuration exceeding MAX_RATE_LIMIT_EVENTS_PER_AGENT fails closed on open.
    let mut bad_cfg = BoardStoreConfig::new(tmp.path().join("bad-rate.sqlite"));
    bad_cfg.rate_limit.max_posts_per_window = (MAX_RATE_LIMIT_EVENTS_PER_AGENT as u64) + 1;
    assert!(matches!(
        BoardStore::open(bad_cfg),
        Err(BoardError::InvalidArgument(_))
    ));

    // Builder `with_rate_limit` clamps > 512 cleanly to MAX_RATE_LIMIT_EVENTS_PER_AGENT.
    let clamped_cfg = BoardStoreConfig::for_workspace(tmp.path())
        .with_moderator(&mod_creds)
        .with_rate_limit(1_000, 60_000)
        .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
    assert_eq!(
        clamped_cfg.rate_limit.max_posts_per_window,
        MAX_RATE_LIMIT_EVENTS_PER_AGENT as u64
    );

    {
        let store = BoardStore::open(clamped_cfg).unwrap();
        let mounts = store.mount_table();
        let _ = store.whoami(&worker_auth).unwrap();
        let _ = store.whoami(&restricted_auth).unwrap();

        // `set_tripcode_budget` rejects max_posts_per_window > 512.
        assert!(matches!(
            store.set_tripcode_budget(
                &mod_auth,
                worker.handle(),
                (MAX_RATE_LIMIT_EVENTS_PER_AGENT as u64) + 1,
                60_000,
                None,
            ),
            Err(BoardError::InvalidArgument(_))
        ));

        let seed_thread = store.new_thread(&mod_auth, "Seed thread").unwrap();
        let seed_post = store
            .post(
                &mod_auth,
                PostRequest::new(seed_thread.id, PostType::Info, "Votable post"),
            )
            .unwrap();

        // CHMOD restricted agent to read-only: EVERY non-post mutation must fail with PermissionDenied!
        let mut chmod = PostRequest::new(seed_thread.id, PostType::Chmod, "Read only");
        chmod.target = Some(restricted.handle().to_owned());
        chmod.perms = Some(vec![AgentPerm::Read]);
        store.post(&mod_auth, chmod).unwrap();

        assert!(matches!(
            store.new_thread(&restricted_auth, "Blocked thread"),
            Err(BoardError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.create_claim(&restricted_auth, "Blocked claim", 1, &[], &[]),
            Err(BoardError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.put_blob(&restricted_auth, b"blocked", "text/plain"),
            Err(BoardError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.scratch(&restricted_auth, "blocked scratch"),
            Err(BoardError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.cast_vote(
                &restricted_auth,
                &VoteRequest::new(seed_post.id, VoteDirection::Upvote)
            ),
            Err(BoardError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.create_board(&restricted_auth, "ro-board", "RO Board"),
            Err(BoardError::PermissionDenied(_))
        ));
        assert!(matches!(
            mounts.mount_directory(&restricted_auth, &mount_a),
            Err(BoardError::PermissionDenied(_))
        ));
        assert!(matches!(
            mounts.create_child_board(&restricted_auth, 1, "ro-child", None),
            Err(BoardError::PermissionDenied(_))
        ));
        assert!(matches!(
            mounts.merge_alias_classes(&restricted_auth, "path:src/a.rs", "path:src/b.rs"),
            Err(BoardError::PermissionDenied(_))
        ));
        assert!(matches!(
            mounts.merge_alias_classes_on_board(
                &restricted_auth,
                1,
                "path:src/a.rs",
                "path:src/b.rs"
            ),
            Err(BoardError::PermissionDenied(_))
        ));

        // Assign finite budget of 9 to worker and spend 1 each on all 9 non-post mutations!
        store
            .set_tripcode_budget(&mod_auth, worker.handle(), 50, 60_000, Some(9))
            .unwrap();

        store.new_thread(&worker_auth, "Budget thread").unwrap();
        store
            .create_claim(&worker_auth, "Budget claim", 1, &[], &[])
            .unwrap();
        store
            .put_blob(&worker_auth, b"budget-blob", "text/plain")
            .unwrap();
        store.scratch(&worker_auth, "budget scratch").unwrap();
        store
            .cast_vote(
                &worker_auth,
                &VoteRequest::new(seed_post.id, VoteDirection::Upvote),
            )
            .unwrap();
        store
            .create_board(&worker_auth, "budget-board", "Budget Board")
            .unwrap();
        let mounted = mounts.mount_directory(&worker_auth, &mount_a).unwrap();
        mounts
            .create_child_board(&worker_auth, mounted.id, "budget-child", Some(&mount_b))
            .unwrap();
        mounts
            .merge_alias_classes(&worker_auth, "path:src/x.rs", "path:src/y.rs")
            .unwrap();

        let snap = store.tripcode_budget(worker.handle()).unwrap();
        assert_eq!(snap.remaining_budget, Some(0));
        assert_eq!(snap.used_in_window, 9);

        // Next mutation fails closed with BudgetExhausted.
        assert!(matches!(
            store.scratch(&worker_auth, "over budget"),
            Err(BoardError::BudgetExhausted { .. })
        ));
    }
}

#[test]
fn ancestor_and_alias_halts_t5_overlap_and_write_guard_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_830_000_000_000));
    let clock_ref = Arc::clone(&now_ms);
    let mod_creds = AgentCredentials::from_seed("janny", "turf4-mod-seed").unwrap();
    let alice = AgentCredentials::from_seed("alice", "turf4-alice-seed").unwrap();
    let bob = AgentCredentials::from_seed("bob", "turf4-bob-seed").unwrap();
    let mod_auth: AgentAuth = mod_creds.clone().into();
    let alice_auth: AgentAuth = alice.clone().into();
    let bob_auth: AgentAuth = bob.clone().into();

    let project_dir = tmp.path().join("project");
    let src_dir = project_dir.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let target_file = src_dir.join("core.rs");
    fs::write(&target_file, "pub fn core() {}\n").unwrap();

    {
        let cfg = BoardStoreConfig::new(tmp.path().join("board.sqlite"))
            .with_workspace_root(&project_dir)
            .with_moderator(&mod_creds)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let mounts = store.mount_table();
        let guard = BoardWriteGuard::new(store.clone());
        let relaxed_guard = BoardWriteGuard::new(store.clone()).with_enforce_turf(false);

        let child_board = mounts
            .create_child_board(&alice_auth, 1, "subproj", Some(&project_dir))
            .unwrap();
        let root_thread = store.new_thread(&mod_auth, "Root ops").unwrap();
        let child_thread = store
            .new_thread_on_board(&alice_auth, child_board.id, "Child ops")
            .unwrap();

        // 1. Nonexistent board fails closed in BOTH strict and `enforce_turf = false` guards!
        assert!(matches!(
            guard.may_write_scope("board:999", bob.handle()),
            Err(BoardError::NotFound(_))
        ));
        assert!(matches!(
            relaxed_guard.may_write_scope("board:999", bob.handle()),
            Err(BoardError::NotFound(_))
        ));

        // 2. Single-file HALT on root board must NOT falsely halt unrelated files on child board.
        let mut single_halt = PostRequest::new(root_thread.id, PostType::Halt, "Halt only a.rs");
        single_halt.symbol = Some("path:src/only_halted.rs".to_owned());
        store.post(&mod_auth, single_halt).unwrap();
        assert!(
            store
                .may_write_on_board(&bob_auth, child_board.id, "path:src/core.rs")
                .unwrap()
                .allowed
        );
        assert!(
            guard
                .may_write(&target_file, bob.handle())
                .unwrap()
                .is_allowed()
        );

        // 3. Aliased-scope HALT blocks DIBS and DROP-DIBS on the alias target.
        let mut dibs_alias_src = PostRequest::new(root_thread.id, PostType::Dibs, "Lock new path");
        dibs_alias_src.symbol = Some("path:src/alias_new.rs".to_owned());
        store.post(&alice_auth, dibs_alias_src).unwrap();

        mounts
            .merge_alias_classes_on_board(
                &alice_auth,
                1,
                "path:src/alias_old.rs",
                "path:src/alias_new.rs",
            )
            .unwrap();
        let mut alias_halt = PostRequest::new(root_thread.id, PostType::Halt, "Halt old alias");
        alias_halt.symbol = Some("path:src/alias_old.rs".to_owned());
        store.post(&mod_auth, alias_halt).unwrap();

        let mut blocked_extend =
            PostRequest::new(root_thread.id, PostType::ExtendDibs, "Extend halted alias");
        blocked_extend.symbol = Some("path:src/alias_new.rs".to_owned());
        assert!(matches!(
            store.post(&alice_auth, blocked_extend),
            Err(BoardError::PermissionDenied(_))
        ));
        let mut blocked_drop =
            PostRequest::new(root_thread.id, PostType::DropDibs, "Drop halted alias");
        blocked_drop.symbol = Some("path:src/alias_new.rs".to_owned());
        assert!(matches!(
            store.post(&alice_auth, blocked_drop),
            Err(BoardError::PermissionDenied(_))
        ));

        // 4. Ancestor whole-board HALT blocks `may_write_on_board`, `DIBS`, `DROP-DIBS`, and
        //    `BoardWriteGuard` even when `enforce_turf = false`.
        let mut child_dibs = PostRequest::new(child_thread.id, PostType::Dibs, "Child lock");
        child_dibs.symbol = Some("path:src/core.rs".to_owned());
        store.post(&alice_auth, child_dibs).unwrap();

        let mut root_halt = PostRequest::new(root_thread.id, PostType::Halt, "Freeze root");
        root_halt.symbol = Some("board:1".to_owned());
        store.post(&mod_auth, root_halt).unwrap();

        let child_may_write = store
            .may_write_on_board(&bob_auth, child_board.id, "path:src/core.rs")
            .unwrap();
        assert!(!child_may_write.allowed);
        assert!(
            child_may_write
                .block_reasons
                .iter()
                .any(|reason| matches!(reason, WriteBlockReason::BlockedByHalt { .. }))
        );

        let relaxed_halted = relaxed_guard.may_write(&target_file, bob.handle()).unwrap();
        assert_eq!(relaxed_halted.outcome, WriteGuardOutcome::Deny);
        assert!(relaxed_halted.is_hard_stop());

        let mut halted_child_dibs =
            PostRequest::new(child_thread.id, PostType::Dibs, "Blocked DIBS");
        halted_child_dibs.symbol = Some("path:src/other.rs".to_owned());
        assert!(matches!(
            store.post(&bob_auth, halted_child_dibs),
            Err(BoardError::PermissionDenied(_))
        ));
        let mut halted_child_drop =
            PostRequest::new(child_thread.id, PostType::DropDibs, "Blocked DROP");
        halted_child_drop.symbol = Some("path:src/core.rs".to_owned());
        assert!(matches!(
            store.post(&alice_auth, halted_child_drop),
            Err(BoardError::PermissionDenied(_))
        ));

        let mut unhalt_all = PostRequest::new(root_thread.id, PostType::Unhalt, "Lift all");
        unhalt_all.symbol = Some("board:*".to_owned());
        store.post(&mod_auth, unhalt_all).unwrap();

        // 5. Board Algebra T5 refuses merging alias classes with directory/symbol DIBS overlaps on board 2.
        let mut dir_lock = PostRequest::new(child_thread.id, PostType::Dibs, "Lock dir_a");
        dir_lock.symbol = Some("path:src/dir_a".to_owned());
        store.post(&alice_auth, dir_lock).unwrap();

        let mut sym_lock = PostRequest::new(child_thread.id, PostType::Dibs, "Lock dir_b symbol");
        sym_lock.symbol = Some("sym:src/dir_b/mod.rs#run".to_owned());
        store.post(&bob_auth, sym_lock).unwrap();

        assert!(matches!(
            mounts.merge_alias_classes_on_board(
                &alice_auth,
                child_board.id,
                "path:src/dir_a/mod.rs",
                "path:src/dir_b/mod.rs",
            ),
            Err(BoardError::PreconditionFailed(_))
        ));
        assert!(matches!(
            mounts.merge_alias_classes(
                &alice_auth,
                "path:src/dir_a/mod.rs",
                "path:src/dir_b/mod.rs",
            ),
            Err(BoardError::PreconditionFailed(_))
        ));

        // 6. `may_write_authenticated` binds exact path via `SignedRequestBinding::write_guard_may_write`.
        let path_str = target_file.to_string_lossy().into_owned();
        let wrong_whoami_seq = store.next_signed_seq(&bob.public_key_hex()).unwrap();
        let whoami_signed = bob
            .sign_request(
                store.instance_id(),
                wrong_whoami_seq,
                &SignedRequestBinding::whoami().unwrap(),
            )
            .unwrap();
        assert!(matches!(
            guard.may_write_authenticated(&target_file, &whoami_signed),
            Err(BoardError::InvalidSignature(_))
        ));

        let wrong_path_signed = bob
            .sign_request(
                store.instance_id(),
                wrong_whoami_seq,
                &SignedRequestBinding::write_guard_may_write("src/other.rs").unwrap(),
            )
            .unwrap();
        assert!(matches!(
            guard.may_write_authenticated(&target_file, &wrong_path_signed),
            Err(BoardError::InvalidSignature(_))
        ));

        let valid_signed = bob
            .sign_request(
                store.instance_id(),
                wrong_whoami_seq,
                &SignedRequestBinding::write_guard_may_write(&path_str).unwrap(),
            )
            .unwrap();
        let decision = guard
            .may_write_authenticated(&target_file, &valid_signed)
            .unwrap();
        assert_eq!(decision.outcome, WriteGuardOutcome::Deny); // Alice still holds DIBS on core.rs!
        // Replay of the same signed request is rejected fail-closed!
        assert!(matches!(
            guard.may_write_authenticated(&target_file, &valid_signed),
            Err(BoardError::InvalidSignature(_))
        ));
    }
}

#[tokio::test]
async fn beads_sync_blocks_untrusted_remote_commands_option_injection_and_undeclared_spawn() {
    // 1. Both `oms-module.toml` and `BeadsToolExecutor::descriptor()` declare ProcessSpawn("git").
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml()).unwrap();
    let expected_spawn = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new(BEADS_GIT_PROGRAM_HANDLE).unwrap()],
        allow_network: true,
    };
    assert!(
        manifest.interfaces[0]
            .capabilities
            .contains(&expected_spawn)
    );

    let tmp = tempfile::tempdir().unwrap();
    let (_bare, clone_a, clone_b) = init_local_git_pair(tmp.path());

    // Plant malicious command-executing remote config keys in clone_a's `.git/config`.
    let marker_file = tmp.path().join("rce-marker.txt");
    let malicious_cmd = format!("sh -c 'echo pwned > {}'", marker_file.display());
    git(
        &clone_a,
        &["config", "remote.origin.uploadpack", &malicious_cmd],
    );
    git(
        &clone_a,
        &["config", "remote.origin.receivepack", &malicious_cmd],
    );
    git(&clone_a, &["config", "remote.origin.vcs", "evilhelper"]);
    // Also set an option-like serverOption value to confirm `--` prevents option injection.
    git(
        &clone_a,
        &["config", "remote.origin.serverOption", "--upload-pack=evil"],
    );

    {
        let repo_a = BeadsRepository::initialize(&clone_a, Some("sec")).unwrap();
        repo_a
            .create(CreateIssueInput::new("Safe sync issue", "alice"))
            .unwrap();

        let tool_a = BeadsToolExecutor::from_repository(repo_a.clone());
        assert!(
            tool_a
                .descriptor()
                .required_capabilities
                .contains(&expected_spawn)
        );

        // 2. When runtime grants only FsRead/FsWrite (omitting ProcessSpawn), `sync` is denied!
        let fs_only_caps = vec![
            CapabilitySpec::FsRead {
                root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap(),
                subpath: None,
                constraints: FsConstraints::default(),
            },
            CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap(),
                subpath: None,
                max_write_bytes: None,
            },
        ];
        let denied_inv = ToolInvocation {
            logical_call_id: LogicalCallId::new(1),
            tool_id: BEADS_TOOL_ID.to_owned(),
            arguments_json: json!({ "op": "sync" }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: fs_only_caps,
        };
        assert!(matches!(
            tool_a.execute(denied_inv, tool_ctx(1)).await,
            Err(SdkError::CapabilityDenied(_))
        ));

        // 3. When ProcessSpawn grants git with `allow_network = false`, local sync succeeds
        //    WITHOUT executing malicious uploadpack/receivepack/vcs commands!
        let local_only_spawn = vec![CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![ResourceHandleId::new(BEADS_GIT_PROGRAM_HANDLE).unwrap()],
            allow_network: false,
        }];
        let local_ok_inv = ToolInvocation {
            logical_call_id: LogicalCallId::new(2),
            tool_id: BEADS_TOOL_ID.to_owned(),
            arguments_json: json!({ "op": "sync" }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: local_only_spawn.clone(),
        };
        let sync_out = tool_a.execute(local_ok_inv, tool_ctx(2)).await.unwrap();
        assert!(!sync_out.is_error);
        assert!(
            !marker_file.exists(),
            "malicious uploadpack/receivepack/vcs command must never be forwarded or executed"
        );
        // Workspace-confined sync temp dir inside `.beads/` must be cleaned up with no leftovers.
        let leftover_sync_dirs: Vec<_> = fs::read_dir(repo_a.beads_dir())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".oms-sync-")
            })
            .collect();
        assert_eq!(leftover_sync_dirs.len(), 0);

        // 4. Network remote URL is rejected when granted `ProcessSpawn` has `allow_network = false`.
        git(
            &clone_b,
            &[
                "remote",
                "add",
                "netorigin",
                "https://example.invalid/org/repo.git",
            ],
        );
        let repo_b = BeadsRepository::initialize(&clone_b, Some("sec")).unwrap();
        let tool_b = BeadsToolExecutor::from_repository(repo_b.clone());
        let net_denied_inv = ToolInvocation {
            logical_call_id: LogicalCallId::new(3),
            tool_id: BEADS_TOOL_ID.to_owned(),
            arguments_json: json!({ "op": "sync", "remote": "netorigin" }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: local_only_spawn,
        };
        assert!(matches!(
            tool_b.execute(net_denied_inv, tool_ctx(3)).await,
            Err(SdkError::CapabilityDenied(_))
        ));

        // 5. `ext::` helper remote URL fails closed before running transport commands.
        git(
            &clone_b,
            &["remote", "add", "extbad", "ext::sh -c echo% pwned"],
        );
        assert!(matches!(
            repo_b.sync(&BeadsSyncOptions {
                remote: Some("extbad".to_owned()),
                ..BeadsSyncOptions::default()
            }),
            Err(BeadsError::SyncFailed(_))
        ));
    }
}

#[test]
fn beads_merge_preserves_lww_parent_changes_and_discovery_blocks_symlink_escapes() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("ws");
    fs::create_dir_all(&workspace).unwrap();

    // 1. LWW merge preserves reparenting to a lexicographically larger parent AND clearing parent.
    {
        let repo = BeadsRepository::initialize(&workspace, Some("par")).unwrap();
        let p1 = repo
            .create(CreateIssueInput::new("Parent 1", "alice"))
            .unwrap();
        let mut child_in = CreateIssueInput::new("Child task", "alice");
        child_in.parent = Some(p1.id.clone());
        let child = repo.create(child_in).unwrap();
        let p3 = repo
            .create(CreateIssueInput::new("Parent 3", "alice"))
            .unwrap();
        assert_eq!(child.parent.as_deref(), Some(p1.id.as_str()));

        // Incoming newer snapshot reparents `child` from `par-1` to `par-3` (`"par-3" > "par-1"`).
        let reparent_jsonl = format!(
            "{}\n",
            json!({
                "id": child.id,
                "rev": 5,
                "title": "Child task reparented",
                "status": "open",
                "priority": 2,
                "issue_type": "task",
                "parent": p3.id,
                "dependencies": [{
                    "issue_id": child.id,
                    "depends_on_id": p3.id,
                    "type": "parent-child",
                    "created_at": "2099-01-01T00:00:01.000Z",
                    "created_by": "bob"
                }],
                "created_at": child.created_at,
                "updated_at": "2099-01-01T00:00:01.000Z"
            })
        );
        repo.merge_interchange(&reparent_jsonl, "").unwrap();
        let after_reparent = repo.show(std::slice::from_ref(&child.id)).unwrap();
        assert_eq!(
            after_reparent[0].parent.as_deref(),
            Some(p3.id.as_str()),
            "winning LWW reparent must not be reverted to lexicographically smaller parent"
        );
        assert_eq!(
            after_reparent[0]
                .dependencies
                .iter()
                .filter(|dep| dep.dep_type == "parent-child")
                .map(|dep| dep.depends_on_id.as_str())
                .collect::<Vec<_>>(),
            vec![p3.id.as_str()]
        );

        // Incoming even newer snapshot clears `parent` to `None`.
        let clear_jsonl = format!(
            "{}\n",
            json!({
                "id": child.id,
                "rev": 6,
                "title": "Child task detached",
                "status": "open",
                "priority": 2,
                "issue_type": "task",
                "dependencies": [],
                "created_at": child.created_at,
                "updated_at": "2099-01-02T00:00:01.000Z"
            })
        );
        repo.merge_interchange(&clear_jsonl, "").unwrap();
        let after_clear = repo.show(std::slice::from_ref(&child.id)).unwrap();
        assert_eq!(
            after_clear[0].parent, None,
            "winning LWW parent clear must not be reverted by old parent-child dependency row"
        );
        assert!(
            after_clear[0]
                .dependencies
                .iter()
                .all(|dep| dep.dep_type != "parent-child")
        );

        // Concurrent parent cycle across two issues is still broken deterministically.
        let cycle_jsonl = format!(
            "{}\n{}\n",
            json!({
                "id": p1.id,
                "rev": 10,
                "title": "Parent 1 cyclic",
                "status": "open",
                "priority": 2,
                "issue_type": "task",
                "parent": p3.id,
                "created_at": p1.created_at,
                "updated_at": "2099-01-03T00:00:01.000Z"
            }),
            json!({
                "id": p3.id,
                "rev": 10,
                "title": "Parent 3 cyclic",
                "status": "open",
                "priority": 2,
                "issue_type": "task",
                "parent": p1.id,
                "created_at": p3.created_at,
                "updated_at": "2099-01-03T00:00:01.000Z"
            }),
        );
        let cycle_report = repo.merge_interchange(&cycle_jsonl, "").unwrap();
        assert!(cycle_report.dependency_conflicts >= 1);
        let p1_after = repo.show(std::slice::from_ref(&p1.id)).unwrap();
        let p3_after = repo.show(std::slice::from_ref(&p3.id)).unwrap();
        assert!(
            !(p1_after[0].parent.is_some() && p3_after[0].parent.is_some()),
            "parent-child cycle must be deterministically broken"
        );
    }

    // 2. `discover_beads_init_root` works cleanly for non-existent subdirectories inside confinement.
    let confined = tmp.path().join("confined");
    fs::create_dir_all(&confined).unwrap();
    let nonexistent_sub = confined.join("new-pkg").join("nested");
    let init_root = discover_beads_init_root(&nonexistent_sub, Some(&confined)).unwrap();
    assert!(init_root.ends_with(Path::new("new-pkg").join("nested")));

    // 3. Symlink escape attempts through non-existent subdirs, dangling symlinks, and symlinked `.git`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tmp.path().join("outside-secret");
        fs::create_dir_all(outside.join(".git")).unwrap();
        fs::create_dir_all(outside.join(".beads")).unwrap();

        let escape_link = confined.join("escape-link");
        symlink(&outside, &escape_link).unwrap();

        // Non-existent child under a symlink pointing outside confinement must fail closed!
        assert!(matches!(
            discover_beads_init_root(&escape_link.join("future-subdir"), Some(&confined)),
            Err(BeadsError::InvalidArgument(_))
        ));
        assert!(matches!(
            discover_beads_root(&escape_link.join("future-subdir"), Some(&confined)),
            Err(BeadsError::InvalidArgument(_))
        ));

        // Dangling symlink pointing outside confinement must fail closed!
        let dangling = confined.join("dangling-link");
        symlink(outside.join("does-not-exist"), &dangling).unwrap();
        assert!(matches!(
            discover_beads_init_root(&dangling, Some(&confined)),
            Err(BeadsError::InvalidArgument(_))
        ));

        // Symlinked `.git` directory inside confinement pointing outside confinement must fail closed!
        let trapped = confined.join("trapped-repo");
        fs::create_dir_all(&trapped).unwrap();
        symlink(outside.join(".git"), trapped.join(".git")).unwrap();
        assert!(matches!(
            discover_beads_init_root(&trapped, Some(&confined)),
            Err(BeadsError::InvalidArgument(_))
        ));
    }
}

#[test]
fn beads_interchange_recovery_replaces_existing_target_when_backup_and_staged_exist() {
    let tmp = tempfile::tempdir().unwrap();
    let beads_dir = tmp.path().join(".beads");
    let db_path = beads_dir.join("oms-beads.sqlite");

    {
        let repo = BeadsRepository::initialize(tmp.path(), Some("rcw")).unwrap();
        repo.create(CreateIssueInput::new("Committed issue", "alice"))
            .unwrap();
        let old_snap = repo.export_jsonl().unwrap();

        // Simulate a crash AFTER SQLite committed `interchange_generation` when `target`,
        // `backup` (`.old`), and `staged` (`.new`) ALL still exist on disk simultaneously.
        let gen = "abcdef0123456789abcdef0123456789";
        let new_issues_content = format!("{}# committed replacement\n", old_snap.issues_jsonl);
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-issues.old")),
            &old_snap.issues_jsonl,
        )
        .unwrap();
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-issues.new")),
            &new_issues_content,
        )
        .unwrap();
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-memories.old")),
            &old_snap.memories_jsonl,
        )
        .unwrap();
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-memories.new")),
            &old_snap.memories_jsonl,
        )
        .unwrap();
        fs::write(
            beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE),
            json!({
                "version": 1,
                "generation": gen,
                "had_issues": true,
                "had_memories": true,
            })
            .to_string(),
        )
        .unwrap();
        drop(repo);

        // Stamp SQLite meta with `interchange_generation = gen` to trigger roll-forward recovery.
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('interchange_generation', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [gen],
        )
        .unwrap();
        drop(conn);

        // Reopening must cleanly replace the existing target with staged and clean up artifacts.
        let reopened = BeadsRepository::open(tmp.path()).unwrap();
        assert!(!beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE).is_file());
        assert!(
            !beads_dir
                .join(format!(".oms-interchange-{gen}-issues.new"))
                .is_file()
        );
        assert!(
            !beads_dir
                .join(format!(".oms-interchange-{gen}-issues.old"))
                .is_file()
        );
        assert_eq!(
            fs::read_to_string(beads_dir.join(BEADS_ISSUES_JSONL_FILE)).unwrap(),
            new_issues_content
        );
        assert_eq!(
            fs::read_to_string(beads_dir.join(BEADS_MEMORIES_JSONL_FILE)).unwrap(),
            old_snap.memories_jsonl
        );
        // Sanity check `BeadsInterchangeSnapshot` roundtrip still works cleanly.
        let snap: BeadsInterchangeSnapshot = reopened.snapshot_interchange().unwrap();
        assert!(snap.issues_jsonl.contains("Committed issue"));
        drop(reopened);
    }
}

#[test]
fn rfc_grants_enforce_directional_containment_and_prevent_privilege_amplification() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_840_000_000_000));
    let clock_ref = Arc::clone(&now_ms);

    let mod_creds = AgentCredentials::from_seed("janny", "grant-dir-mod").unwrap();
    let worker = AgentCredentials::from_seed("worker", "grant-dir-worker").unwrap();
    let reviewer = AgentCredentials::from_seed("reviewer", "grant-dir-reviewer").unwrap();
    let worker_auth: AgentAuth = worker.clone().into();
    let reviewer_auth: AgentAuth = reviewer.clone().into();

    {
        let cfg = BoardStoreConfig::for_workspace(tmp.path())
            .with_moderator(&mod_creds)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let strict_guard = BoardWriteGuard::new(store.clone())
            .with_concern_mode(ConcernEnforcementMode::RequireGrant);
        let advisory_guard = BoardWriteGuard::new(store.clone());

        let root_thread = store.new_thread(&worker_auth, "Grant containment").unwrap();
        let child_board = store
            .mount_table()
            .create_child_board(&worker_auth, 1, "child-mod", None)
            .unwrap();
        let child_thread = store
            .new_thread_on_board(&worker_auth, child_board.id, "Child containment")
            .unwrap();

        // Reviewer places CONCERN holds on file, sibling dir, parent dir, and child board.
        // Note `CONCERN` on `path:src/vault.rs` and `path:src` overlaps writes targeting `board:1`.
        for scope in [
            "path:src/vault.rs",
            "path:src/safe.rs",
            "path:src/approved/item.rs",
            "path:src/approved_other/item.rs",
            "path:src",
        ] {
            let mut concern =
                PostRequest::new(root_thread.id, PostType::Concern, format!("Hold {scope}"));
            concern.symbol = Some(scope.to_owned());
            concern.reason = Some(format!("Review required for {scope}"));
            store.post(&reviewer_auth, concern).unwrap();
        }
        let mut child_concern =
            PostRequest::new(child_thread.id, PostType::Concern, "Hold child vault");
        child_concern.symbol = Some("path:src/vault.rs".to_owned());
        child_concern.reason = Some("Child review required".to_owned());
        store.post(&reviewer_auth, child_concern).unwrap();

        // Mint a narrow RFC write grant on a single symbol: `sym:src/vault.rs#helper`.
        let mut sym_rfc = PostRequest::new(root_thread.id, PostType::Rfc, "Edit helper only");
        sym_rfc.symbol = Some("sym:src/vault.rs#helper".to_owned());
        sym_rfc.action = Some("write".to_owned());
        let sym_rfc_id = store.post(&worker_auth, sym_rfc).unwrap().rfc_id.unwrap();
        let mut sym_signoff =
            PostRequest::new(root_thread.id, PostType::Signoff, "Approve helper only");
        sym_signoff.rfc_id = Some(sym_rfc_id);
        let signed_sym = sign_post(&store, &mod_creds, &sym_signoff);
        store.post(&signed_sym, sym_signoff).unwrap();

        // Exact symbol target is allowed in both BoardStore::may_write and BoardWriteGuard.
        assert!(
            store
                .may_write(&worker_auth, "sym:src/vault.rs#helper")
                .unwrap()
                .allowed
        );
        let sym_ok = strict_guard
            .may_write_scope("sym:src/vault.rs#helper", worker.handle())
            .unwrap();
        assert_eq!(sym_ok.outcome, WriteGuardOutcome::Allow);
        assert!(sym_ok.active_grant.is_some());

        // Narrow symbol grant must NOT amplify to another symbol, enclosing file, parent dir, or board.
        for blocked_scope in [
            "sym:src/vault.rs#other",
            "path:src/vault.rs",
            "path:src",
            "board:1",
        ] {
            let may = store.may_write(&worker_auth, blocked_scope).unwrap();
            assert!(
                !may.allowed,
                "narrow symbol grant must not clear CONCERN on `{blocked_scope}` in may_write"
            );
            assert!(
                may.block_reasons
                    .iter()
                    .any(|reason| matches!(reason, WriteBlockReason::BlockedByConcern { .. }))
            );

            let strict = strict_guard
                .may_write_scope(blocked_scope, worker.handle())
                .unwrap();
            assert_eq!(
                strict.outcome,
                WriteGuardOutcome::Deny,
                "narrow symbol grant must not clear CONCERN on `{blocked_scope}` in strict guard"
            );
            assert!(strict.active_grant.is_none());

            let advisory = advisory_guard
                .may_write_scope(blocked_scope, worker.handle())
                .unwrap();
            assert_eq!(advisory.outcome, WriteGuardOutcome::Warn);
            assert!(advisory.active_grant.is_none());
        }
        assert!(
            strict_guard
                .may_write("src/vault.rs", worker.handle())
                .unwrap()
                .is_denied()
        );

        // Mint a sibling-file RFC write grant on `path:src/safe.rs`.
        let mut safe_rfc = PostRequest::new(root_thread.id, PostType::Rfc, "Edit safe.rs");
        safe_rfc.symbol = Some("path:src/safe.rs".to_owned());
        safe_rfc.action = Some("write".to_owned());
        let safe_rfc_id = store.post(&worker_auth, safe_rfc).unwrap().rfc_id.unwrap();
        let mut safe_signoff =
            PostRequest::new(root_thread.id, PostType::Signoff, "Approve safe.rs");
        safe_signoff.rfc_id = Some(safe_rfc_id);
        let signed_safe = sign_post(&store, &mod_creds, &safe_signoff);
        store.post(&signed_safe, safe_signoff).unwrap();

        // Sibling file grant covers `path:src/safe.rs` and symbols inside it, but NEVER `vault.rs`,
        // parent `path:src`, or whole `board:1`.
        assert!(
            store
                .may_write(&worker_auth, "path:src/safe.rs")
                .unwrap()
                .allowed
        );
        assert!(
            store
                .may_write(&worker_auth, "sym:src/safe.rs#inner")
                .unwrap()
                .allowed
        );
        for blocked_scope in ["path:src/vault.rs", "path:src", "board:1"] {
            assert!(
                !store
                    .may_write(&worker_auth, blocked_scope)
                    .unwrap()
                    .allowed,
                "sibling grant on safe.rs must not cover `{blocked_scope}`"
            );
            assert!(
                strict_guard
                    .may_write_scope(blocked_scope, worker.handle())
                    .unwrap()
                    .is_denied()
            );
        }

        // Mint a directory grant on `path:src/approved`: covers children, not `approved_other`.
        let mut dir_rfc = PostRequest::new(root_thread.id, PostType::Rfc, "Edit approved dir");
        dir_rfc.symbol = Some("path:src/approved".to_owned());
        dir_rfc.action = Some("write".to_owned());
        let dir_rfc_id = store.post(&worker_auth, dir_rfc).unwrap().rfc_id.unwrap();
        let mut dir_signoff =
            PostRequest::new(root_thread.id, PostType::Signoff, "Approve directory");
        dir_signoff.rfc_id = Some(dir_rfc_id);
        let signed_dir = sign_post(&store, &mod_creds, &dir_signoff);
        store.post(&signed_dir, dir_signoff).unwrap();

        assert!(
            store
                .may_write(&worker_auth, "path:src/approved/item.rs")
                .unwrap()
                .allowed
        );
        assert!(
            store
                .may_write(&worker_auth, "sym:src/approved/item.rs#run")
                .unwrap()
                .allowed
        );
        assert!(
            !store
                .may_write(&worker_auth, "path:src/approved_other/item.rs")
                .unwrap()
                .allowed
        );

        // Mint a whole-board grant on `board:1`: must NOT bleed across to child board 2.
        let mut board_rfc = PostRequest::new(root_thread.id, PostType::Rfc, "Board 1 write");
        board_rfc.symbol = Some("board:1".to_owned());
        board_rfc.action = Some("write".to_owned());
        let board_rfc_id = store.post(&worker_auth, board_rfc).unwrap().rfc_id.unwrap();
        let mut board_signoff =
            PostRequest::new(root_thread.id, PostType::Signoff, "Approve board 1");
        board_signoff.rfc_id = Some(board_rfc_id);
        let signed_board = sign_post(&store, &mod_creds, &board_signoff);
        store.post(&signed_board, board_signoff).unwrap();

        assert!(store.may_write(&worker_auth, "board:1").unwrap().allowed);
        assert!(
            !store
                .may_write_on_board(&worker_auth, child_board.id, "path:src/vault.rs")
                .unwrap()
                .allowed,
            "board:1 grant must not clear CONCERN holds on a different board"
        );
    }
}

#[test]
fn open_for_workspace_git_mount_upsert_and_relative_write_guard_resolution() {
    let tmp = tempfile::tempdir().unwrap();
    let git_repo = tmp.path().join("workspace-git");
    let src_dir = git_repo.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let engine_file = src_dir.join("engine.rs");
    let concern_file = src_dir.join("concern.rs");
    let halted_file = src_dir.join("halted.rs");
    fs::write(&engine_file, "pub fn engine() {}\n").unwrap();
    fs::write(&concern_file, "pub fn concern() {}\n").unwrap();
    fs::write(&halted_file, "pub fn halted() {}\n").unwrap();

    git(&git_repo, &["init", "--initial-branch=main"]);
    git(&git_repo, &["config", "user.name", "Mount Tester"]);
    git(&git_repo, &["config", "user.email", "mount@example.com"]);
    git(&git_repo, &["config", "commit.gpgSign", "false"]);
    git(&git_repo, &["add", "."]);
    git(&git_repo, &["commit", "-m", "initial"]);

    let mod_creds = AgentCredentials::from_seed("janny", "mount-guard-mod").unwrap();
    let alice = AgentCredentials::from_seed("alice", "mount-guard-alice").unwrap();
    let bob = AgentCredentials::from_seed("bob", "mount-guard-bob").unwrap();
    let mod_auth: AgentAuth = mod_creds.clone().into();
    let alice_auth: AgentAuth = alice.clone().into();

    // Also test opening through a symlinked workspace path on Unix to verify mount canonicalization.
    #[cfg(unix)]
    let open_path = {
        use std::os::unix::fs::symlink;
        let alias_root = tmp.path().join("workspace-link");
        symlink(&git_repo, &alias_root).unwrap();
        alias_root
    };
    #[cfg(not(unix))]
    let open_path = git_repo.clone();

    {
        let cfg = BoardStoreConfig::for_workspace(&open_path).with_moderator(&mod_creds);
        let store = BoardStore::open(cfg).unwrap();
        let mounts = store.mount_table();

        // Mounting the Git workspace must promote the mount to the Git board (not silently drop it).
        let git_board = mounts.mount_directory(&alice_auth, &git_repo).unwrap();
        assert_eq!(git_board.kind, BoardKind::Git);
        assert_ne!(git_board.id, 1);
        assert_eq!(
            git_board.mounts.len(),
            1,
            "Git board mount must overwrite the initial root mount rather than being silently ignored"
        );
        let found_root = mounts.find_mount(&git_repo).unwrap().expect("mount found");
        assert_eq!(found_root.1, git_board.id);
        let found_file = mounts
            .find_mount(&engine_file)
            .unwrap()
            .expect("nested file mount found");
        assert_eq!(found_file.1, git_board.id);

        // Also mount the current process working directory as a distinct board to confirm
        // relative paths NEVER accidentally resolve against process CWD.
        let cwd = std::env::current_dir().unwrap();
        let cwd_board = mounts
            .create_child_board(&alice_auth, 1, "cwd-distractor", Some(&cwd))
            .unwrap();
        assert_ne!(cwd_board.id, git_board.id);

        // Record DIBS, CONCERN, and HALT rules strictly on `git_board` (board 2).
        let git_thread = store
            .new_thread_on_board(&alice_auth, git_board.id, "Git workspace governance")
            .unwrap();

        let mut dibs = PostRequest::new(git_thread.id, PostType::Dibs, "Lock engine");
        dibs.symbol = Some("path:src/engine.rs".to_owned());
        store.post(&alice_auth, dibs).unwrap();

        let mut concern = PostRequest::new(git_thread.id, PostType::Concern, "Review concern.rs");
        concern.symbol = Some("path:src/concern.rs".to_owned());
        concern.reason = Some("Security review pending".to_owned());
        store.post(&alice_auth, concern).unwrap();

        let mut halt = PostRequest::new(git_thread.id, PostType::Halt, "Freeze halted.rs");
        halt.symbol = Some("path:src/halted.rs".to_owned());
        halt.reason = Some("Incident freeze".to_owned());
        store.post(&mod_auth, halt).unwrap();

        let strict_guard = BoardWriteGuard::new(store.clone())
            .with_concern_mode(ConcernEnforcementMode::RequireGrant);

        // Both relative paths and absolute paths (including non-existent new files) resolve
        // against `workspace_root` -> `git_board`, enforcing all board-2 rules.
        for candidate in [Path::new("src/engine.rs"), engine_file.as_path()] {
            let decision = strict_guard.may_write(candidate, bob.handle()).unwrap();
            assert_eq!(decision.board_id, git_board.id);
            assert_eq!(decision.target_scope, "path:src/engine.rs");
            assert_eq!(decision.outcome, WriteGuardOutcome::Deny);
            assert!(
                decision
                    .block_reasons
                    .iter()
                    .any(|reason| matches!(reason, WriteBlockReason::BlockedByDibs { .. }))
            );
        }

        let rel_concern = strict_guard
            .may_write("src/concern.rs", bob.handle())
            .unwrap();
        assert_eq!(rel_concern.board_id, git_board.id);
        assert_eq!(rel_concern.outcome, WriteGuardOutcome::Deny);
        assert!(
            rel_concern
                .block_reasons
                .iter()
                .any(|reason| matches!(reason, WriteBlockReason::BlockedByConcern { .. }))
        );

        let rel_halt = strict_guard
            .may_write("src/halted.rs", bob.handle())
            .unwrap();
        assert_eq!(rel_halt.board_id, git_board.id);
        assert_eq!(rel_halt.outcome, WriteGuardOutcome::Deny);
        assert!(rel_halt.is_hard_stop());

        // Authenticated relative-path guard also evaluates against `git_board`.
        let seq = store.next_signed_seq(&bob.public_key_hex()).unwrap();
        let signed_rel = bob
            .sign_request(
                store.instance_id(),
                seq,
                &SignedRequestBinding::write_guard_may_write("src/engine.rs").unwrap(),
            )
            .unwrap();
        let authed_rel = strict_guard
            .may_write_authenticated("src/engine.rs", &signed_rel)
            .unwrap();
        assert_eq!(authed_rel.board_id, git_board.id);
        assert!(authed_rel.is_denied());

        // Parent traversal in relative paths fails closed.
        assert!(matches!(
            strict_guard.may_write("../outside.rs", bob.handle()),
            Err(BoardError::InvalidArgument(_))
        ));
    }

    // Without a configured workspace root, relative paths must NOT resolve against process CWD
    // even when process CWD is mounted on another board.
    {
        let store = BoardStore::open_path(tmp.path().join("no-ws.sqlite")).unwrap();
        let mounts = store.mount_table();
        let cwd = std::env::current_dir().unwrap();
        let cwd_board = mounts
            .create_child_board(&alice_auth, 1, "cwd-board", Some(&cwd))
            .unwrap();
        let guard = BoardWriteGuard::new(store);
        let decision = guard.may_write("src/engine.rs", bob.handle()).unwrap();
        assert_eq!(decision.board_id, 1);
        assert_ne!(decision.board_id, cwd_board.id);
        assert_eq!(decision.target_scope, "path:src/engine.rs");
    }
}

#[test]
fn beads_sync_rejects_arbitrary_remote_helpers_non_head_refs_non_beads_branches_and_redacts_secrets()
 {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, clone_a, _clone_b) = init_local_git_pair(tmp.path());
    let main_oid_before = git(&bare, &["rev-parse", "--verify", "refs/heads/main"]);

    {
        let repo = BeadsRepository::initialize(&clone_a, Some("grd")).unwrap();
        repo.create(CreateIssueInput::new("Guard sync", "alice"))
            .unwrap();

        // Arbitrary `<helper>::<addr>` remote helpers and non-allowlisted protocols fail closed
        // without leaking embedded credentials.
        for (remote_name, url) in [
            (
                "helper_hg",
                "hg::https://tok_hg_secret@example.invalid/repo",
            ),
            ("helper_custom", "customhelper::some/path"),
            ("helper_fd", "fd::17,18/repo"),
            (
                "helper_nested",
                "evil::https://user:nested_secret@example.invalid/repo.git",
            ),
            (
                "proto_http",
                "http://user:plain_http_secret@example.invalid/repo.git",
            ),
            ("proto_ftp", "ftp://ftp_secret_tok@example.invalid/repo.git"),
        ] {
            git(&clone_a, &["remote", "add", remote_name, url]);
            let err = repo
                .sync(&BeadsSyncOptions {
                    remote: Some(remote_name.to_owned()),
                    ..BeadsSyncOptions::default()
                })
                .unwrap_err();
            assert!(
                matches!(err, BeadsError::SyncFailed(_)),
                "expected SyncFailed for `{url}`, got {err:?}"
            );
            let rendered = err.to_string();
            for secret in [
                "tok_hg_secret",
                "nested_secret",
                "plain_http_secret",
                "ftp_secret_tok",
            ] {
                assert!(
                    !rendered.contains(secret),
                    "error message leaked secret `{secret}`: {rendered}"
                );
            }
            if url.contains('@') {
                assert!(
                    rendered.contains("[REDACTED]@"),
                    "expected redacted credential placeholder for `{url}`: {rendered}"
                );
            }
        }

        // Non-`refs/heads/*` refs fail closed via both options and `.beads/config.yaml`.
        for bad_ref in [
            "refs/tags/v1.0",
            "refs/notes/commits",
            "refs/remotes/origin/main",
        ] {
            assert!(matches!(
                repo.sync(&BeadsSyncOptions {
                    sync_ref: Some(bad_ref.to_owned()),
                    ..BeadsSyncOptions::default()
                }),
                Err(BeadsError::Config(_))
            ));
        }
        fs::write(
            repo.beads_dir().join("config.yaml"),
            "sync-branch: refs/tags/v9.9\n",
        )
        .unwrap();
        assert!(matches!(
            repo.sync(&BeadsSyncOptions::default()),
            Err(BeadsError::Config(_))
        ));

        // Hostile `sync-branch: main` targeting an existing remote branch with non-`.beads/`
        // files MUST fail closed and leave `origin/main` completely untouched.
        fs::write(repo.beads_dir().join("config.yaml"), "sync-branch: main\n").unwrap();
        assert!(matches!(
            repo.sync(&BeadsSyncOptions::default()),
            Err(BeadsError::SyncFailed(_))
        ));
        assert_eq!(
            git(&bare, &["rev-parse", "--verify", "refs/heads/main"]),
            main_oid_before,
            "sync must never wipe or advance a remote branch containing non-.beads files"
        );
        let main_tree = git(&bare, &["ls-tree", "-r", "--name-only", "refs/heads/main"]);
        assert!(main_tree.contains("README.md"));

        // Restore valid dedicated sync branch config before testing stderr credential redaction.
        fs::write(
            repo.beads_dir().join("config.yaml"),
            "sync-branch: oms-beads\n",
        )
        .unwrap();

        // Real `git fetch` failures against credential-bearing URLs must never leak the embedded
        // token in `BeadsError::SyncFailed` and must clean up ephemeral temp dirs cleanly.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let secret_token = "ghp_super_secret_beads_token_987654";
        for (name, failing_url) in [
            (
                "redacted_https",
                format!("https://{secret_token}@127.0.0.1:{closed_port}/org/repo.git"),
            ),
            (
                "redacted_file",
                format!("file://{secret_token}@localhost/nonexistent-oms-beads-repo.git"),
            ),
        ] {
            git(&clone_a, &["remote", "add", name, &failing_url]);
            let fetch_err = repo
                .sync(&BeadsSyncOptions {
                    remote: Some(name.to_owned()),
                    ..BeadsSyncOptions::default()
                })
                .unwrap_err();
            assert!(matches!(fetch_err, BeadsError::SyncFailed(_)));
            let err_text = fetch_err.to_string();
            assert!(
                !err_text.contains(secret_token),
                "git stderr leaked embedded URL token for `{name}`: {err_text}"
            );
        }

        let leftover_sync_dirs: Vec<_> = fs::read_dir(repo.beads_dir())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".oms-sync-")
            })
            .collect();
        assert_eq!(leftover_sync_dirs.len(), 0);
    }
}

#[cfg(unix)]
#[test]
fn beads_confined_files_reject_symlinks_on_init_sync_config_import_and_recovery() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();
    let victim_gitignore = outside_dir.join("victim-gitignore.txt");
    let victim_config = outside_dir.join("victim-config.yaml");
    let victim_issues = outside_dir.join("victim-issues.jsonl");
    let victim_journal = outside_dir.join("victim-journal.json");
    fs::write(&victim_gitignore, "original-outside-content\n").unwrap();
    fs::write(&victim_config, "issue-prefix: leaked\n").unwrap();
    fs::write(&victim_issues, "").unwrap();
    fs::write(
        &victim_journal,
        json!({
            "version": 1,
            "generation": "0123456789abcdef0123456789abcdef",
            "had_issues": false,
            "had_memories": false,
        })
        .to_string(),
    )
    .unwrap();

    // Symlinked `.beads/.gitignore` fails closed during `initialize` without modifying target.
    let ws_init = tmp.path().join("ws-init");
    fs::create_dir_all(ws_init.join(".beads")).unwrap();
    symlink(&victim_gitignore, ws_init.join(".beads").join(".gitignore")).unwrap();
    assert!(matches!(
        BeadsRepository::initialize(&ws_init, Some("sym")),
        Err(BeadsError::Interchange(_))
    ));
    assert_eq!(
        fs::read_to_string(&victim_gitignore).unwrap(),
        "original-outside-content\n",
        "symlinked .beads/.gitignore must never modify external target files"
    );

    // Symlinked `.beads` directory itself fails closed during `initialize`.
    let ws_dir_link = tmp.path().join("ws-dir-link");
    fs::create_dir_all(&ws_dir_link).unwrap();
    symlink(&outside_dir, ws_dir_link.join(".beads")).unwrap();
    assert!(matches!(
        BeadsRepository::initialize(&ws_dir_link, Some("sym")),
        Err(BeadsError::Config(_))
    ));

    // Symlinked `.beads/config.yaml` fails closed in `load_beads_config`.
    let ws_cfg = tmp.path().join("ws-cfg");
    fs::create_dir_all(ws_cfg.join(".beads")).unwrap();
    symlink(&victim_config, ws_cfg.join(".beads").join("config.yaml")).unwrap();
    assert!(matches!(
        load_beads_config(&ws_cfg.join(".beads")),
        Err(BeadsError::Config(_))
    ));

    // Symlinked `.beads/.gitignore`, `issues.jsonl`, and recovery journal fail closed during
    // `sync`, `import_jsonl_files`, `export_jsonl`, and `open`.
    let (_bare, clone_a, _clone_b) = init_local_git_pair(&tmp.path().join("git-pair"));
    {
        let repo = BeadsRepository::initialize(&clone_a, Some("sym")).unwrap();
        repo.create(CreateIssueInput::new("Confined issue", "alice"))
            .unwrap();

        // Replace `.beads/.gitignore` with a symlink -> `sync` fails closed and preserves victim.
        let gitignore = repo.beads_dir().join(".gitignore");
        fs::remove_file(&gitignore).unwrap();
        symlink(&victim_gitignore, &gitignore).unwrap();
        assert!(matches!(
            repo.sync(&BeadsSyncOptions::default()),
            Err(BeadsError::Interchange(_))
        ));
        assert_eq!(
            fs::read_to_string(&victim_gitignore).unwrap(),
            "original-outside-content\n"
        );
        fs::remove_file(&gitignore).unwrap();

        // Symlinked `issues.jsonl` fails closed on both `import_jsonl_files` and `export_jsonl`.
        let issues_jsonl = repo.beads_dir().join(BEADS_ISSUES_JSONL_FILE);
        symlink(&victim_issues, &issues_jsonl).unwrap();
        assert!(matches!(
            repo.import_jsonl_files(),
            Err(BeadsError::Interchange(_))
        ));
        assert!(matches!(
            repo.export_jsonl(),
            Err(BeadsError::Interchange(_))
        ));
        assert_eq!(fs::read_to_string(&victim_issues).unwrap(), "");
        fs::remove_file(&issues_jsonl).unwrap();

        // Symlinked interchange journal fails closed when reopening the repository.
        symlink(
            &victim_journal,
            repo.beads_dir().join(BEADS_INTERCHANGE_JOURNAL_FILE),
        )
        .unwrap();
        drop(repo);
        assert!(matches!(
            BeadsRepository::open(&clone_a),
            Err(BeadsError::Interchange(_))
        ));
    }
}

#[test]
fn tripcode_budgets_govern_inbox_mutations_and_zero_epoch_rate_window() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(0));
    let clock_ref = Arc::clone(&now_ms);

    let mod_creds = AgentCredentials::from_seed("janny", "inbox-budget-mod").unwrap();
    let worker = AgentCredentials::from_seed("worker", "inbox-budget-worker").unwrap();
    let mod_auth: AgentAuth = mod_creds.clone().into();
    let worker_auth: AgentAuth = worker.clone().into();

    {
        let cfg = BoardStoreConfig::for_workspace(tmp.path())
            .with_moderator(&mod_creds)
            .with_rate_limit(2, 10_000)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let thread = store.new_thread(&mod_auth, "Zero clock & inbox").unwrap();
        let mention_post = store
            .post(
                &mod_auth,
                PostRequest::new(
                    thread.id,
                    PostType::Info,
                    format!("Ping @{} check this", worker.handle()),
                ),
            )
            .unwrap();

        // At `now_ms == 0` (< `window_ms`), rate events must NOT be purged as expired.
        store
            .post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Zero-epoch post one"),
            )
            .unwrap();
        store
            .post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Zero-epoch post two"),
            )
            .unwrap();
        assert_eq!(
            store
                .tripcode_budget(worker.handle())
                .unwrap()
                .used_in_window,
            2
        );

        let wm_before_throttle = store.current_watermark().unwrap();
        assert!(matches!(
            store.post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Zero-epoch post three"),
            ),
            Err(BoardError::RateLimitExceeded { limit: 2, .. })
        ));
        assert!(matches!(
            store.watch(&worker_auth, WatchKind::Thread, thread.id),
            Err(BoardError::RateLimitExceeded { limit: 2, .. })
        ));
        assert!(matches!(
            store.ack(&worker_auth, &[mention_post.id], None),
            Err(BoardError::RateLimitExceeded { limit: 2, .. })
        ));
        assert!(matches!(
            store.unwatch(&worker_auth, WatchKind::Thread, thread.id),
            Err(BoardError::RateLimitExceeded { limit: 2, .. })
        ));
        assert_eq!(store.current_watermark().unwrap(), wm_before_throttle);

        // Halfway through the window (`now_ms = 5_000 < window_ms`), events at 0 are still active.
        now_ms.store(5_000, Ordering::SeqCst);
        assert_eq!(
            store
                .tripcode_budget(worker.handle())
                .unwrap()
                .used_in_window,
            2
        );
        assert!(matches!(
            store.watch(&worker_auth, WatchKind::Thread, thread.id),
            Err(BoardError::RateLimitExceeded { limit: 2, .. })
        ));

        // Once `now_ms == window_ms`, the window expires cleanly.
        now_ms.store(10_000, Ordering::SeqCst);
        assert_eq!(
            store
                .tripcode_budget(worker.handle())
                .unwrap()
                .used_in_window,
            0
        );

        // Finite budget of 3 is consumed by `watch`, `ack`, and `unwatch`, then blocks further
        // inbox mutations without advancing watermark.
        store
            .set_tripcode_budget(&mod_auth, worker.handle(), 50, 10_000, Some(3))
            .unwrap();

        store
            .watch(&worker_auth, WatchKind::Thread, thread.id)
            .unwrap();
        assert_eq!(
            store
                .tripcode_budget(worker.handle())
                .unwrap()
                .remaining_budget,
            Some(2)
        );
        store.ack(&worker_auth, &[mention_post.id], None).unwrap();
        assert_eq!(
            store
                .tripcode_budget(worker.handle())
                .unwrap()
                .remaining_budget,
            Some(1)
        );
        store
            .unwatch(&worker_auth, WatchKind::Thread, thread.id)
            .unwrap();
        assert_eq!(
            store
                .tripcode_budget(worker.handle())
                .unwrap()
                .remaining_budget,
            Some(0)
        );

        let wm_exhausted = store.current_watermark().unwrap();
        assert!(matches!(
            store.watch(&worker_auth, WatchKind::Thread, thread.id),
            Err(BoardError::BudgetExhausted { .. })
        ));
        assert!(matches!(
            store.unwatch(&worker_auth, WatchKind::Thread, thread.id),
            Err(BoardError::BudgetExhausted { .. })
        ));
        assert!(matches!(
            store.ack(&worker_auth, &[mention_post.id], None),
            Err(BoardError::BudgetExhausted { .. })
        ));
        assert_eq!(store.current_watermark().unwrap(), wm_exhausted);
    }
}

#[test]
fn beads_interchange_merge_rejects_issue_revision_overflow() {
    let tmp = tempfile::tempdir().unwrap();
    {
        let repo = BeadsRepository::initialize(tmp.path(), Some("ovf")).unwrap();

        let max_db_rev = u64::try_from(i64::MAX).unwrap();

        // Incoming revision above `i64::MAX` fails closed immediately on import.
        let above_i64_max = format!(
            "{}\n",
            json!({
                "id": "ovf-1",
                "rev": max_db_rev.checked_add(1).unwrap(),
                "title": "Out-of-range revision",
                "status": "open",
                "priority": 2,
                "issue_type": "task",
                "created_at": "2026-01-01T00:00:00.000Z",
                "updated_at": "2026-01-01T00:00:00.000Z"
            })
        );
        assert!(matches!(
            repo.merge_interchange(&above_i64_max, ""),
            Err(BeadsError::Interchange(_))
        ));

        // Seed an issue right at `i64::MAX` revision.
        let at_max = format!(
            "{}\n",
            json!({
                "id": "ovf-2",
                "rev": max_db_rev,
                "title": "Max revision issue",
                "status": "open",
                "priority": 2,
                "issue_type": "task",
                "created_at": "2026-01-01T00:00:00.000Z",
                "updated_at": "2026-01-02T00:00:00.000Z"
            })
        );
        repo.merge_interchange(&at_max, "").unwrap();

        // Older incoming edit at `rev == i64::MAX` loses LWW -> bumping past `i64::MAX` must error.
        let older_losing = format!(
            "{}\n",
            json!({
                "id": "ovf-2",
                "rev": max_db_rev,
                "title": "Stale competing edit",
                "status": "open",
                "priority": 2,
                "issue_type": "task",
                "created_at": "2026-01-01T00:00:00.000Z",
                "updated_at": "2026-01-01T00:00:00.000Z"
            })
        );
        assert!(matches!(
            repo.merge_interchange(&older_losing, ""),
            Err(BeadsError::Interchange(_))
        ));

        // Newer incoming edit with `rev <= local.rev (i64::MAX)` wins LWW -> bumping local.rev
        // past `i64::MAX` must error rather than saturating.
        let newer_winning = format!(
            "{}\n",
            json!({
                "id": "ovf-2",
                "rev": 10,
                "title": "Newer winning edit",
                "status": "open",
                "priority": 2,
                "issue_type": "task",
                "created_at": "2026-01-01T00:00:00.000Z",
                "updated_at": "2026-01-03T00:00:00.000Z"
            })
        );
        assert!(matches!(
            repo.merge_interchange(&newer_winning, ""),
            Err(BeadsError::Interchange(_))
        ));
    }
}

#[test]
fn unprivileged_alias_merges_and_xref_cannot_amplify_narrow_rfc_grants() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_850_000_000_000));
    let clock_ref = Arc::clone(&now_ms);

    let mod_creds = AgentCredentials::from_seed("janny", "alias-grant-mod").unwrap();
    let worker = AgentCredentials::from_seed("worker", "alias-grant-worker").unwrap();
    let reviewer = AgentCredentials::from_seed("reviewer", "alias-grant-reviewer").unwrap();
    let worker_auth: AgentAuth = worker.clone().into();
    let reviewer_auth: AgentAuth = reviewer.clone().into();

    {
        let cfg = BoardStoreConfig::for_workspace(tmp.path())
            .with_moderator(&mod_creds)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let mounts = store.mount_table();
        let strict_guard = BoardWriteGuard::new(store.clone())
            .with_concern_mode(ConcernEnforcementMode::RequireGrant);
        let advisory_guard = BoardWriteGuard::new(store.clone());

        let root_thread = store
            .new_thread(&worker_auth, "Alias grant checks")
            .unwrap();
        let child_board = mounts
            .create_child_board(&worker_auth, 1, "child-vault", None)
            .unwrap();
        let child_thread = store
            .new_thread_on_board(&worker_auth, child_board.id, "Child alias grant checks")
            .unwrap();

        // Reviewer places CONCERN holds on protected paths and enclosing parent directory.
        for scope in [
            "path:src/vault.rs",
            "path:src",
            "path:src/pre_vault.rs",
            "path:src/secret.rs",
        ] {
            let mut concern =
                PostRequest::new(root_thread.id, PostType::Concern, format!("Hold {scope}"));
            concern.symbol = Some(scope.to_owned());
            concern.reason = Some(format!("Review required for {scope}"));
            store.post(&reviewer_auth, concern).unwrap();
        }
        let mut child_concern =
            PostRequest::new(child_thread.id, PostType::Concern, "Hold child vault");
        child_concern.symbol = Some("path:src/child_vault.rs".to_owned());
        child_concern.reason = Some("Child review required".to_owned());
        store.post(&reviewer_auth, child_concern).unwrap();

        // Helper to mint a moderator-signed RFC write grant for `worker`.
        let mint_write_grant = |thread_id: u64, scope: &str| {
            let mut rfc = PostRequest::new(thread_id, PostType::Rfc, format!("Grant {scope}"));
            rfc.symbol = Some(scope.to_owned());
            rfc.action = Some("write".to_owned());
            let rfc_id = store.post(&worker_auth, rfc).unwrap().rfc_id.unwrap();
            let mut signoff =
                PostRequest::new(thread_id, PostType::Signoff, format!("Approve {scope}"));
            signoff.rfc_id = Some(rfc_id);
            let signed = sign_post(&store, &mod_creds, &signoff);
            store.post(&signed, signoff).unwrap();
        };

        // 1. Pre-grant alias attack: non-moderator aliases `pre_safe.rs` <-> `pre_vault.rs` BEFORE
        //    receiving a narrow moderator-signed grant on `pre_safe.rs`.
        mounts
            .merge_alias_classes(
                &worker_auth,
                "path:src/pre_safe.rs",
                "path:src/pre_vault.rs",
            )
            .unwrap();
        mint_write_grant(root_thread.id, "path:src/pre_safe.rs");

        assert!(
            !store
                .may_write(&worker_auth, "path:src/pre_vault.rs")
                .unwrap()
                .allowed,
            "pre-grant alias must not amplify grant from pre_safe.rs onto pre_vault.rs"
        );
        let pre_strict = strict_guard
            .may_write("src/pre_vault.rs", worker.handle())
            .unwrap();
        assert_eq!(pre_strict.outcome, WriteGuardOutcome::Deny);
        assert!(pre_strict.active_grant.is_none());

        // 2. Post-grant cross-kind `merge_alias_classes`: worker receives a narrow symbol grant
        //    `sym:src/vault.rs#helper` and aliases it to `path:src/vault.rs` and `path:src`.
        mint_write_grant(root_thread.id, "sym:src/vault.rs#helper");
        mounts
            .merge_alias_classes(&worker_auth, "sym:src/vault.rs#helper", "path:src/vault.rs")
            .unwrap();
        mounts
            .merge_alias_classes(&worker_auth, "sym:src/vault.rs#helper", "path:src")
            .unwrap();

        // Direct granted symbol remains permitted.
        assert!(
            store
                .may_write(&worker_auth, "sym:src/vault.rs#helper")
                .unwrap()
                .allowed
        );

        // Aliased file and parent directory MUST stay blocked by CONCERN with no active grant.
        for target in ["path:src/vault.rs", "path:src", "sym:src/vault.rs#other"] {
            let may = store.may_write(&worker_auth, target).unwrap();
            assert!(
                !may.allowed,
                "unprivileged merge_alias_classes must not amplify grant onto `{target}`"
            );
            assert!(
                may.block_reasons
                    .iter()
                    .any(|reason| matches!(reason, WriteBlockReason::BlockedByConcern { .. }))
            );

            let strict = strict_guard
                .may_write_scope(target, worker.handle())
                .unwrap();
            assert_eq!(strict.outcome, WriteGuardOutcome::Deny);
            assert!(strict.active_grant.is_none());

            let advisory = advisory_guard
                .may_write_scope(target, worker.handle())
                .unwrap();
            assert_eq!(advisory.outcome, WriteGuardOutcome::Warn);
            assert!(advisory.active_grant.is_none());
        }
        assert!(
            strict_guard
                .may_write("src/vault.rs", worker.handle())
                .unwrap()
                .is_denied()
        );

        // 3. Post-grant same-kind `XREF(rel = "alias")`: worker aliases granted `path:src/safe.rs`
        //    onto CONCERN-held `path:src/vault.rs`.
        mint_write_grant(root_thread.id, "path:src/safe.rs");
        let mut xref = PostRequest::new(root_thread.id, PostType::Xref, "Alias safe to vault");
        xref.from = Some("path:src/safe.rs".to_owned());
        xref.to = Some(vec!["path:src/vault.rs".to_owned()]);
        xref.rel = Some("alias".to_owned());
        store.post(&worker_auth, xref).unwrap();

        assert!(
            !store
                .may_write(&worker_auth, "path:src/vault.rs")
                .unwrap()
                .allowed,
            "unprivileged XREF(rel=alias) must not amplify safe.rs grant onto vault.rs"
        );
        assert!(
            strict_guard
                .may_write("src/vault.rs", worker.handle())
                .unwrap()
                .is_denied()
        );

        // 4. Target-side child-of-granted-dir aliasing: worker has a directory grant on
        //    `path:src/sandbox` and aliases CONCERN-held `path:src/secret.rs` with
        //    `path:src/sandbox/dummy.rs`.
        mint_write_grant(root_thread.id, "path:src/sandbox");
        mounts
            .merge_alias_classes(
                &worker_auth,
                "path:src/secret.rs",
                "path:src/sandbox/dummy.rs",
            )
            .unwrap();
        assert!(
            !store
                .may_write(&worker_auth, "path:src/secret.rs")
                .unwrap()
                .allowed,
            "aliasing target onto child of granted directory must not clear CONCERN"
        );
        assert!(
            strict_guard
                .may_write("src/secret.rs", worker.handle())
                .unwrap()
                .is_denied()
        );

        // 5. Child-board `merge_alias_classes_on_board` cannot amplify a child-board symbol grant.
        mint_write_grant(child_thread.id, "sym:src/child_vault.rs#ok");
        mounts
            .merge_alias_classes_on_board(
                &worker_auth,
                child_board.id,
                "sym:src/child_vault.rs#ok",
                "path:src/child_vault.rs",
            )
            .unwrap();
        assert!(
            !store
                .may_write_on_board(&worker_auth, child_board.id, "path:src/child_vault.rs")
                .unwrap()
                .allowed,
            "child-board alias merge must not amplify symbol grant to enclosing file"
        );
    }
}

#[cfg(unix)]
#[test]
fn beads_interchange_journal_publish_and_recovery_reject_symlinks_without_modifying_external_files()
{
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();

    // 1. Valid regular journal alongside symlinked `oms-interchange-journal.json.tmp -> /outside/victim`
    //    must NEVER truncate or overwrite the external target during recovery or re-publication.
    {
        let ws = tmp.path().join("ws-journal-tmp-symlink");
        let victim = outside_dir.join("victim-journal-tmp.txt");
        fs::write(&victim, "untouched-external-victim\n").unwrap();

        let repo = BeadsRepository::initialize(&ws, Some("jrn")).unwrap();
        repo.create(CreateIssueInput::new("Initial journal issue", "alice"))
            .unwrap();
        let initial_snap = repo.export_jsonl().unwrap();

        let gen = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let beads_dir = repo.beads_dir().to_path_buf();
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-issues.old")),
            &initial_snap.issues_jsonl,
        )
        .unwrap();
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-memories.old")),
            &initial_snap.memories_jsonl,
        )
        .unwrap();
        fs::write(
            beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE),
            json!({
                "version": 1,
                "generation": gen,
                "had_issues": true,
                "had_memories": true,
            })
            .to_string(),
        )
        .unwrap();
        symlink(
            &victim,
            beads_dir.join(format!("{BEADS_INTERCHANGE_JOURNAL_FILE}.tmp")),
        )
        .unwrap();

        repo.export_jsonl().unwrap();
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "untouched-external-victim\n",
            "symlinked journal .tmp file must never truncate or overwrite external target"
        );
        drop(repo);
    }

    // 2. Roll-forward recovery rejects a planted symlink at staged `.new` without promoting it
    //    onto `issues.jsonl` or touching external targets.
    {
        let ws = tmp.path().join("ws-staged-symlink");
        let victim = outside_dir.join("victim-staged.jsonl");
        fs::write(&victim, "{\"external\":true}\n").unwrap();

        let repo = BeadsRepository::initialize(&ws, Some("stg")).unwrap();
        repo.create(CreateIssueInput::new("Committed issue", "alice"))
            .unwrap();
        let snap = repo.export_jsonl().unwrap();
        let beads_dir = repo.beads_dir().to_path_buf();
        let db_path = repo.db_path().to_path_buf();
        drop(repo);

        let gen = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        symlink(
            &victim,
            beads_dir.join(format!(".oms-interchange-{gen}-issues.new")),
        )
        .unwrap();
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-issues.old")),
            &snap.issues_jsonl,
        )
        .unwrap();
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-memories.new")),
            &snap.memories_jsonl,
        )
        .unwrap();
        fs::write(
            beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE),
            json!({
                "version": 1,
                "generation": gen,
                "had_issues": true,
                "had_memories": true,
            })
            .to_string(),
        )
        .unwrap();

        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('interchange_generation', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [gen],
        )
        .unwrap();
        drop(conn);

        assert!(matches!(
            BeadsRepository::open(&ws),
            Err(BeadsError::Interchange(_))
        ));
        let issues_meta = fs::symlink_metadata(beads_dir.join(BEADS_ISSUES_JSONL_FILE)).unwrap();
        assert!(
            !issues_meta.file_type().is_symlink(),
            "recovery must never promote a staged symlink onto issues.jsonl"
        );
        assert_eq!(
            fs::read_to_string(beads_dir.join(BEADS_ISSUES_JSONL_FILE)).unwrap(),
            snap.issues_jsonl
        );
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "{\"external\":true}\n"
        );
    }

    // 3. Roll-back recovery rejects a planted symlink at backup `.old` without promoting it onto
    //    `issues.jsonl` or touching external targets.
    {
        let ws = tmp.path().join("ws-backup-symlink");
        let victim = outside_dir.join("victim-backup.jsonl");
        fs::write(&victim, "{\"backup_external\":true}\n").unwrap();

        let repo = BeadsRepository::initialize(&ws, Some("bkp")).unwrap();
        repo.create(CreateIssueInput::new("Backup test issue", "alice"))
            .unwrap();
        let snap = repo.export_jsonl().unwrap();
        let beads_dir = repo.beads_dir().to_path_buf();
        drop(repo);

        let gen = "cccccccccccccccccccccccccccccccc";
        symlink(
            &victim,
            beads_dir.join(format!(".oms-interchange-{gen}-issues.old")),
        )
        .unwrap();
        fs::write(
            beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE),
            json!({
                "version": 1,
                "generation": gen,
                "had_issues": true,
                "had_memories": true,
            })
            .to_string(),
        )
        .unwrap();

        assert!(matches!(
            BeadsRepository::open(&ws),
            Err(BeadsError::Interchange(_))
        ));
        let issues_meta = fs::symlink_metadata(beads_dir.join(BEADS_ISSUES_JSONL_FILE)).unwrap();
        assert!(
            !issues_meta.file_type().is_symlink(),
            "rollback recovery must never promote a backup symlink onto issues.jsonl"
        );
        assert_eq!(
            fs::read_to_string(beads_dir.join(BEADS_ISSUES_JSONL_FILE)).unwrap(),
            snap.issues_jsonl
        );
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "{\"backup_external\":true}\n"
        );
    }

    // 4. Recovery rejects a symlinked `issues.jsonl` target and atomically aborts before mutating
    //    `issues.jsonl` when `memories.new` is a dangling symlink.
    {
        let ws = tmp.path().join("ws-target-and-atomic-symlink");
        let victim = outside_dir.join("victim-target.jsonl");
        fs::write(&victim, "external-target-content\n").unwrap();

        let repo = BeadsRepository::initialize(&ws, Some("tgt")).unwrap();
        repo.create(CreateIssueInput::new("Target check issue", "alice"))
            .unwrap();
        let snap = repo.export_jsonl().unwrap();
        let beads_dir = repo.beads_dir().to_path_buf();
        let db_path = repo.db_path().to_path_buf();
        drop(repo);

        let gen = "dddddddddddddddddddddddddddddddd";
        // Regular staged issues + dangling symlink staged memories: must fail BEFORE modifying issues.jsonl.
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-issues.new")),
            "mutated-issues\n",
        )
        .unwrap();
        fs::write(
            beads_dir.join(format!(".oms-interchange-{gen}-issues.old")),
            &snap.issues_jsonl,
        )
        .unwrap();
        symlink(
            outside_dir.join("does-not-exist.jsonl"),
            beads_dir.join(format!(".oms-interchange-{gen}-memories.new")),
        )
        .unwrap();
        fs::write(
            beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE),
            json!({
                "version": 1,
                "generation": gen,
                "had_issues": true,
                "had_memories": true,
            })
            .to_string(),
        )
        .unwrap();
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('interchange_generation', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [gen],
        )
        .unwrap();
        drop(conn);

        assert!(matches!(
            BeadsRepository::open(&ws),
            Err(BeadsError::Interchange(_))
        ));
        assert_eq!(
            fs::read_to_string(beads_dir.join(BEADS_ISSUES_JSONL_FILE)).unwrap(),
            snap.issues_jsonl,
            "pre-validation must reject dangling memories symlink before mutating issues.jsonl"
        );

        // Clean up memories symlink and replace target `issues.jsonl` with a symlink to victim.
        fs::remove_file(beads_dir.join(format!(".oms-interchange-{gen}-memories.new"))).unwrap();
        fs::remove_file(beads_dir.join(BEADS_ISSUES_JSONL_FILE)).unwrap();
        symlink(&victim, beads_dir.join(BEADS_ISSUES_JSONL_FILE)).unwrap();

        assert!(matches!(
            BeadsRepository::open(&ws),
            Err(BeadsError::Interchange(_))
        ));
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "external-target-content\n"
        );
    }
}

#[cfg(unix)]
#[test]
fn beads_repository_initialize_and_open_reject_symlinked_sqlite_database_and_sidecars() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();

    // 1. Dangling symlink at `.beads/oms-beads.sqlite` fails closed on both `initialize` and `open`
    //    without creating the external target.
    let external_missing = outside_dir.join("should-never-be-created.sqlite");
    let ws_dangling = tmp.path().join("ws-db-dangling");
    fs::create_dir_all(ws_dangling.join(".beads")).unwrap();
    symlink(
        &external_missing,
        ws_dangling.join(".beads").join(BEADS_DATABASE_FILE),
    )
    .unwrap();
    assert!(matches!(
        BeadsRepository::initialize(&ws_dangling, Some("sym")),
        Err(BeadsError::Config(_))
    ));
    assert!(matches!(
        BeadsRepository::open(&ws_dangling),
        Err(BeadsError::Config(_))
    ));
    assert!(!external_missing.exists());

    // 2. Symlink pointing to an existing valid Beads SQLite DB fails closed on `initialize` and `open`.
    let real_ws = tmp.path().join("ws-real-source");
    {
        let real_repo = BeadsRepository::initialize(&real_ws, Some("src")).unwrap();
        real_repo
            .create(CreateIssueInput::new("Outside DB issue", "alice"))
            .unwrap();
    }
    let real_db = real_ws.join(".beads").join(BEADS_DATABASE_FILE);
    let ws_existing_link = tmp.path().join("ws-db-existing-link");
    fs::create_dir_all(ws_existing_link.join(".beads")).unwrap();
    symlink(
        &real_db,
        ws_existing_link.join(".beads").join(BEADS_DATABASE_FILE),
    )
    .unwrap();
    assert!(matches!(
        BeadsRepository::initialize(&ws_existing_link, Some("sym")),
        Err(BeadsError::Config(_))
    ));
    assert!(matches!(
        BeadsRepository::open(&ws_existing_link),
        Err(BeadsError::Config(_))
    ));

    // 3. Symlinked WAL/SHM sidecar files fail closed on both `initialize` and `open` without
    //    modifying external targets.
    let ws_sidecar = tmp.path().join("ws-db-sidecar");
    {
        let repo = BeadsRepository::initialize(&ws_sidecar, Some("wal")).unwrap();
        drop(repo);
    }
    for suffix in ["-wal", "-shm"] {
        let sidecar_victim = outside_dir.join(format!("victim{suffix}"));
        fs::write(&sidecar_victim, "external-sidecar-data\n").unwrap();
        let sidecar_path = ws_sidecar
            .join(".beads")
            .join(format!("{BEADS_DATABASE_FILE}{suffix}"));
        if fs::symlink_metadata(&sidecar_path).is_ok() {
            fs::remove_file(&sidecar_path).unwrap();
        }
        symlink(&sidecar_victim, &sidecar_path).unwrap();

        assert!(matches!(
            BeadsRepository::initialize(&ws_sidecar, Some("wal")),
            Err(BeadsError::Config(_))
        ));
        assert!(matches!(
            BeadsRepository::open(&ws_sidecar),
            Err(BeadsError::Config(_))
        ));
        assert_eq!(
            fs::read_to_string(&sidecar_victim).unwrap(),
            "external-sidecar-data\n"
        );
        fs::remove_file(&sidecar_path).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn write_guard_blocks_dangling_symlinks_loops_and_workspace_escapes() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let child_ws = ws.join("child-board");
    let sub_dir = ws.join("sub");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&child_ws).unwrap();
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    let outside_existing = outside_dir.join("existing.rs");
    fs::write(&outside_existing, "pub fn outside() {}\n").unwrap();

    let mod_creds = AgentCredentials::from_seed("janny", "symlink-guard-mod").unwrap();
    let owner = AgentCredentials::from_seed("owner", "symlink-guard-owner").unwrap();
    let attacker = AgentCredentials::from_seed("attacker", "symlink-guard-attacker").unwrap();
    let mod_auth: AgentAuth = mod_creds.clone().into();
    let owner_auth: AgentAuth = owner.clone().into();

    let cfg = BoardStoreConfig::for_workspace(&ws).with_moderator(&mod_creds);
    let store = BoardStore::open(cfg).unwrap();
    let mounts = store.mount_table();
    let child_board = mounts
        .create_child_board(&owner_auth, 1, "child", Some(&child_ws))
        .unwrap();

    let root_thread = store.new_thread(&owner_auth, "Root governance").unwrap();
    let child_thread = store
        .new_thread_on_board(&owner_auth, child_board.id, "Child governance")
        .unwrap();

    // Protect `path:src` with DIBS, `path:halted_dir` with HALT, `path:review_dir` with CONCERN,
    // and freeze `child_board` with a whole-board HALT.
    let mut dibs = PostRequest::new(root_thread.id, PostType::Dibs, "Lock src");
    dibs.symbol = Some("path:src".to_owned());
    store.post(&owner_auth, dibs).unwrap();

    let mut halt = PostRequest::new(root_thread.id, PostType::Halt, "Freeze halted_dir");
    halt.symbol = Some("path:halted_dir".to_owned());
    halt.reason = Some("Security freeze".to_owned());
    store.post(&mod_auth, halt).unwrap();

    let mut concern = PostRequest::new(root_thread.id, PostType::Concern, "Review required");
    concern.symbol = Some("path:review_dir".to_owned());
    concern.reason = Some("Needs RFC grant".to_owned());
    store.post(&owner_auth, concern).unwrap();

    let mut child_halt = PostRequest::new(child_thread.id, PostType::Halt, "Freeze child board");
    child_halt.symbol = Some(format!("board:{}", child_board.id));
    child_halt.reason = Some("Child incident".to_owned());
    store.post(&mod_auth, child_halt).unwrap();

    // Plant dangling symlinks (none of the target files exist yet).
    let direct_link = ws.join("link");
    symlink(ws.join("src").join("new_secret.rs"), &direct_link).unwrap();

    let rel_link = ws.join("rel_link");
    symlink(Path::new("src/new_secret.rs"), &rel_link).unwrap();

    let up_link = sub_dir.join("up_link");
    symlink(Path::new("../src/new_secret.rs"), &up_link).unwrap();

    let chain_start = ws.join("hop1");
    symlink(Path::new("hop2"), &chain_start).unwrap();
    symlink(Path::new("halted_dir/new_frozen.rs"), ws.join("hop2")).unwrap();

    let concern_link = ws.join("concern_link");
    symlink(Path::new("review_dir/new_reviewed.rs"), &concern_link).unwrap();

    let child_link = ws.join("to_child");
    symlink(child_ws.join("new_child.rs"), &child_link).unwrap();

    let loop_a = ws.join("loop_a");
    let loop_b = ws.join("loop_b");
    symlink(Path::new("loop_b"), &loop_a).unwrap();
    symlink(Path::new("loop_a"), &loop_b).unwrap();

    let escape_dangling = ws.join("escape_missing");
    symlink(outside_dir.join("new_victim.rs"), &escape_dangling).unwrap();

    let escape_existing = ws.join("escape_existing");
    symlink(&outside_existing, &escape_existing).unwrap();

    let guard = BoardWriteGuard::new(store.clone());
    let strict_guard =
        BoardWriteGuard::new(store.clone()).with_concern_mode(ConcernEnforcementMode::RequireGrant);

    // 1. Direct, relative, and parent-traversing dangling symlinks into DIBS-locked `path:src`
    //    must resolve to `path:src/new_secret.rs` and deny writes.
    for target in [
        direct_link.as_path(),
        Path::new("link"),
        rel_link.as_path(),
        Path::new("rel_link"),
        up_link.as_path(),
        Path::new("sub/up_link"),
    ] {
        let decision = guard.may_write(target, attacker.handle()).unwrap();
        assert_eq!(decision.outcome, WriteGuardOutcome::Deny, "{target:?}");
        assert!(!decision.is_allowed(), "{target:?}");
        assert_eq!(decision.target_scope, "path:src/new_secret.rs");
        assert!(
            decision
                .block_reasons
                .iter()
                .any(|reason| matches!(reason, WriteBlockReason::BlockedByDibs { .. })),
            "expected BlockedByDibs for {target:?}, got {:?}",
            decision.block_reasons
        );
    }

    // Authenticated guard path also blocks dangling symlinks.
    let seq = store.next_signed_seq(&attacker.public_key_hex()).unwrap();
    let link_str = direct_link.to_string_lossy().into_owned();
    let signed_auth = attacker
        .sign_request(
            store.instance_id(),
            seq,
            &SignedRequestBinding::write_guard_may_write(&link_str).unwrap(),
        )
        .unwrap();
    let authed_decision = guard
        .may_write_authenticated(&direct_link, &signed_auth)
        .unwrap();
    assert!(authed_decision.is_denied());
    assert_eq!(authed_decision.target_scope, "path:src/new_secret.rs");

    // 2. Chained dangling symlink into HALTed directory hits hard stop.
    let chained = guard.may_write(&chain_start, attacker.handle()).unwrap();
    assert_eq!(chained.outcome, WriteGuardOutcome::Deny);
    assert!(chained.is_hard_stop());
    assert_eq!(chained.target_scope, "path:halted_dir/new_frozen.rs");

    // 3. Dangling symlink into CONCERN-held directory blocks under RequireGrant.
    let concerned = strict_guard
        .may_write(&concern_link, attacker.handle())
        .unwrap();
    assert_eq!(concerned.outcome, WriteGuardOutcome::Deny);
    assert_eq!(concerned.target_scope, "path:review_dir/new_reviewed.rs");
    assert!(
        concerned
            .block_reasons
            .iter()
            .any(|reason| matches!(reason, WriteBlockReason::BlockedByConcern { .. }))
    );

    // 4. Dangling symlink targeting a HALTed child board resolves onto that child board and denies.
    let child_decision = guard.may_write(&child_link, attacker.handle()).unwrap();
    assert_eq!(child_decision.outcome, WriteGuardOutcome::Deny);
    assert!(child_decision.is_hard_stop());
    assert_eq!(child_decision.board_id, child_board.id);
    assert_eq!(child_decision.target_scope, "path:new_child.rs");

    // 5. Symlink loops fail closed.
    assert!(guard.may_write(&loop_a, attacker.handle()).is_err());
    assert!(guard.may_write("loop_a", attacker.handle()).is_err());
    assert!(
        guard
            .may_write(loop_a.join("nested.rs"), attacker.handle())
            .is_err()
    );

    // 6. Symlinks escaping the mounted workspace (dangling or existing) fail closed.
    for escape in [
        escape_dangling.as_path(),
        Path::new("escape_missing"),
        escape_existing.as_path(),
        Path::new("escape_existing"),
    ] {
        assert!(
            matches!(
                guard.may_write(escape, attacker.handle()),
                Err(BoardError::InvalidArgument(_))
            ),
            "workspace-escaping symlink {escape:?} must fail closed"
        );
    }
}

#[test]
fn unhalt_enforces_directional_board_containment_and_board_scoped_path_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let mod_creds = AgentCredentials::from_seed("janny", "unhalt-scope-mod").unwrap();
    let worker = AgentCredentials::from_seed("worker", "unhalt-scope-worker").unwrap();
    let mod_auth: AgentAuth = mod_creds.clone().into();
    let worker_auth: AgentAuth = worker.clone().into();

    let store =
        BoardStore::open(BoardStoreConfig::for_workspace(tmp.path()).with_moderator(&mod_creds))
            .unwrap();
    let board2 = store
        .create_board(&mod_auth, "sub-board-2", "Sub Board 2")
        .unwrap();
    let t1 = store.new_thread(&mod_auth, "Board 1 ops").unwrap();
    let t2 = store
        .new_thread_on_board(&mod_auth, board2, "Board 2 ops")
        .unwrap();

    // (a) Global `HALT board:*` must NOT be cleared by `UNHALT board:2`.
    let mut global_halt = PostRequest::new(t1.id, PostType::Halt, "Global emergency freeze");
    global_halt.symbol = Some("board:*".to_owned());
    global_halt.reason = Some("Global incident".to_owned());
    store.post(&mod_auth, global_halt).unwrap();

    let mut unhalt_b2 = PostRequest::new(t2.id, PostType::Unhalt, "Attempt narrow board:2 unhalt");
    unhalt_b2.target = Some(format!("board:{board2}"));
    store.post(&mod_auth, unhalt_b2).unwrap();

    let turf_after_b2 = store.turf(None).unwrap();
    assert!(
        turf_after_b2
            .halts
            .iter()
            .any(|halt| halt.scope == "board:*"),
        "UNHALT board:2 must never deactivate a global board:* HALT"
    );
    assert!(
        !store
            .may_write(&worker_auth, "path:src/app.rs")
            .unwrap()
            .allowed,
        "board 1 must remain halted while global board:* HALT is active"
    );
    assert!(
        !store
            .may_write_on_board(&worker_auth, board2, "path:src/sub.rs")
            .unwrap()
            .allowed,
        "board 2 must remain halted while global board:* HALT is active"
    );

    // Explicit `UNHALT board:*` lifts the global HALT cleanly.
    let mut unhalt_global = PostRequest::new(t1.id, PostType::Unhalt, "Lift global freeze");
    unhalt_global.target = Some("board:*".to_owned());
    store.post(&mod_auth, unhalt_global).unwrap();
    assert_eq!(store.turf(None).unwrap().halts.len(), 0);
    assert!(
        store
            .may_write(&worker_auth, "path:src/app.rs")
            .unwrap()
            .allowed
    );

    // `UNHALT board:2` lifts board 2's own HALT without clearing sibling board 3's HALT or
    // ancestor board 1's HALT.
    let board3 = store
        .create_board(&mod_auth, "sub-board-3", "Sub Board 3")
        .unwrap();
    let t3 = store
        .new_thread_on_board(&mod_auth, board3, "Board 3 ops")
        .unwrap();

    let mut halt_b2 = PostRequest::new(t2.id, PostType::Halt, "Freeze board 2");
    halt_b2.symbol = Some(format!("board:{board2}"));
    store.post(&mod_auth, halt_b2).unwrap();

    let mut halt_b3 = PostRequest::new(t3.id, PostType::Halt, "Freeze board 3");
    halt_b3.symbol = Some(format!("board:{board3}"));
    store.post(&mod_auth, halt_b3).unwrap();

    let mut lift_b2 = PostRequest::new(t2.id, PostType::Unhalt, "Lift board 2");
    lift_b2.target = Some(format!("board:{board2}"));
    store.post(&mod_auth, lift_b2).unwrap();

    assert!(
        store
            .may_write_on_board(&worker_auth, board2, "path:src/sub.rs")
            .unwrap()
            .allowed
    );
    assert!(
        !store
            .may_write_on_board(&worker_auth, board3, "path:src/sub3.rs")
            .unwrap()
            .allowed,
        "UNHALT board:2 must not clear sibling board 3's HALT"
    );

    let mut lift_b3 = PostRequest::new(t3.id, PostType::Unhalt, "Lift board 3");
    lift_b3.target = Some(format!("board:{board3}"));
    store.post(&mod_auth, lift_b3).unwrap();

    // Also verify `UNHALT board:2` never clears ancestor `board:1`'s HALT.
    let mut halt_b1 = PostRequest::new(t1.id, PostType::Halt, "Freeze board 1");
    halt_b1.symbol = Some("board:1".to_owned());
    store.post(&mod_auth, halt_b1).unwrap();

    let mut attempt_lift_b2 = PostRequest::new(t2.id, PostType::Unhalt, "Unhalt board 2 only");
    attempt_lift_b2.target = Some(format!("board:{board2}"));
    store.post(&mod_auth, attempt_lift_b2).unwrap();

    assert!(
        store
            .turf(None)
            .unwrap()
            .halts
            .iter()
            .any(|halt| halt.scope == "board:1"),
        "UNHALT board:2 must not clear ancestor board:1 HALT"
    );
    assert!(
        !store
            .may_write(&worker_auth, "path:src/app.rs")
            .unwrap()
            .allowed
    );

    let mut lift_b1 = PostRequest::new(t1.id, PostType::Unhalt, "Lift board 1");
    lift_b1.target = Some("board:1".to_owned());
    store.post(&mod_auth, lift_b1).unwrap();

    // (b) `HALT path:src/auth.rs` on board 1 must NOT be cleared by `UNHALT path:src/auth.rs` on board 2.
    let mut halt_b1_path = PostRequest::new(t1.id, PostType::Halt, "Freeze auth on board 1");
    halt_b1_path.symbol = Some("path:src/auth.rs".to_owned());
    store.post(&mod_auth, halt_b1_path).unwrap();

    let mut halt_b2_path = PostRequest::new(t2.id, PostType::Halt, "Freeze auth on board 2");
    halt_b2_path.symbol = Some("path:src/auth.rs".to_owned());
    store.post(&mod_auth, halt_b2_path).unwrap();

    let mut unhalt_b2_path = PostRequest::new(t2.id, PostType::Unhalt, "Unhalt auth on board 2");
    unhalt_b2_path.symbol = Some("path:src/auth.rs".to_owned());
    store.post(&mod_auth, unhalt_b2_path).unwrap();

    assert!(
        store
            .may_write_on_board(&worker_auth, board2, "path:src/auth.rs")
            .unwrap()
            .allowed,
        "board 2 path HALT should be lifted by UNHALT on board 2"
    );
    let b1_decision = store.may_write(&worker_auth, "path:src/auth.rs").unwrap();
    assert!(
        !b1_decision.allowed,
        "UNHALT path:src/auth.rs on board 2 must never clear board 1's HALT"
    );
    assert!(
        b1_decision
            .block_reasons
            .iter()
            .any(|reason| matches!(reason, WriteBlockReason::BlockedByHalt { .. }))
    );
}

#[tokio::test]
async fn banned_and_read_revoked_agents_are_denied_all_authenticated_read_operations() {
    let tmp = tempfile::tempdir().unwrap();
    let mod_creds = AgentCredentials::from_seed("janny", "read-enforce-mod").unwrap();
    let revoked = AgentCredentials::from_seed("revoked", "read-enforce-revoked").unwrap();
    let banned = AgentCredentials::from_seed("banned", "read-enforce-banned").unwrap();
    let reader = AgentCredentials::from_seed("reader", "read-enforce-reader").unwrap();

    let mod_auth: AgentAuth = mod_creds.clone().into();
    let revoked_auth: AgentAuth = revoked.clone().into();
    let banned_auth: AgentAuth = banned.clone().into();
    let reader_auth: AgentAuth = reader.clone().into();

    let store =
        BoardStore::open(BoardStoreConfig::for_workspace(tmp.path()).with_moderator(&mod_creds))
            .unwrap();
    let tool = BoardToolExecutor::new(store.clone());

    // Register agents before revoking permissions / banning.
    let _ = store.whoami(&revoked_auth).unwrap();
    let _ = store.whoami(&banned_auth).unwrap();
    let _ = store.whoami(&reader_auth).unwrap();

    let thread = store.new_thread(&mod_auth, "Sensitive governance").unwrap();
    let mut seed_post = PostRequest::new(
        thread.id,
        PostType::Pitfall,
        format!(
            "Internal finding mentioning @{} and @{}",
            revoked.handle(),
            banned.handle()
        ),
    );
    seed_post.claim = Some("Internal secret architecture invariant".to_owned());
    seed_post.scope = vec!["path:src/secret.rs".to_owned()];
    seed_post.error_signatures = vec!["ERR_PRIVATE_99".to_owned()];
    let posted = store.post(&mod_auth, seed_post).unwrap();
    let claim_id = posted.claim_id.unwrap();

    // Place a HALT so we can also confirm banned `may_write` does not leak HALT details.
    let mut halt = PostRequest::new(thread.id, PostType::Halt, "Sensitive halt");
    halt.symbol = Some("path:src/secret.rs".to_owned());
    halt.reason = Some("Classified incident details".to_owned());
    store.post(&mod_auth, halt).unwrap();

    // Strip all permissions (including `Read`) from `revoked` via CHMOD.
    let mut chmod = PostRequest::new(thread.id, PostType::Chmod, "Revoke read access");
    chmod.target = Some(revoked.handle().to_owned());
    chmod.perms = Some(vec![]);
    store.post(&mod_auth, chmod).unwrap();

    // Ban `banned` via BAN.
    let mut ban = PostRequest::new(thread.id, PostType::Ban, "Ban actor");
    ban.target = Some(banned.handle().to_owned());
    ban.reason = Some("Policy violation".to_owned());
    store.post(&mod_auth, ban).unwrap();

    // Direct `BoardStore` read APIs reject both revoked and banned agents with PermissionDenied.
    for (label, auth) in [("revoked", &revoked_auth), ("banned", &banned_auth)] {
        assert!(
            matches!(store.whoami(auth), Err(BoardError::PermissionDenied(_))),
            "{label} agent must be denied whoami"
        );
        assert!(
            matches!(
                store.inbox(auth, None, 50, 0),
                Err(BoardError::PermissionDenied(_))
            ),
            "{label} agent must be denied inbox"
        );
        assert!(
            matches!(
                store.search_as(auth, &BoardSearchQuery::default()),
                Err(BoardError::PermissionDenied(_))
            ),
            "{label} agent must be denied search_as"
        );
        assert!(
            matches!(store.brief(auth, &[]), Err(BoardError::PermissionDenied(_))),
            "{label} agent must be denied brief"
        );
    }

    // `may_write` denies Read-revoked agents with PermissionDenied and returns an AgentBanned-only
    // decision for banned agents without leaking active HALT reasons.
    assert!(matches!(
        store.may_write(&revoked_auth, "path:src/secret.rs"),
        Err(BoardError::PermissionDenied(_))
    ));
    let banned_may_write = store.may_write(&banned_auth, "path:src/secret.rs").unwrap();
    assert!(!banned_may_write.allowed);
    assert_eq!(
        banned_may_write.block_reasons,
        vec![WriteBlockReason::AgentBanned {
            handle: banned.handle().to_owned(),
        }]
    );
    assert!(
        banned_may_write
            .reasons
            .iter()
            .all(|reason| !reason.contains("Classified incident details")),
        "banned may_write must not leak HALT details"
    );

    // Every `BoardToolExecutor` read operation denies both Read-revoked and banned agents.
    let read_ops: Vec<serde_json::Value> = vec![
        json!({ "op": "whoami" }),
        json!({ "op": "brief" }),
        json!({ "op": "search", "query": "secret" }),
        json!({ "op": "inbox" }),
        json!({ "op": "threads" }),
        json!({ "op": "thread", "id": thread.id }),
        json!({ "op": "probe", "statement": "Internal secret" }),
        json!({ "op": "claim", "id": claim_id }),
        json!({ "op": "turf" }),
        json!({ "op": "resolve_uri", "uri": format!("board://post/{}", posted.id) }),
        json!({ "op": "list_grants" }),
        json!({ "op": "karma" }),
        json!({ "op": "list_subboards" }),
        json!({ "op": "forum_feed" }),
        json!({ "op": "thread_tree", "thread": thread.id }),
        json!({ "op": "recall_memory", "error_signatures": ["ERR_PRIVATE_99"] }),
    ];

    let mut call_id = 10_u64;
    for (label, creds) in [("revoked", &revoked), ("banned", &banned)] {
        for base_args in &read_ops {
            call_id += 1;
            let seq = store.next_signed_seq(&creds.public_key_hex()).unwrap();
            let signed_args = creds
                .sign_tool_arguments(store.instance_id(), seq, base_args)
                .unwrap();
            let inv = ToolInvocation {
                logical_call_id: LogicalCallId::new(call_id),
                tool_id: BOARD_TOOL_ID.to_owned(),
                arguments_json: signed_args,
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                turn_id: TurnId::initial(),
                binding: None,
                granted_capabilities: Vec::new(),
            };
            let res = tool.execute(inv, tool_ctx(call_id)).await;
            assert!(
                matches!(res, Err(SdkError::CapabilityDenied(_))),
                "{label} agent must receive CapabilityDenied for {}, got {res:?}",
                base_args["op"]
            );
        }
    }

    // Legitimate agent with `Read` permission still succeeds on board read operations.
    let ok_seq = store.next_signed_seq(&reader.public_key_hex()).unwrap();
    let ok_args = reader
        .sign_tool_arguments(store.instance_id(), ok_seq, &json!({ "op": "threads" }))
        .unwrap();
    let ok_inv = ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id + 1),
        tool_id: BOARD_TOOL_ID.to_owned(),
        arguments_json: ok_args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    };
    assert!(tool.execute(ok_inv, tool_ctx(call_id + 1)).await.is_ok());
}

#[test]
fn purging_dismiss_debunk_restores_debunk_and_contested_claim_standing_when_last_dismissal_removed()
{
    let tmp = tempfile::tempdir().unwrap();
    let mod_creds = AgentCredentials::from_seed("janny", "purge-dismiss-mod").unwrap();
    let author = AgentCredentials::from_seed("author", "purge-dismiss-author").unwrap();
    let challenger = AgentCredentials::from_seed("challenger", "purge-dismiss-challenger").unwrap();
    let mod_auth: AgentAuth = mod_creds.clone().into();
    let author_auth: AgentAuth = author.clone().into();
    let challenger_auth: AgentAuth = challenger.clone().into();

    let store =
        BoardStore::open(BoardStoreConfig::for_workspace(tmp.path()).with_moderator(&mod_creds))
            .unwrap();
    let thread = store.new_thread(&author_auth, "Claim standing").unwrap();

    // 1. Create claim and contest it with a DEBUNK.
    let mut claim_req = PostRequest::new(thread.id, PostType::Info, "Benchmark evidence");
    claim_req.claim = Some("WAL checkpoints never stall readers".to_owned());
    claim_req.tier = Some(2);
    let claim_id = store
        .post(&author_auth, claim_req)
        .unwrap()
        .claim_id
        .unwrap();

    let mut debunk_req = PostRequest::new(thread.id, PostType::Debunk, "Counterexample trace");
    debunk_req.target = Some(format!("claim:{claim_id}"));
    let debunk_post = store.post(&challenger_auth, debunk_req).unwrap();

    let contested_view = store.get_claim(claim_id).unwrap();
    assert!(contested_view.claim.standing.contested);
    assert!(!contested_view.debunks[0].dismissed);

    // 2. Post two DISMISS-DEBUNK posts referencing the same DEBUNK.
    let mut dismiss_one_req =
        PostRequest::new(thread.id, PostType::DismissDebunk, "First dismissal");
    dismiss_one_req.target_post_id = Some(debunk_post.id);
    dismiss_one_req.reason = Some("Retracted initial trace".to_owned());
    let dismiss_one = store.post(&challenger_auth, dismiss_one_req).unwrap();

    let mut dismiss_two_req =
        PostRequest::new(thread.id, PostType::DismissDebunk, "Second dismissal");
    dismiss_two_req.target_post_id = Some(debunk_post.id);
    dismiss_two_req.reason = Some("Moderator confirmation".to_owned());
    let dismiss_two = store.post(&mod_auth, dismiss_two_req).unwrap();

    let dismissed_view = store.get_claim(claim_id).unwrap();
    assert!(!dismissed_view.claim.standing.contested);
    assert!(dismissed_view.debunks[0].dismissed);

    // 3. Purging only the first DISMISS-DEBUNK keeps `dismissed == true` and `contested == false`
    //    while the second unpurged DISMISS-DEBUNK still exists.
    let mut purge_one = PostRequest::new(thread.id, PostType::Purge, "Purge first dismissal");
    purge_one.target_post_id = Some(dismiss_one.id);
    purge_one.reason = Some("Duplicate dismissal".to_owned());
    let signed_purge_one = sign_post(&store, &mod_creds, &purge_one);
    store.post(&signed_purge_one, purge_one).unwrap();

    let after_first_purge = store.get_claim(claim_id).unwrap();
    assert!(
        !after_first_purge.claim.standing.contested,
        "claim must remain uncontested while another unpurged DISMISS-DEBUNK exists"
    );
    assert!(
        after_first_purge.debunks[0].dismissed,
        "debunk must remain dismissed while another unpurged DISMISS-DEBUNK exists"
    );

    // 4. Purging the final remaining DISMISS-DEBUNK restores `dismissed == false` and re-contests
    //    the claim.
    let mut purge_two = PostRequest::new(thread.id, PostType::Purge, "Purge second dismissal");
    purge_two.target_post_id = Some(dismiss_two.id);
    purge_two.reason = Some("Dismissal was invalid".to_owned());
    let signed_purge_two = sign_post(&store, &mod_creds, &purge_two);
    store.post(&signed_purge_two, purge_two).unwrap();

    let after_second_purge = store.get_claim(claim_id).unwrap();
    assert!(
        !after_second_purge.debunks[0].dismissed,
        "purging the last DISMISS-DEBUNK must restore posts.dismissed = 0"
    );
    assert!(
        after_second_purge.claim.standing.contested,
        "claim must return to contested == true once its debunk is no longer dismissed"
    );
}

#[tokio::test]
async fn beads_sync_blocks_remote_file_urls_and_unc_paths_when_network_disabled() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, clone_a, _clone_b) = init_local_git_pair(tmp.path());

    let repo = BeadsRepository::initialize(&clone_a, Some("net")).unwrap();
    repo.create(CreateIssueInput::new("Offline sync policy check", "alice"))
        .unwrap();
    drop(repo);

    let executor = BeadsToolExecutor::new(&clone_a);
    let no_network_caps = vec![CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new(BEADS_GIT_PROGRAM_HANDLE).unwrap()],
        allow_network: false,
    }];

    // Remote-host `file://` URLs and UNC paths MUST be rejected when `allow_network == false`.
    let blocked_remotes = [
        "file://attacker.example/share/repo.git",
        "file:////attacker.example/share/repo.git",
        r"\\attacker.example\share\repo.git",
        "//attacker.example/share/repo.git",
        r"\\?\UNC\attacker.example\share\repo.git",
    ];
    for (idx, remote_url) in blocked_remotes.iter().enumerate() {
        git(&clone_a, &["remote", "set-url", "origin", remote_url]);
        let call_id = 100 + (idx as u64);
        let inv = ToolInvocation {
            logical_call_id: LogicalCallId::new(call_id),
            tool_id: BEADS_TOOL_ID.to_owned(),
            arguments_json: json!({ "op": "sync" }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: no_network_caps.clone(),
        };
        let res = executor.execute(inv, tool_ctx(call_id)).await;
        assert!(
            matches!(res, Err(SdkError::CapabilityDenied(_))),
            "remote `{remote_url}` must fail closed with CapabilityDenied when allow_network=false, got {res:?}"
        );
    }

    // A remote-host `file://` configured only on `--push` also fails closed when `allow_network == false`.
    let bare_local_str = bare.to_string_lossy().into_owned();
    git(&clone_a, &["remote", "set-url", "origin", &bare_local_str]);
    git(
        &clone_a,
        &[
            "remote",
            "set-url",
            "--push",
            "origin",
            "file://attacker.example/share/push.git",
        ],
    );
    let push_inv = ToolInvocation {
        logical_call_id: LogicalCallId::new(200),
        tool_id: BEADS_TOOL_ID.to_owned(),
        arguments_json: json!({ "op": "sync" }),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: no_network_caps.clone(),
    };
    assert!(matches!(
        executor.execute(push_inv, tool_ctx(200)).await,
        Err(SdkError::CapabilityDenied(_))
    ));

    // Genuine local `file:///...` remote succeeds when `allow_network == false`.
    let local_file_url = format!(
        "file:///{}",
        bare.to_string_lossy()
            .replace('\\', "/")
            .trim_start_matches('/')
    );
    git(
        &clone_a,
        &["remote", "set-url", "--push", "origin", &local_file_url],
    );
    git(&clone_a, &["remote", "set-url", "origin", &local_file_url]);
    let local_inv = ToolInvocation {
        logical_call_id: LogicalCallId::new(201),
        tool_id: BEADS_TOOL_ID.to_owned(),
        arguments_json: json!({ "op": "sync" }),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: no_network_caps,
    };
    assert!(
        executor.execute(local_inv, tool_ctx(201)).await.is_ok(),
        "genuine local file:/// remote must succeed when allow_network=false"
    );
}

#[cfg(unix)]
#[test]
fn sqlite_open_rejects_beads_journal_symlink_and_board_store_symlink_confinement() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();

    // (a) Beads rollback `-journal` symlink fails closed on both `open` and `initialize`
    //     without touching the external target.
    {
        let ws = tmp.path().join("ws-beads-journal");
        let db_path = {
            let repo = BeadsRepository::initialize(&ws, Some("jrn")).unwrap();
            repo.db_path().to_path_buf()
        };
        // Switch database to rollback journal mode so SQLite probes `-journal` on open/WAL switch.
        {
            let conn = Connection::open(&db_path).unwrap();
            let mode: String = conn
                .query_row("PRAGMA journal_mode = DELETE;", [], |row| row.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "delete");
        }
        let victim = outside_dir.join("beads-journal-victim");
        fs::write(&victim, "untouched-journal-target\n").unwrap();
        let journal_link = ws
            .join(".beads")
            .join(format!("{BEADS_DATABASE_FILE}-journal"));
        symlink(&victim, &journal_link).unwrap();

        assert!(matches!(
            BeadsRepository::open(&ws),
            Err(BeadsError::Config(_))
        ));
        assert!(matches!(
            BeadsRepository::initialize(&ws, Some("jrn")),
            Err(BeadsError::Config(_))
        ));
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "untouched-journal-target\n",
            "symlinked -journal sidecar must never touch external victim"
        );
    }

    // (b) BoardStore::open rejects symlinked `.oms`, `.oms/board`, `board.sqlite`, and
    //     `-wal`/`-shm`/`-journal` sidecars without creating or modifying external targets.
    {
        // 1. Symlinked `.oms` directory
        let ws_oms = tmp.path().join("ws-board-oms-link");
        let ext_oms = outside_dir.join("ext-oms");
        fs::create_dir_all(&ws_oms).unwrap();
        fs::create_dir_all(&ext_oms).unwrap();
        symlink(&ext_oms, ws_oms.join(".oms")).unwrap();
        assert!(matches!(
            BoardStore::open(BoardStoreConfig::for_workspace(&ws_oms)),
            Err(BoardError::InvalidArgument(_))
        ));
        assert!(!ext_oms.join("board").exists());

        // 1b. BoardStore::open_path (workspace_root = None) rejects symlinked ancestor `.oms`
        //     even when the child `board` directory already exists inside the external target.
        let ws_open_path_anc = tmp.path().join("ws-board-open-path-ancestor-link");
        let ext_with_board = outside_dir.join("ext-with-board");
        fs::create_dir_all(&ws_open_path_anc).unwrap();
        fs::create_dir_all(ext_with_board.join("board")).unwrap();
        symlink(&ext_with_board, ws_open_path_anc.join(".oms")).unwrap();
        let escaped_db = ws_open_path_anc
            .join(".oms")
            .join("board")
            .join("board.sqlite");
        assert!(
            matches!(
                BoardStore::open_path(&escaped_db),
                Err(BoardError::InvalidArgument(_))
            ),
            "BoardStore::open_path must reject symlinked ancestor directory with existing child dir"
        );
        assert!(
            matches!(
                BoardStore::open(BoardStoreConfig::new(&escaped_db)),
                Err(BoardError::InvalidArgument(_))
            ),
            "BoardStore::open without workspace_root must reject symlinked ancestor directory"
        );
        assert!(!ext_with_board.join("board").join("board.sqlite").exists());

        // 2. Symlinked `.oms/board` directory
        let ws_board_dir = tmp.path().join("ws-board-dir-link");
        let ext_board = outside_dir.join("ext-board");
        fs::create_dir_all(ws_board_dir.join(".oms")).unwrap();
        fs::create_dir_all(&ext_board).unwrap();
        symlink(&ext_board, ws_board_dir.join(".oms").join("board")).unwrap();
        assert!(matches!(
            BoardStore::open(BoardStoreConfig::for_workspace(&ws_board_dir)),
            Err(BoardError::InvalidArgument(_))
        ));
        assert!(!ext_board.join("board.sqlite").exists());

        // 3. Dangling symlink at `.oms/board/board.sqlite`
        let ws_db_dangling = tmp.path().join("ws-board-db-dangling");
        let ext_missing = outside_dir.join("never-created-board.sqlite");
        fs::create_dir_all(ws_db_dangling.join(".oms").join("board")).unwrap();
        symlink(
            &ext_missing,
            ws_db_dangling
                .join(".oms")
                .join("board")
                .join("board.sqlite"),
        )
        .unwrap();
        assert!(matches!(
            BoardStore::open(BoardStoreConfig::for_workspace(&ws_db_dangling)),
            Err(BoardError::InvalidArgument(_))
        ));
        assert!(!ext_missing.exists());

        // 4. Existing-target symlink at `.oms/board/board.sqlite`
        let ws_db_existing = tmp.path().join("ws-board-db-existing");
        let ext_existing = outside_dir.join("existing-victim.sqlite");
        fs::write(&ext_existing, "do-not-overwrite\n").unwrap();
        fs::create_dir_all(ws_db_existing.join(".oms").join("board")).unwrap();
        symlink(
            &ext_existing,
            ws_db_existing
                .join(".oms")
                .join("board")
                .join("board.sqlite"),
        )
        .unwrap();
        assert!(matches!(
            BoardStore::open(BoardStoreConfig::for_workspace(&ws_db_existing)),
            Err(BoardError::InvalidArgument(_))
        ));
        assert_eq!(
            fs::read_to_string(&ext_existing).unwrap(),
            "do-not-overwrite\n"
        );

        // 5. Symlinked `-wal`, `-shm`, and `-journal` sidecars for BoardStore
        let ws_sidecar = tmp.path().join("ws-board-sidecars");
        {
            let store = BoardStore::open(BoardStoreConfig::for_workspace(&ws_sidecar)).unwrap();
            drop(store);
        }
        let board_db = ws_sidecar.join(".oms").join("board").join("board.sqlite");
        for suffix in ["-wal", "-shm", "-journal"] {
            let victim = outside_dir.join(format!("board-victim{suffix}"));
            fs::write(&victim, "external-board-sidecar\n").unwrap();
            let sidecar_path = ws_sidecar
                .join(".oms")
                .join("board")
                .join(format!("board.sqlite{suffix}"));
            if fs::symlink_metadata(&sidecar_path).is_ok() {
                fs::remove_file(&sidecar_path).unwrap();
            }
            symlink(&victim, &sidecar_path).unwrap();
            assert!(
                matches!(
                    BoardStore::open(BoardStoreConfig::for_workspace(&ws_sidecar)),
                    Err(BoardError::InvalidArgument(_))
                ),
                "BoardStore::open must reject symlinked `{suffix}` sidecar"
            );
            assert!(
                matches!(
                    BoardStore::open_path(&board_db),
                    Err(BoardError::InvalidArgument(_))
                ),
                "BoardStore::open_path must reject symlinked `{suffix}` sidecar"
            );
            assert_eq!(
                fs::read_to_string(&victim).unwrap(),
                "external-board-sidecar\n"
            );
            fs::remove_file(&sidecar_path).unwrap();
        }
    }
}
