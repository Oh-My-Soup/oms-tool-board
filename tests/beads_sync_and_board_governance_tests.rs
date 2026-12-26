//! Behavior-named integration tests for Beads Git branch synchronization, JSONL interchange,
//! confined ancestor `.beads/` + `config.yaml` loading, hierarchical multi-board mounting,
//! maintainer moderation post types, persisted RFC `grants`, tripcode rate/budget throttling,
//! and pre-mutation `BoardWriteGuard` enforcement.

#![forbid(unsafe_code)]

use std::{
    fs,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use oms_contracts::{BranchId, CapabilitySpec, LogicalCallId, SessionId, ToolInvocation, TurnId};
use oms_sdk::{CancelSignal, DenyAllHostCapProxy, ProgressReporter, ToolExecutionContext};
use oms_tool_board::{
    AgentAuth, AgentCredentials, AgentPerm, BEADS_INTERCHANGE_JOURNAL_FILE,
    BEADS_ISSUES_JSONL_FILE, BEADS_MEMORIES_JSONL_FILE, BEADS_SYNC_REF, BEADS_TOOL_ID,
    BOARD_TOOL_ID, BeadsError, BeadsRepository, BeadsSyncOptions, BeadsToolExecutor, BoardError,
    BoardKind, BoardMountTable, BoardSearchQuery, BoardStore, BoardStoreConfig, BoardToolExecutor,
    BoardWriteGuard, ConcernEnforcementMode, CreateIssueInput, DEFAULT_GRANT_VALIDITY_MS,
    DEFAULT_HALT_TTL_MS, PostRequest, PostType, SearchKind, SignedRequestBinding, ThreadState,
    ToolExecutor, UpdateIssueInput, WriteBlockReason, WriteGuardOutcome, discover_beads_root,
    format_board_thread_uri, load_beads_config,
};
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

fn init_local_git_pair(
    root: &Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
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
    fs::write(clone_a.join("README.md"), "initial readme\n").unwrap();
    git(&clone_a, &["add", "README.md"]);
    git(&clone_a, &["commit", "-m", "initial commit"]);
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

fn tool_invocation(call_id: u64, tool_id: &str, args: serde_json::Value) -> ToolInvocation {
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

fn tool_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in governance test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn sign_post(store: &BoardStore, creds: &AgentCredentials, req: &PostRequest) -> AgentAuth {
    let seq = store.next_signed_seq(&creds.public_key_hex()).unwrap();
    let binding = SignedRequestBinding::post(req).unwrap();
    creds
        .sign_request(store.instance_id(), seq, &binding)
        .unwrap()
}

// ============================================================================
// Beads Isolated Git Sync, JSONL Interchange & Confined Config Discovery
// ============================================================================

#[tokio::test]
async fn beads_git_sync_round_trips_through_isolated_branch_without_dirtying_working_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, clone_a, clone_b) = init_local_git_pair(tmp.path());

    // Dirty clone_a's working tree and staging index before syncing.
    fs::write(clone_a.join("README.md"), "modified tracked file\n").unwrap();
    fs::write(clone_a.join("staged.txt"), "staged content\n").unwrap();
    git(&clone_a, &["add", "staged.txt"]);
    fs::write(clone_a.join("untracked.txt"), "untracked content\n").unwrap();
    let status_before = git(&clone_a, &["status", "--porcelain"]);
    let head_before = git(&clone_a, &["rev-parse", "HEAD"]);
    let branch_before = git(&clone_a, &["symbolic-ref", "--short", "HEAD"]);

    {
        let repo_a = BeadsRepository::initialize(&clone_a, Some("sync")).unwrap();
        let blocker = repo_a
            .create(CreateIssueInput::new("Ship JSONL sync", "alice"))
            .unwrap();
        let mut child_in = CreateIssueInput::new("Wire remote push", "alice");
        child_in.deps.push(blocker.id.clone());
        let child = repo_a.create(child_in).unwrap();
        repo_a
            .remember("Never mutate user HEAD during sync", Some("sync-rule"))
            .unwrap();

        let first_sync = repo_a.sync(&BeadsSyncOptions::default()).unwrap();
        assert!(first_sync.pushed);
        assert!(first_sync.remote_created);
        assert_eq!(first_sync.sync_ref, BEADS_SYNC_REF);
        assert!(first_sync.commit_oid.is_some());

        // User's branch, HEAD, index, and working tree must be untouched.
        assert_eq!(git(&clone_a, &["rev-parse", "HEAD"]), head_before);
        assert_eq!(
            git(&clone_a, &["symbolic-ref", "--short", "HEAD"]),
            branch_before
        );
        let status_after = git(&clone_a, &["status", "--porcelain"]);
        assert!(status_after.contains("M README.md") || status_after.contains(" M README.md"));
        assert!(status_after.contains("A  staged.txt"));
        assert!(status_after.contains("?? untracked.txt"));
        for line in status_before.lines() {
            assert!(status_after.contains(line), "missing status line: {line}");
        }

        // Bare remote contains the dedicated `refs/heads/oms-beads` branch with JSONL blobs.
        let remote_ref = git(&bare, &["rev-parse", "--verify", BEADS_SYNC_REF]);
        assert_eq!(Some(remote_ref.as_str()), first_sync.commit_oid.as_deref());
        let tree_files = git(&bare, &["ls-tree", "-r", "--name-only", BEADS_SYNC_REF]);
        assert!(tree_files.contains(".beads/issues.jsonl"));
        assert!(tree_files.contains(".beads/oms-memories.jsonl"));

        // Second sync with no new edits is a no-op verify.
        let second_sync = repo_a.sync(&BeadsSyncOptions::default()).unwrap();
        assert!(!second_sync.pushed);
        assert!(!second_sync.remote_created);

        // Clone B pulls the full issue graph and memory through BeadsToolExecutor `sync`.
        let repo_b = BeadsRepository::initialize(&clone_b, Some("sync")).unwrap();
        let tool_b = BeadsToolExecutor::from_repository(repo_b.clone());
        let out = tool_b
            .execute(
                tool_invocation(1, BEADS_TOOL_ID, json!({ "op": "sync" })),
                tool_ctx(1),
            )
            .await
            .unwrap();
        assert!(!out.is_error);
        assert_eq!(out.details_json["op"], "sync");
        assert_eq!(out.details_json["report"]["merge"]["issues_updated"], 2);
        assert_eq!(out.details_json["report"]["merge"]["memories_updated"], 1);

        let synced_child = repo_b.show(std::slice::from_ref(&child.id)).unwrap();
        assert_eq!(synced_child[0].blocked_by.len(), 1);
        assert_eq!(synced_child[0].blocked_by[0].id, blocker.id);
        assert_eq!(
            repo_b.memory("sync-rule").unwrap().value,
            "Never mutate user HEAD during sync"
        );
    }
}

#[test]
fn beads_git_sync_merges_concurrent_edits_and_resolves_dependency_cycles_deterministically() {
    let tmp = tempfile::tempdir().unwrap();
    let (_bare, clone_a, clone_b) = init_local_git_pair(tmp.path());

    {
        let repo_a = BeadsRepository::initialize(&clone_a, Some("mrg")).unwrap();
        let issue_one = repo_a
            .create(CreateIssueInput::new("Shared task one", "alice"))
            .unwrap();
        let issue_two = repo_a
            .create(CreateIssueInput::new("Shared task two", "alice"))
            .unwrap();
        repo_a.remember("initial note", Some("shared-mem")).unwrap();
        repo_a.sync(&BeadsSyncOptions::default()).unwrap();

        let repo_b = BeadsRepository::initialize(&clone_b, Some("mrg")).unwrap();
        repo_b.sync(&BeadsSyncOptions::default()).unwrap();

        // Diverge offline: A edits issue_one and adds `mrg-1 -> mrg-2`,
        // while B edits issue_two + adds opposing blocking edge `mrg-2 -> mrg-1` and newer update.
        repo_a
            .update(UpdateIssueInput {
                id: issue_one.id.clone(),
                title: Some("Edited by A".to_owned()),
                actor: "alice".to_owned(),
                ..UpdateIssueInput::default()
            })
            .unwrap();
        repo_a
            .dep_add(&issue_one.id, &issue_two.id, "blocks", "alice")
            .unwrap();

        // Three-way merge against the shared sync base deterministically preserves B's edit
        // without relying on wall-clock sleeps.
        repo_b
            .update(UpdateIssueInput {
                id: issue_two.id.clone(),
                title: Some("Edited by B".to_owned()),
                actor: "bob".to_owned(),
                ..UpdateIssueInput::default()
            })
            .unwrap();
        repo_b
            .dep_add(&issue_two.id, &issue_one.id, "blocks", "bob")
            .unwrap();
        repo_b
            .remember("newer note from B", Some("shared-mem"))
            .unwrap();

        // A pushes first, then B syncs (three-way merge + deterministic SCC cycle breaker).
        assert!(repo_a.sync(&BeadsSyncOptions::default()).unwrap().pushed);
        let merge_b = repo_b.sync(&BeadsSyncOptions::default()).unwrap();
        assert!(merge_b.pushed);
        assert!(
            merge_b.merge.dependency_conflicts >= 1,
            "opposing cross-peer blocking edges must be resolved deterministically"
        );
        assert_eq!(repo_b.stats().unwrap().cycles, 0);

        // Three-way merge preserved both non-conflicting per-issue edits!
        assert_eq!(
            repo_b.show(std::slice::from_ref(&issue_one.id)).unwrap()[0].title,
            "Edited by A"
        );
        assert_eq!(
            repo_b.show(std::slice::from_ref(&issue_two.id)).unwrap()[0].title,
            "Edited by B"
        );
        assert_eq!(
            repo_b.memory("shared-mem").unwrap().value,
            "newer note from B"
        );

        // A syncs again and converges to the exact byte-identical snapshot as B.
        let _ = repo_a.sync(&BeadsSyncOptions::default()).unwrap();
        assert_eq!(repo_a.stats().unwrap().cycles, 0);
        assert_eq!(
            repo_a.snapshot_interchange().unwrap(),
            repo_b.snapshot_interchange().unwrap()
        );
    }
}

#[test]
fn beads_jsonl_export_recovers_from_interrupted_journal_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let beads_dir = tmp.path().join(".beads");

    {
        let repo = BeadsRepository::initialize(tmp.path(), Some("rcv")).unwrap();
        repo.create(CreateIssueInput::new("Committed issue", "alice"))
            .unwrap();
        let committed_snap = repo.export_jsonl().unwrap();
        assert!(beads_dir.join(BEADS_ISSUES_JSONL_FILE).is_file());
        assert!(beads_dir.join(BEADS_MEMORIES_JSONL_FILE).is_file());
        assert!(!beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE).is_file());

        // Simulate crash BEFORE SQLite commit: journal exists with uncommitted generation + `.old`.
        let fake_gen = "0123456789abcdef0123456789abcdef";
        fs::write(
            beads_dir.join(format!(".oms-interchange-{fake_gen}-issues.old")),
            &committed_snap.issues_jsonl,
        )
        .unwrap();
        fs::write(
            beads_dir.join(format!(".oms-interchange-{fake_gen}-memories.old")),
            &committed_snap.memories_jsonl,
        )
        .unwrap();
        fs::write(
            beads_dir.join(BEADS_ISSUES_JSONL_FILE),
            "corrupted partial write",
        )
        .unwrap();
        fs::write(
            beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE),
            json!({
                "version": 1,
                "generation": fake_gen,
                "had_issues": true,
                "had_memories": true,
            })
            .to_string(),
        )
        .unwrap();
        drop(repo);

        // Reopening rolls back to `.old` and cleans up the recovery journal.
        let reopened = BeadsRepository::open(tmp.path()).unwrap();
        assert!(!beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE).is_file());
        assert_eq!(
            fs::read_to_string(beads_dir.join(BEADS_ISSUES_JSONL_FILE)).unwrap(),
            committed_snap.issues_jsonl
        );
        drop(reopened);
    }
}

#[test]
fn beads_ancestor_discovery_and_config_yaml_prefix_loading_respect_confinement() {
    let tmp = tempfile::tempdir().unwrap();
    let outer = tmp.path().join("workspace");
    let nested_pkg = outer.join("packages").join("core").join("src");
    let inner_repo = outer.join("subrepo").join("nested");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&nested_pkg).unwrap();
    fs::create_dir_all(outer.join("subrepo").join(".git")).unwrap();
    fs::create_dir_all(&inner_repo).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let beads_dir = outer.join(".beads");
    fs::create_dir_all(&beads_dir).unwrap();
    fs::write(
        beads_dir.join("config.yaml"),
        "# Project beads config\nissue-prefix: \"oms_core\" # prefix\nsync-remote: upstream\nsync-branch: custom-beads\n",
    )
    .unwrap();

    let cfg = load_beads_config(&beads_dir).unwrap();
    assert_eq!(cfg.effective_prefix(), "oms_core");
    assert_eq!(cfg.effective_sync_remote(), "upstream");
    assert_eq!(cfg.effective_sync_ref(), "refs/heads/custom-beads");

    // Ancestor discovery finds `<outer>` from deep inside `packages/core/src`.
    let found = discover_beads_root(&nested_pkg, Some(&outer))
        .unwrap()
        .expect("ancestor .beads discovered");
    assert_eq!(
        fs::canonicalize(&found).unwrap(),
        fs::canonicalize(&outer).unwrap()
    );

    // Confinement stops discovery from ascending above `packages/core`.
    assert!(
        discover_beads_root(&nested_pkg, Some(&outer.join("packages").join("core")))
            .unwrap()
            .is_none()
    );

    // Starting outside confinement root fails closed.
    assert!(matches!(
        discover_beads_root(&outside, Some(&outer)),
        Err(BeadsError::InvalidArgument(_))
    ));

    // Inner `.git` boundary blocks leaking into outer `.beads/`.
    assert!(
        discover_beads_root(&inner_repo, Some(&outer))
            .unwrap()
            .is_none()
    );

    // Initializing without explicit prefix loads `issue-prefix: oms_core` from `.beads/config.yaml`.
    {
        let repo = BeadsRepository::initialize(&outer, None).unwrap();
        assert_eq!(repo.prefix().unwrap(), "oms_core");
        let issue = repo
            .create(CreateIssueInput::new("Loaded prefix test", "alice"))
            .unwrap();
        assert_eq!(issue.id, "oms_core-1");
        drop(repo);

        let discovered = BeadsRepository::open_discovered(&nested_pkg, Some(&outer)).unwrap();
        assert_eq!(
            discovered.show(&["oms_core-1".to_owned()]).unwrap().len(),
            1
        );
    }

    // Malformed `.beads/config.yaml` fails closed.
    let bad_dir = tmp.path().join("bad-config");
    fs::create_dir_all(bad_dir.join(".beads")).unwrap();
    fs::write(bad_dir.join(".beads").join("config.yaml"), "broken-line").unwrap();
    assert!(matches!(
        load_beads_config(&bad_dir.join(".beads")),
        Err(BeadsError::Config(_))
    ));
}

// ============================================================================
// Multi-Board Hierarchy, Visibility `vis(c)`, `alias_root` & `board://` URIs
// ============================================================================

#[tokio::test]
async fn board_mount_table_identifies_git_worktrees_routes_uris_and_enforces_visibility() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("alpha-repo");
    let wt_dir = tmp.path().join("alpha-worktree");
    let sibling_dir = tmp.path().join("beta-plain");
    let child_pkg_dir = repo_dir.join("crates").join("payments");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&sibling_dir).unwrap();

    git(&repo_dir, &["init", "--initial-branch=main"]);
    git(&repo_dir, &["config", "user.name", "Board Tester"]);
    git(&repo_dir, &["config", "user.email", "board@example.com"]);
    git(&repo_dir, &["config", "commit.gpgSign", "false"]);
    git(
        &repo_dir,
        &[
            "remote",
            "add",
            "origin",
            "git@github.com:Oh-My-Soup/alpha-repo.git",
        ],
    );
    fs::create_dir_all(&child_pkg_dir).unwrap();
    fs::write(repo_dir.join("Cargo.toml"), "[workspace]\n").unwrap();
    git(&repo_dir, &["add", "Cargo.toml"]);
    git(&repo_dir, &["commit", "-m", "init"]);
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            &wt_dir.to_string_lossy(),
        ],
    );

    // Primary checkout and linked worktree resolve to the exact same `git:<hash>` board identity.
    let primary_id = BoardMountTable::identify_board(&repo_dir).unwrap();
    let worktree_id = BoardMountTable::identify_board(&wt_dir).unwrap();
    let plain_id = BoardMountTable::identify_board(&sibling_dir).unwrap();
    assert_eq!(primary_id.kind, BoardKind::Git);
    assert_eq!(primary_id.key, worktree_id.key);
    assert_ne!(primary_id.mount, worktree_id.mount);
    assert_eq!(plain_id.kind, BoardKind::Dir);
    assert_ne!(plain_id.key, primary_id.key);

    let alice = AgentCredentials::from_seed("alice", "hierarchy-alice").unwrap();
    let alice_auth: AgentAuth = alice.into();

    {
        let store = BoardStore::open_path(tmp.path().join("board.sqlite")).unwrap();
        let mounts = store.mount_table();

        let repo_board = mounts.mount_directory(&alice_auth, &repo_dir).unwrap();
        let wt_board = mounts.mount_directory(&alice_auth, &wt_dir).unwrap();
        assert_eq!(repo_board.id, wt_board.id);
        assert_eq!(wt_board.mounts.len(), 2);

        let child_board = mounts
            .create_child_board(&alice_auth, repo_board.id, "payments", Some(&child_pkg_dir))
            .unwrap();
        let sibling_board = mounts.mount_directory(&alice_auth, &sibling_dir).unwrap();

        // vis(c) = anc*(c) U desc(c): parent/descendant visible, siblings isolated!
        assert_eq!(
            mounts.vis(repo_board.id).unwrap(),
            vec![1, repo_board.id, child_board.id]
        );
        assert_eq!(
            mounts.vis(child_board.id).unwrap(),
            vec![1, repo_board.id, child_board.id]
        );
        assert_eq!(
            mounts.vis(sibling_board.id).unwrap(),
            vec![1, sibling_board.id]
        );
        assert!(mounts.is_visible_from(1, child_board.id).unwrap());
        assert!(
            mounts
                .is_visible_from(child_board.id, repo_board.id)
                .unwrap()
        );
        assert!(
            !mounts
                .is_visible_from(sibling_board.id, child_board.id)
                .unwrap()
        );
        assert_eq!(
            mounts
                .board_distance(child_board.id, repo_board.id)
                .unwrap(),
            1
        );
        assert_eq!(
            mounts
                .board_distance(child_board.id, sibling_board.id)
                .unwrap(),
            3
        );

        // Board visibility filtering in `search` hides sibling board threads/posts.
        let t_root = store
            .new_thread_on_board(&alice_auth, 1, "Root guidelines")
            .unwrap();
        let t_child = store
            .new_thread_on_board(&alice_auth, child_board.id, "Payments settlement")
            .unwrap();
        let t_sibling = store
            .new_thread_on_board(&alice_auth, sibling_board.id, "Beta secret")
            .unwrap();

        let p_child = store
            .post(
                &alice_auth,
                PostRequest::new(
                    t_child.id,
                    PostType::Info,
                    "Shared visibility keyword zebra",
                ),
            )
            .unwrap();
        let p_sibling = store
            .post(
                &alice_auth,
                PostRequest::new(
                    t_sibling.id,
                    PostType::Info,
                    "Shared visibility keyword zebra",
                ),
            )
            .unwrap();

        let visible_hits = store
            .search(&BoardSearchQuery {
                query: Some("zebra".to_owned()),
                kinds: vec![SearchKind::Post],
                from_board_id: Some(child_board.id),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(visible_hits.len(), 1);
        assert_eq!(visible_hits[0].id, p_child.id);
        assert!(visible_hits.iter().all(|hit| hit.id != p_sibling.id));

        // `board://<board>/<thread>` URI resolution by board ID, `root`, and board name.
        let uri_by_id = format_board_thread_uri(child_board.id, t_child.id);
        let resolved_id = mounts.resolve_uri(&uri_by_id).unwrap();
        assert_eq!(resolved_id.board.id, child_board.id);
        assert_eq!(resolved_id.thread.as_ref().unwrap().id, t_child.id);

        let resolved_name = mounts
            .resolve_uri(&format!("board://payments/{}/{}", t_child.id, p_child.id))
            .unwrap();
        assert_eq!(resolved_name.post.as_ref().unwrap().id, p_child.id);

        let resolved_root = mounts
            .resolve_uri(&format!("board://root/{}", t_root.id))
            .unwrap();
        assert_eq!(resolved_root.board.id, 1);

        // Mismatched board/thread fails closed with NotFound.
        assert!(matches!(
            mounts.resolve_uri(&format!("board://payments/{}", t_root.id)),
            Err(BoardError::NotFound(_))
        ));

        // Tool surface `resolve_uri` works end-to-end.
        let tool = BoardToolExecutor::new(store.clone());
        let out = tool
            .execute(
                tool_invocation(
                    1,
                    BOARD_TOOL_ID,
                    json!({ "op": "resolve_uri", "uri": uri_by_id }),
                ),
                tool_ctx(1),
            )
            .await
            .unwrap();
        assert_eq!(out.details_json["op"], "resolve_uri");
        assert_eq!(out.details_json["resolved"]["board"]["id"], child_board.id);
    }
}

#[test]
fn symbol_alias_root_unifies_turf_locks_and_refuses_conflicting_live_writers() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = AgentCredentials::from_seed("alice", "alias-alice").unwrap();
    let bob = AgentCredentials::from_seed("bob", "alias-bob").unwrap();
    let alice_auth: AgentAuth = alice.clone().into();
    let bob_auth: AgentAuth = bob.clone().into();

    {
        let store = BoardStore::open_for_workspace(tmp.path()).unwrap();
        let mounts = store.mount_table();
        let guard = BoardWriteGuard::new(store.clone());
        let thread = store.new_thread(&alice_auth, "Alias governance").unwrap();

        // Create alias via `XREF(rel = "alias")` between old and renamed paths.
        let mut xref = PostRequest::new(thread.id, PostType::Xref, "Renamed auth module");
        xref.from = Some("path:src/old_auth.rs".to_owned());
        xref.to = Some(vec!["path:src/new_auth.rs".to_owned()]);
        xref.rel = Some("alias".to_owned());
        store.post(&alice_auth, xref).unwrap();

        let root_old = mounts.alias_root("path:src/old_auth.rs").unwrap().unwrap();
        let root_new = mounts.alias_root("path:src/new_auth.rs").unwrap().unwrap();
        assert_eq!(root_old, root_new);
        assert_eq!(
            mounts.alias_class("path:src/old_auth.rs").unwrap(),
            vec!["path:src/old_auth.rs", "path:src/new_auth.rs"]
        );

        // Alice acquires DIBS on `old_auth.rs`; Bob is blocked on aliased `new_auth.rs`!
        let mut dibs = PostRequest::new(thread.id, PostType::Dibs, "Editing auth");
        dibs.symbol = Some("path:src/old_auth.rs".to_owned());
        store.post(&alice_auth, dibs).unwrap();

        let decision = guard.may_write("src/new_auth.rs", bob.handle()).unwrap();
        assert!(decision.is_denied());
        assert!(
            decision
                .block_reasons
                .iter()
                .any(|reason| matches!(reason, WriteBlockReason::BlockedByDibs { .. }))
        );

        // Board Algebra T5: cannot merge two alias classes carrying live DIBS locks from two agents.
        let mut dibs_left = PostRequest::new(thread.id, PostType::Dibs, "Lock left");
        dibs_left.symbol = Some("path:src/left.rs".to_owned());
        store.post(&alice_auth, dibs_left).unwrap();

        let mut dibs_right = PostRequest::new(thread.id, PostType::Dibs, "Lock right");
        dibs_right.symbol = Some("path:src/right.rs".to_owned());
        store.post(&bob_auth, dibs_right).unwrap();

        assert!(matches!(
            mounts.merge_alias_classes(&alice_auth, "path:src/left.rs", "path:src/right.rs"),
            Err(BoardError::PreconditionFailed(_))
        ));
    }
}

// ============================================================================
// Maintainer Moderation, Signed Ed25519 Authority, RFC `grants` & Rate Budgets
// ============================================================================

#[test]
fn moderation_posts_require_signed_ed25519_moderator_authority_and_reject_unauthorized_callers() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_750_000_000_000));
    let clock_ref = Arc::clone(&now_ms);

    let mod_creds = AgentCredentials::from_seed("janny", "janny-ed25519-secret").unwrap();
    let worker = AgentCredentials::from_seed("worker", "worker-ed25519-secret").unwrap();
    let attacker = AgentCredentials::from_seed("janny", "forged-key-secret").unwrap();
    let worker_auth: AgentAuth = worker.clone().into();

    {
        let cfg = BoardStoreConfig::for_workspace(tmp.path())
            .with_moderator(&mod_creds)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let thread = store.new_thread(&worker_auth, "Moderated thread").unwrap();

        let mut ask = PostRequest::new(thread.id, PostType::Ask, "Open question");
        ask.statement = Some("Will sage-lock graveyard this?".to_owned());
        store.post(&worker_auth, ask).unwrap();

        let mut claim_post = PostRequest::new(thread.id, PostType::Info, "Grounded finding");
        claim_post.claim = Some("WAL mode supports concurrent readers".to_owned());
        claim_post.tier = Some(2);
        let posted = store.post(&worker_auth, claim_post).unwrap();
        let claim_id = posted.claim_id.unwrap();

        let mut debunk = PostRequest::new(thread.id, PostType::Debunk, "Bogus debunk");
        debunk.target = Some(format!("claim:{claim_id}"));
        let debunk_post = store.post(&worker_auth, debunk).unwrap();
        assert!(store.get_claim(claim_id).unwrap().claim.standing.contested);

        let mut dibs = PostRequest::new(thread.id, PostType::Dibs, "Worker lock");
        dibs.symbol = Some("path:src/locked_by_worker.rs".to_owned());
        store.post(&worker_auth, dibs).unwrap();

        // Unauthorized non-moderator is rejected on EVERY moderation post type without moving watermark.
        let wm_before = store.current_watermark().unwrap();
        let mut purge_req = PostRequest::new(thread.id, PostType::Purge, "Purging spam");
        purge_req.target_post_id = Some(debunk_post.id);
        purge_req.reason = Some("spoofed debunk".to_owned());
        assert!(matches!(
            store.post(&worker_auth, purge_req.clone()),
            Err(BoardError::PermissionDenied(_))
        ));

        let sage_req = PostRequest::new(thread.id, PostType::SageLock, "Freeze thread");
        assert!(matches!(
            store.post(&worker_auth, sage_req.clone()),
            Err(BoardError::PermissionDenied(_))
        ));

        let sticky_req = PostRequest::new(thread.id, PostType::Sticky, "Pin thread");
        assert!(matches!(
            store.post(&worker_auth, sticky_req.clone()),
            Err(BoardError::PermissionDenied(_))
        ));

        let mut ban_req = PostRequest::new(thread.id, PostType::Ban, "Banning abusive worker");
        ban_req.target = Some(worker.handle().to_owned());
        ban_req.reason = Some("policy violation".to_owned());
        assert!(matches!(
            store.post(&worker_auth, ban_req.clone()),
            Err(BoardError::PermissionDenied(_))
        ));

        let mut chmod_req = PostRequest::new(thread.id, PostType::Chmod, "Restricting perms");
        chmod_req.target = Some(worker.handle().to_owned());
        chmod_req.perms = Some(vec![AgentPerm::Read]);
        assert!(matches!(
            store.post(&worker_auth, chmod_req.clone()),
            Err(BoardError::PermissionDenied(_))
        ));
        assert_eq!(store.current_watermark().unwrap(), wm_before);

        // Forged signature under moderator's public key fails closed!
        let seq = store.next_signed_seq(&mod_creds.public_key_hex()).unwrap();
        let binding = SignedRequestBinding::post(&purge_req).unwrap();
        let canonical_payload = oms_tool_board::format_signed_payload(
            store.instance_id(),
            &binding,
            seq,
            mod_creds.handle(),
            mod_creds.clade(),
        )
        .unwrap();
        let forged_auth = AgentAuth::Signed {
            name: mod_creds.name().to_owned(),
            public_key_hex: mod_creds.public_key_hex(),
            payload: canonical_payload.clone(),
            signature_hex: attacker.sign_payload(&canonical_payload),
            claimed_handle: Some(mod_creds.handle().to_owned()),
            clade: Some(mod_creds.clade().to_owned()),
        };
        assert!(matches!(
            store.post(&forged_auth, purge_req.clone()),
            Err(BoardError::InvalidSignature(_))
        ));

        // 1. Signed Ed25519 PURGE succeeds, preserves hash tombstone, hides post, and clears contested standing.
        let signed_purge = sign_post(&store, &mod_creds, &purge_req);
        store.post(&signed_purge, purge_req.clone()).unwrap();
        // Replay of signed moderation post is rejected!
        assert!(matches!(
            store.post(&signed_purge, purge_req),
            Err(BoardError::InvalidSignature(_))
        ));
        assert!(!store.get_claim(claim_id).unwrap().claim.standing.contested);
        let thread_view = store.thread(thread.id, 50, 0).unwrap();
        assert!(
            thread_view
                .posts
                .iter()
                .all(|post| post.id != debunk_post.id)
        );

        // 2. Signed STICKY keeps thread active even after 30 days.
        let signed_sticky = sign_post(&store, &mod_creds, &sticky_req);
        store.post(&signed_sticky, sticky_req).unwrap();
        now_ms.fetch_add(30 * 86_400_000, Ordering::SeqCst);
        let pinned = store.thread(thread.id, 50, 0).unwrap().thread;
        assert!(pinned.sticky);
        assert_eq!(pinned.state, ThreadState::Active);

        // 3. Signed SAGE-LOCK transitions thread to Saged.
        let signed_sage = sign_post(&store, &mod_creds, &sage_req);
        store.post(&signed_sage, sage_req).unwrap();
        let saged = store.thread(thread.id, 50, 0).unwrap().thread;
        assert!(saged.saged);
        assert_eq!(saged.state, ThreadState::Saged);

        // 4. Signed CHMOD restricts worker to read-only, blocking post/turf immediately.
        let signed_chmod = sign_post(&store, &mod_creds, &chmod_req);
        store.post(&signed_chmod, chmod_req).unwrap();
        assert_eq!(
            store.agent_perms(worker.handle()).unwrap(),
            vec![AgentPerm::Read]
        );
        assert!(matches!(
            store.post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Should be blocked by CHMOD")
            ),
            Err(BoardError::PermissionDenied(_))
        ));

        // 5. Signed BAN revokes worker's active DIBS lock and permanently blocks further writes.
        let signed_ban = sign_post(&store, &mod_creds, &ban_req);
        store.post(&signed_ban, ban_req).unwrap();
        assert_eq!(store.turf(None).unwrap().locks.len(), 0);
        assert!(matches!(
            store.post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Banned agent post")
            ),
            Err(BoardError::PermissionDenied(_))
        ));
    }
}

#[tokio::test]
async fn rfc_signoff_persists_grants_table_and_clears_concern_holds_until_expiry() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_760_000_000_000));
    let clock_ref = Arc::clone(&now_ms);
    let db_path = tmp.path().join(".oms").join("board").join("board.sqlite");

    let mod_creds = AgentCredentials::from_seed("janny", "grant-mod-seed").unwrap();
    let proposer = AgentCredentials::from_seed("proposer", "grant-prop-seed").unwrap();
    let reviewer = AgentCredentials::from_seed("reviewer", "grant-rev-seed").unwrap();
    let prop_auth: AgentAuth = proposer.clone().into();
    let rev_auth: AgentAuth = reviewer.clone().into();

    {
        let cfg = BoardStoreConfig::for_workspace(tmp.path())
            .with_moderator(&mod_creds)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let strict_guard = BoardWriteGuard::new(store.clone())
            .with_concern_mode(ConcernEnforcementMode::RequireGrant);
        let thread = store.new_thread(&prop_auth, "Concern + RFC Grant").unwrap();

        // Reviewer places a CONCERN hold on `path:src/settlement.rs`.
        let mut concern = PostRequest::new(thread.id, PostType::Concern, "Needs migration check");
        concern.symbol = Some("path:src/settlement.rs".to_owned());
        concern.ttl_ms = Some(24 * 3_600_000);
        concern.reason = Some("Check idempotency before editing".to_owned());
        store.post(&rev_auth, concern).unwrap();

        // Without an RFC grant, proposer is blocked on strict write guard and BoardStore::may_write.
        assert!(
            !store
                .may_write(&prop_auth, "path:src/settlement.rs")
                .unwrap()
                .allowed
        );
        assert!(
            strict_guard
                .may_write("src/settlement.rs", proposer.handle())
                .unwrap()
                .is_denied()
        );

        // Proposer opens a write RFC.
        let mut rfc = PostRequest::new(thread.id, PostType::Rfc, "Request write grant");
        rfc.symbol = Some("path:src/settlement.rs".to_owned());
        rfc.action = Some("write".to_owned());
        rfc.window_ms = Some(60_000);
        let rfc_id = store.post(&prop_auth, rfc).unwrap().rfc_id.unwrap();

        // Unauthorized reviewer cannot post SIGNOFF.
        let mut signoff =
            PostRequest::new(thread.id, PostType::Signoff, "Approved with guardrails");
        signoff.rfc_id = Some(rfc_id);
        assert!(matches!(
            store.post(&rev_auth, signoff.clone()),
            Err(BoardError::PermissionDenied(_))
        ));

        // Signed moderator SIGNOFF commits RFC and inserts persisted row in SQLite `grants` table.
        let signed_signoff = sign_post(&store, &mod_creds, &signoff);
        store.post(&signed_signoff, signoff).unwrap();

        let grants = store.list_grants(Some(proposer.handle()), true).unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].kind, "write");
        assert_eq!(grants[0].scope, "path:src/settlement.rs");
        assert_eq!(grants[0].rfc_id, rfc_id);

        // Tool `list_grants` surfaces the persisted grant.
        let tool = BoardToolExecutor::new(store.clone());
        let out = tool
            .execute(
                tool_invocation(
                    1,
                    BOARD_TOOL_ID,
                    json!({ "op": "list_grants", "author": proposer.handle() }),
                ),
                tool_ctx(1),
            )
            .await
            .unwrap();
        assert_eq!(out.details_json["grants"].as_array().unwrap().len(), 1);

        // With the persisted RFC grant, proposer is allowed through BOTH may_write and strict guard.
        assert!(
            store
                .may_write(&prop_auth, "path:src/settlement.rs")
                .unwrap()
                .allowed
        );
        let guard_ok = strict_guard
            .may_write("src/settlement.rs", proposer.handle())
            .unwrap();
        assert_eq!(guard_ok.outcome, WriteGuardOutcome::Allow);
        assert!(guard_ok.active_grant.is_some());
    }

    // Reopen SQLite from disk to verify `grants` persistence AND expiry behavior.
    {
        let clock_ref_2 = Arc::clone(&now_ms);
        let reopened = BoardStore::open(
            BoardStoreConfig::new(&db_path)
                .with_workspace_root(tmp.path())
                .with_moderator(&mod_creds)
                .with_clock(Arc::new(move || clock_ref_2.load(Ordering::SeqCst))),
        )
        .unwrap();
        assert_eq!(
            reopened
                .list_grants(Some(proposer.handle()), true)
                .unwrap()
                .len(),
            1
        );

        // Advance clock past DEFAULT_GRANT_VALIDITY_MS -> grant expires and concern blocks again.
        now_ms.fetch_add(DEFAULT_GRANT_VALIDITY_MS + 1, Ordering::SeqCst);
        assert_eq!(
            reopened
                .list_grants(Some(proposer.handle()), true)
                .unwrap()
                .len(),
            0
        );
        assert!(
            !reopened
                .may_write(&prop_auth, "path:src/settlement.rs")
                .unwrap()
                .allowed
        );
    }
}

#[test]
fn tripcode_rate_limit_and_budget_throttle_excessive_mutations_and_recover_after_window() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_770_000_000_000));
    let clock_ref = Arc::clone(&now_ms);

    let mod_creds = AgentCredentials::from_seed("janny", "budget-mod-seed").unwrap();
    let worker = AgentCredentials::from_seed("spammer", "budget-worker-seed").unwrap();
    let mod_auth: AgentAuth = mod_creds.clone().into();
    let worker_auth: AgentAuth = worker.clone().into();

    {
        let cfg = BoardStoreConfig::for_workspace(tmp.path())
            .with_moderator(&mod_creds)
            .with_rate_limit(3, 10_000)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let thread = store.new_thread(&mod_auth, "Rate limit test").unwrap();

        for idx in 1..=3 {
            store
                .post(
                    &worker_auth,
                    PostRequest::new(thread.id, PostType::Info, format!("Allowed post {idx}")),
                )
                .unwrap();
        }

        // 4th post within 10s sliding window fails closed without advancing committed watermark.
        let wm_at_limit = store.current_watermark().unwrap();
        assert!(matches!(
            store.post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Throttled post 4")
            ),
            Err(BoardError::RateLimitExceeded {
                limit: 3,
                window_ms: 10_000,
                ..
            })
        ));
        assert_eq!(store.current_watermark().unwrap(), wm_at_limit);

        // Moderators are exempt from rate throttling so emergency governance always succeeds.
        for idx in 1..=5 {
            store
                .post(
                    &mod_auth,
                    PostRequest::new(thread.id, PostType::Info, format!("Moderator notice {idx}")),
                )
                .unwrap();
        }

        // Sliding window recovery after advancing clock beyond 10_000 ms.
        now_ms.fetch_add(10_001, Ordering::SeqCst);
        store
            .post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Recovered after window"),
            )
            .unwrap();

        // Non-moderator cannot alter budgets.
        assert!(matches!(
            store.set_tripcode_budget(&worker_auth, worker.handle(), 100, 1000, None),
            Err(BoardError::PermissionDenied(_))
        ));

        // Moderator assigns a finite remaining mutation budget of 2.
        let budget = store
            .set_tripcode_budget(&mod_auth, worker.handle(), 50, 10_000, Some(2))
            .unwrap();
        assert_eq!(budget.remaining_budget, Some(2));

        store
            .post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Budget 1 of 2"),
            )
            .unwrap();
        store
            .post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Budget 2 of 2"),
            )
            .unwrap();
        assert_eq!(
            store
                .tripcode_budget(worker.handle())
                .unwrap()
                .remaining_budget,
            Some(0)
        );
        assert!(matches!(
            store.post(
                &worker_auth,
                PostRequest::new(thread.id, PostType::Info, "Budget exhausted")
            ),
            Err(BoardError::BudgetExhausted { .. })
        ));
    }
}

// ============================================================================
// BoardWriteGuard Pre-Mutation Enforcement (`DIBS`, `CONCERN`, `HALT`)
// ============================================================================

#[test]
fn board_write_guard_enforces_dibs_concern_and_halt_before_file_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_780_000_000_000));
    let clock_ref = Arc::clone(&now_ms);

    let mod_creds = AgentCredentials::from_seed("janny", "guard-mod-seed").unwrap();
    let alice = AgentCredentials::from_seed("alice", "guard-alice-seed").unwrap();
    let bob = AgentCredentials::from_seed("bob", "guard-bob-seed").unwrap();
    let mod_auth: AgentAuth = mod_creds.clone().into();
    let alice_auth: AgentAuth = alice.clone().into();
    let bob_auth: AgentAuth = bob.clone().into();

    let project_dir = tmp.path().join("project");
    let src_dir = project_dir.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let engine_file = src_dir.join("engine.rs");
    let config_file = src_dir.join("config.rs");
    fs::write(&engine_file, "fn main() {}\n").unwrap();
    fs::write(&config_file, "pub const X: u32 = 1;\n").unwrap();

    {
        let cfg = BoardStoreConfig::new(tmp.path().join("board.sqlite"))
            .with_workspace_root(&project_dir)
            .with_moderator(&mod_creds)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));
        let store = BoardStore::open(cfg).unwrap();
        let mounts = store.mount_table();
        let project_board = mounts.mount_directory(&alice_auth, &project_dir).unwrap();
        let thread = store
            .new_thread_on_board(&alice_auth, project_board.id, "Turf guard")
            .unwrap();

        let advisory_guard = BoardWriteGuard::new(store.clone());
        let strict_guard = BoardWriteGuard::new(store.clone())
            .with_concern_mode(ConcernEnforcementMode::RequireGrant);

        // 1. Clean path -> Allow.
        let clean = advisory_guard
            .may_write(&engine_file, bob.handle())
            .unwrap();
        assert_eq!(clean.outcome, WriteGuardOutcome::Allow);
        assert!(clean.is_allowed());
        assert!(!clean.is_hard_stop());

        // 2. Exclusive foreign DIBS -> Deny for Bob, Allow for Alice, Allow after TTL expiry.
        let mut dibs = PostRequest::new(thread.id, PostType::Dibs, "Claiming engine.rs");
        dibs.symbol = Some("path:src/engine.rs".to_owned());
        dibs.ttl_ms = Some(30_000);
        store.post(&alice_auth, dibs).unwrap();

        let bob_dibs = advisory_guard
            .may_write(&engine_file, bob.handle())
            .unwrap();
        assert_eq!(bob_dibs.outcome, WriteGuardOutcome::Deny);
        assert!(bob_dibs.is_denied());
        assert!(!bob_dibs.is_hard_stop());
        assert!(bob_dibs.block_reasons.iter().any(|reason| matches!(
            reason,
            WriteBlockReason::BlockedByDibs { holder, .. } if holder == alice.handle()
        )));

        let alice_dibs = advisory_guard
            .may_write(&engine_file, alice.handle())
            .unwrap();
        assert_eq!(alice_dibs.outcome, WriteGuardOutcome::Allow);

        now_ms.fetch_add(30_001, Ordering::SeqCst);
        let expired_dibs = advisory_guard
            .may_write(&engine_file, bob.handle())
            .unwrap();
        assert_eq!(expired_dibs.outcome, WriteGuardOutcome::Allow);

        // 3. Active foreign CONCERN -> Warn (advisory) in default mode, Deny in RequireGrant mode.
        let mut concern = PostRequest::new(thread.id, PostType::Concern, "Config schema changing");
        concern.symbol = Some("path:src/config.rs".to_owned());
        concern.ttl_ms = Some(60_000);
        concern.reason = Some("Coordinate before editing config.rs".to_owned());
        store.post(&alice_auth, concern).unwrap();

        let warn_decision = advisory_guard
            .may_write(&config_file, bob.handle())
            .unwrap();
        assert_eq!(warn_decision.outcome, WriteGuardOutcome::Warn);
        assert!(warn_decision.is_allowed());
        assert!(warn_decision.is_warned());
        assert_eq!(warn_decision.warnings.len(), 1);
        assert_eq!(warn_decision.warnings[0].holder, alice.handle());
        assert_eq!(
            warn_decision.warnings[0].reason,
            "Coordinate before editing config.rs"
        );

        let strict_decision = strict_guard.may_write(&config_file, bob.handle()).unwrap();
        assert_eq!(strict_decision.outcome, WriteGuardOutcome::Deny);
        assert!(
            strict_decision
                .block_reasons
                .iter()
                .any(|reason| matches!(reason, WriteBlockReason::BlockedByConcern { .. }))
        );

        // Concern author itself receives Allow with zero warnings.
        let own_concern = advisory_guard
            .may_write(&config_file, alice.handle())
            .unwrap();
        assert_eq!(own_concern.outcome, WriteGuardOutcome::Allow);

        // 4. Active HALT on root ancestor board cascades as a hard stop onto child project board.
        let root_thread = store.new_thread(&mod_auth, "Emergency incident").unwrap();
        let mut halt = PostRequest::new(root_thread.id, PostType::Halt, "Freeze all writes");
        halt.reason = Some("Critical regression under investigation".to_owned());
        store.post(&mod_auth, halt).unwrap();

        let halted_decision = advisory_guard
            .may_write(&engine_file, bob.handle())
            .unwrap();
        assert_eq!(halted_decision.outcome, WriteGuardOutcome::Deny);
        assert!(halted_decision.is_hard_stop());
        assert!(
            halted_decision
                .block_reasons
                .iter()
                .any(|reason| matches!(reason, WriteBlockReason::BlockedByHalt { .. }))
        );

        // Moderator UNHALT lifts the hard stop.
        store
            .post(
                &mod_auth,
                PostRequest::new(root_thread.id, PostType::Unhalt, "Incident resolved"),
            )
            .unwrap();
        let unhalted = advisory_guard
            .may_write(&engine_file, bob.handle())
            .unwrap();
        assert_eq!(unhalted.outcome, WriteGuardOutcome::Allow);

        // Empty caller tripcode fails closed.
        assert!(matches!(
            advisory_guard.may_write(&engine_file, "   "),
            Err(BoardError::InvalidArgument(_))
        ));

        // Authenticated convenience helper verifies credentials and evaluates write gate.
        let authed = advisory_guard
            .may_write_authenticated(&engine_file, &bob_auth)
            .unwrap();
        assert_eq!(authed.outcome, WriteGuardOutcome::Allow);
    }
}

#[test]
fn a_claim_on_one_file_blocks_only_that_file_and_only_for_others() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = AgentCredentials::from_seed("alice", "claim-alice").unwrap();
    let bob = AgentCredentials::from_seed("bob", "claim-bob").unwrap();
    let alice_auth: AgentAuth = alice.clone().into();
    let store = BoardStore::open(BoardStoreConfig::for_workspace(tmp.path())).unwrap();
    let thread = store.new_thread(&alice_auth, "Claims").unwrap().id;
    let guard =
        BoardWriteGuard::new(store.clone()).with_concern_mode(ConcernEnforcementMode::RequireGrant);
    let may = |target: &str, agent: &AgentCredentials| {
        guard.may_write(target, agent.handle()).unwrap().allowed
    };
    let post = |post_type: PostType| {
        let mut request = PostRequest::new(thread, post_type, "src/a.rs");
        request.symbol = Some("path:src/a.rs".to_owned());
        request.reason = Some("in work".to_owned());
        store.post(&alice_auth, request).unwrap();
    };

    post(PostType::Dibs);
    assert!(may("src/a.rs", &alice));
    assert!(!may("src/a.rs", &bob));
    assert!(may("src/b.rs", &bob));
    // A tool that names no file, such as a shell or a search.
    assert!(may("board:*", &bob));

    post(PostType::DropDibs);
    assert!(may("src/a.rs", &bob));

    post(PostType::Concern);
    post(PostType::Halt);
    assert!(!may("src/a.rs", &alice));
    assert!(may("board:*", &bob));
}

#[test]
fn a_halt_of_an_agent_ends_by_itself_or_when_that_agent_lifts_it() {
    let tmp = tempfile::tempdir().unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_800_000_000_000));
    let clock = Arc::clone(&now_ms);
    let moderator = AgentCredentials::from_seed("mod", "halt-mod").unwrap();
    let alice = AgentCredentials::from_seed("alice", "halt-alice").unwrap();
    let bob = AgentCredentials::from_seed("bob", "halt-bob").unwrap();
    let config = BoardStoreConfig::for_workspace(tmp.path())
        .with_moderator(&moderator)
        .with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
    let store = BoardStore::open(config).unwrap();
    let thread = store.new_thread(&alice.clone().into(), "Stops").unwrap().id;
    let guard = BoardWriteGuard::new(store.clone());
    let is_stopped = || !guard.may_write("board:*", bob.handle()).unwrap().allowed;
    let post = |agent: &AgentCredentials, post_type: PostType, ttl_ms: Option<u64>| {
        let mut request = PostRequest::new(thread, post_type, "Everything");
        request.ttl_ms = ttl_ms;
        store.post(&agent.clone().into(), request)
    };

    post(&alice, PostType::Halt, None).unwrap();
    assert!(is_stopped());
    assert!(matches!(
        post(&bob, PostType::Unhalt, None),
        Err(BoardError::PermissionDenied(_))
    ));
    post(&alice, PostType::Unhalt, None).unwrap();
    assert!(!is_stopped());

    post(&alice, PostType::Halt, None).unwrap();
    now_ms.fetch_add(DEFAULT_HALT_TTL_MS, Ordering::SeqCst);
    assert!(!is_stopped());
    assert!(matches!(
        post(&alice, PostType::Halt, Some(u64::MAX)),
        Err(BoardError::InvalidArgument(_))
    ));

    // An agent cannot lift the stop of a moderator together with its own.
    post(&moderator, PostType::Halt, None).unwrap();
    post(&alice, PostType::Halt, None).unwrap();
    post(&alice, PostType::Unhalt, None).unwrap();
    now_ms.fetch_add(10 * DEFAULT_HALT_TTL_MS, Ordering::SeqCst);
    assert!(is_stopped());
    post(&moderator, PostType::Unhalt, None).unwrap();
    assert!(!is_stopped());
}

#[test]
fn only_a_beads_sync_asks_to_start_git() {
    let tool = BeadsToolExecutor::new("unused");
    let starts_git = |op: &str| {
        let needed = tool.invocation_capabilities(&json!({ "op": op })).unwrap();
        needed
            .iter()
            .any(|capability| matches!(capability, CapabilitySpec::ProcessSpawn { .. }))
    };
    assert!(starts_git("sync"));
    assert!(!starts_git("list"));
    assert!(tool.invocation_capabilities(&json!({})).is_err());
}

#[tokio::test]
async fn beads_of_another_program_are_neither_a_reason_to_fail_nor_lost() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, clone_a, clone_b) = init_local_git_pair(tmp.path());
    let foreign = [
        json!({ "id": "bd-2", "title": "Waits", "status": "blocked" }),
        json!({ "id": "bd-3", "title": "Merge", "status": "open", "issue_type": "gate" }),
        json!({ "id": "bd-4", "title": "x".repeat(10_000), "status": "open" }),
        json!({ "id": "bd-5", "title": "Gone", "status": "tombstone" }),
    ];
    let known = json!({
        "id": "bd-1", "title": "Known", "status": "open", "labels": ["ui"],
        "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"
    });
    let mut file = format!("{known}\n");
    for issue in &foreign {
        file.push_str(&issue.to_string());
        file.push('\n');
    }
    let has_everything = |text: &str| {
        foreign
            .iter()
            .all(|issue| text.contains(&issue.to_string()))
            && text.contains("\"labels\":[\"ui\"]")
    };

    // The project shares the file through the branch that OMS also syncs with.
    git(&clone_a, &["checkout", "--orphan", "oms-beads"]);
    git(&clone_a, &["rm", "-r", "--force", "."]);
    fs::create_dir_all(clone_a.join(".beads")).unwrap();
    fs::write(clone_a.join(".beads/issues.jsonl"), &file).unwrap();
    git(&clone_a, &["add", ".beads/issues.jsonl"]);
    git(&clone_a, &["commit", "-m", "issues of another program"]);
    git(&clone_a, &["push", "origin", "oms-beads"]);

    let init = BeadsToolExecutor::new(&clone_a)
        .execute(
            tool_invocation(1, BEADS_TOOL_ID, json!({ "op": "init" })),
            tool_ctx(1),
        )
        .await
        .unwrap();
    assert_eq!(init.details_json["warnings"].as_array().unwrap().len(), 3);
    let repo_a = BeadsRepository::open(&clone_a).unwrap();
    assert_eq!(repo_a.stats().unwrap().total, 1);
    repo_a.export_jsonl().unwrap();
    let exported = fs::read_to_string(clone_a.join(".beads/issues.jsonl")).unwrap();
    assert!(has_everything(&exported), "{exported}");

    let repo_b = BeadsRepository::initialize(&clone_b, Some("bd")).unwrap();
    repo_b
        .create(CreateIssueInput::new("Written by OMS", "bob"))
        .unwrap();
    let report = repo_b.sync(&BeadsSyncOptions::default()).unwrap();
    assert!(report.pushed);
    assert_eq!(report.merge.issues_skipped, 3);
    let pushed = git(&bare, &["show", "oms-beads:.beads/issues.jsonl"]);
    let local = fs::read_to_string(clone_b.join(".beads/issues.jsonl")).unwrap();
    assert!(has_everything(&pushed), "{pushed}");
    assert!(has_everything(&local), "{local}");
    assert!(!repo_b.sync(&BeadsSyncOptions::default()).unwrap().pushed);
}
