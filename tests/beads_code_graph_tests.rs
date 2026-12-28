//! Behavior-named integration and security tests for the Beads workspace code-graph index.

#![forbid(unsafe_code)]

use std::{
    fmt::Write as _,
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, FsConstraints, LogicalCallId, RelativeResourcePath,
    ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, SdkError, ToolExecutionContext,
};
use oms_tool_board::{
    BEADS_DIR_NAME, BEADS_TOOL_ID, BeadsCodeGraphIndexer, BeadsCodeGraphStore, BeadsToolExecutor,
    CODE_GRAPH_DATABASE_FILE, CodeGraphConfig, CodeGraphError, CodeGraphMode, CodeGraphQuery,
    CodeGraphQueryKind, CodeGraphSymbolKind, ToolExecutor,
    beads::{
        BEADS_WORKSPACE_ROOT_HANDLE,
        code_graph::{
            HARD_MAX_EDGES_PER_FILE, HARD_MAX_FILE_BYTES, HARD_MAX_FILES, HARD_MAX_QUERY_RESULTS,
            HARD_MAX_SYMBOLS_PER_FILE, INDEX_BATCH_SIZE, MIN_CODE_GRAPH_WRITE_BUDGET_BYTES,
        },
    },
};
use serde_json::json;

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in code-graph test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn make_invocation(
    call_id: u64,
    args: serde_json::Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: BEADS_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities,
    }
}

fn full_workspace_caps() -> Vec<CapabilitySpec> {
    let root = ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).unwrap();
    vec![
        CapabilitySpec::FsRead {
            root_handle: root.clone(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: None,
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        },
        CapabilitySpec::FsWrite {
            root_handle: root,
            subpath: None,
            max_write_bytes: Some(16 * 1024 * 1024),
        },
    ]
}

fn read_only_workspace_caps() -> Vec<CapabilitySpec> {
    let root = ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).unwrap();
    vec![CapabilitySpec::FsRead {
        root_handle: root,
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }]
}

fn write_workspace_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

#[test]
fn incremental_code_graph_indexes_skips_mtime_and_hash_prunes_deleted_and_queries() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();

    // Unindexed workspace read-only open returns None and creates nothing on disk.
    assert!(BeadsCodeGraphStore::open_readonly(&ws).unwrap().is_none());
    assert!(!ws.join(BEADS_DIR_NAME).exists());

    write_workspace_file(
        &ws,
        "src/lib.rs",
        "mod engine;\nuse std::collections::BTreeMap;\npub struct WorkspaceIndex {}\npub fn build_graph() {}\n",
    );
    write_workspace_file(
        &ws,
        "src/engine.rs",
        "use crate::WorkspaceIndex;\npub trait GraphWalker {}\npub enum WalkOutcome { Done }\n",
    );
    write_workspace_file(
        &ws,
        "web/app.ts",
        "import { render } from \"./ui\";\nexport class DashboardView {}\nexport function bootApp() {}\n",
    );
    write_workspace_file(
        &ws,
        "scripts/helper.py",
        "from pathlib import Path\nclass RepoScanner:\n    pass\ndef scan_tree():\n    pass\n",
    );
    write_workspace_file(&ws, "assets/blob.bin", "\0\x01\x02binary-data");

    // Start clock well ahead of file mtimes so subsequent runs exercise racy-clean mtime skip.
    let now_ms = Arc::new(AtomicU64::new(4_102_444_800_000)); // year 2100 UTC
    let clock_ref = Arc::clone(&now_ms);

    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let indexer = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));

    // 1. Initial full population.
    let first = indexer.index().unwrap();
    assert_eq!(first.mode, CodeGraphMode::Incremental);
    assert_eq!(first.files_scanned, 5);
    assert_eq!(first.files_added, 5);
    assert_eq!(first.files_changed, 0);
    assert_eq!(first.files_removed, 0);
    assert_eq!(first.files_skipped_mtime, 0);
    assert_eq!(first.files_skipped_hash, 0);
    assert!(!first.partial_coverage);
    assert!(first.symbols_indexed >= 7);
    assert!(first.edges_indexed >= 4);

    // `.beads/.gitignore` ignores `oms-graph.sqlite*`, and `.beads/` itself is never indexed.
    let gitignore = fs::read_to_string(ws.join(BEADS_DIR_NAME).join(".gitignore")).unwrap();
    assert!(gitignore.contains("oms-graph.sqlite*"));
    assert!(
        store
            .files()
            .unwrap()
            .iter()
            .all(|file| !file.path.starts_with(".beads"))
    );

    // Binary file is hashed & indexed with 0 symbols/edges.
    let bin_file = store.file("assets/blob.bin").unwrap().unwrap();
    assert!(bin_file.content_hash.is_some());
    assert_eq!(store.symbols_for_file("assets/blob.bin").unwrap().len(), 0);

    // Relative module/import resolution works cleanly.
    let lib_edges = store.edges_for_file("src/lib.rs").unwrap();
    assert!(
        lib_edges.iter().any(|edge| edge.target == "engine"
            && edge.resolved_path.as_deref() == Some("src/engine.rs"))
    );
    let ts_edges = store.edges_for_file("web/app.ts").unwrap();
    assert!(
        ts_edges
            .iter()
            .any(|edge| edge.target == "./ui" && edge.resolved_path.as_deref() == Some("web/ui"))
    );

    // 2. Second run with unchanged mtimes skips all 5 files via fast mtime path (zero reads).
    now_ms.fetch_add(5_000, Ordering::SeqCst);
    let second = indexer.index().unwrap();
    assert_eq!(second.files_scanned, 5);
    assert_eq!(second.files_added, 0);
    assert_eq!(second.files_changed, 0);
    assert_eq!(second.files_removed, 0);
    assert_eq!(second.files_skipped_mtime, 5);
    assert_eq!(second.files_skipped_hash, 0);

    // 3. Rewrite identical bytes after resetting last_indexed_unix_secs to 0 (forces hash path,
    //    simulating a touched file with unchanged SHA-256 content).
    store.set_meta(&[("last_indexed_unix_secs", "0")]).unwrap();
    now_ms.fetch_add(5_000, Ordering::SeqCst);
    let third = indexer.index().unwrap();
    assert_eq!(third.files_scanned, 5);
    assert_eq!(third.files_added, 0);
    assert_eq!(third.files_changed, 0);
    assert_eq!(third.files_removed, 0);
    assert_eq!(third.files_skipped_mtime, 0);
    assert_eq!(third.files_skipped_hash, 5);

    // 4. Modify one file, add one file, delete one file -> incremental update + pruning.
    write_workspace_file(
        &ws,
        "src/engine.rs",
        "use crate::WorkspaceIndex;\npub trait GraphWalkerV2 {}\npub fn run_walker() {}\n",
    );
    write_workspace_file(
        &ws,
        "cmd/main.go",
        "package main\nimport \"fmt\"\nfunc MainEntry() {}\n",
    );
    fs::remove_file(ws.join("scripts/helper.py")).unwrap();
    // Make `src/engine.rs` detectable even if edited in the same second by clearing racy cutoff.
    store.set_meta(&[("last_indexed_unix_secs", "0")]).unwrap();
    now_ms.fetch_add(5_000, Ordering::SeqCst);

    let fourth = indexer.index().unwrap();
    assert_eq!(fourth.files_added, 1);
    assert_eq!(fourth.files_changed, 1);
    assert_eq!(fourth.files_removed, 1);
    assert!(store.file("scripts/helper.py").unwrap().is_none());
    assert!(store.file("cmd/main.go").unwrap().is_some());

    // Deleted file's symbols and edges were cascade-pruned.
    let pruned_query = store
        .query(
            &CodeGraphQuery {
                query: "RepoScanner".to_owned(),
                kind: CodeGraphQueryKind::Symbol,
                ..Default::default()
            },
            50,
            &[],
        )
        .unwrap();
    assert_eq!(pruned_query.symbols.len(), 0);

    // Updated file's old symbol was replaced by new symbol.
    let new_sym = store
        .query(
            &CodeGraphQuery {
                query: "GraphWalkerV2".to_owned(),
                kind: CodeGraphQueryKind::Symbol,
                language: Some("rust".to_owned()),
                ..Default::default()
            },
            50,
            &[],
        )
        .unwrap();
    assert_eq!(new_sym.symbols.len(), 1);
    assert_eq!(new_sym.symbols[0].kind, CodeGraphSymbolKind::Trait);
    assert_eq!(new_sym.symbols[0].file_path, "src/engine.rs");

    // Import query finds Go and Rust imports cleanly.
    let import_hits = store
        .query(
            &CodeGraphQuery {
                query: "WorkspaceIndex".to_owned(),
                kind: CodeGraphQueryKind::Import,
                ..Default::default()
            },
            50,
            &[],
        )
        .unwrap();
    assert_eq!(import_hits.edges.len(), 1);
    assert_eq!(import_hits.edges[0].source_path, "src/engine.rs");

    // Forced full mode re-extracts all 5 current files without skipping.
    let full_indexer = BeadsCodeGraphIndexer::new(
        store.clone(),
        CodeGraphConfig::default().with_force_full(true),
    )
    .unwrap();
    let full_report = full_indexer.index().unwrap();
    assert_eq!(full_report.mode, CodeGraphMode::Full);
    assert_eq!(full_report.files_scanned, 5);
    assert_eq!(full_report.files_changed, 5);
    assert_eq!(full_report.files_skipped_mtime, 0);
    assert_eq!(full_report.files_skipped_hash, 0);

    // Read-only store opens cleanly and reports accurate status.
    let ro_store = BeadsCodeGraphStore::open_readonly(&ws).unwrap().unwrap();
    let status = ro_store.status(None, &[]).unwrap();
    assert!(status.indexed);
    assert_eq!(status.total_files, 5);
    assert!(status.total_symbols >= 6);
    assert!(status.total_edges >= 4);
    assert_eq!(status.languages.get("rust"), Some(&2));
    assert_eq!(status.languages.get("go"), Some(&1));
}

#[cfg(unix)]
#[test]
fn confined_code_graph_indexer_never_follows_escaping_file_or_dir_symlinks() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let outside = tmp.path().join("outside-secrets");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();

    write_workspace_file(&ws, "src/safe.rs", "pub fn safe_entry() {}\n");
    fs::write(outside.join("secret.rs"), "pub fn leaked_secret_fn() {}\n").unwrap();
    fs::create_dir_all(outside.join("nested")).unwrap();
    fs::write(
        outside.join("nested/vault.rs"),
        "pub struct VaultSecretKey {}\n",
    )
    .unwrap();

    symlink(outside.join("secret.rs"), ws.join("src/link_secret.rs")).unwrap();
    symlink(outside.join("nested"), ws.join("src/link_dir")).unwrap();

    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let indexer = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default()).unwrap();
    let report = indexer.index().unwrap();

    assert_eq!(report.files_scanned, 1);
    assert!(
        report.symlinks_skipped >= 2,
        "expected both file and dir symlinks skipped, got {}",
        report.symlinks_skipped
    );

    let all_files = store.files().unwrap();
    assert_eq!(all_files.len(), 1);
    assert_eq!(all_files[0].path, "src/safe.rs");

    let leak_query = store
        .query(
            &CodeGraphQuery {
                query: "Secret".to_owned(),
                kind: CodeGraphQueryKind::All,
                ..Default::default()
            },
            50,
            &[],
        )
        .unwrap();
    assert_eq!(leak_query.symbols.len(), 0);
    assert_eq!(leak_query.files.len(), 0);

    // Starting a walk directly on a symlinked subpath also fails closed.
    let sub_indexer = BeadsCodeGraphIndexer::new(
        store,
        CodeGraphConfig::default().with_subpath("src/link_dir"),
    )
    .unwrap();
    assert!(matches!(
        sub_indexer.index(),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
}

#[cfg(unix)]
#[test]
fn code_graph_store_enforces_nofollow_sidecars_hardening_and_macos_var_ancestor_symlink() {
    use std::os::unix::fs::{MetadataExt, symlink};

    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();

    // 1. Simulate macOS `/var -> /private/var` ancestor symlink above workspace root.
    let real_private_var = tmp.path().join("private_var");
    let real_ws = real_private_var.join("project");
    fs::create_dir_all(&real_ws).unwrap();
    write_workspace_file(&real_ws, "src/main.rs", "pub fn ancestor_ok() {}\n");

    let var_symlink = tmp.path().join("var_alias");
    symlink(&real_private_var, &var_symlink).unwrap();
    let aliased_ws = var_symlink.join("project");

    let store = BeadsCodeGraphStore::open(&aliased_ws).unwrap();
    let indexer = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default()).unwrap();
    let report = indexer.index().unwrap();
    assert_eq!(report.files_added, 1);

    // Verify hardened owner-only 0600 mode on SQLite DB file.
    let db_path = real_ws.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE);
    let mode = fs::symlink_metadata(&db_path).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600, "code-graph sqlite db must be hardened to 0600");

    // Read-only open through the same `/var`-like ancestor symlink succeeds cleanly.
    let ro = BeadsCodeGraphStore::open_readonly(&aliased_ws)
        .unwrap()
        .unwrap();
    assert_eq!(ro.status(None, &[]).unwrap().total_files, 1);
    drop(ro);
    drop(store);

    // 2. Symlinked `.beads` directory inside workspace fails closed without creating external files.
    let ws_beads_link = tmp.path().join("ws-beads-link");
    let ext_beads = outside.join("ext-beads");
    fs::create_dir_all(&ws_beads_link).unwrap();
    fs::create_dir_all(&ext_beads).unwrap();
    symlink(&ext_beads, ws_beads_link.join(BEADS_DIR_NAME)).unwrap();
    assert!(matches!(
        BeadsCodeGraphStore::open(&ws_beads_link),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        BeadsCodeGraphStore::open_readonly(&ws_beads_link),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(!ext_beads.join(CODE_GRAPH_DATABASE_FILE).exists());

    // 3. Dangling and existing-target symlinked `.beads/oms-graph.sqlite` fail closed.
    let ws_db_link = tmp.path().join("ws-db-link");
    fs::create_dir_all(ws_db_link.join(BEADS_DIR_NAME)).unwrap();
    let victim_db = outside.join("victim-graph.sqlite");
    fs::write(&victim_db, "preserve-me\n").unwrap();
    symlink(
        &victim_db,
        ws_db_link
            .join(BEADS_DIR_NAME)
            .join(CODE_GRAPH_DATABASE_FILE),
    )
    .unwrap();
    assert!(matches!(
        BeadsCodeGraphStore::open(&ws_db_link),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        BeadsCodeGraphStore::open_readonly(&ws_db_link),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert_eq!(fs::read_to_string(&victim_db).unwrap(), "preserve-me\n");

    // 4. Symlinked `-wal`, `-shm`, and `-journal` sidecars fail closed on open & open_readonly.
    for suffix in ["-wal", "-shm", "-journal"] {
        let victim = outside.join(format!("sidecar-victim{suffix}"));
        fs::write(&victim, "keep-sidecar-victim\n").unwrap();
        let sidecar = real_ws
            .join(BEADS_DIR_NAME)
            .join(format!("{CODE_GRAPH_DATABASE_FILE}{suffix}"));
        if fs::symlink_metadata(&sidecar).is_ok() {
            fs::remove_file(&sidecar).unwrap();
        }
        symlink(&victim, &sidecar).unwrap();
        assert!(
            matches!(
                BeadsCodeGraphStore::open(&real_ws),
                Err(CodeGraphError::SymlinkRejected(_))
            ),
            "open must reject symlinked `{suffix}` sidecar"
        );
        assert!(
            matches!(
                BeadsCodeGraphStore::open_readonly(&real_ws),
                Err(CodeGraphError::SymlinkRejected(_))
            ),
            "open_readonly must reject symlinked `{suffix}` sidecar"
        );
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "keep-sidecar-victim\n"
        );
        fs::remove_file(&sidecar).unwrap();
    }
}

#[tokio::test]
async fn beads_index_op_enforces_r13_capabilities_fail_closed_across_modes_and_constraints() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(&ws, "src/public.rs", "pub fn public_api() {}\n");
    write_workspace_file(&ws, "src/nested/deep.rs", "pub fn deep_nested_api() {}\n");
    write_workspace_file(&ws, "src/large.rs", &"a".repeat(256));
    write_workspace_file(&ws, "secrets/vault.rs", "pub fn private_vault() {}\n");

    let tool = BeadsToolExecutor::new(&ws);

    // 0. `invocation_capabilities` declares FsRead+FsWrite (no ProcessSpawn) for write modes
    //    and ONLY FsRead for read-only status/query modes.
    let write_caps_decl = tool
        .invocation_capabilities(&json!({ "op": "index", "mode": "incremental" }))
        .unwrap();
    assert!(
        write_caps_decl
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::FsRead { .. }))
    );
    assert!(
        write_caps_decl
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::FsWrite { .. }))
    );
    assert!(
        !write_caps_decl
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::ProcessSpawn { .. }))
    );

    for ro_mode in ["status", "query", "symbols", "imports"] {
        let ro_decl = tool
            .invocation_capabilities(&json!({ "op": "index", "mode": ro_mode }))
            .unwrap();
        assert!(
            ro_decl
                .iter()
                .any(|cap| matches!(cap, CapabilitySpec::FsRead { .. }))
        );
        assert!(
            !ro_decl
                .iter()
                .any(|cap| matches!(cap, CapabilitySpec::FsWrite { .. }))
        );
    }

    // 1. Empty `granted_capabilities` MUST fail closed with `SdkError::CapabilityDenied` for ALL modes.
    for (idx, mode) in ["incremental", "full", "status", "query"]
        .iter()
        .enumerate()
    {
        let res = tool
            .execute(
                make_invocation(
                    idx as u64 + 1,
                    json!({ "op": "index", "mode": mode }),
                    vec![],
                ),
                make_ctx(idx as u64 + 1),
            )
            .await;
        assert!(
            matches!(res, Err(SdkError::CapabilityDenied(_))),
            "empty grants must deny mode `{mode}`, got {res:?}"
        );
    }

    // 2. Wrong `root_handle` fails closed.
    let wrong_root = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("different-root").unwrap(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];
    assert!(matches!(
        tool.execute(
            make_invocation(10, json!({ "op": "index", "mode": "status" }), wrong_root),
            make_ctx(10)
        )
        .await,
        Err(SdkError::CapabilityDenied(_))
    ));

    // 3. Read-only `FsRead` allows `status` & `query` (without creating `.beads`), but denies writes.
    let ro_status = tool
        .execute(
            make_invocation(
                11,
                json!({ "op": "index", "mode": "status" }),
                read_only_workspace_caps(),
            ),
            make_ctx(11),
        )
        .await
        .unwrap();
    assert_eq!(ro_status.details_json["status"]["indexed"], json!(false));
    assert!(!ws.join(BEADS_DIR_NAME).exists());

    for write_mode in ["incremental", "full"] {
        let denied = tool
            .execute(
                make_invocation(
                    12,
                    json!({ "op": "index", "mode": write_mode }),
                    read_only_workspace_caps(),
                ),
                make_ctx(12),
            )
            .await;
        assert!(
            matches!(denied, Err(SdkError::CapabilityDenied(_))),
            "read-only grant must deny `{write_mode}`, got {denied:?}"
        );
    }

    // 4. `FsWrite` scoped to `src` (not covering `.beads`) denies write indexing.
    let root_handle = ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).unwrap();
    let bad_write_subpath_caps = vec![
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
            root_handle: root_handle.clone(),
            subpath: Some(RelativeResourcePath::parse("src").unwrap()),
            max_write_bytes: Some(1024 * 1024),
        },
    ];
    assert!(matches!(
        tool.execute(
            make_invocation(
                13,
                json!({ "op": "index", "mode": "incremental" }),
                bad_write_subpath_caps
            ),
            make_ctx(13)
        )
        .await,
        Err(SdkError::CapabilityDenied(_))
    ));

    // 5. Narrow `FsRead` subpath (`src`) + `.beads` `FsWrite` + `max_read_bytes: Some(64)`:
    let narrow_caps = vec![
        CapabilitySpec::FsRead {
            root_handle: root_handle.clone(),
            subpath: Some(RelativeResourcePath::parse("src").unwrap()),
            constraints: FsConstraints {
                max_read_bytes: Some(64),
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        },
        CapabilitySpec::FsWrite {
            root_handle: root_handle.clone(),
            subpath: Some(RelativeResourcePath::parse(BEADS_DIR_NAME).unwrap()),
            max_write_bytes: Some(1024 * 1024),
        },
    ];

    // 5a. Whole-workspace index or out-of-scope subpath fails closed.
    assert!(matches!(
        tool.execute(
            make_invocation(14, json!({ "op": "index" }), narrow_caps.clone()),
            make_ctx(14)
        )
        .await,
        Err(SdkError::CapabilityDenied(_))
    ));
    assert!(matches!(
        tool.execute(
            make_invocation(
                15,
                json!({ "op": "index", "subpath": "secrets" }),
                narrow_caps.clone()
            ),
            make_ctx(15)
        )
        .await,
        Err(SdkError::CapabilityDenied(_))
    ));

    // 5b. Requesting `max_file_bytes` above `FsConstraints::max_read_bytes` (64) fails closed.
    assert!(matches!(
        tool.execute(
            make_invocation(
                16,
                json!({ "op": "index", "subpath": "src", "max_file_bytes": 128 }),
                narrow_caps.clone()
            ),
            make_ctx(16)
        )
        .await,
        Err(SdkError::CapabilityDenied(_))
    ));

    // 5c. In-scope subpath `src` succeeds and clamps reads to 64 bytes (`src/large.rs` oversized).
    let ok_narrow = tool
        .execute(
            make_invocation(
                17,
                json!({ "op": "index", "subpath": "src" }),
                narrow_caps.clone(),
            ),
            make_ctx(17),
        )
        .await
        .unwrap();
    assert_eq!(ok_narrow.details_json["report"]["files_scanned"], json!(3));
    assert_eq!(
        ok_narrow.details_json["report"]["files_skipped_oversized"],
        json!(1)
    );

    // 6. Full workspace index succeeds, then narrow read-only query cannot read `secrets/` or
    //    nested subdirectories when `allow_subdirectories == false`.
    let full_out = tool
        .execute(
            make_invocation(18, json!({ "op": "index" }), full_workspace_caps()),
            make_ctx(18),
        )
        .await
        .unwrap();
    assert_eq!(full_out.details_json["report"]["files_scanned"], json!(4));

    // 6a. `allow_list_dir: false` MUST fail closed on EVERY read-only mode (`status`, `query`,
    //     `symbols`, `imports`, `files`) so directory-listing denials cannot be bypassed.
    let no_list_ro_caps = vec![CapabilitySpec::FsRead {
        root_handle: root_handle.clone(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];
    for (idx, ro_mode) in ["status", "query", "symbols", "imports", "files"]
        .iter()
        .enumerate()
    {
        let res = tool
            .execute(
                make_invocation(
                    30 + (idx as u64),
                    json!({ "op": "index", "mode": ro_mode }),
                    no_list_ro_caps.clone(),
                ),
                make_ctx(30 + (idx as u64)),
            )
            .await;
        assert!(
            matches!(res, Err(SdkError::CapabilityDenied(_))),
            "allow_list_dir: false must deny read-only mode `{ro_mode}`, got {res:?}"
        );
    }

    let narrow_ro_src = vec![CapabilitySpec::FsRead {
        root_handle,
        subpath: Some(RelativeResourcePath::parse("src").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(1024),
            allow_list_dir: true,
            allow_subdirectories: false,
            allowed_extensions: Vec::new(),
        },
    }];
    // Query without subpath (whole workspace) or for `secrets` is denied.
    assert!(matches!(
        tool.execute(
            make_invocation(
                19,
                json!({ "op": "index", "mode": "query", "query": "vault" }),
                narrow_ro_src.clone()
            ),
            make_ctx(19)
        )
        .await,
        Err(SdkError::CapabilityDenied(_))
    ));
    assert!(matches!(
        tool.execute(
            make_invocation(
                20,
                json!({ "op": "index", "mode": "query", "subpath": "secrets", "query": "vault" }),
                narrow_ro_src.clone()
            ),
            make_ctx(20)
        )
        .await,
        Err(SdkError::CapabilityDenied(_))
    ));
    // Query scoped to `src` succeeds and only returns direct `src/` entries (hiding `src/nested/deep.rs`
    // because `allow_subdirectories == false`).
    let src_query = tool
        .execute(
            make_invocation(
                21,
                json!({ "op": "index", "mode": "query", "subpath": "src", "query": "public_api" }),
                narrow_ro_src.clone(),
            ),
            make_ctx(21),
        )
        .await
        .unwrap();
    assert_eq!(
        src_query.details_json["result"]["symbols"][0]["name"],
        json!("public_api")
    );
    let deep_query = tool
        .execute(
            make_invocation(
                22,
                json!({ "op": "index", "mode": "query", "subpath": "src", "query": "deep_nested_api" }),
                narrow_ro_src,
            ),
            make_ctx(22),
        )
        .await
        .unwrap();
    assert_eq!(deep_query.details_json["result"]["symbols"], json!([]));
}

#[test]
fn code_graph_enforces_hard_preallocation_caps_and_partial_coverage_safety() {
    // Config validation rejects zero and over-cap values fail-closed (`CS-37`).
    assert!(matches!(
        CodeGraphConfig::default().with_max_files(0).validate(),
        Err(CodeGraphError::InvalidConfig(_))
    ));
    assert!(matches!(
        CodeGraphConfig::default()
            .with_max_files(HARD_MAX_FILES + 1)
            .validate(),
        Err(CodeGraphError::InvalidConfig(_))
    ));
    assert!(matches!(
        CodeGraphConfig::default()
            .with_max_file_bytes(HARD_MAX_FILE_BYTES + 1)
            .validate(),
        Err(CodeGraphError::InvalidConfig(_))
    ));
    assert!(matches!(
        CodeGraphConfig::default()
            .with_max_symbols_per_file(HARD_MAX_SYMBOLS_PER_FILE + 1)
            .validate(),
        Err(CodeGraphError::InvalidConfig(_))
    ));
    assert!(matches!(
        CodeGraphConfig::default()
            .with_max_edges_per_file(HARD_MAX_EDGES_PER_FILE + 1)
            .validate(),
        Err(CodeGraphError::InvalidConfig(_))
    ));
    assert!(matches!(
        CodeGraphConfig::default()
            .with_max_query_results(HARD_MAX_QUERY_RESULTS + 1)
            .validate(),
        Err(CodeGraphError::InvalidConfig(_))
    ));

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(
        &ws,
        "a.rs",
        "use alpha::one;\nuse beta::two;\nuse gamma::three;\npub fn f1() {}\npub fn f2() {}\npub fn f3() {}\n",
    );
    write_workspace_file(&ws, "b.rs", "pub fn b_fn() {}\n");
    write_workspace_file(&ws, "c.rs", &"x".repeat(512));

    let store = BeadsCodeGraphStore::open(&ws).unwrap();

    // 1. Index with tight per-file symbol/edge/byte caps (`max_file_bytes = 200`, `max_symbols = 2`, `max_edges = 2`).
    let cfg_per_file = CodeGraphConfig::default()
        .with_max_file_bytes(200)
        .with_max_symbols_per_file(2)
        .with_max_edges_per_file(2);
    let report = BeadsCodeGraphIndexer::new(store.clone(), cfg_per_file)
        .unwrap()
        .index()
        .unwrap();
    assert_eq!(report.files_scanned, 3);
    assert_eq!(report.files_skipped_oversized, 1);
    assert!(!report.partial_coverage);

    let file_a = store.file("a.rs").unwrap().unwrap();
    assert!(file_a.symbols_truncated);
    assert!(file_a.edges_truncated);
    assert_eq!(store.symbols_for_file("a.rs").unwrap().len(), 2);
    assert_eq!(store.edges_for_file("a.rs").unwrap().len(), 2);

    let file_c = store.file("c.rs").unwrap().unwrap();
    assert!(file_c.oversized);
    assert!(file_c.content_hash.is_none());

    // 2. Query result cap truncates cleanly.
    let capped_q = store
        .query(
            &CodeGraphQuery {
                query: String::new(),
                kind: CodeGraphQueryKind::Symbol,
                limit: Some(1),
                ..Default::default()
            },
            1,
            &[],
        )
        .unwrap();
    assert_eq!(capped_q.symbols.len(), 1);
    assert!(capped_q.truncated);

    // 3. `max_files = 1` produces `partial_coverage = true` and does NOT delete already-indexed files.
    let cfg_max_files = CodeGraphConfig::default().with_max_files(1);
    let partial = BeadsCodeGraphIndexer::new(store.clone(), cfg_max_files)
        .unwrap()
        .index()
        .unwrap();
    assert_eq!(partial.files_scanned, 1);
    assert!(partial.partial_coverage);
    assert_eq!(partial.files_removed, 0);
    assert_eq!(store.files().unwrap().len(), 3);
}

#[tokio::test]
async fn code_graph_sanitizes_terminal_escapes_and_bidi_controls_in_all_outputs() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");

    // Source containing ANSI CSI, OSC, APC, and Trojan-Source bidi override controls.
    let hostile_ts = concat!(
        "import \"./evil\x1b[31mred\x1b[0m\x1b]52;c;eA==\x07\u{202E}path\";\n",
        "export function safe_\u{202E}name() { /* \x1b_apc;break\x1b\\ */ }\n",
    );
    write_workspace_file(&ws, "src/hostile.ts", hostile_ts);

    // Filename containing Unicode bidi control (indexed, sanitized on every output) and
    // filename containing raw ANSI ESC (skipped with sanitized warning, never breaking indexing).
    write_workspace_file(
        &ws,
        "src/bidi\u{2066}file.rs",
        "pub fn bidi_named_symbol() {}\n",
    );
    #[cfg(unix)]
    write_workspace_file(
        &ws,
        "src/bad\x1b[31mname\u{2066}.rs",
        "pub fn clean_symbol() {}\n",
    );

    let tool = BeadsToolExecutor::new(&ws);
    let idx_out = tool
        .execute(
            make_invocation(1, json!({ "op": "index" }), full_workspace_caps()),
            make_ctx(1),
        )
        .await
        .unwrap();

    let query_out = tool
        .execute(
            make_invocation(
                2,
                json!({ "op": "index", "mode": "query", "query": "" }),
                read_only_workspace_caps(),
            ),
            make_ctx(2),
        )
        .await
        .unwrap();

    let status_out = tool
        .execute(
            make_invocation(
                3,
                json!({ "op": "index", "mode": "status" }),
                read_only_workspace_caps(),
            ),
            make_ctx(3),
        )
        .await
        .unwrap();

    for output in [&idx_out, &query_out, &status_out] {
        let mut blobs = vec![output.details_json.to_string()];
        for block in &output.content_blocks {
            if let ContentBlock::Text { text } = block {
                blobs.push(text.clone());
            }
        }
        for payload in blobs {
            assert!(
                !payload.contains('\x1b'),
                "output must not contain raw ESC: {payload:?}"
            );
            assert!(
                !payload.contains('\x07'),
                "output must not contain raw BEL: {payload:?}"
            );
            assert!(
                !payload.contains('\u{202E}') && !payload.contains('\u{2066}'),
                "output must not contain bidi override/isolate controls: {payload:?}"
            );
        }
    }

    // Verify sanitized import edge retained printable text without escape payloads,
    // and bidi-named file path was stripped cleanly in stored query outputs.
    let store = BeadsCodeGraphStore::open_readonly(&ws).unwrap().unwrap();
    let edges = store.edges_for_file("src/hostile.ts").unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].target, "./evilredpath");

    let bidi_query = store
        .query(
            &CodeGraphQuery {
                query: "bidi_named_symbol".to_owned(),
                kind: CodeGraphQueryKind::Symbol,
                ..Default::default()
            },
            10,
            &[],
        )
        .unwrap();
    assert_eq!(bidi_query.symbols.len(), 1);
    assert_eq!(bidi_query.symbols[0].file_path, "src/bidifile.rs");
}

#[tokio::test]
async fn code_graph_enforces_extension_and_traversal_constraints_and_recovers_stale_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(&ws, "src/lib.rs", "pub fn rust_only_fn() {}\n");
    write_workspace_file(&ws, "src/app.ts", "export function ts_only_fn() {}\n");

    let tool = BeadsToolExecutor::new(&ws);
    let root_handle = ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).unwrap();

    // 1. `allow_list_dir: false`, `allow_subdirectories: false` (depth > 1), `max_read_bytes: Some(0)`,
    //    and `max_write_bytes: Some(0)` all fail closed with `CapabilityDenied`.
    let denied_sets: Vec<Vec<CapabilitySpec>> = vec![
        vec![
            CapabilitySpec::FsRead {
                root_handle: root_handle.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: false,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            },
            CapabilitySpec::FsWrite {
                root_handle: root_handle.clone(),
                subpath: None,
                max_write_bytes: Some(1024 * 1024),
            },
        ],
        vec![
            CapabilitySpec::FsRead {
                root_handle: root_handle.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            },
            CapabilitySpec::FsWrite {
                root_handle: root_handle.clone(),
                subpath: None,
                max_write_bytes: Some(1024 * 1024),
            },
        ],
        vec![
            CapabilitySpec::FsRead {
                root_handle: root_handle.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(0),
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            },
            CapabilitySpec::FsWrite {
                root_handle: root_handle.clone(),
                subpath: None,
                max_write_bytes: Some(1024 * 1024),
            },
        ],
        vec![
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
                root_handle: root_handle.clone(),
                subpath: None,
                max_write_bytes: Some(0),
            },
        ],
    ];
    for (idx, caps) in denied_sets.into_iter().enumerate() {
        let res = tool
            .execute(
                make_invocation(idx as u64 + 1, json!({ "op": "index" }), caps),
                make_ctx(idx as u64 + 1),
            )
            .await;
        assert!(
            matches!(res, Err(SdkError::CapabilityDenied(_))),
            "denied set {idx} must fail closed, got {res:?}"
        );
    }

    // 2. `allowed_extensions: [".rs"]` restricts indexing and queries strictly to Rust files.
    let rs_only_caps = vec![
        CapabilitySpec::FsRead {
            root_handle: root_handle.clone(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: None,
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: vec![".rs".to_owned()],
            },
        },
        CapabilitySpec::FsWrite {
            root_handle,
            subpath: None,
            max_write_bytes: Some(1024 * 1024),
        },
    ];
    let rs_idx = tool
        .execute(
            make_invocation(10, json!({ "op": "index" }), rs_only_caps.clone()),
            make_ctx(10),
        )
        .await
        .unwrap();
    assert_eq!(rs_idx.details_json["report"]["files_scanned"], json!(1));
    assert_eq!(
        rs_idx.details_json["report"]["partial_coverage"],
        json!(true)
    );

    // 3. Stale-run abandonment & active-run conflict guard.
    let db_path = ws.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO index_runs (
                id, started_at, finished_at, heartbeat_at,
                files_scanned, files_changed, files_removed,
                files_skipped_mtime, files_skipped_hash, partial_coverage, aborted
             ) VALUES ('active-run', '2099-01-01T00:00:00.000Z', NULL, '2099-01-01T00:00:00.000Z',
                       0, 0, 0, 0, 0, 0, 0)",
            [],
        )
        .unwrap();
    }
    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let now_ms = Arc::new(AtomicU64::new(4_070_908_810_000)); // 2099-01-01T00:00:10Z (< 30s)
    let clock_ref = Arc::clone(&now_ms);
    let indexer = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));

    assert!(matches!(
        indexer.index(),
        Err(CodeGraphError::RunInProgress { .. })
    ));

    // Advance past 30s stale cutoff -> stale run is abandoned and indexing succeeds cleanly.
    now_ms.fetch_add(60_000, Ordering::SeqCst);
    let recovered = indexer.index().unwrap();
    assert_eq!(recovered.files_scanned, 2);
    let stale_run = store.run("active-run").unwrap().unwrap();
    assert!(stale_run.aborted);
    assert!(stale_run.finished_at.is_some());

    // 4. Symlinked `.beads/.gitignore` fails closed without modifying external victim.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let victim = tmp.path().join("victim-gitignore.txt");
        fs::write(&victim, "untouched\n").unwrap();
        let ws_gi = tmp.path().join("ws-gi");
        fs::create_dir_all(ws_gi.join(BEADS_DIR_NAME)).unwrap();
        symlink(&victim, ws_gi.join(BEADS_DIR_NAME).join(".gitignore")).unwrap();
        assert!(matches!(
            BeadsCodeGraphStore::open(&ws_gi),
            Err(CodeGraphError::SymlinkRejected(_))
        ));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched\n");
    }
}

#[test]
fn filtered_and_unreadable_directory_runs_preserve_existing_index_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(&ws, "src/lib.rs", "pub fn rust_keep() {}\n");
    write_workspace_file(&ws, "web/app.ts", "export function ts_keep() {}\n");
    write_workspace_file(&ws, "restricted/secret.rs", "pub fn locked_keep() {}\n");

    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let baseline = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .index()
        .unwrap();
    assert_eq!(baseline.files_added, 3);
    assert!(!baseline.partial_coverage);

    // 1. Filtered `include_patterns` run sets `partial_coverage = true` and preserves non-matching files.
    let include_run = BeadsCodeGraphIndexer::new(
        store.clone(),
        CodeGraphConfig::default().with_include_patterns(vec!["*.rs".to_owned()]),
    )
    .unwrap()
    .index()
    .unwrap();
    assert!(include_run.partial_coverage);
    assert_eq!(include_run.files_removed, 0);
    assert!(store.file("web/app.ts").unwrap().is_some());

    // 2. Filtered `exclude_patterns` run sets `partial_coverage = true` and preserves excluded files.
    let exclude_run = BeadsCodeGraphIndexer::new(
        store.clone(),
        CodeGraphConfig::default().with_exclude_patterns(vec!["web/**".to_owned()]),
    )
    .unwrap()
    .index()
    .unwrap();
    assert!(exclude_run.partial_coverage);
    assert_eq!(exclude_run.files_removed, 0);
    assert!(store.file("web/app.ts").unwrap().is_some());

    // 2a. Blank-only `include_patterns` (`[""]`, `["   "]`) and blank-only `exclude_patterns`
    //     behave as unfiltered and NEVER wipe the existing index.
    for blank_cfg in [
        CodeGraphConfig::default().with_include_patterns(vec![String::new()]),
        CodeGraphConfig::default().with_include_patterns(vec!["   ".to_owned()]),
        CodeGraphConfig::default().with_exclude_patterns(vec!["   ".to_owned()]),
    ] {
        let blank_run = BeadsCodeGraphIndexer::new(store.clone(), blank_cfg)
            .unwrap()
            .index()
            .unwrap();
        assert_eq!(blank_run.files_scanned, 3);
        assert_eq!(blank_run.files_removed, 0);
        assert_eq!(store.files().unwrap().len(), 3);
    }

    // 3. Unreadable subdirectory during walk marks `partial_coverage = true` and does NOT prune
    //    previously indexed files inside that directory.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let restricted_dir = ws.join("restricted");
        fs::set_permissions(&restricted_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let actually_unreadable = fs::read_dir(&restricted_dir).is_err();
        let unreadable_run = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
            .unwrap()
            .index()
            .unwrap();
        fs::set_permissions(&restricted_dir, fs::Permissions::from_mode(0o700)).unwrap();

        if actually_unreadable {
            assert!(
                unreadable_run.partial_coverage,
                "unreadable directory must force partial_coverage = true"
            );
            assert_eq!(unreadable_run.files_removed, 0);
            assert!(
                unreadable_run
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("restricted")),
                "expected unreadable directory warning, got {:?}",
                unreadable_run.warnings
            );
            assert!(store.file("restricted/secret.rs").unwrap().is_some());
        }
    }
}

#[test]
fn racy_clean_mtime_uses_run_start_timestamp_to_detect_same_second_edits() {
    use std::time::UNIX_EPOCH;

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let target = ws.join("src/racy.rs");
    write_workspace_file(&ws, "src/racy.rs", "pub fn alpha_fn() {}\n");

    let file_mtime_secs = fs::metadata(&target)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // First clock call (run start) is in the exact same second as `file_mtime_secs`;
    // later calls (finish_run) advance by +2 seconds.
    let call_count = Arc::new(AtomicU64::new(0));
    let call_ref = Arc::clone(&call_count);
    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let indexer = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_clock(Arc::new(move || {
            let n = call_ref.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                file_mtime_secs.saturating_mul(1_000)
            } else {
                file_mtime_secs.saturating_add(2).saturating_mul(1_000)
            }
        }));

    let run1 = indexer.index().unwrap();
    assert_eq!(run1.files_added, 1);
    assert_eq!(
        store.meta("last_indexed_unix_secs").unwrap().as_deref(),
        Some(file_mtime_secs.to_string().as_str()),
        "last_indexed_unix_secs must persist run start time, not finish time"
    );

    // Same-size edit (`21` bytes -> `21` bytes) in the same second MUST be detected on run 2.
    write_workspace_file(&ws, "src/racy.rs", "pub fn betaa_fn() {}\n");
    let run2 = indexer.index().unwrap();
    assert_eq!(run2.files_skipped_mtime, 0);
    assert_eq!(run2.files_changed, 1);

    let syms = store.symbols_for_file("src/racy.rs").unwrap();
    assert_eq!(syms.len(), 1);
    assert_eq!(syms[0].name, "betaa_fn");
}

#[test]
fn code_graph_all_query_reports_truncation_when_earlier_section_fills_exact_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(
        &ws,
        "src/match_mod.rs",
        "use match_dep::item;\npub fn match_a() {}\npub fn match_b() {}\n",
    );

    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .index()
        .unwrap();

    // Limit 2 fills `symbols` exactly (`was_truncated = false` on symbols), while `edges` and
    // `files` still contain matching rows -> `truncated` MUST be `true`.
    let q2 = store
        .query(
            &CodeGraphQuery {
                query: "match".to_owned(),
                kind: CodeGraphQueryKind::All,
                limit: Some(2),
                ..Default::default()
            },
            10,
            &[],
        )
        .unwrap();
    assert_eq!(q2.symbols.len(), 2);
    assert_eq!(q2.edges.len(), 0);
    assert_eq!(q2.files.len(), 0);
    assert!(
        q2.truncated,
        "omitted edges/files must set truncated = true"
    );

    // Limit 3 fills `symbols` (2) + `edges` (1) exactly, while `files` still has 1 match ->
    // `truncated` MUST be `true`.
    let q3 = store
        .query(
            &CodeGraphQuery {
                query: "match".to_owned(),
                kind: CodeGraphQueryKind::All,
                limit: Some(3),
                ..Default::default()
            },
            10,
            &[],
        )
        .unwrap();
    assert_eq!(q3.symbols.len(), 2);
    assert_eq!(q3.edges.len(), 1);
    assert_eq!(q3.files.len(), 0);
    assert!(q3.truncated, "omitted files must set truncated = true");

    // Limit 4 fits all 4 matches (2 symbols + 1 edge + 1 file) with nothing omitted -> `false`.
    let q4 = store
        .query(
            &CodeGraphQuery {
                query: "match".to_owned(),
                kind: CodeGraphQueryKind::All,
                limit: Some(4),
                ..Default::default()
            },
            10,
            &[],
        )
        .unwrap();
    assert_eq!(q4.symbols.len(), 2);
    assert_eq!(q4.edges.len(), 1);
    assert_eq!(q4.files.len(), 1);
    assert!(!q4.truncated);
}

#[cfg(unix)]
#[test]
fn live_beads_directory_swap_and_concurrent_race_never_redirect_sqlite_outside_workspace() {
    use std::{
        os::unix::fs::symlink,
        sync::atomic::{AtomicBool, AtomicUsize},
        thread,
    };

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let outside = tmp.path().join("outside-target");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();
    write_workspace_file(&ws, "src/lib.rs", "pub fn confined_fn() {}\n");

    // 1. Open store and complete initial index cleanly.
    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let indexer = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default()).unwrap();
    assert_eq!(indexer.index().unwrap().files_added, 1);

    // 2. Live swap `.beads` -> symlink pointing outside workspace while `store` stays open.
    let beads_path = ws.join(BEADS_DIR_NAME);
    let parked_beads = ws.join("beads_parked");
    fs::rename(&beads_path, &parked_beads).unwrap();
    symlink(&outside, &beads_path).unwrap();

    assert!(matches!(
        store.harden_files(),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        store.status(None, &[]),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        store.query(&CodeGraphQuery::default(), 10, &[]),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        indexer.index(),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        BeadsCodeGraphStore::open_readonly(&ws),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(
        fs::read_dir(&outside).unwrap().next().is_none(),
        "live symlink swap must never create DB, lock, .gitignore, or sidecars outside workspace"
    );

    // 3. Live swap `.beads` with a different regular directory (non-symlink replacement).
    fs::remove_file(&beads_path).unwrap();
    let decoy_beads = ws.join("beads_decoy");
    fs::create_dir_all(&decoy_beads).unwrap();
    fs::rename(&decoy_beads, &beads_path).unwrap();
    assert!(matches!(
        store.status(None, &[]),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        indexer.index(),
        Err(CodeGraphError::SymlinkRejected(_))
    ));

    // Restore original `.beads` and verify workspace-root live swap is also caught.
    fs::remove_dir_all(&beads_path).unwrap();
    fs::rename(&parked_beads, &beads_path).unwrap();
    assert_eq!(store.status(None, &[]).unwrap().total_files, 1);

    let parked_ws = tmp.path().join("workspace_parked");
    fs::rename(&ws, &parked_ws).unwrap();
    symlink(&outside, &ws).unwrap();
    assert!(matches!(
        store.status(None, &[]),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        indexer.index(),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(fs::read_dir(&outside).unwrap().next().is_none());

    // 4. Concurrent multi-thread adversarial live `.beads` swap race test.
    fs::remove_file(&ws).unwrap();
    fs::rename(&parked_ws, &ws).unwrap();
    let race_outside = tmp.path().join("race-outside");
    fs::create_dir_all(&race_outside).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let swaps = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let swaps_bg = Arc::clone(&swaps);
    let ws_bg = ws.clone();
    let outside_bg = race_outside.clone();

    let attacker = thread::spawn(move || {
        let live = ws_bg.join(BEADS_DIR_NAME);
        let backup = ws_bg.join("beads_race_backup");
        while !stop_bg.load(Ordering::Relaxed) {
            if fs::rename(&live, &backup).is_ok() {
                if symlink(&outside_bg, &live).is_ok() {
                    swaps_bg.fetch_add(1, Ordering::Relaxed);
                    thread::yield_now();
                    let _ignored = fs::remove_file(&live);
                }
                let _ignored = fs::rename(&backup, &live);
            }
            thread::yield_now();
        }
    });

    for iteration in 0..40_usize {
        if let Ok(opened) = BeadsCodeGraphStore::open(&ws) {
            let _ignored = BeadsCodeGraphIndexer::new(opened.clone(), CodeGraphConfig::default())
                .and_then(|idx| idx.index());
            let _ignored = opened.status(None, &[]);
        }
        let _ignored = BeadsCodeGraphStore::open_readonly(&ws);
        if iteration % 5 == 0 {
            thread::yield_now();
        }
    }

    stop.store(true, Ordering::Relaxed);
    attacker.join().unwrap();

    assert!(
        swaps.load(Ordering::Relaxed) > 0,
        "adversarial race thread must execute live swaps (non-vacuous)"
    );
    assert!(
        fs::read_dir(&race_outside).unwrap().next().is_none(),
        "concurrent live `.beads` swap race must NEVER redirect any file outside workspace"
    );
}

#[tokio::test]
async fn beads_index_rejects_one_byte_and_under_budget_write_grants_and_meters_actual_sinks() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(&ws, "src/lib.rs", "pub fn metered_entry() {}\n");
    write_workspace_file(&ws, "src/util.rs", "pub fn metered_helper() {}\n");

    let tool = BeadsToolExecutor::new(&ws);
    let root_handle = ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).unwrap();

    let make_write_caps = |max_write_bytes: Option<u64>| {
        vec![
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
                root_handle: root_handle.clone(),
                subpath: Some(RelativeResourcePath::parse(BEADS_DIR_NAME).unwrap()),
                max_write_bytes,
            },
        ]
    };

    // 1. One-byte and below-threshold write grants fail closed BEFORE creating `.beads`,
    //    `.gitignore`, SQLite DB, or lockfile.
    for (idx, tiny_budget) in [
        1_u64,
        16,
        4_096,
        65_536,
        MIN_CODE_GRAPH_WRITE_BUDGET_BYTES - 1,
    ]
    .into_iter()
    .enumerate()
    {
        let res = tool
            .execute(
                make_invocation(
                    idx as u64 + 1,
                    json!({ "op": "index", "mode": "incremental" }),
                    make_write_caps(Some(tiny_budget)),
                ),
                make_ctx(idx as u64 + 1),
            )
            .await;
        assert!(
            matches!(res, Err(SdkError::CapabilityDenied(_))),
            "max_write_bytes={tiny_budget} must be denied, got {res:?}"
        );
        assert!(
            !ws.join(BEADS_DIR_NAME).exists(),
            "denied grant {tiny_budget} must not create `.beads`"
        );
    }

    // 2. Minimum defensible grant (`MIN_CODE_GRAPH_WRITE_BUDGET_BYTES`) succeeds on a small
    //    workspace and persists Generation 1 cleanly.
    let ok_min = tool
        .execute(
            make_invocation(
                20,
                json!({ "op": "index", "mode": "incremental" }),
                make_write_caps(Some(MIN_CODE_GRAPH_WRITE_BUDGET_BYTES)),
            ),
            make_ctx(20),
        )
        .await
        .unwrap();
    assert_eq!(ok_min.details_json["report"]["files_added"], json!(2));

    // 3. Runtime exact write-sink metering: grow the workspace so the serialized SQLite DB
    //    snapshot exceeds `MIN_CODE_GRAPH_WRITE_BUDGET_BYTES` (256 KiB), then attempt to index
    //    under that tight budget -> MUST fail closed with `CapabilityDenied` and preserve the
    //    prior 2-file generation intact on disk.
    for file_idx in 0..220_usize {
        let mut body = String::new();
        for sym_idx in 0..12_usize {
            writeln!(
                body,
                "pub fn generated_symbol_{file_idx}_{sym_idx}(input_arg_{sym_idx}: &str) -> usize {{ {sym_idx} }}"
            )
            .unwrap();
        }
        write_workspace_file(&ws, &format!("gen/mod_{file_idx:03}.rs"), &body);
    }

    let over_budget = tool
        .execute(
            make_invocation(
                21,
                json!({ "op": "index", "mode": "incremental" }),
                make_write_caps(Some(MIN_CODE_GRAPH_WRITE_BUDGET_BYTES)),
            ),
            make_ctx(21),
        )
        .await;
    assert!(
        matches!(over_budget, Err(SdkError::CapabilityDenied(_))),
        "over-budget SQLite snapshot write must fail closed with CapabilityDenied, got {over_budget:?}"
    );

    // Live Generation 1 (2 files) remains completely intact after write-budget abort, and a
    // subsequent index with a sufficient 16 MiB grant succeeds immediately without waiting on
    // stale-run recovery because abort cleanup stayed within budget.
    let ro = BeadsCodeGraphStore::open_readonly(&ws).unwrap().unwrap();
    let status = ro.status(None, &[]).unwrap();
    assert!(status.indexed);
    assert_eq!(status.total_files, 2);

    let ok_large = tool
        .execute(
            make_invocation(
                22,
                json!({ "op": "index", "mode": "incremental" }),
                make_write_caps(Some(16 * 1024 * 1024)),
            ),
            make_ctx(22),
        )
        .await
        .unwrap();
    assert_eq!(ok_large.details_json["report"]["files_added"], json!(220));
}

#[test]
fn failed_and_cancelled_multi_batch_runs_never_expose_mixed_or_partial_generations() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let batch_plus = INDEX_BATCH_SIZE + 35;

    // 1. First-ever run crossing multiple 200-file batches cancels right after batch 1 is staged:
    //    live tables must stay empty and `open_readonly` must return `None`.
    for idx in 0..batch_plus {
        write_workspace_file(
            &ws,
            &format!("first/file_{idx:03}.rs"),
            &format!("pub fn first_gen_fn_{idx}() {{}}\n"),
        );
    }

    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    let ticks = Arc::new(AtomicU64::new(0));
    let ticks_ref = Arc::clone(&ticks);
    let cancel_tx_ref = Arc::new(cancel_tx);

    // Each file in batch 1 increments the clock (heartbeat check + file indexed_at); cancelling
    // after > 410 ticks fires strictly after batch 1 (200 files) has staged into `staged_files`.
    let first_indexer = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_cancel_signal(cancel_rx)
        .with_clock(Arc::new(move || {
            let count = ticks_ref.fetch_add(1, Ordering::SeqCst);
            if count >= 415 {
                let _ignored = cancel_tx_ref.send(true);
            }
            1_800_000_000_000_u64.saturating_add(count)
        }));

    assert!(matches!(
        first_indexer.index(),
        Err(CodeGraphError::Cancelled)
    ));
    assert!(
        BeadsCodeGraphStore::open_readonly(&ws).unwrap().is_none(),
        "failed initial run must not expose an unpromoted generation via open_readonly"
    );
    assert_eq!(store.files().unwrap().len(), 0);
    assert!(!store.status(None, &[]).unwrap().indexed);
    assert!(
        !store
            .query(&CodeGraphQuery::default(), 20, &[])
            .unwrap()
            .indexed
    );

    // Confirm zero staged rows remain in SQLite after abort cleanup.
    let db_path = ws.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let staged_files: i64 = conn
            .query_row("SELECT COUNT(*) FROM staged_files", [], |row| row.get(0))
            .unwrap();
        let staged_syms: i64 = conn
            .query_row("SELECT COUNT(*) FROM staged_symbols", [], |row| row.get(0))
            .unwrap();
        assert_eq!(staged_files, 0);
        assert_eq!(staged_syms, 0);
    }

    // 2. Establish a clean Baseline Generation 1 (5 files in a separate workspace). Put baseline
    //    files under `z_base/` so the 230 new `extra/` files sort first and Batch 1 stages a full
    //    200 new files before Batch 2 begins.
    let ws2 = tmp.path().join("workspace_gen2");
    for idx in 0..5_usize {
        write_workspace_file(
            &ws2,
            &format!("z_base/b_{idx}.rs"),
            &format!("pub fn baseline_gen1_fn_{idx}() {{}}\n"),
        );
    }
    let store2 = BeadsCodeGraphStore::open(&ws2).unwrap();
    let gen1_report = BeadsCodeGraphIndexer::new(store2.clone(), CodeGraphConfig::default())
        .unwrap()
        .index()
        .unwrap();
    assert_eq!(gen1_report.files_added, 5);

    // Add 230 Generation-2 files (crossing `INDEX_BATCH_SIZE = 200`), verify that MID-RUN (after
    // batch 1 has been staged into `staged_files`!) a concurrent read-only store sees ONLY
    // Generation 1, then cancel Run 2 and verify live tables remain strictly Generation 1.
    for idx in 0..230_usize {
        write_workspace_file(
            &ws2,
            &format!("extra/e_{idx:03}.rs"),
            &format!("pub fn staged_gen2_fn_{idx}() {{}}\n"),
        );
    }

    let (gen2_sender, gen2_signal) = CancelSignal::channel();
    let gen2_clock_ticks = Arc::new(AtomicU64::new(0));
    let gen2_clock_ref = Arc::clone(&gen2_clock_ticks);
    let gen2_sender_ref = Arc::new(gen2_sender);
    let ws2_probe = ws2.clone();
    let observed_staged_mid_run = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed_ref = Arc::clone(&observed_staged_mid_run);
    let db_path2 = ws2.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE);

    let gen2_indexer = BeadsCodeGraphIndexer::new(store2.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_cancel_signal(gen2_signal)
        .with_clock(Arc::new(move || {
            let count = gen2_clock_ref.fetch_add(1, Ordering::SeqCst);
            // Once batch 1 (200 files) has committed to `staged_files`, inspect mid-run isolation
            // through `open_readonly` and then cancel Run 2 before promotion.
            if count >= 400 && !observed_ref.load(Ordering::SeqCst) {
                let conn = rusqlite::Connection::open(&db_path2).unwrap();
                let staged_count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM staged_files", [], |row| row.get(0))
                    .unwrap();
                if staged_count >= 200 {
                    observed_ref.store(true, Ordering::SeqCst);
                    let mid_ro = BeadsCodeGraphStore::open_readonly(&ws2_probe)
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        mid_ro.files().unwrap().len(),
                        5,
                        "concurrent reader mid-run must see only promoted Generation 1"
                    );
                    let mid_q = mid_ro
                        .query(
                            &CodeGraphQuery {
                                query: "staged_gen2_fn".to_owned(),
                                kind: CodeGraphQueryKind::Symbol,
                                ..Default::default()
                            },
                            50,
                            &[],
                        )
                        .unwrap();
                    assert!(
                        mid_q.symbols.is_empty(),
                        "unpromoted staged Generation 2 symbols must never leak mid-run"
                    );
                    let _ignored = gen2_sender_ref.send(true);
                }
            }
            1_800_000_010_000_u64.saturating_add(count)
        }));

    assert!(matches!(
        gen2_indexer.index(),
        Err(CodeGraphError::Cancelled)
    ));
    assert!(
        observed_staged_mid_run.load(Ordering::SeqCst),
        "test must observe >= 200 staged files mid-run before cancelling (non-vacuous)"
    );

    // Post-abort: live index is strictly Generation 1 (5 files), staged tables are empty.
    assert_eq!(store2.files().unwrap().len(), 5);
    let post_q = store2
        .query(
            &CodeGraphQuery {
                query: "baseline_gen1_fn_0".to_owned(),
                kind: CodeGraphQueryKind::Symbol,
                ..Default::default()
            },
            10,
            &[],
        )
        .unwrap();
    assert_eq!(post_q.symbols.len(), 1);
    let leaked_q = store2
        .query(
            &CodeGraphQuery {
                query: "staged_gen2_fn".to_owned(),
                kind: CodeGraphQueryKind::Symbol,
                ..Default::default()
            },
            10,
            &[],
        )
        .unwrap();
    assert_eq!(leaked_q.symbols.len(), 0);

    let conn2 = rusqlite::Connection::open(ws2.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE))
        .unwrap();
    let leftover_staged: i64 = conn2
        .query_row("SELECT COUNT(*) FROM staged_files", [], |row| row.get(0))
        .unwrap();
    assert_eq!(leftover_staged, 0);
}

#[tokio::test]
async fn scoped_query_pushes_filters_into_sql_and_bounds_inspected_rows_at_scale() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(&ws, "src/alpha.rs", "pub fn scoped_target_alpha() {}\n");
    write_workspace_file(&ws, "src/beta.rs", "pub fn scoped_target_beta() {}\n");
    write_workspace_file(
        &ws,
        "src/deep/nested.rs",
        "pub fn scoped_target_deep() {}\n",
    );
    write_workspace_file(
        &ws,
        "src/script.ts",
        "export function scoped_target_ts() {}\n",
    );

    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .index()
        .unwrap();

    // 1. Scale up the DB with 4,000 out-of-scope `.ts` and nested-subdirectory rows; a scoped
    //    `limit: 1` query with `allowed_extensions: [".rs"]` and `allow_subdirectories: false`
    //    uses SQL-pushed `f.parent_dir` & `f.extension` filters and bounded `LIMIT` to return the
    //    exact 1 authorized row with `truncated: true`.
    let db_path = ws.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE);
    {
        let mut conn = rusqlite::Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        for idx in 0..2_000_usize {
            let ts_path = format!("src/aaa_noise_{idx:04}.ts");
            tx.execute(
                "INSERT INTO files (
                    path, parent_dir, extension, content_hash, size_bytes, mtime_secs,
                    indexed_unix_secs, language, indexed_at, run_id, extraction_fingerprint,
                    oversized, symbols_truncated, edges_truncated
                 ) VALUES (?1, 'src', 'ts', 'deadbeef', 10, 1, 1, 'typescript',
                           '2099-01-01T00:00:00.000Z', 'scale', '', 0, 0, 0)",
                [&ts_path],
            )
            .unwrap();
            let fid = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO symbols (file_id, name, kind, line, visibility, signature)
                 VALUES (?1, ?2, 'function', 1, 'export', 'export function scoped_target_noise()')",
                rusqlite::params![fid, format!("scoped_target_aaa_ts_{idx:04}")],
            )
            .unwrap();

            let deep_path = format!("src/deep/aaa_deep_{idx:04}.rs");
            tx.execute(
                "INSERT INTO files (
                    path, parent_dir, extension, content_hash, size_bytes, mtime_secs,
                    indexed_unix_secs, language, indexed_at, run_id, extraction_fingerprint,
                    oversized, symbols_truncated, edges_truncated
                 ) VALUES (?1, 'src/deep', 'rs', 'deadbeef', 10, 1, 1, 'rust',
                           '2099-01-01T00:00:00.000Z', 'scale', '', 0, 0, 0)",
                [&deep_path],
            )
            .unwrap();
            let deep_fid = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO symbols (file_id, name, kind, line, visibility, signature)
                 VALUES (?1, ?2, 'function', 1, 'pub', 'pub fn scoped_target_deep_noise()')",
                rusqlite::params![deep_fid, format!("scoped_target_aaa_deep_{idx:04}")],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    let root_handle = ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).unwrap();
    let narrow_rs_shallow = vec![CapabilitySpec::FsRead {
        root_handle,
        subpath: Some(RelativeResourcePath::parse("src").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(1024),
            allow_list_dir: true,
            allow_subdirectories: false,
            allowed_extensions: vec![".rs".to_owned()],
        },
    }];
    let tool = BeadsToolExecutor::new(&ws);
    let out = tool
        .execute(
            make_invocation(
                1,
                json!({
                    "op": "index",
                    "mode": "query",
                    "kind": "symbol",
                    "subpath": "src",
                    "query": "scoped_target",
                    "limit": 1
                }),
                narrow_rs_shallow.clone(),
            ),
            make_ctx(1),
        )
        .await
        .unwrap();
    assert_eq!(
        out.details_json["result"]["symbols"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        out.details_json["result"]["symbols"][0]["name"],
        json!("scoped_target_alpha")
    );
    assert_eq!(out.details_json["result"]["truncated"], json!(true));

    // 2. Hostile scale test: inject 9,500 stale/missing in-scope rows (> `MAX_QUERY_INSPECTED_ROWS`)
    //    sorting lexicographically before `src/zzz_real.rs`; bounded paging MUST halt at the
    //    inspected-row budget with `truncated: true` rather than scanning unboundedly.
    write_workspace_file(&ws, "src/zzz_real.rs", "pub fn zzz_late_fn() {}\n");
    BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .index()
        .unwrap();
    {
        let mut conn = rusqlite::Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        for idx in 0..9_500_usize {
            let ghost = format!("src/000_ghost_{idx:05}.rs");
            tx.execute(
                "INSERT INTO files (
                    path, parent_dir, extension, content_hash, size_bytes, mtime_secs,
                    indexed_unix_secs, language, indexed_at, run_id, extraction_fingerprint,
                    oversized, symbols_truncated, edges_truncated
                 ) VALUES (?1, 'src', 'rs', '0000', 10, 1, 1, 'rust',
                           '2099-01-01T00:00:00.000Z', 'ghost', '', 0, 0, 0)",
                [&ghost],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    let bounded_out = tool
        .execute(
            make_invocation(
                2,
                json!({
                    "op": "index",
                    "mode": "query",
                    "kind": "file",
                    "subpath": "src",
                    "query": "000_ghost",
                    "limit": 1
                }),
                narrow_rs_shallow,
            ),
            make_ctx(2),
        )
        .await
        .unwrap();
    assert_eq!(
        bounded_out.details_json["result"]["files"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        bounded_out.details_json["result"]["truncated"],
        json!(true),
        "exhausting inspected-row budget on ghost rows must stop cleanly and flag truncated"
    );
}

#[tokio::test]
async fn cooperative_cancellation_aborts_traversal_extraction_batching_and_query_cleanly() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Cancellation during directory traversal (bounded directory-by-directory DFS).
    let ws_walk = tmp.path().join("ws_walk");
    for dir_idx in 0..16_usize {
        write_workspace_file(
            &ws_walk,
            &format!("pkg_{dir_idx:02}/mod.rs"),
            &format!("pub fn pkg_{dir_idx}_fn() {{}}\n"),
        );
    }
    let store_walk = BeadsCodeGraphStore::open(&ws_walk).unwrap();
    let (walk_tx, walk_rx) = CancelSignal::channel();
    let walk_ticks = Arc::new(AtomicU64::new(0));
    let walk_ticks_ref = Arc::clone(&walk_ticks);
    let walk_tx_ref = Arc::new(walk_tx);

    let walk_indexer = BeadsCodeGraphIndexer::new(store_walk.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_cancel_signal(walk_rx)
        .with_clock(Arc::new(move || {
            let n = walk_ticks_ref.fetch_add(1, Ordering::SeqCst);
            // Trigger during traversal (after run start + first few directories).
            if n == 5 {
                let _ignored = walk_tx_ref.send(true);
            }
            1_800_000_000_000_u64.saturating_add(n)
        }));
    assert!(matches!(
        walk_indexer.index(),
        Err(CodeGraphError::Cancelled)
    ));
    assert_eq!(store_walk.files().unwrap().len(), 0);
    // Run was cleanly aborted so a fresh uncancelled run succeeds immediately.
    let recovered = BeadsCodeGraphIndexer::new(store_walk.clone(), CodeGraphConfig::default())
        .unwrap()
        .index()
        .unwrap();
    assert_eq!(recovered.files_added, 16);

    // 2. Cancellation inside extraction on a large multi-thousand-line file.
    let ws_ext = tmp.path().join("ws_ext");
    let mut big_src = String::new();
    for line_idx in 0..8_000_usize {
        writeln!(big_src, "pub fn huge_fn_{line_idx}() {{}}").unwrap();
    }
    write_workspace_file(&ws_ext, "src/huge.rs", &big_src);
    let store_ext = BeadsCodeGraphStore::open(&ws_ext).unwrap();
    let (ext_tx, ext_rx) = CancelSignal::channel();
    let ext_tx_ref = Arc::new(ext_tx);
    let ext_ticks = Arc::new(AtomicU64::new(0));
    let ext_ticks_ref = Arc::clone(&ext_ticks);

    // Cancel after discovery finishes and right as chunk processing begins on `src/huge.rs`.
    let ext_indexer = BeadsCodeGraphIndexer::new(store_ext.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_cancel_signal(ext_rx)
        .with_clock(Arc::new(move || {
            let n = ext_ticks_ref.fetch_add(1, Ordering::SeqCst);
            if n == 4 {
                let _ignored = ext_tx_ref.send(true);
            }
            1_800_000_000_000_u64.saturating_add(n)
        }));
    assert!(matches!(
        ext_indexer.index(),
        Err(CodeGraphError::Cancelled)
    ));
    assert_eq!(store_ext.files().unwrap().len(), 0);

    // 3. Cancellation propagated through `tool_call::run_blocking` into `execute_code_graph_op`
    //    for both `query` and `index`.
    let ws_query = tmp.path().join("ws_query");
    for idx in 0..60_usize {
        write_workspace_file(
            &ws_query,
            &format!("src/q_{idx:02}.rs"),
            &format!("pub fn query_cancel_fn_{idx}() {{}}\n"),
        );
    }
    let tool = BeadsToolExecutor::new(&ws_query);
    tool.execute(
        make_invocation(1, json!({ "op": "index" }), full_workspace_caps()),
        make_ctx(1),
    )
    .await
    .unwrap();

    let (q_tx, q_rx) = CancelSignal::channel();
    q_tx.send(true).unwrap();
    let cancelled_ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused")),
        progress: ProgressReporter::noop(LogicalCallId::new(2)),
        cancel: q_rx,
        earlier_settled: oms_sdk::EarlierSettled::default(),
    };
    let cancelled_res = tool
        .execute(
            make_invocation(
                2,
                json!({ "op": "index", "mode": "query", "query": "query_cancel_fn" }),
                read_only_workspace_caps(),
            ),
            cancelled_ctx,
        )
        .await;
    assert!(matches!(cancelled_res, Err(SdkError::Cancelled(_))));
}

#[tokio::test]
async fn code_graph_rejects_schema_v1_foreign_forged_moved_edited_and_over_budget_cache_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let ws_a = tmp.path().join("workspace_a");
    let ws_b = tmp.path().join("workspace_b");

    write_workspace_file(&ws_a, "src/public.rs", "pub fn secret_from_ws_a() {}\n");
    write_workspace_file(&ws_b, "src/public.rs", "pub fn real_ws_b_api() {}\n");
    write_workspace_file(&ws_b, "src/movable.rs", "pub fn moved_secret_fn() {}\n");
    write_workspace_file(&ws_b, "src/editable.rs", "pub fn old_secret_fn() {}\n");
    write_workspace_file(&ws_b, "src/swappable.rs", "pub fn swap_secret_fn() {}\n");
    write_workspace_file(
        &ws_b,
        "src/large_256.rs",
        &format!("pub fn big_budget_fn() {{}} // {}\n", "x".repeat(256)),
    );

    // 1. Forged schema-v1 DB is rejected by `open_readonly` and rebuilt cleanly on RW `open`.
    let ws_v1 = tmp.path().join("workspace_v1");
    fs::create_dir_all(ws_v1.join(BEADS_DIR_NAME)).unwrap();
    write_workspace_file(&ws_v1, "src/public.rs", "pub fn clean_v1() {}\n");
    {
        let conn =
            rusqlite::Connection::open(ws_v1.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE))
                .unwrap();
        conn.execute_batch(
            "CREATE TABLE graph_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE files (
                 id INTEGER PRIMARY KEY, path TEXT UNIQUE, content_hash TEXT,
                 size_bytes INTEGER, mtime_secs INTEGER, language TEXT, indexed_at TEXT,
                 run_id TEXT, oversized INTEGER, symbols_truncated INTEGER, edges_truncated INTEGER
             );
             CREATE TABLE symbols (
                 id INTEGER PRIMARY KEY, file_id INTEGER, name TEXT, kind TEXT,
                 line INTEGER, visibility TEXT, signature TEXT
             );
             INSERT INTO files VALUES (1, 'src/public.rs', 'fake', 21, 1, 'rust', '2099-01-01T00:00:00Z', 'v1', 0, 0, 0);
             INSERT INTO symbols VALUES (1, 1, 'forged_v1_secret', 'function', 1, 'pub', 'pub fn forged_v1_secret()');
             PRAGMA user_version = 1;",
        )
        .unwrap();
    }
    assert!(
        BeadsCodeGraphStore::open_readonly(&ws_v1)
            .unwrap()
            .is_none(),
        "schema-v1 DB must be rejected by open_readonly"
    );
    let tool_v1 = BeadsToolExecutor::new(&ws_v1);
    let q_v1 = tool_v1
        .execute(
            make_invocation(
                1,
                json!({ "op": "index", "mode": "query", "query": "forged_v1_secret" }),
                read_only_workspace_caps(),
            ),
            make_ctx(1),
        )
        .await
        .unwrap();
    assert_eq!(q_v1.details_json["result"]["indexed"], json!(false));
    assert_eq!(q_v1.details_json["result"]["symbols"], json!([]));

    // 2. Valid schema-v2 DB copied from Workspace A into Workspace B is rejected because
    //    completed generations are bound to workspace identity.
    let store_a = BeadsCodeGraphStore::open(&ws_a).unwrap();
    BeadsCodeGraphIndexer::new(store_a, CodeGraphConfig::default())
        .unwrap()
        .index()
        .unwrap();
    fs::create_dir_all(ws_b.join(BEADS_DIR_NAME)).unwrap();
    fs::copy(
        ws_a.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE),
        ws_b.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE),
    )
    .unwrap();
    assert!(
        BeadsCodeGraphStore::open_readonly(&ws_b).unwrap().is_none(),
        "foreign workspace DB copied from Workspace A must be rejected in Workspace B"
    );

    // 3. Index Workspace B legitimately, then forge symbols/edges INSIDE Workspace B's own
    //    schema-v2 DB (matching Workspace B's workspace_identity AND src/public.rs's real hash!).
    let tool_b = BeadsToolExecutor::new(&ws_b);
    tool_b
        .execute(
            make_invocation(2, json!({ "op": "index" }), full_workspace_caps()),
            make_ctx(2),
        )
        .await
        .unwrap();
    {
        let db_b = ws_b.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE);
        let conn = rusqlite::Connection::open(&db_b).unwrap();
        let pub_id: i64 = conn
            .query_row(
                "SELECT id FROM files WHERE path = 'src/public.rs'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO symbols (file_id, name, kind, line, visibility, signature)
             VALUES (?1, 'forged_secret_token', 'const', 99, 'pub', 'const FORGED_SECRET = \"leak\"')",
            [pub_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO edges (source_file_id, target, resolved_path, kind, line)
             VALUES (?1, './forged_import', 'src/forged_import', 'import', 99)",
            [pub_id],
        )
        .unwrap();
    }

    // Scoped provenance revalidation outside the cache MUST reject both forged rows while still
    // serving the genuine `real_ws_b_api` symbol from `src/public.rs`.
    let forged_q = tool_b
        .execute(
            make_invocation(
                3,
                json!({ "op": "index", "mode": "query", "subpath": "src", "query": "forged" }),
                read_only_workspace_caps(),
            ),
            make_ctx(3),
        )
        .await
        .unwrap();
    assert_eq!(forged_q.details_json["result"]["symbols"], json!([]));
    assert_eq!(forged_q.details_json["result"]["edges"], json!([]));

    let real_q = tool_b
        .execute(
            make_invocation(
                4,
                json!({ "op": "index", "mode": "query", "subpath": "src", "query": "real_ws_b_api" }),
                read_only_workspace_caps(),
            ),
            make_ctx(4),
        )
        .await
        .unwrap();
    assert_eq!(
        real_q.details_json["result"]["symbols"][0]["name"],
        json!("real_ws_b_api")
    );

    // 4. Moved file (`src/movable.rs` -> `secrets/movable.rs`) and edited file (`src/editable.rs`)
    //    must never leak stale cached symbols on scoped queries.
    fs::create_dir_all(ws_b.join("secrets")).unwrap();
    fs::rename(ws_b.join("src/movable.rs"), ws_b.join("secrets/movable.rs")).unwrap();
    write_workspace_file(&ws_b, "src/editable.rs", "pub fn scrubbed_clean_fn() {}\n");

    let moved_q = tool_b
        .execute(
            make_invocation(
                5,
                json!({ "op": "index", "mode": "query", "subpath": "src", "query": "moved_secret_fn" }),
                read_only_workspace_caps(),
            ),
            make_ctx(5),
        )
        .await
        .unwrap();
    assert_eq!(moved_q.details_json["result"]["symbols"], json!([]));

    let edited_q = tool_b
        .execute(
            make_invocation(
                6,
                json!({ "op": "index", "mode": "query", "subpath": "src", "query": "old_secret_fn" }),
                read_only_workspace_caps(),
            ),
            make_ctx(6),
        )
        .await
        .unwrap();
    assert_eq!(edited_q.details_json["result"]["symbols"], json!([]));

    // 5. Swapped symlink on an indexed path fails provenance revalidation cleanly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let ext_file = tmp.path().join("external_swap.rs");
        fs::write(&ext_file, "pub fn swap_secret_fn() {}\n").unwrap();
        fs::remove_file(ws_b.join("src/swappable.rs")).unwrap();
        symlink(&ext_file, ws_b.join("src/swappable.rs")).unwrap();

        let sym_q = tool_b
            .execute(
                make_invocation(
                    7,
                    json!({ "op": "index", "mode": "query", "subpath": "src", "query": "swap_secret_fn" }),
                    read_only_workspace_caps(),
                ),
                make_ctx(7),
            )
            .await
            .unwrap();
        assert_eq!(sym_q.details_json["result"]["symbols"], json!([]));
    }

    // 6. Narrow `max_read_bytes: Some(64)` query cannot read cached symbols from 256+ byte file.
    let root_handle = ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).unwrap();
    let tiny_read_caps = vec![CapabilitySpec::FsRead {
        root_handle,
        subpath: Some(RelativeResourcePath::parse("src").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(64),
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];
    let capped_q = tool_b
        .execute(
            make_invocation(
                8,
                json!({ "op": "index", "mode": "query", "subpath": "src", "query": "big_budget_fn" }),
                tiny_read_caps,
            ),
            make_ctx(8),
        )
        .await
        .unwrap();
    assert_eq!(capped_q.details_json["result"]["symbols"], json!([]));
}

#[test]
fn long_single_chunk_refreshes_heartbeat_before_stale_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    for idx in 0..6_usize {
        write_workspace_file(
            &ws,
            &format!("src/chunk_{idx}.rs"),
            &format!("pub fn chunk_item_{idx}() {{}}\n"),
        );
    }

    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let now_ms = Arc::new(AtomicU64::new(1_900_000_000_000));
    let now_ref = Arc::clone(&now_ms);
    let ticks = Arc::new(AtomicU64::new(0));
    let ticks_ref = Arc::clone(&ticks);
    let checked_mid_chunk = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let checked_ref = Arc::clone(&checked_mid_chunk);
    let store_probe = store.clone();

    // Advance by +12s per clock read so a single 6-file chunk spans > 45s (> 30s stale timeout).
    // At tick 5 (+48s after start), a competing indexer MUST see `RunInProgress` because the live
    // chunk refreshed `heartbeat_at` before the 30s stale threshold elapsed.
    let indexer = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_clock(Arc::new(move || {
            let step = ticks_ref.fetch_add(1, Ordering::SeqCst);
            let current = if step == 0 {
                now_ref.load(Ordering::SeqCst)
            } else {
                now_ref.fetch_add(12_000, Ordering::SeqCst).saturating_add(12_000)
            };
            if step == 5 && !checked_ref.swap(true, Ordering::SeqCst) {
                let competing = BeadsCodeGraphIndexer::new(
                    store_probe.clone(),
                    CodeGraphConfig::default(),
                )
                .unwrap()
                .with_clock(Arc::new(move || current));
                let res = competing.index();
                assert!(
                    matches!(res, Err(CodeGraphError::RunInProgress { .. })),
                    "active long single chunk must refresh heartbeat and block competing runs, got {res:?}"
                );
            }
            current
        }));

    let report = indexer.index().unwrap();
    assert_eq!(report.files_added, 6);
    assert!(
        checked_mid_chunk.load(Ordering::SeqCst),
        "competing run probe must have executed mid-chunk (non-vacuous)"
    );
    let run = store.run(&report.run_id).unwrap().unwrap();
    assert!(!run.aborted);
    assert_ne!(
        run.started_at, run.heartbeat_at,
        "heartbeat_at must advance beyond started_at during a long single chunk"
    );
}

#[test]
fn extraction_and_config_fingerprints_invalidate_incremental_skips_automatically() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(
        &ws,
        "src/multi.rs",
        "use dep_a::one;\nuse dep_b::two;\nuse dep_c::three;\npub fn fn_one() {}\npub fn fn_two() {}\npub fn fn_three() {}\n",
    );

    let now_ms = Arc::new(AtomicU64::new(4_102_444_800_000)); // year 2100 UTC (racy-clean mtimes)
    let make_clock = |clock_ref: &Arc<AtomicU64>| {
        let cloned = Arc::clone(clock_ref);
        Arc::new(move || cloned.load(Ordering::SeqCst))
    };

    let store = BeadsCodeGraphStore::open(&ws).unwrap();

    // 1. Index with tight per-file symbol/edge cap (2).
    let tight_cfg = CodeGraphConfig::default()
        .with_max_symbols_per_file(2)
        .with_max_edges_per_file(2);
    let run1 = BeadsCodeGraphIndexer::new(store.clone(), tight_cfg.clone())
        .unwrap()
        .with_clock(make_clock(&now_ms))
        .index()
        .unwrap();
    assert_eq!(run1.files_added, 1);
    assert_eq!(store.symbols_for_file("src/multi.rs").unwrap().len(), 2);
    assert_eq!(store.edges_for_file("src/multi.rs").unwrap().len(), 2);

    // 2. Identical extraction config skips cleanly via mtime fast path.
    now_ms.fetch_add(5_000, Ordering::SeqCst);
    let run2 = BeadsCodeGraphIndexer::new(store.clone(), tight_cfg)
        .unwrap()
        .with_clock(make_clock(&now_ms))
        .index()
        .unwrap();
    assert_eq!(run2.files_skipped_mtime, 1);
    assert_eq!(run2.files_changed, 0);

    // 3. Raising `max_symbols_per_file` & `max_edges_per_file` WITHOUT `force_full` changes the
    //    extraction fingerprint, invalidating both mtime and hash skips and re-extracting all 3!
    now_ms.fetch_add(5_000, Ordering::SeqCst);
    let wide_cfg = CodeGraphConfig::default()
        .with_max_symbols_per_file(16)
        .with_max_edges_per_file(16);
    let run3 = BeadsCodeGraphIndexer::new(store.clone(), wide_cfg.clone())
        .unwrap()
        .with_clock(make_clock(&now_ms))
        .index()
        .unwrap();
    assert_eq!(run3.files_skipped_mtime, 0);
    assert_eq!(run3.files_skipped_hash, 0);
    assert_eq!(run3.files_changed, 1);
    assert_eq!(store.symbols_for_file("src/multi.rs").unwrap().len(), 3);
    assert_eq!(store.edges_for_file("src/multi.rs").unwrap().len(), 3);

    // 4. Lowering `max_symbols_per_file` back to 1 WITHOUT `force_full` also invalidates skips.
    now_ms.fetch_add(5_000, Ordering::SeqCst);
    let narrow_cfg = CodeGraphConfig::default().with_max_symbols_per_file(1);
    let run4 = BeadsCodeGraphIndexer::new(store.clone(), narrow_cfg)
        .unwrap()
        .with_clock(make_clock(&now_ms))
        .index()
        .unwrap();
    assert_eq!(run4.files_skipped_mtime, 0);
    assert_eq!(run4.files_changed, 1);
    assert_eq!(store.symbols_for_file("src/multi.rs").unwrap().len(), 1);

    // 5. Simulating an extractor version upgrade (different stored `extraction_fingerprint`) forces
    //    re-extraction even when mtime, size, and SHA-256 content are unchanged.
    {
        let conn =
            rusqlite::Connection::open(ws.join(BEADS_DIR_NAME).join(CODE_GRAPH_DATABASE_FILE))
                .unwrap();
        conn.execute(
            "UPDATE files SET extraction_fingerprint = 'legacy-extractor-v1'",
            [],
        )
        .unwrap();
    }
    now_ms.fetch_add(5_000, Ordering::SeqCst);
    let run5 = BeadsCodeGraphIndexer::new(store.clone(), wide_cfg)
        .unwrap()
        .with_clock(make_clock(&now_ms))
        .index()
        .unwrap();
    assert_eq!(run5.files_skipped_mtime, 0);
    assert_eq!(run5.files_skipped_hash, 0);
    assert_eq!(run5.files_changed, 1);
    assert_eq!(store.symbols_for_file("src/multi.rs").unwrap().len(), 3);
}

#[test]
fn non_root_subpath_runs_never_mark_global_index_complete_and_preserve_untouched_racy_cutoffs() {
    use std::time::UNIX_EPOCH;

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(&ws, "src/keep.rs", "pub fn src_keep() {}\n");
    write_workspace_file(&ws, "src/drop_me.rs", "pub fn src_drop() {}\n");
    write_workspace_file(&ws, "web/app.ts", "export function alpha_web() {}\n");

    let store = BeadsCodeGraphStore::open(&ws).unwrap();

    // 1. Initial non-root run (`subpath = "src"`) MUST report `partial_coverage = true` on both
    //    the run report and global status (never globally complete!).
    let sub_run1 = BeadsCodeGraphIndexer::new(
        store.clone(),
        CodeGraphConfig::default().with_subpath("src"),
    )
    .unwrap()
    .index()
    .unwrap();
    assert_eq!(sub_run1.files_scanned, 2);
    assert!(
        sub_run1.partial_coverage,
        "non-root subpath run must report partial_coverage = true"
    );
    assert!(
        store.status(None, &[]).unwrap().partial_coverage,
        "global status after non-root run must remain partial_coverage = true"
    );
    let ro1 = BeadsCodeGraphStore::open_readonly(&ws).unwrap().unwrap();
    assert!(ro1.status(None, &[]).unwrap().partial_coverage);

    // 2. Full root run establishes complete global coverage (`partial_coverage = false`).
    let web_mtime_secs = fs::metadata(ws.join("web/app.ts"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root_run = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_clock(Arc::new(move || web_mtime_secs.saturating_mul(1_000)))
        .index()
        .unwrap();
    assert!(!root_run.partial_coverage);
    assert!(!store.status(None, &[]).unwrap().partial_coverage);
    assert_eq!(store.files().unwrap().len(), 3);

    // 3. Delete `src/drop_me.rs` and apply a same-second, same-size edit to `web/app.ts`; run a
    //    non-root `subpath = "src"` index at +10s:
    //    - prunes `src/drop_me.rs` strictly inside `src/`,
    //    - preserves `web/app.ts`,
    //    - marks global status partial (`partial_coverage = true`), and
    //    - does NOT advance `web/app.ts`'s racy-clean mtime cutoff!
    fs::remove_file(ws.join("src/drop_me.rs")).unwrap();
    write_workspace_file(&ws, "web/app.ts", "export function betaa_web() {}\n");

    let later_ms = web_mtime_secs.saturating_add(10).saturating_mul(1_000);
    let sub_run2 = BeadsCodeGraphIndexer::new(
        store.clone(),
        CodeGraphConfig::default().with_subpath("src"),
    )
    .unwrap()
    .with_clock(Arc::new(move || later_ms))
    .index()
    .unwrap();
    assert_eq!(sub_run2.files_removed, 1);
    assert!(sub_run2.partial_coverage);
    assert!(store.file("src/drop_me.rs").unwrap().is_none());
    assert!(store.file("web/app.ts").unwrap().is_some());
    assert!(store.status(None, &[]).unwrap().partial_coverage);

    // 4. Subsequent root run detects the same-second edit in `web/app.ts` and restores global
    //    complete coverage (`partial_coverage = false`).
    let root_run2 = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .with_clock(Arc::new(move || later_ms.saturating_add(5_000)))
        .index()
        .unwrap();
    assert!(!root_run2.partial_coverage);
    assert!(!store.status(None, &[]).unwrap().partial_coverage);
    let web_syms = store.symbols_for_file("web/app.ts").unwrap();
    assert_eq!(web_syms.len(), 1);
    assert_eq!(web_syms[0].name, "betaa_web");
}

#[tokio::test]
async fn read_only_code_graph_modes_never_mutate_disk_on_zero_byte_or_v1_database() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Pre-existing 0-byte `.beads/oms-graph.sqlite` with NO `.gitignore` or `.lock`.
    let ws_empty = tmp.path().join("ws_zero_byte");
    write_workspace_file(&ws_empty, "src/lib.rs", "pub fn ro_zero() {}\n");
    let beads_empty = ws_empty.join(BEADS_DIR_NAME);
    fs::create_dir_all(&beads_empty).unwrap();
    let db_empty = beads_empty.join(CODE_GRAPH_DATABASE_FILE);
    fs::write(&db_empty, b"").unwrap();

    let tool_empty = BeadsToolExecutor::new(&ws_empty);
    for (idx, mode) in ["status", "query", "symbols", "imports", "files"]
        .iter()
        .enumerate()
    {
        let out = tool_empty
            .execute(
                make_invocation(
                    idx as u64 + 1,
                    json!({ "op": "index", "mode": mode, "query": "ro_zero" }),
                    read_only_workspace_caps(),
                ),
                make_ctx(idx as u64 + 1),
            )
            .await
            .unwrap();
        let indexed_flag = if *mode == "status" {
            &out.details_json["status"]["indexed"]
        } else {
            &out.details_json["result"]["indexed"]
        };
        assert_eq!(indexed_flag, &json!(false));
    }
    assert_eq!(fs::metadata(&db_empty).unwrap().len(), 0);
    let mut empty_entries: Vec<String> = fs::read_dir(&beads_empty)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    empty_entries.sort();
    assert_eq!(empty_entries, vec![CODE_GRAPH_DATABASE_FILE.to_owned()]);

    // 2. Pre-existing schema-v1 `.beads/oms-graph.sqlite` with NO `.gitignore` or `.lock`.
    let ws_v1 = tmp.path().join("ws_legacy_v1");
    write_workspace_file(&ws_v1, "src/lib.rs", "pub fn ro_legacy() {}\n");
    let beads_v1 = ws_v1.join(BEADS_DIR_NAME);
    fs::create_dir_all(&beads_v1).unwrap();
    let db_v1 = beads_v1.join(CODE_GRAPH_DATABASE_FILE);
    {
        let conn = rusqlite::Connection::open(&db_v1).unwrap();
        conn.execute_batch(
            "CREATE TABLE graph_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             PRAGMA user_version = 1;",
        )
        .unwrap();
    }
    let original_v1_bytes = fs::read(&db_v1).unwrap();
    assert!(original_v1_bytes.len() >= 100);

    let tool_v1 = BeadsToolExecutor::new(&ws_v1);
    for (idx, mode) in ["status", "query", "symbols", "imports", "files"]
        .iter()
        .enumerate()
    {
        let out = tool_v1
            .execute(
                make_invocation(
                    idx as u64 + 20,
                    json!({ "op": "index", "mode": mode, "query": "ro_legacy" }),
                    read_only_workspace_caps(),
                ),
                make_ctx(idx as u64 + 20),
            )
            .await
            .unwrap();
        let indexed_flag = if *mode == "status" {
            &out.details_json["status"]["indexed"]
        } else {
            &out.details_json["result"]["indexed"]
        };
        assert_eq!(indexed_flag, &json!(false));
    }
    assert_eq!(fs::read(&db_v1).unwrap(), original_v1_bytes);
    let mut legacy_entries: Vec<String> = fs::read_dir(&beads_v1)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    legacy_entries.sort();
    assert_eq!(legacy_entries, vec![CODE_GRAPH_DATABASE_FILE.to_owned()]);
}

#[test]
fn concurrent_readers_and_multi_commit_writers_succeed_without_spurious_confinement_errors() {
    use std::{
        sync::atomic::{AtomicBool, AtomicUsize},
        thread,
    };

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(&ws, "src/stable.rs", "pub fn stable_anchor_fn() {}\n");
    for idx in 0..10_usize {
        write_workspace_file(
            &ws,
            &format!("src/mod_{idx:02}.rs"),
            &format!("pub fn initial_mod_{idx}() {{}}\n"),
        );
    }

    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let initial = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
        .unwrap()
        .index()
        .unwrap();
    assert_eq!(initial.files_added, 11);

    let done_flag = Arc::new(AtomicBool::new(false));
    let total_reader_ops = Arc::new(AtomicUsize::new(0));
    let mut reader_threads = Vec::new();

    for _worker in 0..2_usize {
        let reader_store = store.clone();
        let reader_ws = ws.clone();
        let done_clone = Arc::clone(&done_flag);
        let ops_clone = Arc::clone(&total_reader_ops);
        reader_threads.push(thread::spawn(move || {
            let query_req = CodeGraphQuery {
                query: "stable_anchor_fn".to_owned(),
                kind: CodeGraphQueryKind::Symbol,
                ..Default::default()
            };
            while !done_clone.load(Ordering::Relaxed) {
                let status = reader_store
                    .status(None, &[])
                    .expect("concurrent status must never fail spuriously");
                assert!(status.indexed);
                // 10 files stay unchanged while `src/mod_00.rs` is actively edited and re-indexed,
                // so live provenance verification counts either 10 (mid-edit) or 11 (post-promote).
                assert!(
                    (10..=11).contains(&status.total_files),
                    "expected 10..=11 live-verified files, got {}",
                    status.total_files
                );

                let queried = reader_store
                    .query(&query_req, 10, &[])
                    .expect("concurrent query must never fail spuriously");
                assert_eq!(queried.symbols.len(), 1);
                assert_eq!(queried.symbols[0].name, "stable_anchor_fn");

                let ro_opened = BeadsCodeGraphStore::open_readonly(&reader_ws)
                    .expect("concurrent open_readonly must never fail spuriously")
                    .expect("indexed workspace must remain visible to open_readonly");
                let ro_status = ro_opened
                    .status(None, &[])
                    .expect("concurrent read-only status must never fail spuriously");
                assert!(ro_status.indexed);
                assert!((10..=11).contains(&ro_status.total_files));

                ops_clone.fetch_add(3, Ordering::Relaxed);
                thread::yield_now();
            }
        }));
    }

    // Perform 14 multi-commit index passes replacing `oms-graph.sqlite` and creating/unlinking
    // `.lock` dozens of times while readers continuously inspect the store.
    let mut writer_commits = 0_usize;
    for rev in 1..=14_usize {
        write_workspace_file(
            &ws,
            "src/mod_00.rs",
            &format!("pub fn updated_rev_{rev}() {{}}\n"),
        );
        let report = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default())
            .unwrap()
            .index()
            .expect("writer index commit must succeed under concurrent readers");
        assert!(report.files_scanned >= 11);
        writer_commits += 1;
        thread::yield_now();
    }

    done_flag.store(true, Ordering::Relaxed);
    for handle in reader_threads {
        handle.join().unwrap();
    }

    assert_eq!(writer_commits, 14);
    assert!(
        total_reader_ops.load(Ordering::Relaxed) >= 30,
        "concurrent readers must execute sustained operations alongside writers (non-vacuous)"
    );
}

#[tokio::test]
async fn code_graph_index_cancels_promptly_under_active_lock_contention() {
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    write_workspace_file(&ws, "src/lib.rs", "pub fn contended_lock_fn() {}\n");

    let beads_dir = ws.join(BEADS_DIR_NAME);
    fs::create_dir_all(&beads_dir).unwrap();
    let lock_path = beads_dir.join(format!("{CODE_GRAPH_DATABASE_FILE}.lock"));
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let peer_lock_payload = format!("{now_ms}\n");
    fs::write(&lock_path, &peer_lock_payload).unwrap();

    let (cancel_tx, cancel_signal) = CancelSignal::channel();
    let tool = BeadsToolExecutor::new(&ws);
    let cancel_ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused")),
        progress: ProgressReporter::noop(LogicalCallId::new(1)),
        cancel: cancel_signal,
        earlier_settled: oms_sdk::EarlierSettled::default(),
    };

    let trigger_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel_tx.send(true).unwrap();
    });

    let started = Instant::now();
    let outcome = tool
        .execute(
            make_invocation(1, json!({ "op": "index" }), full_workspace_caps()),
            cancel_ctx,
        )
        .await;
    let elapsed = started.elapsed();
    trigger_task.await.unwrap();

    assert!(
        matches!(outcome, Err(SdkError::Cancelled(_))),
        "index contending on active workspace lock must cancel cleanly, got {outcome:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "lock-contention cancellation exceeded 1s (took {elapsed:?})"
    );
    assert_eq!(
        fs::read_to_string(&lock_path).unwrap(),
        peer_lock_payload,
        "cancelled index must not break live peer lockfile"
    );

    // Once the peer lock is released, a fresh index succeeds cleanly.
    fs::remove_file(&lock_path).unwrap();
    let indexed = tool
        .execute(
            make_invocation(2, json!({ "op": "index" }), full_workspace_caps()),
            make_ctx(2),
        )
        .await
        .unwrap();
    assert_eq!(indexed.details_json["report"]["files_added"], json!(1));
}

#[cfg(windows)]
#[test]
fn windows_confined_hardening_rejects_leaf_swaps_and_enforces_owner_only_acl() {
    use std::{
        io::ErrorKind,
        os::windows::fs::symlink_file,
        process::Command,
        sync::atomic::{AtomicBool, AtomicUsize},
        thread,
        time::{Duration, Instant},
    };

    use oms_platform_user::private::check_private;

    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

    // Wine translates Windows DACLs to POSIX modes and does not support NTFS reparse points.
    if Path::new(r"C:\windows\system32\winecfg.exe").exists() {
        return;
    }

    let grant_everyone_read = |target: &Path, is_dir: bool| {
        let grant_arg = if is_dir {
            "*S-1-1-0:(OI)(CI)(R)"
        } else {
            "*S-1-1-0:(R)"
        };
        let output = Command::new("icacls")
            .arg(target)
            .args(["/grant", grant_arg])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "icacls /grant failed for {}: {output:?}",
            target.display()
        );
    };

    let make_junction = |link: &Path, target: &Path| {
        let output = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/j"])
            .args([link, target])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mklink /j failed for {} -> {}: {output:?}",
            link.display(),
            target.display()
        );
    };

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let beads_dir = ws.join(BEADS_DIR_NAME);
    fs::create_dir_all(&beads_dir).unwrap();
    write_workspace_file(&ws, "src/lib.rs", "pub fn windows_confined_fn() {}\n");

    // 1. Even inside a world-readable `.beads` directory, confined snapshot creation publishes
    //    `oms-graph.sqlite` with a protected owner-only DACL from byte 0.
    grant_everyone_read(&beads_dir, true);
    let store = BeadsCodeGraphStore::open(&ws).unwrap();
    let indexer = BeadsCodeGraphIndexer::new(store.clone(), CodeGraphConfig::default()).unwrap();
    assert_eq!(indexer.index().unwrap().files_added, 1);

    let db_path = beads_dir.join(CODE_GRAPH_DATABASE_FILE);
    check_private(&db_path).expect("newly indexed Windows DB must have owner-only DACL");

    // 2. Weakening `oms-graph.sqlite`'s ACL explicitly is repaired handle-relatively by
    //    `store.harden_files()` without ambient `restrict_existing`.
    grant_everyone_read(&db_path, false);
    assert_eq!(
        check_private(&db_path).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    store.harden_files().unwrap();
    check_private(&db_path).expect("harden_files must restore protected owner-only DACL");

    // 3. Leaf-swap `.beads\oms-graph.sqlite` -> NTFS directory junction pointing outside workspace
    //    must fail closed without touching the external target directory's contents or ACL.
    let outside_junction_target = tmp.path().join("outside-junction-target");
    fs::create_dir_all(&outside_junction_target).unwrap();
    grant_everyone_read(&outside_junction_target, true);
    assert_eq!(
        check_private(&outside_junction_target).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );

    let parked_db = tmp.path().join("parked-oms-graph.sqlite");
    fs::rename(&db_path, &parked_db).unwrap();
    make_junction(&db_path, &outside_junction_target);

    assert!(matches!(
        store.harden_files(),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        store.status(None, &[]),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        indexer.index(),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(matches!(
        BeadsCodeGraphStore::open_readonly(&ws),
        Err(CodeGraphError::SymlinkRejected(_))
    ));
    assert!(
        fs::read_dir(&outside_junction_target)
            .unwrap()
            .next()
            .is_none(),
        "junction leaf-swap must never create files inside external target"
    );
    assert_eq!(
        check_private(&outside_junction_target).unwrap_err().kind(),
        ErrorKind::PermissionDenied,
        "junction leaf-swap must never alter external target directory ACL"
    );
    fs::remove_dir(&db_path).unwrap();
    fs::rename(&parked_db, &db_path).unwrap();

    // 4. Hard-link leaf-swap pointing to an external wide-ACL file must break the hard link
    //    atomically onto a fresh owner-only inode without mutating the external victim's ACL.
    let outside_hardlink_victim = tmp.path().join("outside-hardlink-victim.sqlite");
    fs::copy(&db_path, &outside_hardlink_victim).unwrap();
    grant_everyone_read(&outside_hardlink_victim, false);
    assert_eq!(
        check_private(&outside_hardlink_victim).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    fs::remove_file(&db_path).unwrap();
    fs::hard_link(&outside_hardlink_victim, &db_path).unwrap();

    store.harden_files().unwrap();
    check_private(&db_path).expect("hard-linked DB leaf must be replaced by owner-only inode");
    assert_eq!(
        check_private(&outside_hardlink_victim).unwrap_err().kind(),
        ErrorKind::PermissionDenied,
        "handle-relative private replacement must never mutate hard-linked external victim ACL"
    );

    // 5. File-symlink leaf-swap (when Windows symlink privilege is held) fails closed without
    //    touching the external symlink target's content or ACL.
    let outside_symlink_victim = tmp.path().join("outside-symlink-victim.sqlite");
    fs::write(&outside_symlink_victim, b"preserve-symlink-victim").unwrap();
    grant_everyone_read(&outside_symlink_victim, false);
    fs::rename(&db_path, &parked_db).unwrap();
    match symlink_file(&outside_symlink_victim, &db_path) {
        Ok(()) => {
            assert!(matches!(
                store.harden_files(),
                Err(CodeGraphError::SymlinkRejected(_))
            ));
            assert_eq!(
                fs::read(&outside_symlink_victim).unwrap(),
                b"preserve-symlink-victim"
            );
            assert_eq!(
                check_private(&outside_symlink_victim).unwrap_err().kind(),
                ErrorKind::PermissionDenied,
                "file-symlink leaf-swap must never mutate external victim ACL"
            );
            fs::remove_file(&db_path).unwrap();
        }
        Err(err) if err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {}
        Err(err) => panic!("unexpected symlink_file error: {err}"),
    }
    fs::rename(&parked_db, &db_path).unwrap();

    // 6. Concurrent multi-threaded Windows leaf-swap race: attacker repeatedly swaps
    //    `.beads\oms-graph.sqlite` with an NTFS junction to `race_outside` while the store
    //    hardens and re-indexes. External target contents and wide ACL must remain untouched.
    let race_outside = tmp.path().join("race-outside-junction");
    fs::create_dir_all(&race_outside).unwrap();
    grant_everyone_read(&race_outside, true);
    assert_eq!(
        check_private(&race_outside).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );

    let stop_race = Arc::new(AtomicBool::new(false));
    let swap_count = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop_race);
    let swap_bg = Arc::clone(&swap_count);
    let live_db = db_path.clone();
    let backup_db = tmp.path().join("race-backup.sqlite");
    let race_target_bg = race_outside.clone();

    let attacker = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if fs::rename(&live_db, &backup_db).is_ok() {
                let created = Command::new("cmd")
                    .args(["/d", "/c", "mklink", "/j"])
                    .args([&live_db, &race_target_bg])
                    .output()
                    .is_ok_and(|output| output.status.success());
                if created {
                    swap_bg.fetch_add(1, Ordering::Relaxed);
                    thread::yield_now();
                    let _ignored = fs::remove_dir(&live_db);
                }
                let _ignored = fs::rename(&backup_db, &live_db);
            }
            thread::yield_now();
        }
        if !live_db.exists() && backup_db.exists() {
            let _ignored = fs::rename(&backup_db, &live_db);
        }
    });

    let race_deadline = Instant::now() + Duration::from_secs(10);
    let mut iteration = 0_usize;
    while (iteration < 20 || swap_count.load(Ordering::Relaxed) < 3)
        && Instant::now() < race_deadline
    {
        let _ignored = store.harden_files();
        let _ignored = indexer.index();
        iteration = iteration.saturating_add(1);
        if iteration.is_multiple_of(4) {
            thread::yield_now();
        }
    }

    stop_race.store(true, Ordering::Relaxed);
    attacker.join().unwrap();

    assert!(
        swap_count.load(Ordering::Relaxed) > 0,
        "Windows adversarial leaf-swap thread must execute swaps (non-vacuous)"
    );
    assert!(
        fs::read_dir(&race_outside).unwrap().next().is_none(),
        "concurrent Windows leaf-swap race must never write inside external target"
    );
    assert_eq!(
        check_private(&race_outside).unwrap_err().kind(),
        ErrorKind::PermissionDenied,
        "concurrent Windows leaf-swap race must never mutate external target ACL"
    );
}
