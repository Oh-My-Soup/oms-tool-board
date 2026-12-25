//! The issue repository: setup, connection lock, overview and counts.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::{
    beads::{
        config::{BeadsConfig, discover_beads_root, load_beads_config},
        error::BeadsError,
        graph::load_beads_graph_state,
        interchange::{
            BEADS_INTERCHANGE_JOURNAL_FILE, ensure_native_beads_gitignore,
            import_initial_interchange_if_needed, recover_interchange_publication,
        },
        issue::BeadsIssueStatus,
        render::collapse_whitespace,
        schema::{
            BEADS_DDL, MIN_SUPPORTED_BEADS_SCHEMA_VERSION, NATIVE_BEADS_SCHEMA_VERSION,
            ensure_issues_rev_column, has_issues_rev_column,
        },
    },
    database::open_sqlite_wal,
    tool_call::truncate_preview,
};

/// Relative directory name inside a project workspace storing native Beads SQLite state.
pub const BEADS_DIR_NAME: &str = ".beads";

/// SQLite WAL database filename inside `.beads/`.
pub const BEADS_DATABASE_FILE: &str = "oms-beads.sqlite";

/// Aggregate repository health & frontier counters returned by `stats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeadsStats {
    pub total: usize,
    pub open: usize,
    #[serde(rename = "inProgress")]
    pub in_progress: usize,
    pub closed: usize,
    pub deferred: usize,
    pub ready: usize,
    pub blocked: usize,
    pub dependencies: usize,
    pub memories: usize,
    pub cycles: usize,
}

/// Sanitize a requested issue ID prefix (defaults to `"bd"` when empty/non-alphabetic).
pub fn sanitize_issue_prefix(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in lower.chars() {
        if out.is_empty() {
            if ch.is_ascii_lowercase() {
                out.push(ch);
            }
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches(|ch| ch == '-' || ch == '_');
    if trimmed.is_empty() {
        "bd".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Thread-safe SQLite WAL native [`BeadsRepository`].
#[derive(Clone)]
pub struct BeadsRepository {
    root: PathBuf,
    beads_dir: PathBuf,
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for BeadsRepository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BeadsRepository")
            .field("root", &self.root)
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl BeadsRepository {
    /// Initialize (or open if already initialized) a native [`BeadsRepository`] at `workspace_root`.
    pub fn initialize(
        workspace_root: impl Into<PathBuf>,
        prefix: Option<&str>,
    ) -> Result<Self, BeadsError> {
        let root = workspace_root.into();
        let beads_dir = root.join(BEADS_DIR_NAME);
        if fs::symlink_metadata(&beads_dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(BeadsError::Config(format!(
                "`{}` must not be a symlink",
                beads_dir.display()
            )));
        }
        fs::create_dir_all(&beads_dir)?;
        let db_path = beads_dir.join(BEADS_DATABASE_FILE);
        validate_sqlite_db_path(&beads_dir, &db_path, false, &root)?;
        ensure_native_beads_gitignore(&beads_dir)?;
        let config = load_beads_config(&beads_dir)?;
        let derived_prefix = match prefix {
            Some(requested) => sanitize_issue_prefix(requested),
            None => config.effective_prefix(),
        };

        let mut conn = open_sqlite_wal(&db_path)?;
        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            if version > NATIVE_BEADS_SCHEMA_VERSION {
                return Err(BeadsError::InvalidArgument(format!(
                    "Beads schema v{version} is newer than supported v{NATIVE_BEADS_SCHEMA_VERSION}"
                )));
            }
            recover_interchange_publication(&tx, &beads_dir)?;
            tx.execute_batch(BEADS_DDL)?;
            ensure_issues_rev_column(&tx)?;
            if prefix.is_some() || config.issue_prefix.is_some() {
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES ('issue_prefix', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![derived_prefix],
                )?;
            } else {
                tx.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('issue_prefix', ?1)",
                    params![derived_prefix],
                )?;
            }
            tx.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('next_issue_seq', '1')",
                [],
            )?;
            tx.execute_batch(&format!(
                "PRAGMA user_version = {NATIVE_BEADS_SCHEMA_VERSION};"
            ))?;
            import_initial_interchange_if_needed(&tx, &beads_dir)?;
            tx.commit()?;
        }

        Ok(Self {
            root,
            beads_dir,
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an already-initialized [`BeadsRepository`] at `workspace_root`, failing closed
    /// with [`BeadsError::NotInitialized`] if `.beads/oms-beads.sqlite` does not yet exist.
    pub fn open(workspace_root: impl Into<PathBuf>) -> Result<Self, BeadsError> {
        let root = workspace_root.into();
        let beads_dir = root.join(BEADS_DIR_NAME);
        match fs::symlink_metadata(&beads_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(BeadsError::Config(format!(
                    "`{}` must not be a symlink",
                    beads_dir.display()
                )));
            }
            Ok(meta) if !meta.is_dir() => return Err(BeadsError::NotInitialized(root)),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(BeadsError::NotInitialized(root));
            }
            Err(error) => return Err(BeadsError::Io(error)),
        }
        let db_path = beads_dir.join(BEADS_DATABASE_FILE);
        validate_sqlite_db_path(&beads_dir, &db_path, true, &root)?;
        let mut conn = open_sqlite_wal(&db_path)?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if !(MIN_SUPPORTED_BEADS_SCHEMA_VERSION..=NATIVE_BEADS_SCHEMA_VERSION).contains(&version) {
            return Err(BeadsError::NotInitialized(root));
        }
        let needs_recovery =
            fs::symlink_metadata(beads_dir.join(BEADS_INTERCHANGE_JOURNAL_FILE)).is_ok();
        if version < NATIVE_BEADS_SCHEMA_VERSION || !has_issues_rev_column(&conn)? || needs_recovery
        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if needs_recovery {
                recover_interchange_publication(&tx, &beads_dir)?;
            }
            if version < NATIVE_BEADS_SCHEMA_VERSION || !has_issues_rev_column(&tx)? {
                ensure_issues_rev_column(&tx)?;
                tx.execute_batch(&format!(
                    "PRAGMA user_version = {NATIVE_BEADS_SCHEMA_VERSION};"
                ))?;
            }
            tx.commit()?;
        }
        Ok(Self {
            root,
            beads_dir,
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Discover the nearest ancestor `.beads/` workspace starting from `start_dir` (cleanly
    /// confined within `confinement_root` when provided) and open its [`BeadsRepository`].
    pub fn open_discovered(
        start_dir: impl AsRef<Path>,
        confinement_root: Option<&Path>,
    ) -> Result<Self, BeadsError> {
        let start = start_dir.as_ref();
        let Some(root) = discover_beads_root(start, confinement_root)? else {
            return Err(BeadsError::NotInitialized(start.to_path_buf()));
        };
        Self::open(root)
    }

    /// Load `.beads/config.yaml` (or `.beads/config.yml`) settings for this repository.
    pub fn config(&self) -> Result<BeadsConfig, BeadsError> {
        load_beads_config(&self.beads_dir)
    }

    /// Project workspace root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `.beads` metadata directory path.
    pub fn beads_dir(&self) -> &Path {
        &self.beads_dir
    }

    /// SQLite WAL database path.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Configured issue ID prefix (e.g. `"bd"`).
    pub fn prefix(&self) -> Result<String, BeadsError> {
        let guard = self.lock_conn()?;
        let stored: Option<String> = guard
            .query_row(
                "SELECT value FROM meta WHERE key = 'issue_prefix'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(stored.unwrap_or_else(|| "bd".to_owned()))
    }

    pub(super) fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, BeadsError> {
        self.conn
            .lock()
            .map_err(|_| BeadsError::InvalidArgument("beads sqlite mutex poisoned".into()))
    }

    /// `prime`: Compact session-start summary of `in_progress` beads, top `ready` beads
    /// ordered by priority `0..=4`, and persistent project memories.
    pub fn prime(
        &self,
        query: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<String, BeadsError> {
        let bounded_limit = limit.clamp(1, 20);
        let in_progress = self.list(Some(BeadsIssueStatus::InProgress), 10, 0)?;
        let ready = self.ready(10, 0)?;
        let memories = self.memories(query, bounded_limit + 1, offset)?;
        let visible_memories = memories.chunks(bounded_limit).next().unwrap_or_default();

        let mut lines = vec![
            "# Native Beads workflow".to_owned(),
            String::new(),
            "Use ready work first, claim one issue atomically, record discovered dependencies, and close completed work with a reason."
                .to_owned(),
            String::new(),
            "## In-progress work".to_owned(),
        ];

        if in_progress.is_empty() {
            lines.push("- None".to_owned());
        } else {
            for issue in &in_progress {
                let holder = issue.assignee.as_deref().unwrap_or("unassigned");
                lines.push(format!(
                    "- {} [P{}] [{}] {} (claimed by {})",
                    issue.id,
                    issue.priority,
                    issue.issue_type.as_str(),
                    collapse_whitespace(&issue.title),
                    holder
                ));
            }
        }

        lines.push(String::new());
        lines.push("## Ready work".to_owned());
        if ready.is_empty() {
            lines.push("- None".to_owned());
        } else {
            for issue in &ready {
                lines.push(format!(
                    "- {} [P{}] [{}] {}",
                    issue.id,
                    issue.priority,
                    issue.issue_type.as_str(),
                    collapse_whitespace(&issue.title)
                ));
            }
        }

        lines.push(String::new());
        lines.push("## Persistent memories".to_owned());
        if visible_memories.is_empty() {
            lines.push("- None".to_owned());
        } else {
            for mem in visible_memories {
                let preview = truncate_preview(&mem.value, 2_000);
                lines.push(format!("- [{}] {}", mem.key, preview));
            }
            if memories.len() > bounded_limit {
                lines.push(format!(
                    "- ... more memories; call prime again with offset {}.",
                    offset + bounded_limit
                ));
            }
        }

        Ok(lines.join("\n"))
    }

    /// `stats`: Compute aggregate repository counts across statuses, frontier, DAG edges, and memories.
    #[expect(
        clippy::indexing_slicing,
        reason = "kernel graph indices match `loaded.rows` one to one"
    )]
    pub fn stats(&self) -> Result<BeadsStats, BeadsError> {
        let guard = self.lock_conn()?;
        let mut status_stmt =
            guard.prepare("SELECT status, COUNT(*) FROM issues GROUP BY status")?;
        let status_rows = status_stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    usize::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut counts = BTreeMap::new();
        let mut total = 0_usize;
        for (st, count) in status_rows {
            total += count;
            counts.insert(st, count);
        }

        let dependencies = usize::try_from(guard.query_row::<i64, _, _>(
            "SELECT COUNT(*) FROM dependencies",
            [],
            |row| row.get(0),
        )?)
        .unwrap_or(0);
        let memories = usize::try_from(guard.query_row::<i64, _, _>(
            "SELECT COUNT(*) FROM memories",
            [],
            |row| row.get(0),
        )?)
        .unwrap_or(0);

        let loaded = load_beads_graph_state(&guard)?;
        let (ready_indices, blocked_indices) = loaded.graph.collect_ready_and_blocked();
        let ready = ready_indices
            .into_iter()
            .filter(|&idx| loaded.graph.is_bead_ready(idx))
            .count();
        let blocked = blocked_indices
            .into_iter()
            .filter(|&idx| loaded.rows[idx].status != BeadsIssueStatus::Deferred)
            .count();

        Ok(BeadsStats {
            total,
            open: counts.get("open").copied().unwrap_or(0),
            in_progress: counts.get("in_progress").copied().unwrap_or(0),
            closed: counts.get("closed").copied().unwrap_or(0),
            deferred: counts.get("deferred").copied().unwrap_or(0),
            ready,
            blocked,
            dependencies,
            memories,
            cycles: loaded.cycles,
        })
    }
}

fn validate_sqlite_db_path(
    beads_dir: &Path,
    db_path: &Path,
    must_exist: bool,
    root: &Path,
) -> Result<(), BeadsError> {
    match fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BeadsError::Config(format!(
                    "`{}` must not be a symlink",
                    db_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(BeadsError::Config(format!(
                    "`{}` must be a regular SQLite database file",
                    db_path.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if must_exist {
                return Err(BeadsError::NotInitialized(root.to_path_buf()));
            }
        }
        Err(error) => return Err(BeadsError::Io(error)),
    }
    for suffix in ["-wal", "-shm"] {
        let sidecar = beads_dir.join(format!("{BEADS_DATABASE_FILE}{suffix}"));
        if fs::symlink_metadata(&sidecar).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(BeadsError::Config(format!(
                "`{}` must not be a symlink",
                sidecar.display()
            )));
        }
    }
    Ok(())
}
