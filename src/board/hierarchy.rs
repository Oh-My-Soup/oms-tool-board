//! Hierarchical multi-board mounting, `vis(c)` visibility scope resolution, symbol `alias_root`
//! equivalence classes, and `board://<board>/<thread>` URI resolution.

mod identity;
mod uri;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

pub(super) use self::identity::canonical_mount_string;
pub(in crate::board) use self::identity::{normalize_mount_key, resolve_dir};
use self::uri::resolve_uri_in_conn;
pub use self::{
    identity::{BoardIdentity, BoardKind, identify_board, normalize_remote_url},
    uri::{
        BoardUri, MAX_BOARD_URI_BYTES, ResolvedBoardUri, format_board_thread_uri, parse_board_uri,
    },
};
use crate::board::{
    error::BoardError,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    moderation::{AgentPerm, enforce_agent_perm, enforce_and_record_tripcode_budget},
    scope::{ensure_symbol_for_scope, normalize_scope, scopes_overlap_on_boards},
    store::{BoardStore, read_u64, to_db},
    turf::load_all_lock_rows,
};

/// Maximum board hierarchy depth traversed for ancestors/descendants (`CS-37`).
pub const MAX_BOARD_TREE_DEPTH: usize = 64;

/// Stored hierarchical board metadata and its attached directory mounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardNode {
    pub id: u64,
    pub key: String,
    pub parent_id: Option<u64>,
    pub name: String,
    pub kind: BoardKind,
    pub mounts: Vec<String>,
    pub created_at_watermark: u64,
}

/// Hierarchical multi-board mount, visibility (`vis(c)`), symbol `alias_root`, and `board://` URI
/// resolver backed by a [`BoardStore`].
#[derive(Debug, Clone)]
pub struct BoardMountTable {
    store: BoardStore,
}

impl BoardStore {
    /// Access the [`BoardMountTable`] facade backed by this store.
    pub fn mount_table(&self) -> BoardMountTable {
        BoardMountTable::new(self.clone())
    }
}

impl BoardMountTable {
    /// Construct a [`BoardMountTable`] backed by `store`.
    pub fn new(store: BoardStore) -> Self {
        Self { store }
    }

    /// Borrow the underlying [`BoardStore`].
    pub fn store(&self) -> &BoardStore {
        &self.store
    }

    /// Compute the stable [`BoardIdentity`] of `dir` (git `origin` URL hash -> git common dir hash
    /// -> normalized plain directory path hash).
    pub fn identify_board(dir: impl AsRef<Path>) -> Result<BoardIdentity, BoardError> {
        identify_board(dir.as_ref())
    }

    /// Mount `dir` into the board hierarchy (creating or reusing the board by its stable
    /// [`BoardIdentity::key`] beneath the nearest enclosing mounted parent board, or `/` root).
    pub fn mount_directory(
        &self,
        auth: &AgentAuth,
        dir: impl AsRef<Path>,
    ) -> Result<BoardNode, BoardError> {
        let dir_path = dir.as_ref();
        let identity = identify_board(dir_path)?;
        let mount_str = canonical_mount_string(&identity.mount)?;
        let binding = SignedRequestBinding::for_store_op(
            "mount_directory",
            &serde_json::json!({
                "key": identity.key,
                "name": identity.name,
                "kind": identity.kind.as_str(),
                "mount": mount_str,
            }),
        )?;

        self.store.with_mutation_tx(
            AuthInput::Public(auth),
            &binding,
            |tx, agent, wm, _prev_wm, now_ms| {
                enforce_agent_perm(agent, AgentPerm::Garden)?;
                enforce_and_record_tripcode_budget(
                    tx,
                    agent,
                    self.store.config().rate_limit,
                    wm,
                    now_ms,
                )?;
                if let Some((_existing_path, existing_board_id)) = find_mount_in_conn(tx, dir_path)?
                {
                    let existing_board = load_board_node(tx, existing_board_id)?;
                    if identity.kind == BoardKind::Dir {
                        return Ok(existing_board);
                    }
                    if existing_board.key == identity.key {
                        return mount_identity_in_tx(
                            tx,
                            &identity,
                            &mount_str,
                            existing_board.id,
                            wm,
                        );
                    }
                    if let Some(identity_board) = find_board_by_key_conn(tx, &identity.key)? {
                        let ancestors = board_ancestors_conn(tx, existing_board.id)?;
                        if ancestors.contains(&identity_board.id) {
                            return Ok(existing_board);
                        }
                    }
                    return mount_identity_in_tx(tx, &identity, &mount_str, existing_board.id, wm);
                }

                let parent_id = identity
                    .mount
                    .parent()
                    .map(|parent| find_mount_in_conn(tx, parent))
                    .transpose()?
                    .flatten()
                    .map_or(1, |(_path, bid)| bid);
                mount_identity_in_tx(tx, &identity, &mount_str, parent_id, wm)
            },
        )
    }

    /// Explicitly create a child board beneath `parent_board_id` (optionally attaching `mount`).
    pub fn create_child_board(
        &self,
        auth: &AgentAuth,
        parent_board_id: u64,
        name: impl AsRef<str>,
        mount: Option<&Path>,
    ) -> Result<BoardNode, BoardError> {
        let clean_name = name.as_ref().trim();
        if clean_name.is_empty() || clean_name.len() > 128 || clean_name.contains('/') {
            return Err(BoardError::InvalidArgument(
                "child board name must be 1..=128 characters without `/`".into(),
            ));
        }
        let mount_str = mount.map(canonical_mount_string).transpose()?;
        let binding = SignedRequestBinding::for_store_op(
            "create_child_board",
            &serde_json::json!({
                "parent_board_id": parent_board_id,
                "name": clean_name,
                "mount": mount_str,
            }),
        )?;

        self.store.with_mutation_tx(
            AuthInput::Public(auth),
            &binding,
            |tx, agent, wm, _prev_wm, now_ms| {
                enforce_agent_perm(agent, AgentPerm::Garden)?;
                enforce_and_record_tripcode_budget(
                    tx,
                    agent,
                    self.store.config().rate_limit,
                    wm,
                    now_ms,
                )?;
                let parent = load_board_node(tx, parent_board_id)?;
                let key = format!("child:{}/{clean_name}", parent.key);
                let board_id = if let Some(existing) = find_board_by_key_conn(tx, &key)? {
                    existing.id
                } else {
                    tx.execute(
                        "INSERT INTO boards (key, parent_id, name, kind, created_at_watermark)
                         VALUES (?1, ?2, ?3, 'child', ?4)",
                        params![key, to_db(parent.id), clean_name, to_db(wm)],
                    )?;
                    u64::try_from(tx.last_insert_rowid()).unwrap_or(0)
                };
                if let Some(ref mounted_path) = mount_str {
                    upsert_mount_in_tx(tx, mounted_path, board_id, wm)?;
                }
                load_board_node(tx, board_id)
            },
        )
    }

    /// Find the deepest registered mount containing `path`, returning `(mount_path, board_id)`.
    pub fn find_mount(&self, path: impl AsRef<Path>) -> Result<Option<(String, u64)>, BoardError> {
        self.store
            .with_snapshot(|tx| find_mount_in_conn(tx, path.as_ref()))
    }

    /// Compute the board-relative `path:<rel>` scope for `file_path` against the deepest mount of
    /// `board_id` containing it.
    pub fn relative_path_scope(
        &self,
        board_id: u64,
        file_path: impl AsRef<Path>,
    ) -> Result<Option<String>, BoardError> {
        self.store
            .with_snapshot(|tx| relative_path_scope_in_conn(tx, board_id, file_path.as_ref()))
    }

    /// Fetch a board node by numeric ID.
    pub fn board(&self, board_id: u64) -> Result<BoardNode, BoardError> {
        self.store.with_snapshot(|tx| load_board_node(tx, board_id))
    }

    /// Fetch a board node by stable key (e.g. `"/"`, `"git:..."`, `"dir:..."`, `"child:..."`).
    pub fn board_by_key(&self, key: &str) -> Result<Option<BoardNode>, BoardError> {
        self.store
            .with_snapshot(|tx| find_board_by_key_conn(tx, key))
    }

    /// List all mounted boards ordered by ID.
    pub fn list_boards(&self) -> Result<Vec<BoardNode>, BoardError> {
        self.store.with_snapshot(|tx| {
            let mut stmt = tx.prepare("SELECT id FROM boards ORDER BY id ASC")?;
            let ids = stmt
                .query_map([], |row| read_u64(row, 0))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut nodes = Vec::with_capacity(ids.len());
            for id in ids {
                nodes.push(load_board_node(tx, id)?);
            }
            Ok(nodes)
        })
    }

    /// Ancestors `anc*(c)` starting with `board_id` up to root board `1`.
    pub fn ancestors(&self, board_id: u64) -> Result<Vec<u64>, BoardError> {
        self.store
            .with_snapshot(|tx| board_ancestors_conn(tx, board_id))
    }

    /// Descendants `desc(c)` starting with `board_id` and all nested child boards.
    pub fn descendants(&self, board_id: u64) -> Result<Vec<u64>, BoardError> {
        self.store
            .with_snapshot(|tx| board_descendants_conn(tx, board_id))
    }

    /// Visibility set `vis(c) = anc*(c) ∪ desc(c)`.
    ///
    /// Sibling boards are NOT included in `vis(c)`.
    pub fn vis(&self, board_id: u64) -> Result<Vec<u64>, BoardError> {
        self.store
            .with_snapshot(|tx| board_visible_ids_conn(tx, board_id))
    }

    /// Whether `target_board_id` is in `vis(viewer_board_id)`.
    pub fn is_visible_from(
        &self,
        target_board_id: u64,
        viewer_board_id: u64,
    ) -> Result<bool, BoardError> {
        let visible = self.vis(viewer_board_id)?;
        Ok(visible.contains(&target_board_id))
    }

    /// Tree hop distance between two boards (`0` when equal).
    pub fn board_distance(
        &self,
        left_board_id: u64,
        right_board_id: u64,
    ) -> Result<usize, BoardError> {
        self.store
            .with_snapshot(|tx| board_distance_conn(tx, left_board_id, right_board_id))
    }

    /// Return the canonical `alias_root` symbol ID for `raw_scope`, or `None` if unknown.
    pub fn alias_root(&self, raw_scope: &str) -> Result<Option<u64>, BoardError> {
        let canonical = self.store.normalize_scope_str(raw_scope)?;
        self.store.with_snapshot(|tx| {
            let root: Option<i64> = tx
                .query_row(
                    "SELECT CASE WHEN alias_root = 0 THEN id ELSE alias_root END
                     FROM symbols WHERE canonical_scope = ?1",
                    params![canonical],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(root.and_then(|val| u64::try_from(val).ok()))
        })
    }

    /// Return all canonical scopes belonging to the same `alias_root` equivalence class as
    /// `raw_scope` (always including `raw_scope` itself once normalized).
    pub fn alias_class(&self, raw_scope: &str) -> Result<Vec<String>, BoardError> {
        let canonical = self.store.normalize_scope_str(raw_scope)?;
        self.store
            .with_snapshot(|tx| load_alias_class_scopes(tx, &canonical))
    }

    /// Merge two symbol alias classes (`alias_root`), enforcing Board Algebra T5 (refusing to
    /// merge two classes whose overlapping live `DIBS` locks are held by different agents).
    ///
    /// Infers the target board from existing symbol rows when present, defaulting to root board
    /// `1` when neither symbol exists yet. Use [`merge_alias_classes_on_board`](Self::merge_alias_classes_on_board)
    /// to specify a non-root board explicitly.
    pub fn merge_alias_classes(
        &self,
        auth: &AgentAuth,
        scope_left: &str,
        scope_right: &str,
    ) -> Result<u64, BoardError> {
        let left = self.store.normalize_scope_str(scope_left)?;
        let right = self.store.normalize_scope_str(scope_right)?;
        let binding = SignedRequestBinding::for_store_op(
            "merge_alias_classes",
            &serde_json::json!({ "left": left, "right": right }),
        )?;
        self.store.with_mutation_tx(
            AuthInput::Public(auth),
            &binding,
            |tx, agent, wm, prev_wm, now_ms| {
                enforce_agent_perm(agent, AgentPerm::Garden)?;
                enforce_and_record_tripcode_budget(
                    tx,
                    agent,
                    self.store.config().rate_limit,
                    wm,
                    now_ms,
                )?;
                let inferred_board_id = infer_alias_board_id(tx, &left, &right)?.unwrap_or(1);
                merge_alias_classes_in_tx(
                    tx,
                    inferred_board_id,
                    &left,
                    &right,
                    &agent.handle,
                    wm,
                    prev_wm,
                    now_ms,
                )
            },
        )
    }

    /// Merge two symbol alias classes (`alias_root`) on an explicit `board_id`, enforcing Board
    /// Algebra T5 across directory, file, and symbol `DIBS` overlaps.
    pub fn merge_alias_classes_on_board(
        &self,
        auth: &AgentAuth,
        board_id: u64,
        scope_left: &str,
        scope_right: &str,
    ) -> Result<u64, BoardError> {
        let left = self.store.normalize_scope_str(scope_left)?;
        let right = self.store.normalize_scope_str(scope_right)?;
        let binding = SignedRequestBinding::for_store_op(
            "merge_alias_classes_on_board",
            &serde_json::json!({ "board_id": board_id, "left": left, "right": right }),
        )?;
        self.store.with_mutation_tx(
            AuthInput::Public(auth),
            &binding,
            |tx, agent, wm, prev_wm, now_ms| {
                enforce_agent_perm(agent, AgentPerm::Garden)?;
                enforce_and_record_tripcode_budget(
                    tx,
                    agent,
                    self.store.config().rate_limit,
                    wm,
                    now_ms,
                )?;
                let _ = load_board_node(tx, board_id)?;
                merge_alias_classes_in_tx(
                    tx,
                    board_id,
                    &left,
                    &right,
                    &agent.handle,
                    wm,
                    prev_wm,
                    now_ms,
                )
            },
        )
    }

    /// Resolve a `board://` URI (including `board://<board>/<thread>`,
    /// `board://<board>/<thread>/<post>`, `board://board/<id>`, `board://post/<id>`,
    /// `board://claim/<id>`, `board://blob/<hash>`, and `board://symbol/<board_id>/<kind>/<name>`).
    pub fn resolve_uri(&self, raw_uri: &str) -> Result<ResolvedBoardUri, BoardError> {
        let parsed = parse_board_uri(raw_uri)?;
        self.store.with_snapshot(|tx| {
            let now_ms = self.store.now_ms(tx)?;
            resolve_uri_in_conn(tx, parsed, now_ms)
        })
    }
}

fn mount_identity_in_tx(
    tx: &Transaction<'_>,
    identity: &BoardIdentity,
    mount_str: &str,
    parent_id: u64,
    wm: u64,
) -> Result<BoardNode, BoardError> {
    let board_id = if let Some(existing) = find_board_by_key_conn(tx, &identity.key)? {
        existing.id
    } else {
        let _ = load_board_node(tx, parent_id)?;
        tx.execute(
            "INSERT INTO boards (key, parent_id, name, kind, created_at_watermark)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                identity.key,
                to_db(parent_id),
                identity.name,
                identity.kind.as_str(),
                to_db(wm),
            ],
        )?;
        u64::try_from(tx.last_insert_rowid()).unwrap_or(0)
    };
    upsert_mount_in_tx(tx, mount_str, board_id, wm)?;
    load_board_node(tx, board_id)
}

fn upsert_mount_in_tx(
    tx: &Transaction<'_>,
    mount_str: &str,
    board_id: u64,
    wm: u64,
) -> Result<(), BoardError> {
    let target_key = normalize_mount_key(Path::new(mount_str));
    let mut existing_stmt = tx.prepare("SELECT path FROM mounts")?;
    let stale_paths: Vec<String> = existing_stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|existing_path| {
            existing_path != mount_str && {
                let resolved_existing = resolve_dir(Path::new(existing_path))
                    .unwrap_or_else(|_| PathBuf::from(existing_path));
                normalize_mount_key(&resolved_existing) == target_key
                    || normalize_mount_key(Path::new(existing_path)) == target_key
            }
        })
        .collect();
    drop(existing_stmt);
    for stale in stale_paths {
        tx.execute("DELETE FROM mounts WHERE path = ?1", params![stale])?;
    }

    tx.execute(
        "INSERT INTO mounts (path, board_id, created_at_watermark)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(path) DO UPDATE SET
            board_id = excluded.board_id,
            created_at_watermark = excluded.created_at_watermark",
        params![mount_str, to_db(board_id), to_db(wm)],
    )?;
    Ok(())
}

fn load_board_node(conn: &Connection, board_id: u64) -> Result<BoardNode, BoardError> {
    let row = conn
        .query_row(
            "SELECT id, key, parent_id, name, kind, created_at_watermark
             FROM boards WHERE id = ?1",
            params![to_db(board_id)],
            |row| {
                Ok((
                    read_u64(row, 0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<i64>>(2)?
                        .and_then(|val| u64::try_from(val).ok()),
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    read_u64(row, 5)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| BoardError::NotFound(format!("board {board_id} does not exist")))?;

    let (id, key, parent_id, name, kind_raw, created_at_watermark) = row;
    let kind = BoardKind::parse(&kind_raw)?;
    let mut stmt = conn.prepare("SELECT path FROM mounts WHERE board_id = ?1 ORDER BY path ASC")?;
    let mounts = stmt
        .query_map(params![to_db(id)], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(BoardNode {
        id,
        key,
        parent_id,
        name,
        kind,
        mounts,
        created_at_watermark,
    })
}

fn find_board_by_key_conn(conn: &Connection, key: &str) -> Result<Option<BoardNode>, BoardError> {
    let id: Option<u64> = conn
        .query_row(
            "SELECT id FROM boards WHERE key = ?1",
            params![key],
            |row| read_u64(row, 0),
        )
        .optional()?;
    id.map(|bid| load_board_node(conn, bid)).transpose()
}

pub(super) fn find_mount_in_conn(
    conn: &Connection,
    target_path: &Path,
) -> Result<Option<(String, u64)>, BoardError> {
    let resolved = resolve_dir(target_path)?;
    let target_norm = normalize_mount_key(&resolved);

    let mut stmt = conn.prepare("SELECT path, board_id FROM mounts ORDER BY path ASC")?;
    let rows = stmt
        .query_map([], |row| Ok((row.get::<_, String>(0)?, read_u64(row, 1)?)))?
        .collect::<Result<Vec<_>, _>>()?;

    let mut best: Option<(String, u64, usize)> = None;
    for (mount_path, board_id) in rows {
        let resolved_mount =
            resolve_dir(Path::new(&mount_path)).unwrap_or_else(|_| PathBuf::from(&mount_path));
        let mount_norm = normalize_mount_key(&resolved_mount);
        if path_is_same_or_under(&target_norm, &mount_norm) {
            let depth_len = mount_norm.len();
            if best
                .as_ref()
                .is_none_or(|(_, _, best_len)| depth_len > *best_len)
            {
                best = Some((mount_path, board_id, depth_len));
            }
        }
    }
    Ok(best.map(|(mount_path, board_id, _)| (mount_path, board_id)))
}

pub(super) fn relative_path_scope_in_conn(
    conn: &Connection,
    board_id: u64,
    file_path: &Path,
) -> Result<Option<String>, BoardError> {
    let resolved = resolve_dir(file_path)?;
    let target_norm = normalize_mount_key(&resolved);

    let mut stmt = conn.prepare("SELECT path FROM mounts WHERE board_id = ?1 ORDER BY path ASC")?;
    let mounts: Vec<String> = stmt
        .query_map(params![to_db(board_id)], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;

    let mut best_mount: Option<String> = None;
    for mount in mounts {
        let resolved_mount =
            resolve_dir(Path::new(&mount)).unwrap_or_else(|_| PathBuf::from(&mount));
        let mount_norm = normalize_mount_key(&resolved_mount);
        if path_is_same_or_under(&target_norm, &mount_norm)
            && best_mount
                .as_ref()
                .is_none_or(|prev| mount_norm.len() > prev.len())
        {
            best_mount = Some(mount_norm);
        }
    }

    let Some(mount_norm) = best_mount else {
        return Ok(None);
    };
    if target_norm == mount_norm {
        return Ok(Some(format!("board:{board_id}")));
    }
    let prefix = if mount_norm.ends_with('/') {
        mount_norm
    } else {
        format!("{mount_norm}/")
    };
    let Some(rel) = target_norm.strip_prefix(&prefix) else {
        return Ok(None);
    };
    let clean_rel = rel.trim_matches('/');
    if clean_rel.is_empty() {
        return Ok(Some(format!("board:{board_id}")));
    }
    let normalized = normalize_scope(&format!("path:{clean_rel}"), None)?;
    Ok(Some(normalized))
}

pub(in crate::board) fn path_is_same_or_under(target_norm: &str, mount_norm: &str) -> bool {
    if target_norm == mount_norm {
        return true;
    }
    if mount_norm == "/" {
        return target_norm.starts_with('/');
    }
    let prefix = if mount_norm.ends_with('/') {
        mount_norm.to_owned()
    } else {
        format!("{mount_norm}/")
    };
    target_norm.starts_with(&prefix)
}

pub(super) fn board_ancestors_conn(
    conn: &Connection,
    board_id: u64,
) -> Result<Vec<u64>, BoardError> {
    let mut chain = Vec::new();
    let mut seen = BTreeSet::new();
    let mut current = Some(board_id);

    for _ in 0..MAX_BOARD_TREE_DEPTH {
        let Some(id) = current else {
            break;
        };
        if !seen.insert(id) {
            break;
        }
        let parent_opt: Option<Option<i64>> = conn
            .query_row(
                "SELECT parent_id FROM boards WHERE id = ?1",
                params![to_db(id)],
                |row| row.get(0),
            )
            .optional()?;
        let Some(parent_val) = parent_opt else {
            if chain.is_empty() {
                return Err(BoardError::NotFound(format!("board {id} does not exist")));
            }
            break;
        };
        chain.push(id);
        current = parent_val.and_then(|val| u64::try_from(val).ok());
    }
    Ok(chain)
}

pub(super) fn board_descendants_conn(
    conn: &Connection,
    board_id: u64,
) -> Result<Vec<u64>, BoardError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM boards WHERE id = ?1",
            params![to_db(board_id)],
            |row| row.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(BoardError::NotFound(format!(
            "board {board_id} does not exist"
        )));
    }

    let mut stmt = conn.prepare(
        "WITH RECURSIVE sub(id, depth) AS (
             SELECT ?1, 0
             UNION ALL
             SELECT b.id, sub.depth + 1
             FROM boards b
             JOIN sub ON b.parent_id = sub.id
             WHERE sub.depth < ?2
         )
         SELECT DISTINCT id FROM sub ORDER BY id ASC",
    )?;
    let ids = stmt
        .query_map(
            params![
                to_db(board_id),
                i64::try_from(MAX_BOARD_TREE_DEPTH).unwrap_or(64)
            ],
            |row| read_u64(row, 0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

pub(super) fn board_visible_ids_conn(
    conn: &Connection,
    board_id: u64,
) -> Result<Vec<u64>, BoardError> {
    let mut set = BTreeSet::new();
    for id in board_ancestors_conn(conn, board_id)? {
        set.insert(id);
    }
    for id in board_descendants_conn(conn, board_id)? {
        set.insert(id);
    }
    Ok(set.into_iter().collect())
}

fn board_distance_conn(
    conn: &Connection,
    left_board_id: u64,
    right_board_id: u64,
) -> Result<usize, BoardError> {
    if left_board_id == right_board_id {
        let _ = load_board_node(conn, left_board_id)?;
        return Ok(0);
    }
    let anc_left = board_ancestors_conn(conn, left_board_id)?;
    let anc_right = board_ancestors_conn(conn, right_board_id)?;
    let depth_right: BTreeMap<u64, usize> = anc_right
        .iter()
        .enumerate()
        .map(|(depth, &id)| (id, depth))
        .collect();
    for (depth_left, &id) in anc_left.iter().enumerate() {
        if let Some(&depth_other) = depth_right.get(&id) {
            return Ok(depth_left.saturating_add(depth_other));
        }
    }
    Ok(anc_left.len().saturating_add(anc_right.len()))
}

/// Load all canonical scopes in the same `alias_root` equivalence class as `canonical_scope`.
pub(super) fn load_alias_class_scopes(
    conn: &Connection,
    canonical_scope: &str,
) -> Result<Vec<String>, BoardError> {
    let root: Option<i64> = conn
        .query_row(
            "SELECT CASE WHEN alias_root = 0 THEN id ELSE alias_root END
             FROM symbols WHERE canonical_scope = ?1",
            params![canonical_scope],
            |row| row.get(0),
        )
        .optional()?;
    let Some(alias_root) = root else {
        return Ok(vec![canonical_scope.to_owned()]);
    };
    let mut stmt = conn.prepare(
        "SELECT canonical_scope FROM symbols
         WHERE alias_root = ?1 OR (alias_root = 0 AND id = ?1)
         ORDER BY id ASC",
    )?;
    let mut scopes = stmt
        .query_map(params![alias_root], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if !scopes.iter().any(|existing| existing == canonical_scope) {
        scopes.push(canonical_scope.to_owned());
    }
    Ok(scopes)
}

fn infer_alias_board_id(
    conn: &Connection,
    scope_left: &str,
    scope_right: &str,
) -> Result<Option<u64>, BoardError> {
    for scope in [scope_left, scope_right] {
        let board_id: Option<u64> = conn
            .query_row(
                "SELECT board_id FROM symbols WHERE canonical_scope = ?1",
                params![scope],
                |row| read_u64(row, 0),
            )
            .optional()?;
        if let Some(bid) = board_id {
            return Ok(Some(bid));
        }
    }
    Ok(None)
}

/// Merge the `alias_root` equivalence classes of `scope_left` and `scope_right` inside a
/// transaction, enforcing Board Algebra T5 (refusing to alias two classes whose overlapping live
/// `DIBS` locks are held by different agents across directory, file, and symbol granularities).
#[expect(
    clippy::too_many_arguments,
    reason = "internal transactional helper threading board, scopes, actor, and clock"
)]
pub(super) fn merge_alias_classes_in_tx(
    tx: &Transaction<'_>,
    board_id: u64,
    scope_left: &str,
    scope_right: &str,
    author_handle: &str,
    wm: u64,
    prev_wm: u64,
    now_ms: u64,
) -> Result<u64, BoardError> {
    let left_id = ensure_symbol_for_scope(tx, board_id, scope_left, author_handle, wm)?
        .ok_or_else(|| {
            BoardError::PreconditionFailed(format!(
                "scope `{scope_left}` cannot participate in symbol aliasing"
            ))
        })?;
    let right_id = ensure_symbol_for_scope(tx, board_id, scope_right, author_handle, wm)?
        .ok_or_else(|| {
            BoardError::PreconditionFailed(format!(
                "scope `{scope_right}` cannot participate in symbol aliasing"
            ))
        })?;

    let root_left: u64 = tx.query_row(
        "SELECT CASE WHEN alias_root = 0 THEN id ELSE alias_root END FROM symbols WHERE id = ?1",
        params![to_db(left_id)],
        |row| read_u64(row, 0),
    )?;
    let root_right: u64 = tx.query_row(
        "SELECT CASE WHEN alias_root = 0 THEN id ELSE alias_root END FROM symbols WHERE id = ?1",
        params![to_db(right_id)],
        |row| read_u64(row, 0),
    )?;

    if root_left == root_right {
        return Ok(root_left);
    }

    let left_class = load_alias_class_scopes(tx, scope_left)?;
    let right_class = load_alias_class_scopes(tx, scope_right)?;
    let lock_rows = load_all_lock_rows(tx, now_ms, prev_wm)?;

    let mut left_owners_by_board: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    let mut right_owners_by_board: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for lock in &lock_rows {
        if lock.view.stale {
            continue;
        }
        if left_class
            .iter()
            .any(|sc| scopes_overlap_on_boards(&lock.view.scope, lock.board_id, sc, lock.board_id))
        {
            left_owners_by_board
                .entry(lock.board_id)
                .or_default()
                .insert(lock.view.holder.clone());
        }
        if right_class
            .iter()
            .any(|sc| scopes_overlap_on_boards(&lock.view.scope, lock.board_id, sc, lock.board_id))
        {
            right_owners_by_board
                .entry(lock.board_id)
                .or_default()
                .insert(lock.view.holder.clone());
        }
    }
    let has_conflicting_owners = left_owners_by_board.iter().any(|(lock_bid, left_owners)| {
        right_owners_by_board
            .get(lock_bid)
            .is_some_and(|right_owners| {
                left_owners.iter().any(|left_owner| {
                    right_owners
                        .iter()
                        .any(|right_owner| right_owner != left_owner)
                })
            })
    });
    if has_conflicting_owners {
        return Err(BoardError::PreconditionFailed(format!(
            "cannot alias `{scope_left}` with `{scope_right}`: both classes carry overlapping live DIBS locks held by different agents"
        )));
    }

    let merged_root = root_left.min(root_right);
    let replaced_root = root_left.max(root_right);
    tx.execute(
        "UPDATE symbols SET alias_root = ?1 WHERE alias_root = ?2 OR id = ?2",
        params![to_db(merged_root), to_db(replaced_root)],
    )?;
    Ok(merged_root)
}
