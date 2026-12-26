//! Opens the SQLite databases of the board and of the issues.

use std::{
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use rusqlite::{Connection, ErrorCode, OpenFlags};

/// How long to wait for a database that another connection has locked.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause between two attempts to switch a locked database to WAL mode.
const BUSY_PAUSE: Duration = Duration::from_millis(5);

/// SQLite companion files checked alongside the primary database file (`WAL`, `SHM`, rollback
/// journal) so attacker-planted symlinks can never redirect SQLite I/O outside the workspace.
pub(crate) const SQLITE_SIDECAR_SUFFIXES: &[&str] = &["-wal", "-shm", "-journal"];

/// Failure returned when validating a SQLite database path, parent directories, or sidecars.
#[derive(Debug)]
pub(crate) enum SqlitePathCheckError {
    NotFound,
    Rejected(String),
    Io(std::io::Error),
}

pub(crate) fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Create the missing parent directories of `db_path`.
///
/// A workspace can come from somebody else, so no directory between `workspace_root` and the
/// database (e.g. `.oms`, `.oms/board`) may be a symlink. The root itself, and the directories of a
/// database outside the workspace, belong to the user and may be symlinks.
pub(crate) fn prepare_sqlite_parent_dirs(
    db_path: &Path,
    workspace_root: Option<&Path>,
) -> Result<(), SqlitePathCheckError> {
    let Some(parent) = db_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }

    if let Some(ws_root) = workspace_root {
        if let Ok(rel_parent) = parent.strip_prefix(ws_root) {
            ensure_workspace_root_dir(ws_root)?;
            let mut current = ws_root.to_path_buf();
            for comp in rel_parent.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(segment) => {
                        current.push(segment);
                        ensure_non_symlink_dir(&current)?;
                    }
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(SqlitePathCheckError::Rejected(format!(
                            "`{}` contains disallowed path component beneath workspace root",
                            db_path.display()
                        )));
                    }
                }
            }
            return Ok(());
        }
    }

    // Everything above the database is a directory that the user chose, and a home or data directory
    // behind a symlink is common.
    fs::create_dir_all(parent).map_err(SqlitePathCheckError::Io)
}

/// Validate existing parent directories of `db_path` for read-only opening without creating any
/// directory on disk.
///
/// Rejects symlinks on any directory component between `workspace_root` and `db_path` while
/// allowing OS ancestor symlinks above `workspace_root` (such as macOS `/var -> /private/var`)
/// or a user-symlinked `workspace_root`.
pub(crate) fn validate_sqlite_parent_dirs_readonly(
    db_path: &Path,
    workspace_root: Option<&Path>,
) -> Result<(), SqlitePathCheckError> {
    let Some(parent) = db_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }

    if let Some(ws_root) = workspace_root {
        if let Ok(rel_parent) = parent.strip_prefix(ws_root) {
            check_existing_workspace_root_dir(ws_root)?;
            let mut current = ws_root.to_path_buf();
            for comp in rel_parent.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(segment) => {
                        current.push(segment);
                        check_existing_non_symlink_dir(&current)?;
                    }
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(SqlitePathCheckError::Rejected(format!(
                            "`{}` contains disallowed path component beneath workspace root",
                            db_path.display()
                        )));
                    }
                }
            }
            return Ok(());
        }
    }

    match fs::metadata(parent) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(SqlitePathCheckError::Rejected(format!(
            "`{}` must be a directory",
            parent.display()
        ))),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(SqlitePathCheckError::NotFound),
        Err(error) => Err(SqlitePathCheckError::Io(error)),
    }
}

/// Reject symlinks and non-regular files at `db_path` and its `-wal`, `-shm`, and `-journal`
/// sidecars using `fs::symlink_metadata` fail-closed.
pub(crate) fn validate_sqlite_db_and_sidecars(
    db_path: &Path,
    must_exist: bool,
) -> Result<(), SqlitePathCheckError> {
    match fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must not be a symlink",
                    db_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must be a regular SQLite database file",
                    db_path.display()
                )));
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            if must_exist {
                return Err(SqlitePathCheckError::NotFound);
            }
        }
        Err(error) => return Err(SqlitePathCheckError::Io(error)),
    }

    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = sqlite_sidecar_path(db_path, suffix);
        match fs::symlink_metadata(&sidecar) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must not be a symlink",
                    sidecar.display()
                )));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must be a regular SQLite sidecar file",
                    sidecar.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(SqlitePathCheckError::Io(error)),
        }
    }
    Ok(())
}

fn ensure_workspace_root_dir(ws_root: &Path) -> Result<(), SqlitePathCheckError> {
    match fs::symlink_metadata(ws_root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target_meta = fs::metadata(ws_root).map_err(SqlitePathCheckError::Io)?;
            if !target_meta.is_dir() {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must be a directory",
                    ws_root.display()
                )));
            }
            Ok(())
        }
        Ok(meta) if !meta.is_dir() => Err(SqlitePathCheckError::Rejected(format!(
            "`{}` must be a directory",
            ws_root.display()
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(ws_root).map_err(SqlitePathCheckError::Io)
        }
        Err(error) => Err(SqlitePathCheckError::Io(error)),
    }
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<(), SqlitePathCheckError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SqlitePathCheckError::Rejected(format!(
            "`{}` must not be a symlink",
            dir.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(SqlitePathCheckError::Rejected(format!(
            "`{}` must be a directory",
            dir.display()
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => match fs::create_dir(dir) {
            Ok(()) => Ok(()),
            Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(dir).map_err(SqlitePathCheckError::Io)?;
                if meta.file_type().is_symlink() {
                    return Err(SqlitePathCheckError::Rejected(format!(
                        "`{}` must not be a symlink",
                        dir.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(SqlitePathCheckError::Rejected(format!(
                        "`{}` must be a directory",
                        dir.display()
                    )));
                }
                Ok(())
            }
            Err(create_err) => Err(SqlitePathCheckError::Io(create_err)),
        },
        Err(error) => Err(SqlitePathCheckError::Io(error)),
    }
}

fn check_existing_workspace_root_dir(ws_root: &Path) -> Result<(), SqlitePathCheckError> {
    match fs::symlink_metadata(ws_root) {
        Ok(meta) if meta.file_type().is_symlink() => match fs::metadata(ws_root) {
            Ok(target_meta) if target_meta.is_dir() => Ok(()),
            Ok(_) => Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a directory",
                ws_root.display()
            ))),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                Err(SqlitePathCheckError::NotFound)
            }
            Err(error) => Err(SqlitePathCheckError::Io(error)),
        },
        Ok(meta) if !meta.is_dir() => Err(SqlitePathCheckError::Rejected(format!(
            "`{}` must be a directory",
            ws_root.display()
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(SqlitePathCheckError::NotFound),
        Err(error) => Err(SqlitePathCheckError::Io(error)),
    }
}

fn check_existing_non_symlink_dir(dir: &Path) -> Result<(), SqlitePathCheckError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SqlitePathCheckError::Rejected(format!(
            "`{}` must not be a symlink",
            dir.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(SqlitePathCheckError::Rejected(format!(
            "`{}` must be a directory",
            dir.display()
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(SqlitePathCheckError::NotFound),
        Err(error) => Err(SqlitePathCheckError::Io(error)),
    }
}

pub(crate) fn canonicalized_parent_db_path(db_path: &Path) -> rusqlite::Result<PathBuf> {
    // Canonicalize the already-validated parent directory so OS ancestor symlinks (such as macOS
    // `/var -> /private/var` or a user's symlinked workspace root) do not trip SQLite's
    // `SQLITE_OPEN_NOFOLLOW`, while keeping the final database filename uncanonicalized so
    // `SQLITE_OPEN_NOFOLLOW` atomically rejects symlinked database files.
    match db_path.file_name() {
        Some(file_name) => {
            let parent = db_path
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let canon_parent = oms_platform_user::canonicalize(parent).map_err(|io_err| {
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
                    Some(format!(
                        "unable to canonicalize sqlite parent directory `{}`: {io_err}",
                        parent.display()
                    )),
                )
            })?;
            Ok(canon_parent.join(file_name))
        }
        None => Ok(db_path.to_path_buf()),
    }
}

pub(crate) fn open_sqlite_wal(db_path: &Path) -> rusqlite::Result<Connection> {
    let target_path = canonicalized_parent_db_path(db_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(&target_path, flags)?;
    enable_wal(&conn)?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(conn)
}

/// Open an existing SQLite database strictly read-only with `SQLITE_OPEN_NOFOLLOW` and verified
/// parent-directory canonicalization.
pub(crate) fn open_sqlite_readonly(db_path: &Path) -> rusqlite::Result<Connection> {
    let target_path = canonicalized_parent_db_path(db_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(&target_path, flags)?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA query_only = ON;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(conn)
}

/// Switch the database to WAL mode and return the mode that it has now.
///
/// SQLite does not use its busy timeout for this switch. It fails at once while another connection
/// does the same or closes, so wait here.
fn enable_wal(conn: &Connection) -> rusqlite::Result<String> {
    let start = Instant::now();
    loop {
        match conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0)) {
            Err(error) if is_locked(&error) && start.elapsed() < BUSY_TIMEOUT => {
                thread::sleep(BUSY_PAUSE);
            }
            switched => return switched,
        }
    }
}

fn is_locked(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn open_sqlite_wal_rejects_symlinked_database_file_with_nofollow() {
        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("outside-victim.sqlite");
        let link = tmp.path().join("linked.sqlite");
        symlink(&victim, &link).unwrap();

        assert!(open_sqlite_wal(&link).is_err());
        assert!(
            !victim.exists(),
            "SQLITE_OPEN_NOFOLLOW must not create external symlink target"
        );
    }

    #[test]
    fn open_sqlite_readonly_rejects_leaf_symlink_and_allows_ancestor_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let real_parent = tmp.path().join("real_var");
        let db_dir = real_parent.join("workspace").join(".beads");
        fs::create_dir_all(&db_dir).unwrap();
        let real_db = db_dir.join("oms-graph.sqlite");
        {
            let conn = open_sqlite_wal(&real_db).unwrap();
            conn.execute_batch("CREATE TABLE t(x INTEGER); INSERT INTO t VALUES (7);")
                .unwrap();
        }

        let ancestor_link = tmp.path().join("var_alias");
        symlink(&real_parent, &ancestor_link).unwrap();
        let aliased_db = ancestor_link
            .join("workspace")
            .join(".beads")
            .join("oms-graph.sqlite");
        let ro_conn = open_sqlite_readonly(&aliased_db).unwrap();
        let val: i64 = ro_conn
            .query_row("SELECT x FROM t", [], |row| row.get(0))
            .unwrap();
        assert_eq!(val, 7);

        let leaf_link = tmp.path().join("leaf-link.sqlite");
        symlink(&real_db, &leaf_link).unwrap();
        assert!(open_sqlite_readonly(&leaf_link).is_err());
    }
}
