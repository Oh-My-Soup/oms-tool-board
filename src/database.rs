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

/// Validate and create missing parent directories for `db_path` without following planted
/// workspace/directory symlinks.
///
/// When `workspace_root` is provided and `db_path` resides under it, every directory component
/// strictly beneath `workspace_root` (e.g. `.oms`, `.oms/board`) is verified not to be a symlink
/// while permitting `workspace_root` itself or OS ancestors above it (such as macOS `/var ->
/// /private/var`) to be symlinks to real directories.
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

    if parent
        .components()
        .any(|comp| matches!(comp, Component::ParentDir))
    {
        return Err(SqlitePathCheckError::Rejected(format!(
            "`{}` must not contain parent traversal segments",
            db_path.display()
        )));
    }

    let mut existing = parent;
    let mut missing_tail = Vec::new();
    loop {
        match fs::symlink_metadata(existing) {
            Ok(_) => break,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let Some(name) = existing.file_name() else {
                    return Err(SqlitePathCheckError::Io(error));
                };
                let Some(up) = existing.parent() else {
                    return Err(SqlitePathCheckError::Io(error));
                };
                if up == existing {
                    return Err(SqlitePathCheckError::Io(error));
                }
                missing_tail.push(name.to_os_string());
                if up.as_os_str().is_empty() {
                    existing = Path::new(".");
                    break;
                }
                existing = up;
            }
            Err(error) => return Err(SqlitePathCheckError::Io(error)),
        }
    }

    verify_existing_dir_and_ancestors_not_symlinks(existing)?;

    let mut current = existing.to_path_buf();
    for segment in missing_tail.into_iter().rev() {
        current.push(segment);
        ensure_non_symlink_dir(&current)?;
    }
    Ok(())
}

/// Walk `existing` and every ancestor component up to the filesystem root, rejecting any
/// non-directory or symlink (except root-level Unix OS directories such as macOS `/var` and
/// `/tmp` pointing to real directories).
fn verify_existing_dir_and_ancestors_not_symlinks(
    existing: &Path,
) -> Result<(), SqlitePathCheckError> {
    for ancestor in existing.ancestors() {
        if ancestor.as_os_str().is_empty() || ancestor.parent().is_none() {
            continue;
        }
        let meta = fs::symlink_metadata(ancestor).map_err(SqlitePathCheckError::Io)?;
        if meta.file_type().is_symlink() {
            if !is_root_level_unix_dir(ancestor) {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must not be a symlink",
                    ancestor.display()
                )));
            }
            let target_meta = fs::metadata(ancestor).map_err(SqlitePathCheckError::Io)?;
            if !target_meta.is_dir() {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must be a directory",
                    ancestor.display()
                )));
            }
        } else if !meta.is_dir() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a directory",
                ancestor.display()
            )));
        }
    }
    Ok(())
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

fn is_root_level_unix_dir(path: &Path) -> bool {
    cfg!(unix) && path.parent() == Some(Path::new("/"))
}

pub(crate) fn open_sqlite_wal(db_path: &Path) -> rusqlite::Result<Connection> {
    // Canonicalize the already-validated parent directory so OS ancestor symlinks (such as macOS
    // `/var -> /private/var` or a user's symlinked workspace root) do not trip SQLite's
    // `SQLITE_OPEN_NOFOLLOW`, while keeping the final database filename uncanonicalized so
    // `SQLITE_OPEN_NOFOLLOW` atomically rejects symlinked database files.
    let target_path = match db_path.file_name() {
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
            canon_parent.join(file_name)
        }
        None => db_path.to_path_buf(),
    };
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
}
