//! Platform-specific directory pinning, handle identity verification, and private file hardening
//! for [`ConfinedSqliteDir`](super::confined::ConfinedSqliteDir).

#[cfg(unix)]
mod imp {
    use std::{
        fs::{self, File, OpenOptions, Permissions},
        io::{self, ErrorKind},
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::Path,
    };

    use oms_platform_fs_safe::ConfinedRoot;

    use crate::database::{SqlitePathCheckError, confined::map_fs_safe_error};

    pub(crate) type DirIdentity = (u64, u64);

    pub(crate) fn pin_directory(path: &Path) -> Result<(File, DirIdentity), SqlitePathCheckError> {
        let lmeta = fs::symlink_metadata(path).map_err(map_stat_err)?;
        if lmeta.file_type().is_symlink() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must not be a symlink",
                path.display()
            )));
        }
        if !lmeta.is_dir() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a directory",
                path.display()
            )));
        }
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(map_stat_err)?;
        let fmeta = file.metadata().map_err(SqlitePathCheckError::Io)?;
        if !fmeta.is_dir() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a directory",
                path.display()
            )));
        }
        let id = (fmeta.dev(), fmeta.ino());
        if (lmeta.dev(), lmeta.ino()) != id {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` changed identity while pinning directory handle",
                path.display()
            )));
        }
        verify_directory_identity(path, id)?;
        Ok((file, id))
    }

    pub(crate) fn verify_directory_identity(
        path: &Path,
        expected: DirIdentity,
    ) -> Result<(), SqlitePathCheckError> {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                SqlitePathCheckError::Rejected(format!(
                    "confined directory `{}` disappeared",
                    path.display()
                ))
            } else {
                SqlitePathCheckError::Io(err)
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` was replaced by a symlink",
                path.display()
            )));
        }
        if !meta.is_dir() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` is no longer a directory",
                path.display()
            )));
        }
        if (meta.dev(), meta.ino()) != expected {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` was replaced by a different directory",
                path.display()
            )));
        }
        Ok(())
    }

    pub(crate) fn verify_file_matches_handle(
        workspace_handle: &ConfinedRoot,
        rel_path: &str,
        abs_path: &Path,
    ) -> Result<(), SqlitePathCheckError> {
        let file = workspace_handle
            .open_file_readonly(rel_path)
            .map_err(|err| map_fs_safe_error(err, abs_path))?;
        let fmeta = file.metadata().map_err(SqlitePathCheckError::Io)?;
        let lmeta = fs::symlink_metadata(abs_path).map_err(map_stat_err)?;
        if lmeta.file_type().is_symlink() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must not be a symlink",
                abs_path.display()
            )));
        }
        if !lmeta.is_file() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a regular file",
                abs_path.display()
            )));
        }
        if (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino()) {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` diverged from confined handle identity",
                abs_path.display()
            )));
        }
        Ok(())
    }

    /// Tighten Unix permissions to `0o600` strictly via `fchmod(2)` on an open handle-confined
    /// descriptor opened through `ConfinedRoot` (zero ambient pathname access).
    pub(crate) fn harden_confined_file(
        workspace_handle: &ConfinedRoot,
        rel_path: &str,
        abs_path: &Path,
    ) -> Result<(), SqlitePathCheckError> {
        let file = workspace_handle
            .open_file_readonly(rel_path)
            .map_err(|err| map_fs_safe_error(err, abs_path))?;
        let meta = file.metadata().map_err(SqlitePathCheckError::Io)?;
        if (meta.mode() & 0o7777) != 0o600 {
            file.set_permissions(Permissions::from_mode(0o600))
                .map_err(SqlitePathCheckError::Io)?;
        }
        Ok(())
    }

    fn map_stat_err(err: io::Error) -> SqlitePathCheckError {
        if err.kind() == ErrorKind::NotFound {
            SqlitePathCheckError::NotFound
        } else {
            SqlitePathCheckError::Io(err)
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::{
        fs::{self, File, OpenOptions},
        io::ErrorKind,
        os::windows::fs::OpenOptionsExt,
        path::Path,
    };

    use oms_platform_fs_safe::ConfinedRoot;

    use crate::database::{SqlitePathCheckError, confined::map_fs_safe_error};

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    pub(crate) type DirIdentity = ();

    pub(crate) fn pin_directory(path: &Path) -> Result<(File, DirIdentity), SqlitePathCheckError> {
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            // Omit `FILE_SHARE_DELETE` so Windows blocks live rename/delete of the pinned
            // directory while this handle is held.
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|err| {
                if err.kind() == ErrorKind::NotFound {
                    SqlitePathCheckError::NotFound
                } else {
                    SqlitePathCheckError::Io(err)
                }
            })?;
        let meta = file.metadata().map_err(SqlitePathCheckError::Io)?;
        if meta.file_type().is_symlink() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must not be a symlink",
                path.display()
            )));
        }
        if !meta.is_dir() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a directory",
                path.display()
            )));
        }
        Ok((file, ()))
    }

    pub(crate) fn verify_directory_identity(
        path: &Path,
        _expected: DirIdentity,
    ) -> Result<(), SqlitePathCheckError> {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                SqlitePathCheckError::Rejected(format!(
                    "confined directory `{}` disappeared",
                    path.display()
                ))
            } else {
                SqlitePathCheckError::Io(err)
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` was replaced by a symlink",
                path.display()
            )));
        }
        if !meta.is_dir() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` is no longer a directory",
                path.display()
            )));
        }
        Ok(())
    }

    pub(crate) fn verify_file_matches_handle(
        workspace_handle: &ConfinedRoot,
        rel_path: &str,
        abs_path: &Path,
    ) -> Result<(), SqlitePathCheckError> {
        let file = workspace_handle
            .open_file_readonly(rel_path)
            .map_err(|err| map_fs_safe_error(err, abs_path))?;
        let fmeta = file.metadata().map_err(SqlitePathCheckError::Io)?;
        if !fmeta.is_file() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a regular file",
                abs_path.display()
            )));
        }
        let meta = fs::symlink_metadata(abs_path).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                SqlitePathCheckError::NotFound
            } else {
                SqlitePathCheckError::Io(err)
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must not be a symlink",
                abs_path.display()
            )));
        }
        if !meta.is_file() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a regular file",
                abs_path.display()
            )));
        }
        Ok(())
    }

    pub(crate) fn harden_confined_file(
        _workspace_handle: &ConfinedRoot,
        _rel_path: &str,
        abs_path: &Path,
    ) -> Result<(), SqlitePathCheckError> {
        oms_platform_user::private::restrict_existing(abs_path).map_err(|err| {
            if err.kind() == ErrorKind::InvalidInput {
                SqlitePathCheckError::Rejected(err.to_string())
            } else {
                SqlitePathCheckError::Io(err)
            }
        })
    }
}

pub(super) use imp::{
    DirIdentity, harden_confined_file, pin_directory, verify_directory_identity,
    verify_file_matches_handle,
};
