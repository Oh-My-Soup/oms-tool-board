//! Platform-specific directory pinning, handle identity verification, reparse-point checks, and
//! private file hardening for [`ConfinedSqliteDir`](super::confined::ConfinedSqliteDir).

#[cfg(unix)]
mod imp {
    use std::{
        fs::{self, Permissions},
        io::{self, ErrorKind},
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::Path,
        sync::Arc,
    };

    use oms_platform_fs_safe::ConfinedRoot;

    use crate::database::{SqlitePathCheckError, confined::map_fs_safe_error};

    pub(crate) type DirIdentity = (u64, u64);

    /// Open directory handle pinned via [`ConfinedRoot::open`] (`O_RDONLY | O_DIRECTORY |
    /// O_NOFOLLOW | O_CLOEXEC`) with verified `(dev, ino)` identity.
    pub(crate) struct PinnedDir {
        confined: Arc<ConfinedRoot>,
    }

    impl PinnedDir {
        pub(crate) const fn confined(&self) -> &Arc<ConfinedRoot> {
            &self.confined
        }
    }

    pub(crate) fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
        meta.file_type().is_symlink()
    }

    /// Pin `path` using [`ConfinedRoot::open`] (atomic `O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
    /// O_CLOEXEC`, eliminating symlink and FIFO-blocking races) bracketed by `lstat` `(dev, ino)`
    /// checks before and after opening.
    pub(crate) fn pin_directory(
        path: &Path,
    ) -> Result<(PinnedDir, DirIdentity), SqlitePathCheckError> {
        let before = fs::symlink_metadata(path).map_err(map_stat_err)?;
        if is_symlink_or_reparse_point(&before) {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must not be a symlink",
                path.display()
            )));
        }
        if !before.is_dir() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a directory",
                path.display()
            )));
        }

        let confined =
            Arc::new(ConfinedRoot::open(path).map_err(|err| map_fs_safe_error(err, path))?);

        let after = fs::symlink_metadata(path).map_err(map_stat_err)?;
        if is_symlink_or_reparse_point(&after) {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must not be a symlink",
                path.display()
            )));
        }
        if !after.is_dir() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a directory",
                path.display()
            )));
        }
        let id = (after.dev(), after.ino());
        if (before.dev(), before.ino()) != id {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` changed identity while pinning directory handle",
                path.display()
            )));
        }
        Ok((PinnedDir { confined }, id))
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
        if is_symlink_or_reparse_point(&meta) {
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

    /// Cross-verify that `workspace_handle` and `dir_handle` resolve the same regular file inode
    /// (`(dev, ino)` equality) without using any ambient pathname open.
    pub(crate) fn verify_same_confined_file(
        workspace_handle: &ConfinedRoot,
        ws_rel_path: &str,
        dir_handle: &ConfinedRoot,
        dir_rel_path: &str,
        abs_path: &Path,
    ) -> Result<(), SqlitePathCheckError> {
        let ws_file = workspace_handle
            .open_file_readonly(ws_rel_path)
            .map_err(|err| map_fs_safe_error(err, abs_path))?;
        let dir_file = dir_handle
            .open_file_readonly(dir_rel_path)
            .map_err(|err| map_fs_safe_error(err, abs_path))?;
        let ws_meta = ws_file.metadata().map_err(SqlitePathCheckError::Io)?;
        let dir_meta = dir_file.metadata().map_err(SqlitePathCheckError::Io)?;
        if !ws_meta.is_file() || !dir_meta.is_file() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a regular file",
                abs_path.display()
            )));
        }
        if (ws_meta.dev(), ws_meta.ino()) != (dir_meta.dev(), dir_meta.ino()) {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` diverged between pinned workspace and directory handles",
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
        os::windows::fs::{MetadataExt, OpenOptionsExt},
        path::Path,
        sync::Arc,
    };

    use oms_platform_fs_safe::ConfinedRoot;

    use crate::database::{SqlitePathCheckError, confined::map_fs_safe_error};

    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    #[derive(Debug, Clone, Copy)]
    pub(crate) struct DirIdentity;

    pub(crate) struct PinnedDir {
        // Opened with `FILE_LIST_DIRECTORY` and WITHOUT `FILE_SHARE_DELETE` so the Windows kernel
        // blocks live rename/delete of the pinned directory for the lifetime of this handle.
        _lock_handle: File,
        confined: Arc<ConfinedRoot>,
    }

    impl PinnedDir {
        pub(crate) const fn confined(&self) -> &Arc<ConfinedRoot> {
            &self.confined
        }
    }

    /// Returns `true` for Windows symlinks as well as NTFS directory junctions / mount points
    /// (`FILE_ATTRIBUTE_REPARSE_POINT`).
    pub(crate) fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    pub(crate) fn pin_directory(
        path: &Path,
    ) -> Result<(PinnedDir, DirIdentity), SqlitePathCheckError> {
        let lock_handle = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            // Omit `FILE_SHARE_DELETE` while requesting `FILE_LIST_DIRECTORY` so `IoSetShareAccess`
            // activates kernel-level rename/delete blocking on `path`.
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
        let link_meta = fs::symlink_metadata(path).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                SqlitePathCheckError::NotFound
            } else {
                SqlitePathCheckError::Io(err)
            }
        })?;
        let handle_meta = lock_handle.metadata().map_err(SqlitePathCheckError::Io)?;
        if is_symlink_or_reparse_point(&link_meta) || is_symlink_or_reparse_point(&handle_meta) {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must not be a symlink or reparse point",
                path.display()
            )));
        }
        if !link_meta.is_dir() || !handle_meta.is_dir() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a directory",
                path.display()
            )));
        }
        // Open `ConfinedRoot` ONLY after `lock_handle` has kernel-locked `path` against rename or
        // deletion so both handles are guaranteed to bind the identical directory.
        let confined =
            Arc::new(ConfinedRoot::open(path).map_err(|err| map_fs_safe_error(err, path))?);
        Ok((
            PinnedDir {
                _lock_handle: lock_handle,
                confined,
            },
            DirIdentity,
        ))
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
        if is_symlink_or_reparse_point(&meta) {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` was replaced by a symlink or reparse point",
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

    pub(crate) fn verify_same_confined_file(
        workspace_handle: &ConfinedRoot,
        ws_rel_path: &str,
        dir_handle: &ConfinedRoot,
        dir_rel_path: &str,
        abs_path: &Path,
    ) -> Result<(), SqlitePathCheckError> {
        let ws_file = workspace_handle
            .open_file_readonly(ws_rel_path)
            .map_err(|err| map_fs_safe_error(err, abs_path))?;
        let dir_file = dir_handle
            .open_file_readonly(dir_rel_path)
            .map_err(|err| map_fs_safe_error(err, abs_path))?;
        let ws_meta = ws_file.metadata().map_err(SqlitePathCheckError::Io)?;
        let dir_meta = dir_file.metadata().map_err(SqlitePathCheckError::Io)?;
        if !ws_meta.is_file() || !dir_meta.is_file() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` must be a regular file",
                abs_path.display()
            )));
        }
        if ws_meta.len() != dir_meta.len()
            || ws_meta.creation_time() != dir_meta.creation_time()
            || ws_meta.last_write_time() != dir_meta.last_write_time()
        {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` diverged between pinned workspace and directory handles",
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

pub(crate) use imp::is_symlink_or_reparse_point;
pub(super) use imp::{
    DirIdentity, PinnedDir, harden_confined_file, pin_directory, verify_directory_identity,
    verify_same_confined_file,
};
