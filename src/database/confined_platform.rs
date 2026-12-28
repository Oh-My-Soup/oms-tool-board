//! Platform-specific directory pinning, handle identity verification, reparse-point checks, and
//! handle-confined private file hardening for [`ConfinedSqliteDir`](super::confined::ConfinedSqliteDir).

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
}

/// Handle-confined private file creation & atomic replacement for Windows (and cross-platform unit
/// tests).
///
/// Creates a fresh unpredictable sibling file exclusively (`FILE_CREATE | FILE_OPEN_REPARSE_POINT`)
/// carrying a protected owner-only DACL from byte 0 via `oms_platform_fs_safe::extract_tar_gz_confined`,
/// cross-verifies that both already-pinned directory handles (`workspace_handle` and `dir_handle`)
/// observe that exact regular file, and atomically replaces the target leaf strictly through the
/// held `ConfinedRoot::rename_file` (`NtCreateFile` + `NtSetInformationFile`).
///
/// This eliminates any ambient `restrict_existing(abs_path)` call, eliminates any pre-hardening
/// ACL exposure window, rejects symlinks and NTFS junctions fail-closed, and never mutates the ACL
/// of a hard-linked external target.
#[cfg(any(windows, test))]
mod private_replace {
    use std::{io, path::Path, sync::OnceLock};

    use oms_platform_fs_safe::{
        ConfinedRoot, EntryKind, ExtractLimits, FsSafeError, extract_tar_gz_confined,
    };

    use super::verify_same_confined_file;
    use crate::database::{SqlitePathCheckError, confined::map_fs_safe_error};

    const TAR_BLOCK_SIZE: usize = 512;
    const DEFLATE_MAX_STORED_BLOCK: usize = 65_535;
    const PRIVATE_TEMP_ATTEMPTS: usize = 8;

    static CRC32_TABLE: OnceLock<[u32; 256]> = OnceLock::new();

    pub(in crate::database) struct PrivateWriteTarget<'a> {
        pub(in crate::database) canonical_dir: &'a Path,
        pub(in crate::database) workspace_handle: &'a ConfinedRoot,
        pub(in crate::database) dir_handle: &'a ConfinedRoot,
        pub(in crate::database) rel_dir: &'a str,
        pub(in crate::database) ws_rel_path: &'a str,
        pub(in crate::database) abs_path: &'a Path,
    }

    struct TempPrivateCleanup<'a> {
        workspace_handle: &'a ConfinedRoot,
        rel_path: String,
        armed: bool,
    }

    impl Drop for TempPrivateCleanup<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ignored = self.workspace_handle.remove_file(&self.rel_path);
            }
        }
    }

    /// Atomically write `content` into a brand-new owner-only file inside the pinned directory and
    /// replace `target.ws_rel_path` strictly through `target.workspace_handle`.
    pub(in crate::database) fn write_private_confined_file(
        target: &PrivateWriteTarget<'_>,
        content: &[u8],
    ) -> Result<(), SqlitePathCheckError> {
        // Fail closed before staging if the target leaf is currently a symlink, reparse point, or
        // non-regular entry.
        match target.workspace_handle.stat_entry(target.ws_rel_path) {
            Ok(info) if info.kind == EntryKind::File => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must not be a symlink",
                    target.abs_path.display()
                )));
            }
            Ok(_) => {
                return Err(SqlitePathCheckError::Rejected(format!(
                    "`{}` must be a regular SQLite database file",
                    target.abs_path.display()
                )));
            }
            Err(FsSafeError::NotFound { .. }) => {}
            Err(err) => return Err(map_fs_safe_error(err, target.abs_path)),
        }

        let expected_len = u64::try_from(content.len()).map_err(|_| {
            SqlitePathCheckError::Rejected("SQLite snapshot size exceeds u64".into())
        })?;
        let limits = ExtractLimits {
            max_entries: 1,
            max_file_bytes: expected_len,
            max_total_bytes: expected_len,
            max_path_depth: 1,
            max_path_bytes: 256,
            allow_executable_files: false,
            extra_reserved_names: Vec::new(),
        };

        let mut created_name: Option<String> = None;
        for _attempt in 0..PRIVATE_TEMP_ATTEMPTS {
            let mut entropy = [0_u8; 16];
            getrandom::fill(&mut entropy).map_err(|err| {
                SqlitePathCheckError::Io(io::Error::other(format!(
                    "failed to generate private temporary filename entropy: {err}"
                )))
            })?;
            let candidate = format!(".tmp-private-{}.part", hex::encode(entropy));
            let archive = encode_single_file_tar_gz(&candidate, content)?;
            match extract_tar_gz_confined(&archive, target.canonical_dir, limits.clone()) {
                Ok(_report) => {
                    created_name = Some(candidate);
                    break;
                }
                Err(FsSafeError::AlreadyExists { .. }) => {}
                Err(err) => return Err(map_fs_safe_error(err, target.canonical_dir)),
            }
        }

        let tmp_name = created_name.ok_or_else(|| {
            SqlitePathCheckError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exhausted private temporary filename attempts",
            ))
        })?;
        let tmp_rel = format!("{}/{tmp_name}", target.rel_dir);
        let tmp_abs = target.canonical_dir.join(&tmp_name);
        let mut cleanup = TempPrivateCleanup {
            workspace_handle: target.workspace_handle,
            rel_path: tmp_rel,
            armed: true,
        };

        // Prove both already-pinned handles observe the exact same private temporary regular file
        // before replacing the target leaf.
        verify_same_confined_file(
            target.workspace_handle,
            &cleanup.rel_path,
            target.dir_handle,
            &tmp_name,
            &tmp_abs,
        )?;
        let staged_stat = target
            .workspace_handle
            .stat_entry(&cleanup.rel_path)
            .map_err(|err| map_fs_safe_error(err, &tmp_abs))?;
        if staged_stat.kind != EntryKind::File || staged_stat.size_bytes != Some(expected_len) {
            return Err(SqlitePathCheckError::Rejected(format!(
                "`{}` did not match expected private snapshot metadata",
                tmp_abs.display()
            )));
        }

        // Atomically publish strictly relative to the held `ConfinedRoot` handle.
        target
            .workspace_handle
            .rename_file(&cleanup.rel_path, target.ws_rel_path, false, true)
            .map_err(|err| map_fs_safe_error(err, target.abs_path))?;
        cleanup.armed = false;
        Ok(())
    }

    /// Encode a single regular file (`mode = 0o600`) into an RFC 1952 gzip stream wrapping a
    /// POSIX USTAR archive using uncompressed DEFLATE stored blocks.
    pub(super) fn encode_single_file_tar_gz(
        file_name: &str,
        content: &[u8],
    ) -> Result<Vec<u8>, SqlitePathCheckError> {
        if file_name.is_empty() || file_name.len() > 100 || !file_name.is_ascii() {
            return Err(SqlitePathCheckError::Rejected(format!(
                "invalid temporary archive entry name `{file_name}`"
            )));
        }
        let content_len_u64 = u64::try_from(content.len()).map_err(|_| {
            SqlitePathCheckError::Rejected("SQLite snapshot size exceeds u64".into())
        })?;
        let size_octal = format!("{content_len_u64:011o}\0");
        if size_octal.len() != 12 {
            return Err(SqlitePathCheckError::Rejected(
                "SQLite snapshot size exceeds USTAR header range".into(),
            ));
        }

        let mut header = [0_u8; TAR_BLOCK_SIZE];
        copy_into_header(&mut header, 0, file_name.as_bytes())?;
        copy_into_header(&mut header, 100, b"0000600\0")?;
        copy_into_header(&mut header, 108, b"0000000\0")?;
        copy_into_header(&mut header, 116, b"0000000\0")?;
        copy_into_header(&mut header, 124, size_octal.as_bytes())?;
        copy_into_header(&mut header, 136, b"00000000000\0")?;
        copy_into_header(&mut header, 148, b"        ")?;
        copy_into_header(&mut header, 156, b"0")?;
        copy_into_header(&mut header, 257, b"ustar\0")?;
        copy_into_header(&mut header, 263, b"00")?;

        let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        let checksum_field = format!("{checksum:06o}\0 ");
        copy_into_header(&mut header, 148, checksum_field.as_bytes())?;

        let remainder = content.len() % TAR_BLOCK_SIZE;
        let pad_len = if remainder == 0 {
            0
        } else {
            TAR_BLOCK_SIZE.saturating_sub(remainder)
        };
        let estimated_raw = TAR_BLOCK_SIZE
            .saturating_add(content.len())
            .saturating_add(pad_len)
            .saturating_add(TAR_BLOCK_SIZE * 2);

        let mut writer = StoredGzipWriter::new(estimated_raw);
        writer.write_bytes(&header)?;
        writer.write_bytes(content)?;
        if pad_len > 0 {
            let zero_pad = [0_u8; TAR_BLOCK_SIZE];
            let pad_slice = zero_pad.get(..pad_len).ok_or_else(|| {
                SqlitePathCheckError::Io(io::Error::other("tar padding slice out of bounds"))
            })?;
            writer.write_bytes(pad_slice)?;
        }
        let eof_zeros = [0_u8; TAR_BLOCK_SIZE * 2];
        writer.write_bytes(&eof_zeros)?;
        writer.finish()
    }

    fn copy_into_header(
        header: &mut [u8; TAR_BLOCK_SIZE],
        offset: usize,
        bytes: &[u8],
    ) -> Result<(), SqlitePathCheckError> {
        let end = offset.checked_add(bytes.len()).ok_or_else(|| {
            SqlitePathCheckError::Io(io::Error::other("tar header offset overflow"))
        })?;
        let dest = header.get_mut(offset..end).ok_or_else(|| {
            SqlitePathCheckError::Io(io::Error::other("tar header range out of bounds"))
        })?;
        dest.copy_from_slice(bytes);
        Ok(())
    }

    struct StoredGzipWriter {
        out: Vec<u8>,
        pending: Vec<u8>,
        crc: u32,
        isize_mod_u32: u32,
    }

    impl StoredGzipWriter {
        fn new(estimated_raw_len: usize) -> Self {
            let block_overhead = (estimated_raw_len / DEFLATE_MAX_STORED_BLOCK)
                .saturating_add(2)
                .saturating_mul(5);
            let mut out = Vec::with_capacity(
                estimated_raw_len
                    .saturating_add(block_overhead)
                    .saturating_add(18),
            );
            // RFC 1952 header: ID1=0x1f, ID2=0x8b, CM=8 (DEFLATE), FLG=0, MTIME=0, XFL=0, OS=255.
            out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
            Self {
                out,
                pending: Vec::with_capacity(DEFLATE_MAX_STORED_BLOCK.min(estimated_raw_len)),
                crc: 0xffff_ffff,
                isize_mod_u32: 0,
            }
        }

        fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), SqlitePathCheckError> {
            self.crc = update_crc32(self.crc, bytes);
            let len_mod = u32::try_from(bytes.len() & 0xffff_ffff).unwrap_or(0);
            self.isize_mod_u32 = self.isize_mod_u32.wrapping_add(len_mod);

            let mut remaining = bytes;
            while !remaining.is_empty() {
                if self.pending.len() == DEFLATE_MAX_STORED_BLOCK {
                    self.flush_pending_block(false)?;
                }
                let space = DEFLATE_MAX_STORED_BLOCK.saturating_sub(self.pending.len());
                let take = remaining.len().min(space);
                let (head, tail) = remaining.split_at(take);
                self.pending.extend_from_slice(head);
                remaining = tail;
            }
            Ok(())
        }

        fn flush_pending_block(&mut self, is_final: bool) -> Result<(), SqlitePathCheckError> {
            let block_len = u16::try_from(self.pending.len()).map_err(|_| {
                SqlitePathCheckError::Io(io::Error::other("DEFLATE stored block exceeded u16"))
            })?;
            let nlen = !block_len;
            self.out.push(u8::from(is_final));
            self.out.extend_from_slice(&block_len.to_le_bytes());
            self.out.extend_from_slice(&nlen.to_le_bytes());
            self.out.extend_from_slice(&self.pending);
            self.pending.clear();
            Ok(())
        }

        fn finish(mut self) -> Result<Vec<u8>, SqlitePathCheckError> {
            self.flush_pending_block(true)?;
            let final_crc = self.crc ^ 0xffff_ffff;
            self.out.extend_from_slice(&final_crc.to_le_bytes());
            self.out
                .extend_from_slice(&self.isize_mod_u32.to_le_bytes());
            Ok(self.out)
        }
    }

    #[cfg(test)]
    pub(super) fn compute_crc32(bytes: &[u8]) -> u32 {
        update_crc32(0xffff_ffff, bytes) ^ 0xffff_ffff
    }

    fn update_crc32(mut crc: u32, bytes: &[u8]) -> u32 {
        let table = CRC32_TABLE.get_or_init(build_crc32_table);
        for &byte in bytes {
            let lookup_idx = usize::try_from((crc ^ u32::from(byte)) & 0xff).unwrap_or(0);
            let entry = table.get(lookup_idx).copied().unwrap_or(0);
            crc = (crc >> 8) ^ entry;
        }
        crc
    }

    fn build_crc32_table() -> [u32; 256] {
        let mut table = [0_u32; 256];
        for (index, slot) in table.iter_mut().enumerate() {
            let mut crc = u32::try_from(index).unwrap_or(0);
            for _bit in 0..8_u8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xedb8_8320;
                } else {
                    crc >>= 1;
                }
            }
            *slot = crc;
        }
        table
    }
}

#[cfg(unix)]
pub(super) use imp::harden_confined_file;
pub(crate) use imp::is_symlink_or_reparse_point;
pub(super) use imp::{
    DirIdentity, PinnedDir, pin_directory, verify_directory_identity, verify_same_confined_file,
};
#[cfg(windows)]
pub(super) use private_replace::{PrivateWriteTarget, write_private_confined_file};

#[cfg(test)]
mod tests {
    use std::fs;

    use oms_platform_fs_safe::{ExtractLimits, extract_tar_gz_confined};

    use super::{
        pin_directory,
        private_replace::{
            PrivateWriteTarget, compute_crc32, encode_single_file_tar_gz,
            write_private_confined_file,
        },
    };

    #[test]
    fn crc32_matches_standard_ieee_check_vector() {
        assert_eq!(compute_crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(compute_crc32(b""), 0x0000_0000);
    }

    #[test]
    fn single_file_tar_gz_roundtrips_across_block_and_deflate_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        for (case_idx, payload_len) in [0_usize, 1, 511, 512, 513, 65_535, 65_536, 140_000]
            .into_iter()
            .enumerate()
        {
            let dest_dir = tmp.path().join(format!("case_{case_idx}"));
            fs::create_dir_all(&dest_dir).unwrap();
            let payload: Vec<u8> = (0..payload_len)
                .map(|offset| {
                    u8::try_from((offset.wrapping_mul(31).wrapping_add(7)) & 0xff).unwrap()
                })
                .collect();
            let entry_name = ".tmp-private-0123456789abcdef0123456789abcdef.part";
            let archive = encode_single_file_tar_gz(entry_name, &payload).unwrap();
            let expected_u64 = u64::try_from(payload.len()).unwrap();
            let report = extract_tar_gz_confined(
                &archive,
                &dest_dir,
                ExtractLimits {
                    max_entries: 1,
                    max_file_bytes: expected_u64,
                    max_total_bytes: expected_u64,
                    max_path_depth: 1,
                    max_path_bytes: 256,
                    allow_executable_files: false,
                    extra_reserved_names: Vec::new(),
                },
            )
            .unwrap();
            assert_eq!(report.files_extracted, 1);
            let extracted_path = dest_dir.join(entry_name);
            assert_eq!(fs::read(&extracted_path).unwrap(), payload);

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let mode = fs::symlink_metadata(&extracted_path).unwrap().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
    }

    #[test]
    fn write_private_confined_file_replaces_atomically_rejects_symlinks_and_breaks_hardlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("workspace");
        let beads_dir = workspace.join(".beads");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&beads_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let (root_pin, _) = pin_directory(&workspace).unwrap();
        let (dir_pin, _) = pin_directory(&beads_dir).unwrap();
        let db_abs = beads_dir.join("oms-graph.sqlite");
        let target = PrivateWriteTarget {
            canonical_dir: &beads_dir,
            workspace_handle: root_pin.confined(),
            dir_handle: dir_pin.confined(),
            rel_dir: ".beads",
            ws_rel_path: ".beads/oms-graph.sqlite",
            abs_path: &db_abs,
        };

        // 1. Fresh creation and atomic replacement succeed with private permissions.
        write_private_confined_file(&target, b"snapshot-v1").unwrap();
        assert_eq!(fs::read(&db_abs).unwrap(), b"snapshot-v1");
        write_private_confined_file(&target, b"snapshot-v2-updated").unwrap();
        assert_eq!(fs::read(&db_abs).unwrap(), b"snapshot-v2-updated");

        // 2. Hard-link leaf swap breaks the hard link onto a fresh private inode without mutating
        //    the external victim file's content or permissions.
        let hardlink_victim = outside.join("victim.dat");
        fs::write(&hardlink_victim, b"victim-original-bytes").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hardlink_victim, fs::Permissions::from_mode(0o644)).unwrap();
        }
        fs::remove_file(&db_abs).unwrap();
        fs::hard_link(&hardlink_victim, &db_abs).unwrap();

        write_private_confined_file(&target, b"fresh-private-db").unwrap();
        assert_eq!(fs::read(&db_abs).unwrap(), b"fresh-private-db");
        assert_eq!(
            fs::read(&hardlink_victim).unwrap(),
            b"victim-original-bytes",
            "atomic private replacement must not overwrite hard-linked victim"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::symlink_metadata(&db_abs).unwrap().mode() & 0o777, 0o600);
            assert_eq!(
                fs::symlink_metadata(&hardlink_victim).unwrap().mode() & 0o777,
                0o644,
                "atomic private replacement must not alter hard-linked victim permissions"
            );
        }

        // 3. Symlink leaf swap fails closed and leaves external symlink target untouched.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            use crate::database::SqlitePathCheckError;
            let symlink_victim = outside.join("symlink-victim.dat");
            fs::write(&symlink_victim, b"do-not-touch").unwrap();
            fs::remove_file(&db_abs).unwrap();
            symlink(&symlink_victim, &db_abs).unwrap();

            let err = write_private_confined_file(&target, b"should-reject").unwrap_err();
            assert!(matches!(err, SqlitePathCheckError::Rejected(_)));
            assert_eq!(fs::read(&symlink_victim).unwrap(), b"do-not-touch");
        }
    }
}
