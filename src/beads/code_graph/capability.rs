//! Fail-closed `R13` capability enforcement for `beads` code-graph operations (`op: "index"`).

use std::path::Path;

use oms_contracts::{CapabilitySpec, FsConstraints, RelativeResourcePath, ResourceHandleId};
use oms_sdk::SdkError;

use crate::beads::{
    code_graph::{CodeGraphMode, DEFAULT_MAX_FILE_BYTES, HARD_MAX_FILE_BYTES},
    repository::BEADS_DIR_NAME,
    tool::BEADS_WORKSPACE_ROOT_HANDLE,
};

/// Effective filesystem read bounds authorized by the caller's granted capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorizedIndexCapabilities {
    /// Maximum bytes allowed to be read from any single source file.
    pub(crate) effective_max_file_bytes: usize,
    /// Optional extension allow-list inherited from the authorizing `FsRead` grant.
    pub(crate) allowed_extensions: Vec<String>,
    /// Whether subdirectories beneath the requested subpath are readable.
    pub(crate) allow_subdirectories: bool,
}

/// Validate `granted_capabilities` fail-closed (`R13`) for `beads` `op: "index"`.
///
/// Rules:
/// - Empty `granted_capabilities` ALWAYS fails closed with [`SdkError::CapabilityDenied`].
/// - Every sub-mode requires a matching [`CapabilitySpec::FsRead`] on `workspace-root` whose
///   `subpath` covers the requested scope and whose `FsConstraints` permit the requested read
///   budget and traversal depth.
/// - Mutating sub-modes (`incremental`, `full`) additionally require a matching
///   [`CapabilitySpec::FsWrite`] on `workspace-root` covering `.beads` with non-zero write
///   budget. Read-only sub-modes (`status`, `query`) require only `FsRead`.
pub(crate) fn authorize_index_capabilities(
    granted: &[CapabilitySpec],
    mode: CodeGraphMode,
    requested_subpath: Option<&RelativeResourcePath>,
    requested_max_file_bytes: Option<usize>,
    requested_max_depth: usize,
) -> Result<AuthorizedIndexCapabilities, SdkError> {
    if granted.is_empty() {
        return Err(SdkError::CapabilityDenied(
            "beads `index` fails closed without explicit granted filesystem capabilities".into(),
        ));
    }

    let req_read_path = requested_subpath
        .cloned()
        .unwrap_or_else(RelativeResourcePath::root);
    let read_grant = select_matching_fs_read(
        granted,
        mode,
        &req_read_path,
        requested_max_file_bytes,
        requested_max_depth,
    )?;

    if mode.requires_write() && !has_matching_beads_fs_write(granted) {
        return Err(SdkError::CapabilityDenied(
            "beads `index` updates require granted `FsWrite` capability on `workspace-root` covering `.beads`"
                .into(),
        ));
    }

    Ok(read_grant)
}

/// Build the minimal [`CapabilitySpec`] set needed by `beads` `op: "index"` for
/// `Tool::invocation_capabilities`.
pub(crate) fn required_capabilities_for_index(
    arguments: &serde_json::Value,
) -> Result<Vec<CapabilitySpec>, SdkError> {
    let raw_mode = arguments
        .get("mode")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("incremental");
    let mode = CodeGraphMode::parse(raw_mode)?;
    let subpath = match arguments
        .get("subpath")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => Some(RelativeResourcePath::parse(raw).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid `subpath` for beads `index`: {err}"))
        })?),
        None => None,
    };

    let root_handle = ResourceHandleId::new(BEADS_WORKSPACE_ROOT_HANDLE).map_err(|err| {
        SdkError::Internal(format!("invalid static workspace root handle: {err}"))
    })?;
    let mut needed = vec![CapabilitySpec::FsRead {
        root_handle: root_handle.clone(),
        subpath,
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];

    if mode.requires_write() {
        let beads_subpath = RelativeResourcePath::parse(BEADS_DIR_NAME).map_err(|err| {
            SdkError::Internal(format!("invalid static beads directory subpath: {err}"))
        })?;
        needed.push(CapabilitySpec::FsWrite {
            root_handle,
            subpath: Some(beads_subpath),
            max_write_bytes: Some(16 * 1024 * 1024),
        });
    }

    Ok(needed)
}

/// Whether `rel_path` matches a non-empty extension allow-list (empty list matches all files).
pub(crate) fn path_matches_allowed_extensions(
    rel_path: &str,
    allowed_extensions: &[String],
) -> bool {
    if allowed_extensions.is_empty() {
        return true;
    }
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let Some(ext) = Path::new(file_name)
        .extension()
        .and_then(|value| value.to_str())
    else {
        return false;
    };
    if ext.is_empty() {
        return false;
    }
    allowed_extensions.iter().any(|allowed| {
        let normalized = allowed.strip_prefix('.').unwrap_or(allowed.as_str());
        !normalized.is_empty() && ext.eq_ignore_ascii_case(normalized)
    })
}

fn select_matching_fs_read(
    granted: &[CapabilitySpec],
    mode: CodeGraphMode,
    req_path: &RelativeResourcePath,
    requested_max_file_bytes: Option<usize>,
    requested_max_depth: usize,
) -> Result<AuthorizedIndexCapabilities, SdkError> {
    let mut best: Option<(bool, bool, usize, Vec<String>)> = None;

    for capability in granted {
        let CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } = capability
        else {
            continue;
        };

        if root_handle.as_str() != BEADS_WORKSPACE_ROOT_HANDLE {
            continue;
        }
        if !subpath_covers(subpath.as_ref(), req_path) {
            continue;
        }
        if mode.requires_write() {
            if !constraints.allow_list_dir {
                continue;
            }
            if requested_max_depth > 1 && !constraints.allow_subdirectories {
                continue;
            }
        }

        let effective_max_bytes = match constraints.max_read_bytes {
            Some(0) => continue,
            Some(limit) => {
                if let Some(explicit_req) = requested_max_file_bytes {
                    let req_u64 = u64::try_from(explicit_req).unwrap_or(u64::MAX);
                    if explicit_req == 0 || req_u64 > limit {
                        continue;
                    }
                    explicit_req
                } else {
                    let limit_usize = usize::try_from(limit).unwrap_or(HARD_MAX_FILE_BYTES);
                    DEFAULT_MAX_FILE_BYTES.min(limit_usize)
                }
            }
            None => requested_max_file_bytes.unwrap_or(DEFAULT_MAX_FILE_BYTES),
        };

        let unrestricted_ext = constraints.allowed_extensions.is_empty();
        let allow_subdirs = constraints.allow_subdirectories;
        let candidate_rank = (allow_subdirs, unrestricted_ext, effective_max_bytes);
        let should_replace = match &best {
            None => true,
            Some((best_subdirs, best_unrestricted, best_bytes, _)) => {
                candidate_rank > (*best_subdirs, *best_unrestricted, *best_bytes)
            }
        };
        if should_replace {
            best = Some((
                allow_subdirs,
                unrestricted_ext,
                effective_max_bytes,
                constraints.allowed_extensions.clone(),
            ));
        }
    }

    let Some((allow_subdirectories, _, effective_max_file_bytes, allowed_extensions)) = best else {
        let scope_desc = if req_path.is_root() {
            "workspace root".to_owned()
        } else {
            format!(
                "subpath `{}`",
                oms_sdk::sanitize_terminal_text(req_path.as_str())
            )
        };
        return Err(SdkError::CapabilityDenied(format!(
            "beads `index` ({}) requires granted `FsRead` capability on `{BEADS_WORKSPACE_ROOT_HANDLE}` covering {scope_desc} within `FsConstraints`",
            mode.as_str()
        )));
    };

    Ok(AuthorizedIndexCapabilities {
        effective_max_file_bytes,
        allowed_extensions,
        allow_subdirectories,
    })
}

fn has_matching_beads_fs_write(granted: &[CapabilitySpec]) -> bool {
    let Ok(beads_path) = RelativeResourcePath::parse(BEADS_DIR_NAME) else {
        return false;
    };
    granted.iter().any(|capability| {
        let CapabilitySpec::FsWrite {
            root_handle,
            subpath,
            max_write_bytes,
        } = capability
        else {
            return false;
        };
        root_handle.as_str() == BEADS_WORKSPACE_ROOT_HANDLE
            && subpath_covers(subpath.as_ref(), &beads_path)
            && *max_write_bytes != Some(0)
    })
}

fn subpath_covers(
    grant_subpath: Option<&RelativeResourcePath>,
    req_path: &RelativeResourcePath,
) -> bool {
    match grant_subpath {
        None => true,
        Some(prefix) if prefix.is_root() => true,
        Some(prefix) => {
            let req = req_path.as_str();
            let pref = prefix.as_str();
            req == pref
                || req
                    .strip_prefix(pref)
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    }
}
