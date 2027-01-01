//! Path-length checks for a new directory store.
//!
//! An object path below the store root is at most
//! [`DIRECTORY_STORE_PATH_BUDGET_CHARS`](cipherfs::core::index::DIRECTORY_STORE_PATH_BUDGET_CHARS)
//! characters. Adding a store whose root leaves too little room fails at once
//! instead of failing on the first long object name.

use cipherfs::core::index::DIRECTORY_STORE_PATH_BUDGET_CHARS;
use std::path::{Path, PathBuf};

/// Longest Windows path without long-path support (`MAX_PATH` 260 less the
/// terminating NUL).
pub const WINDOWS_MAX_PATH_CHARS: usize = 259;
/// Longest path OneDrive syncs, relative to the OneDrive folder.
pub const ONEDRIVE_MAX_RELATIVE_PATH_CHARS: usize = 400;
/// Room an object needs below the root: a separator and the longest name.
pub const OBJECT_PATH_BUDGET_CHARS: usize = 1 + DIRECTORY_STORE_PATH_BUDGET_CHARS;

/// Why a directory cannot hold a store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DirectoryStorePathError {
    /// The absolute root plus the longest object path exceeds Windows paths.
    #[error(
        "the store folder path is {root_chars} characters; Windows allows at most {max_root_chars} \
         here without long paths. Choose a shallower folder or enable Windows long paths"
    )]
    WindowsPathTooLong {
        root_chars: usize,
        max_root_chars: usize,
    },
    /// The root's path inside OneDrive plus the longest object path exceeds
    /// what OneDrive syncs.
    #[error(
        "the store folder is {relative_chars} characters deep inside OneDrive; OneDrive syncs \
         at most {max_relative_chars} here. Choose a folder closer to the OneDrive root"
    )]
    OneDrivePathTooLong {
        relative_chars: usize,
        max_relative_chars: usize,
    },
}

/// Pure length rule. `root_chars` is the absolute root's length in the
/// platform's path units; `onedrive_relative_chars` the root's length relative
/// to an enclosing OneDrive folder (0 for that folder itself), if any.
pub fn check_directory_store_root_length(
    root_chars: usize,
    windows: bool,
    onedrive_relative_chars: Option<usize>,
) -> Result<(), DirectoryStorePathError> {
    if windows && root_chars + OBJECT_PATH_BUDGET_CHARS > WINDOWS_MAX_PATH_CHARS {
        return Err(DirectoryStorePathError::WindowsPathTooLong {
            root_chars,
            max_root_chars: WINDOWS_MAX_PATH_CHARS - OBJECT_PATH_BUDGET_CHARS,
        });
    }
    if let Some(relative_chars) = onedrive_relative_chars {
        if relative_chars + OBJECT_PATH_BUDGET_CHARS > ONEDRIVE_MAX_RELATIVE_PATH_CHARS {
            return Err(DirectoryStorePathError::OneDrivePathTooLong {
                relative_chars,
                max_relative_chars: ONEDRIVE_MAX_RELATIVE_PATH_CHARS - OBJECT_PATH_BUDGET_CHARS,
            });
        }
    }
    Ok(())
}

/// Length of a path in the platform's units: UTF-16 code units on Windows,
/// characters elsewhere.
fn path_chars(path: &Path) -> usize {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        // `canonicalize` returns a verbatim `\\?\` path. MAX_PATH limits the
        // ordinary spelling, which lacks those four units.
        let units = path.as_os_str().encode_wide().count();
        let verbatim_disk = matches!(
            path.components().next(),
            Some(std::path::Component::Prefix(prefix))
                if matches!(prefix.kind(), std::path::Prefix::VerbatimDisk(_))
        );
        if verbatim_disk { units - 4 } else { units }
    }
    #[cfg(not(windows))]
    {
        path.to_string_lossy().chars().count()
    }
}

/// The OneDrive folder enclosing `root`, if any: one of `known_roots` (on
/// Windows, the folders named by the `OneDrive*` environment variables), or a
/// macOS `~/Library/CloudStorage/OneDrive-*` folder.
pub fn onedrive_root(root: &Path, known_roots: &[PathBuf]) -> Option<PathBuf> {
    if let Some(known) = known_roots
        .iter()
        .filter(|known| !known.as_os_str().is_empty() && root.starts_with(known))
        .max_by_key(|known| known.components().count())
    {
        return Some(known.clone());
    }
    root.ancestors()
        .find(|ancestor| {
            let named = ancestor
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("OneDrive"));
            let parent = ancestor.parent();
            named
                && parent.is_some_and(|parent| parent.ends_with(Path::new("Library/CloudStorage")))
        })
        .map(Path::to_path_buf)
}

/// Length of `root` relative to `onedrive`, counting the separator between
/// components; 0 for the OneDrive folder itself.
fn relative_chars(root: &Path, onedrive: &Path) -> usize {
    root.strip_prefix(onedrive)
        .map(|relative| {
            relative
                .components()
                .map(|component| path_chars(Path::new(component.as_os_str())))
                .sum::<usize>()
                + relative.components().count().saturating_sub(1)
        })
        .unwrap_or(0)
}

fn known_onedrive_roots() -> Vec<PathBuf> {
    if !cfg!(windows) {
        return Vec::new();
    }
    ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect()
}

/// Check an absolute directory store root on this platform.
pub fn validate_directory_store_root(root: &Path) -> Result<(), DirectoryStorePathError> {
    let canonical = std::fs::canonicalize(root).ok();
    let root = canonical.as_deref().unwrap_or(root);
    let onedrive = onedrive_root(root, &known_onedrive_roots());
    check_directory_store_root_length(
        path_chars(root),
        cfg!(windows),
        onedrive.map(|onedrive| relative_chars(root, &onedrive)),
    )
}

/// Check the root of a directory location; other locations have no local path.
pub fn validate_new_store_path(
    location: &cipherfs::core::storage::StoreLocation,
) -> Result<(), DirectoryStorePathError> {
    match location {
        cipherfs::core::storage::StoreLocation::Directory { path, .. } => {
            validate_directory_store_root(path)
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_budget_leaves_room_for_the_longest_object_path() {
        let max_root = WINDOWS_MAX_PATH_CHARS - OBJECT_PATH_BUDGET_CHARS;
        assert_eq!(max_root, 66);
        assert_eq!(
            check_directory_store_root_length(max_root, true, None),
            Ok(())
        );
        assert_eq!(
            check_directory_store_root_length(max_root + 1, true, None),
            Err(DirectoryStorePathError::WindowsPathTooLong {
                root_chars: max_root + 1,
                max_root_chars: max_root,
            })
        );
        // Other platforms have no such limit at this length.
        assert_eq!(check_directory_store_root_length(1000, false, None), Ok(()));
        let message = check_directory_store_root_length(120, true, None)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(message.contains("shallower folder") && message.contains("long paths"));
    }

    #[test]
    fn onedrive_budget_counts_the_path_inside_onedrive() {
        let max_relative = ONEDRIVE_MAX_RELATIVE_PATH_CHARS - OBJECT_PATH_BUDGET_CHARS;
        assert_eq!(max_relative, 207);
        assert_eq!(
            check_directory_store_root_length(2000, false, Some(max_relative)),
            Ok(())
        );
        assert_eq!(
            check_directory_store_root_length(2000, false, Some(max_relative + 1)),
            Err(DirectoryStorePathError::OneDrivePathTooLong {
                relative_chars: max_relative + 1,
                max_relative_chars: max_relative,
            })
        );
        // On Windows both limits apply; the shorter one fails first.
        assert!(matches!(
            check_directory_store_root_length(150, true, Some(10)),
            Err(DirectoryStorePathError::WindowsPathTooLong { .. })
        ));
    }

    #[test]
    fn onedrive_folders_are_found_from_the_macos_layout_and_known_roots() {
        let mac = Path::new("/Users/me/Library/CloudStorage/OneDrive-Personal/stores/a");
        let onedrive = onedrive_root(mac, &[]);
        assert_eq!(
            onedrive.as_deref(),
            Some(Path::new(
                "/Users/me/Library/CloudStorage/OneDrive-Personal"
            ))
        );
        assert_eq!(relative_chars(mac, onedrive.as_deref().unwrap_or(mac)), 8);
        assert_eq!(
            onedrive_root(
                Path::new("/Users/me/Library/CloudStorage/GoogleDrive-x/a"),
                &[]
            ),
            None
        );
        assert_eq!(onedrive_root(Path::new("/Users/me/OneDrive/a"), &[]), None);
        let known = [PathBuf::from("/data/OneDrive - Company")];
        let root = Path::new("/data/OneDrive - Company/x/yy");
        assert_eq!(
            onedrive_root(root, &known).as_deref(),
            Some(Path::new("/data/OneDrive - Company"))
        );
        assert_eq!(relative_chars(root, &known[0]), 4);
        assert_eq!(relative_chars(&known[0], &known[0]), 0);
        // A deep folder inside OneDrive is refused by the full check.
        let deep =
            PathBuf::from("/Users/me/Library/CloudStorage/OneDrive-Personal").join("d".repeat(240));
        let refused = validate_directory_store_root(&deep);
        if cfg!(windows) {
            assert!(refused.is_err());
        } else {
            assert!(matches!(
                refused,
                Err(DirectoryStorePathError::OneDrivePathTooLong { .. })
            ));
        }
        assert!(validate_directory_store_root(Path::new("/srv/store")).is_ok());
    }
}
