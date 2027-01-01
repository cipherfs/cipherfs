//! Windows plaintext export: a private staging tree beside the target,
//! published by a rename that never replaces.
//!
//! The parent path may not pass through a symbolic link or junction, and it
//! and the staging container are held open without delete sharing, so neither
//! can be renamed or replaced while the tree is built. Exclusive creation
//! detects names that NTFS treats as one (letter case) instead of reusing
//! them.

use super::{Error, ExportFile, ExportReport, Result};
use std::{
    collections::BTreeSet,
    fs::{File, FileTimes, OpenOptions},
    io,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// The export parent: its canonical (`\\?\`) path, the target name, and a
/// handle that pins it.
///
/// The handle does not share delete access, so neither the parent nor any
/// directory above it can be renamed or replaced until the export ends; NTFS
/// refuses to rename a directory while something below it is open. Once it is
/// held, no component may be a symbolic link or junction, the Windows
/// counterparts of the links the Unix walk refuses.
fn pinned_parent(target: &Path) -> Result<(PathBuf, String, File)> {
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| representable(name))
        .ok_or_else(|| {
            Error::InvalidPath("Plaintext export target must name a new directory".into())
        })?
        .to_owned();
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let parent = std::path::absolute(parent)?;
    let guard = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&parent)?;
    if !guard.metadata()?.is_dir() {
        return Err(Error::InvalidPath(
            "Plaintext export parent is not a directory".into(),
        ));
    }
    let mut current = PathBuf::new();
    for component in parent.components() {
        current.push(component);
        if matches!(component, std::path::Component::Normal(_))
            && std::fs::symlink_metadata(&current)?
                .file_type()
                .is_symlink()
        {
            return Err(Error::InvalidPath(format!(
                "Plaintext export parent {current:?} is a symbolic link or junction"
            )));
        }
    }
    // Free of links, the canonical form names the same directory; its prefix
    // lifts the classic path length limit for the rename below.
    Ok((parent.canonicalize()?, name, guard))
}

/// A path component Windows stores under exactly this name: no separator,
/// stream or wildcard character, no trailing dot or space, and no device name
/// such as `CON` or `com1.txt`, which would open a device instead of a file.
fn representable(component: &str) -> bool {
    const RESERVED: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.ends_with(['.', ' '])
        || component
            .chars()
            .any(|c| c < ' ' || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
    {
        return false;
    }
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|rest| {
            matches!(
                rest,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    };
    !(RESERVED.contains(&stem.as_str()) || numbered("COM") || numbered("LPT"))
}

fn native(root: &Path, path: &str) -> Result<PathBuf> {
    let mut native = root.to_path_buf();
    for component in path.split('/') {
        if !representable(component) {
            return Err(Error::InvalidPath(format!(
                "Plaintext export path {path:?} cannot be represented on Windows"
            )));
        }
        native.push(component);
    }
    Ok(native)
}

fn native_path_error(error: io::Error, path: &str) -> Error {
    if error.kind() == io::ErrorKind::AlreadyExists {
        Error::InvalidPath(format!(
            "Plaintext export path {path:?} aliases another native file or directory"
        ))
    } else {
        Error::Io(io::Error::new(
            error.kind(),
            format!("Cannot create plaintext export path {path:?}: {error}"),
        ))
    }
}

struct StagingTree {
    container: PathBuf,
    // Held without delete sharing: the container cannot be renamed, replaced
    // or removed by anyone else until the export ends.
    guard: Option<File>,
    tree: PathBuf,
}

impl StagingTree {
    fn create(parent: &Path) -> Result<Self> {
        for _ in 0..16 {
            let container = parent.join(format!(
                ".cipherfs-export-{}",
                crate::core::FileId::random()
            ));
            match crate::core::owner::private::create_private_directory(&container) {
                Ok(()) => {}
                Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
            let guard = match OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&container)
            {
                Ok(guard) => guard,
                Err(error) => {
                    let _ = std::fs::remove_dir(&container);
                    return Err(Error::Io(error));
                }
            };
            let tree = container.join("tree");
            let staging = Self {
                container,
                guard: Some(guard),
                tree,
            };
            std::fs::create_dir(&staging.tree)?;
            return Ok(staging);
        }
        Err(Error::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Could not allocate a private export staging directory",
        )))
    }

    /// Build every pathname before reading bodies.
    fn preflight(&self, directories: &BTreeSet<String>, files: &[ExportFile]) -> Result<()> {
        for path in directories {
            std::fs::create_dir(native(&self.tree, path)?)
                .map_err(|error| native_path_error(error, path))?;
        }
        for file in files {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(native(&self.tree, &file.path)?)
                .map_err(|error| native_path_error(error, &file.path))?;
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn publish(&self, target: &Path) -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
        let source: Vec<u16> = self.tree.as_os_str().encode_wide().chain([0]).collect();
        let destination: Vec<u16> = target.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: both paths are NUL terminated and outlive the call. Without
        // MOVEFILE_REPLACE_EXISTING an existing target is never replaced.
        let moved = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_WRITE_THROUGH,
            )
        };
        // As on Unix, a target that appeared meanwhile is an I/O error of
        // kind `AlreadyExists`.
        if moved == 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        Ok(())
    }
}

impl Drop for StagingTree {
    fn drop(&mut self) {
        // After publication only the empty container remains. Nothing below
        // it is a link: every entry was created here by this export. Release
        // the guard first; it does not share delete access, even with us.
        drop(self.guard.take());
        if std::fs::remove_dir_all(&self.container).is_err() {
            tracing::warn!(
                error_code = "export_staging_cleanup_failed",
                "Could not remove a private export staging container"
            );
        }
    }
}

pub(super) fn export(
    vault: &crate::core::Vault,
    target: &Path,
    files: &[ExportFile],
    directories: &BTreeSet<String>,
    objects: Option<&super::ObjectExport>,
) -> Result<ExportReport> {
    let (parent, target_name, _parent_guard) = pinned_parent(target)?;
    let target = parent.join(&target_name);
    match std::fs::symlink_metadata(&target) {
        Ok(_) => return Err(Error::already_exists(target.to_string_lossy())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::Io(error)),
    }
    let tree = StagingTree::create(&parent)?;
    tree.preflight(directories, files)?;
    let mut report = ExportReport::default();
    if let Some(objects) = objects {
        use std::io::Write;
        let mut mapping = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(native(&tree.tree, &objects.directory)?.join("keys.jsonl"))?;
        mapping.write_all(&objects.keys_jsonl)?;
        mapping.sync_all()?;
        report.objects_directory = Some(objects.directory.clone());
    }
    for entry in files {
        let path = native(&tree.tree, &entry.path)?;
        let mut output = OpenOptions::new().write(true).open(&path)?;
        if entry.is_symlink {
            use std::io::Write;
            let Some(target_bytes) = super::read_and_validate_symlink_target(vault, entry)? else {
                drop(output);
                std::fs::remove_file(&path)?;
                report.missing_content.push(entry.path.clone());
                continue;
            };
            output.write_all(&target_bytes)?;
        } else {
            let mut observed = crate::core::audit::scope::CountingWriter::new(&mut output);
            let result = crate::core::audit::scope::reentrant(|| {
                vault.audited(crate::core::audit::AuditOperation::Read, || {
                    crate::core::audit::scope::observe(
                        Some(entry.file),
                        Some(entry.version),
                        None,
                        Some(entry.snapshot.size_bytes()),
                    );
                    entry.snapshot.read_to_writer(&mut observed)
                })
            });
            crate::core::audit::scope::output(
                observed.written(),
                crate::core::audit::AuditCountAccuracy::ExactAtBoundary,
            );
            match result {
                Ok(_) => {}
                Err(Error::ContentUnavailable) => {
                    drop(output);
                    std::fs::remove_file(&path)?;
                    report.missing_content.push(entry.path.clone());
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        let mtime =
            crate::core::vault::epoch_ns_to_system_time(entry.mtime_ns).ok_or_else(|| {
                Error::InvalidConfig("Export modification time exceeds the host range".into())
            })?;
        // Windows has no execute permission bit; access is the private
        // access every entry inherits from the staging container.
        let _ = entry.executable;
        output.set_times(FileTimes::new().set_modified(mtime))?;
        output.sync_all()?;
        report.files += 1;
    }
    tree.publish(&target)?;
    crate::core::audit::scope::results(report.files);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::representable;

    #[test]
    fn only_names_windows_stores_unchanged_are_representable() {
        for name in [
            "file.txt",
            "CONSOLE",
            "com10",
            "lpt",
            ".hidden",
            "日本語",
            "a b",
        ] {
            assert!(representable(name), "{name}");
        }
        for name in [
            "",
            ".",
            "..",
            "CON",
            "con.txt",
            "Nul",
            "COM0",
            "COM1",
            "lpt9.log",
            "COM¹",
            "AUX .md",
            "conin$",
            "CONOUT$.txt",
            "name.",
            "name ",
            "a:b",
            "a*b",
            "a?b",
            "a|b",
            "a<b",
            "a>b",
            "a\"b",
            "a\\b",
            "a\u{1}b",
        ] {
            assert!(!representable(name), "{name:?}");
        }
    }
}
