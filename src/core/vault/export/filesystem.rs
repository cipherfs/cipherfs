//! Directory descriptors anchor all traversal, writes, cleanup and publication.

use super::{Error, ExportFile, ExportReport, Result};
use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{File, FileTimes},
    io,
    os::unix::fs::PermissionsExt,
    path::{Component, Path},
};

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Walk each parent component from a descriptor, refusing symlinks even when
/// they stay inside the parent. `..` is an explicit caller-selected traversal.
fn open_parent(target: &Path) -> Result<(File, OsString)> {
    let name = target
        .file_name()
        .ok_or_else(|| {
            Error::InvalidPath("Plaintext export target must name a new directory".into())
        })?
        .to_owned();
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let mut directory = File::from(fs::open(".", directory_flags(), Mode::empty())?);
    for component in parent.components() {
        directory = match component {
            Component::RootDir => File::from(fs::open("/", directory_flags(), Mode::empty())?),
            Component::Normal(name) => File::from(fs::openat(
                &directory,
                name,
                directory_flags(),
                Mode::empty(),
            )?),
            Component::ParentDir => File::from(fs::openat(
                &directory,
                "..",
                directory_flags(),
                Mode::empty(),
            )?),
            Component::CurDir => continue,
            Component::Prefix(_) => {
                return Err(Error::InvalidPath("Invalid export target prefix".into()));
            }
        };
    }
    Ok((directory, name))
}

struct StagingTree {
    parent: File,
    container: File,
    directory: File,
    name: String,
}

impl StagingTree {
    fn create(parent: File) -> Result<Self> {
        for _ in 0..16 {
            let name = format!(".cipherfs-export-{}", crate::core::FileId::random());
            match fs::mkdirat(&parent, &name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                Ok(()) => {
                    let container =
                        match fs::openat(&parent, &name, directory_flags(), Mode::empty()) {
                            Ok(directory) => File::from(directory),
                            Err(error) => {
                                let _ = fs::unlinkat(&parent, &name, AtFlags::REMOVEDIR);
                                return Err(Error::Io(error.into()));
                            }
                        };
                    // Only the private container can address this source
                    // entry. A renamed/replaced container path in the ambient
                    // parent cannot substitute a different publication tree.
                    let directory = match container.try_clone() {
                        Ok(directory) => directory,
                        Err(error) => {
                            let _ = fs::unlinkat(&parent, &name, AtFlags::REMOVEDIR);
                            return Err(Error::Io(error));
                        }
                    };
                    let mut tree = Self {
                        parent,
                        directory,
                        container,
                        name,
                    };
                    fs::mkdirat(
                        &tree.container,
                        "tree",
                        Mode::RUSR | Mode::WUSR | Mode::XUSR,
                    )?;
                    tree.directory = File::from(fs::openat(
                        &tree.container,
                        "tree",
                        directory_flags(),
                        Mode::empty(),
                    )?);
                    return Ok(tree);
                }
                Err(rustix::io::Errno::EXIST) => continue,
                Err(error) => return Err(Error::Io(error.into())),
            }
        }
        Err(Error::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Could not allocate a private export staging directory",
        )))
    }

    fn directory_at(&self, path: &str) -> Result<File> {
        let mut directory = self.directory.try_clone()?;
        for name in path.split('/').filter(|name| !name.is_empty()) {
            directory = File::from(fs::openat(
                &directory,
                name,
                directory_flags(),
                Mode::empty(),
            )?);
        }
        Ok(directory)
    }

    fn parent_of(&self, path: &str) -> Result<(File, String)> {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        Ok((self.directory_at(parent)?, name.to_owned()))
    }

    /// Build every pathname before reading bodies. Exclusive creation detects
    /// native aliases (case/Unicode normalization) instead of reusing them.
    fn preflight(&self, directories: &BTreeSet<String>, files: &[ExportFile]) -> Result<()> {
        for path in directories {
            let (parent, name) = self.parent_of(path)?;
            fs::mkdirat(&parent, &name, Mode::RUSR | Mode::WUSR | Mode::XUSR)
                .map_err(|error| native_path_error(error, path))?;
        }
        for file in files {
            let (parent, name) = self.parent_of(&file.path)?;
            fs::openat(
                &parent,
                &name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|error| native_path_error(error, &file.path))?;
        }
        Ok(())
    }

    fn publish(&mut self, target_name: &OsString) -> Result<()> {
        fs::renameat_with(
            &self.container,
            "tree",
            &self.parent,
            target_name,
            RenameFlags::NOREPLACE,
        )?;
        // Rename changes two directories: persist the source removal and the
        // destination entry before reporting success.
        self.container.sync_all().and_then(|()| self.parent.sync_all())
            .map_err(|error| Error::Io(io::Error::new(error.kind(),
                format!("Plaintext export was published, but a publication directory could not be synchronized: {error}"))))
    }
}

fn native_path_error(error: rustix::io::Errno, path: &str) -> Error {
    if error == rustix::io::Errno::EXIST {
        Error::InvalidPath(format!(
            "Plaintext export path {path:?} aliases another native file or directory"
        ))
    } else {
        Error::Io(io::Error::new(
            io::Error::from(error).kind(),
            format!("Cannot create plaintext export path {path:?}: {error}"),
        ))
    }
}

/// Remove an unpublished tree without resolving any symlink or path ancestor.
fn remove_contents(directory: &File) -> io::Result<()> {
    for entry in fs::Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        match fs::openat(directory, name, directory_flags(), Mode::empty()) {
            Ok(child) => {
                remove_contents(&File::from(child))?;
                fs::unlinkat(directory, name, AtFlags::REMOVEDIR)?;
            }
            Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
                fs::unlinkat(directory, name, AtFlags::empty())?
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

impl Drop for StagingTree {
    fn drop(&mut self) {
        // Publication moves only the inner tree; never clean the descriptor
        // that now refers to the published target. The container becomes empty.
        let cleaned = remove_contents(&self.container).and_then(|()| {
            let opened = fs::fstat(&self.container)?;
            let named = fs::statat(&self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW)?;
            if opened.st_dev != named.st_dev || opened.st_ino != named.st_ino {
                return Err(io::Error::other(
                    "Private export container was moved; its replacement was left untouched",
                ));
            }
            fs::unlinkat(&self.parent, &self.name, AtFlags::REMOVEDIR).map_err(Into::into)
        });
        if let Err(_error) = cleaned {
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
    let (parent, target_name) = open_parent(target)?;
    match fs::statat(&parent, &target_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => return Err(Error::already_exists(target.to_string_lossy())),
        Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(Error::Io(error.into())),
    }
    let mut tree = StagingTree::create(parent)?;
    tree.preflight(directories, files)?;
    let mut report = ExportReport::default();
    if let Some(objects) = objects {
        use std::io::Write;
        let directory = tree.directory_at(&objects.directory)?;
        let mut mapping = File::from(fs::openat(
            &directory,
            "keys.jsonl",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        mapping.write_all(&objects.keys_jsonl)?;
        mapping.sync_all()?;
        report.objects_directory = Some(objects.directory.clone());
    }
    for entry in files {
        let (parent, name) = tree.parent_of(&entry.path)?;
        let mut output = File::from(fs::openat(
            &parent,
            &name,
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        if entry.is_symlink {
            use std::io::Write;
            let Some(target_bytes) = super::read_and_validate_symlink_target(vault, entry)? else {
                drop(output);
                fs::unlinkat(&parent, &name, AtFlags::empty())?;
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
                    fs::unlinkat(&parent, &name, AtFlags::empty())?;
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
        output.set_times(FileTimes::new().set_modified(mtime))?;
        output.set_permissions(std::fs::Permissions::from_mode(
            if entry.executable && !entry.is_symlink {
                0o700
            } else {
                0o600
            },
        ))?;
        output.sync_all()?;
        report.files += 1;
    }
    // Children before parents: persist directory entries before publishing.
    for path in directories.iter().rev() {
        tree.directory_at(path)?.sync_all()?;
    }
    tree.directory.sync_all()?;
    tree.publish(&target_name)?;
    crate::core::audit::scope::results(report.files);
    Ok(report)
}
