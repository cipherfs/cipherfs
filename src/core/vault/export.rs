//! A consistent, pinned plaintext selection and its native directory layout.

use super::{ContentBody, Error, Result, Vault, handles, live_file, local_entries};
use crate::core::storage::metadata_store::{FileState, TxRead};
use std::{collections::BTreeSet, path::Path};

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
mod filesystem;
#[cfg(windows)]
mod windows;

const HISTORY_DIRECTORY: &str = ".cipherfs-history";
pub(super) const MAX_SYMLINK_TARGET_BYTES: usize = crate::core::index::MAX_PATH_BYTES;

/// Optional views to export alongside the current files.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExportOptions {
    /// Include unretired older content versions, including those of deleted
    /// files, under `.cipherfs-history`. Current versions and unresolved heads
    /// are excluded from this view; moves retain each version's original path.
    pub include_history: bool,
    /// Include additional unretired content heads, including losing path
    /// contenders, under `.cipherfs-history` at their materialized file path.
    /// Tombstones have no body. This option works independently of history.
    pub include_conflicts: bool,
    /// Include local-only files and directories, which export otherwise
    /// leaves out because they never left this device.
    pub include_local_only: bool,
}

/// Outcome of a published plaintext export.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExportReport {
    /// Actual directory containing raw-key bodies and keys.jsonl, when present.
    pub objects_directory: Option<String>,
    /// Number of complete content files written, including current files and
    /// any selected historical/conflict bodies. Directories and unavailable
    /// content do not count; a real empty file counts as one file.
    pub files: u64,
    /// Target-relative paths whose body returned [`Error::ContentUnavailable`].
    /// History paths include the version filename, so distinct missing
    /// versions are identified separately. No incomplete file is published.
    pub missing_content: Vec<String>,
}

impl ExportReport {
    /// Require all selected content to have been exported. An incomplete
    /// export still leaves the complete files in the published directory.
    pub fn ensure_complete(&self) -> std::result::Result<(), crate::diagnostics::OutcomeError> {
        if self.missing_content.is_empty() {
            Ok(())
        } else {
            Err(crate::diagnostics::OutcomeError::ExportIncomplete {
                files_count: self.files,
                missing_count: self.missing_content.len() as u64,
            })
        }
    }
}

// Only the native exporter reads these; other platforms refuse export.
#[cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    )),
    expect(dead_code)
)]
struct ObjectExport {
    directory: String,
    keys_jsonl: Vec<u8>,
}

fn object_export(tx: &impl TxRead, options: ExportOptions) -> Result<Option<ObjectExport>> {
    use base64::Engine;
    let states = tx.all_file_states()?;
    let objects: Vec<_> = states
        .into_iter()
        .filter(|(_, state)| {
            state.namespace_kind == crate::core::index::NamespaceKind::Object
                && (!state.deleted || options.include_history || options.include_conflicts)
        })
        .collect();
    if objects.is_empty() {
        return Ok(None);
    }
    let mut occupied: Vec<_> = tx
        .all_paths()?
        .into_iter()
        .map(|(_, entry)| entry.path)
        .collect();
    if options.include_local_only {
        occupied.extend(local_entries::all(tx)?.into_iter().map(|e| e.path));
    }
    let mut suffix = 0u64;
    let directory = loop {
        let candidate = if suffix == 0 {
            "objects".to_owned()
        } else {
            format!("objects-{suffix}")
        };
        if !occupied
            .iter()
            .any(|path| path == &candidate || path.starts_with(&format!("{candidate}/")))
        {
            break candidate;
        }
        suffix = suffix
            .checked_add(1)
            .ok_or_else(|| Error::Other("No object export directory is available".into()))?;
    };
    let mut keys_jsonl = Vec::new();
    for (file, state) in objects {
        let version = tx
            .version(&state.current)?
            .ok_or_else(|| Error::Corrupted("Object export version missing".into()))?;
        serde_json::to_writer(&mut keys_jsonl, &serde_json::json!({
            "file_id": crate::core::crypto::encode_id_text(&file),
            "key_base64": base64::engine::general_purpose::STANDARD.encode(&version.record.identity.object_key),
        })).map_err(|e| Error::Other(e.to_string()))?;
        keys_jsonl.push(b'\n');
    }
    Ok(Some(ObjectExport {
        directory,
        keys_jsonl,
    }))
}

struct Selection {
    file: crate::core::FileId,
    version: crate::core::VersionId,
    path: String,
    body: ContentBody,
}

#[cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    )),
    expect(dead_code)
)]
pub(super) struct ExportFile {
    file: crate::core::FileId,
    version: crate::core::VersionId,
    path: String,
    mtime_ns: i64,
    executable: bool,
    is_symlink: bool,
    snapshot: handles::ReadSnapshot,
}

/// Validate a decrypted symlink (`ContentBody.is_symlink = true`) target per `FORMAT.md §7.1 / §8`:
/// valid UTF-8, no NUL bytes, and length `1..=12,288` bytes.
#[cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows,
        test
    )),
    expect(dead_code)
)]
pub(super) fn validate_symlink_target<'a>(path: &str, bytes: &'a [u8]) -> Result<&'a str> {
    if bytes.is_empty() || bytes.len() > MAX_SYMLINK_TARGET_BYTES {
        return Err(Error::InvalidPath(format!(
            "Symlink target for {path:?} must be 1..={MAX_SYMLINK_TARGET_BYTES} bytes"
        )));
    }
    let target = std::str::from_utf8(bytes).map_err(|_| {
        Error::InvalidPath(format!("Symlink target for {path:?} is not valid UTF-8"))
    })?;
    if target.contains('\0') {
        return Err(Error::InvalidPath(format!(
            "Symlink target for {path:?} contains a NUL byte"
        )));
    }
    Ok(target)
}

/// Whether resolving `target` from `export_path` would escape the export root
/// (absolute path, Windows drive/UNC prefix, or `..` past the root).
#[cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows,
        test
    )),
    expect(dead_code)
)]
pub(super) fn symlink_target_escapes_root(export_path: &str, target: &str) -> bool {
    let raw = target.as_bytes();
    if target.starts_with('/')
        || target.starts_with('\\')
        || (raw.len() >= 2 && raw[0].is_ascii_alphabetic() && raw[1] == b':')
    {
        return true;
    }
    let parent_depth = export_path.rsplit_once('/').map_or(0usize, |(parent, _)| {
        parent.split('/').filter(|part| !part.is_empty()).count()
    });
    let mut depth = parent_depth;
    for component in target.split(['/', '\\']) {
        match component {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
            }
            _ => depth = depth.saturating_add(1),
        }
    }
    false
}

/// Read and validate a symlink (`ContentBody.is_symlink = true`) entry's target bytes under the normal
/// read audit scope. Returns `Ok(None)` on `Error::ContentUnavailable`, rejects
/// invalid targets cleanly, and logs a diagnostic warning because the exporter
/// materializes symlinks as regular files (matching `recover.py` and
/// `FORMAT.md §8` so directory traversal outside the target root is impossible).
#[cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    )),
    expect(dead_code)
)]
pub(super) fn read_and_validate_symlink_target(
    vault: &Vault,
    entry: &ExportFile,
) -> Result<Option<Vec<u8>>> {
    let size = entry.snapshot.size_bytes();
    if size == 0 || size > MAX_SYMLINK_TARGET_BYTES as u64 {
        return Err(Error::InvalidPath(format!(
            "Symlink target for {:?} must be 1..={MAX_SYMLINK_TARGET_BYTES} bytes",
            entry.path
        )));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    let mut observed = crate::core::audit::scope::CountingWriter::new(&mut bytes);
    let result = crate::core::audit::scope::reentrant(|| {
        vault.audited(crate::core::audit::AuditOperation::Read, || {
            crate::core::audit::scope::observe(
                Some(entry.file),
                Some(entry.version),
                None,
                Some(size),
            );
            entry.snapshot.read_to_writer(&mut observed)
        })
    });
    let written = observed.written();
    drop(observed);
    crate::core::audit::scope::output(
        written,
        crate::core::audit::AuditCountAccuracy::ExactAtBoundary,
    );
    match result {
        Ok(_) => {}
        Err(Error::ContentUnavailable) => return Ok(None),
        Err(error) => return Err(error),
    }
    let target = validate_symlink_target(&entry.path, &bytes)?;
    let escaping_target = symlink_target_escapes_root(&entry.path, target);
    tracing::warn!(
        event_code = "export_symlink_materialized_as_file",
        escaping_target,
        "Symlink entry materialized as a regular file for traversal-safe export"
    );
    Ok(Some(bytes))
}

/// The same shown-file rule as list/head, and the same retained versions and
/// head membership as history/conflicts. Body I/O happens only after pinning.
fn select_files(
    tx: &impl TxRead,
    options: ExportOptions,
    objects: Option<&ObjectExport>,
) -> Result<Vec<Selection>> {
    let mut selected = Vec::new();
    let mut shown = BTreeSet::new();
    for (_, entry) in tx.all_paths()? {
        if let Some(live) = live_file(tx, &entry.path)? {
            if (options.include_history || options.include_conflicts)
                && (entry.path == HISTORY_DIRECTORY
                    || entry.path.starts_with(&format!("{HISTORY_DIRECTORY}/")))
            {
                return Err(Error::InvalidPath(format!(
                    "Plaintext export reserves {HISTORY_DIRECTORY:?} for historical/conflict content"
                )));
            }
            shown.insert(live.current.record.id);
            selected.push(Selection {
                file: live.current.record.file,
                version: live.current.record.id,
                path: entry.path,
                body: live.body()?.clone(),
            });
        }
    }
    if let Some(objects) = objects {
        for (file, state) in tx.all_file_states()? {
            if state.namespace_kind != crate::core::index::NamespaceKind::Object || state.deleted {
                continue;
            }
            let current = tx
                .version(&state.current)?
                .ok_or_else(|| Error::Corrupted("Object export version missing".into()))?;
            let body = current
                .record
                .content()
                .ok_or_else(|| Error::Corrupted("Object export content missing".into()))?;
            shown.insert(current.record.id);
            selected.push(Selection {
                file: current.record.file,
                version: current.record.id,
                path: format!(
                    "{}/{}",
                    objects.directory,
                    crate::core::crypto::encode_id_text(&file)
                ),
                body: body.clone(),
            });
        }
    }
    if options.include_local_only {
        for entry in local_entries::all(tx)? {
            let version = entry.version();
            if let Some(body) = entry.body {
                selected.push(Selection {
                    file: entry.id,
                    version,
                    path: entry.path,
                    body,
                });
            }
        }
    }
    if options.include_history || options.include_conflicts {
        let states: std::collections::BTreeMap<_, FileState> = tx
            .all_file_states()?
            .into_iter()
            .map(|(key, state)| {
                let file = crate::core::FileId(key.try_into().map_err(|_| {
                    Error::Corrupted("Invalid file identity in export selection".into())
                })?);
                Ok((file, state))
            })
            .collect::<Result<_>>()?;
        for (_, version) in tx.all_versions()? {
            let id = version.record.id;
            if shown.contains(&id) || tx.retired(&id)?.is_some() {
                continue;
            }
            let Some(body) = version.record.content() else {
                continue;
            };
            let state = states
                .get(&version.record.file)
                .ok_or_else(|| Error::Corrupted("An export version's file is missing".into()))?;
            let is_head = state.heads.contains(&id);
            if (is_head && !options.include_conflicts) || (!is_head && !options.include_history) {
                continue;
            }
            let path = if state.namespace_kind == crate::core::index::NamespaceKind::Object {
                let objects = objects
                    .ok_or_else(|| Error::Corrupted("Object export mapping missing".into()))?;
                format!("{}/{}", objects.directory, version.record.file.to_string())
            } else if is_head {
                state.path.clone()
            } else {
                version.record.path.clone()
            };
            selected.push(Selection {
                file: version.record.file,
                version: id,
                path: format!(
                    "{HISTORY_DIRECTORY}/{path}/{}-{}-{}",
                    version.time_ms, version.device, id
                ),
                body: body.clone(),
            });
        }
    }
    selected.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(selected)
}

/// Paths of the explicit directory entries, each with its ancestors.
fn explicit_directories(tx: &impl TxRead, include_local_only: bool) -> Result<BTreeSet<String>> {
    let mut directories = BTreeSet::new();
    if include_local_only {
        for entry in local_entries::all(tx)? {
            if entry.is_directory() {
                for (offset, _) in entry.path.match_indices('/') {
                    directories.insert(entry.path[..offset].to_owned());
                }
                directories.insert(entry.path);
            }
        }
    }
    tx.visit_paths(|_, entry| {
        if !entry.directories.is_empty() {
            for (offset, _) in entry.path.match_indices('/') {
                directories.insert(entry.path[..offset].to_owned());
            }
            directories.insert(entry.path);
        }
        Ok(())
    })?;
    Ok(directories)
}

/// Reject exact file/directory collisions before touching the destination.
/// Host case/normalization aliases are checked while creating the private tree.
fn directory_layout(
    files: &[Selection],
    explicit: BTreeSet<String>,
    options: ExportOptions,
) -> Result<BTreeSet<String>> {
    let paths: BTreeSet<_> = files.iter().map(|file| file.path.as_str()).collect();
    let mut directories = explicit;
    if options.include_history || options.include_conflicts {
        directories.insert(HISTORY_DIRECTORY.to_owned());
    }
    for file in files {
        // Vault keys have already passed the index's length limit. Generated
        // archive paths add a prefix and filename and may exceed that limit;
        // descriptor-relative traversal still preserves their exact components.
        if file
            .path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == ".." || part.contains('\0'))
        {
            return Err(Error::Corrupted(
                "Noncanonical plaintext export path".into(),
            ));
        }
        for (offset, _) in file.path.match_indices('/') {
            directories.insert(file.path[..offset].to_owned());
        }
    }
    for directory in &directories {
        if paths.contains(directory.as_str()) {
            return Err(Error::InvalidPath(format!(
                "{}{directory:?}",
                crate::core::error::EXPORT_LAYOUT_COLLISION_PREFIX
            )));
        }
    }
    if paths.len() != files.len() {
        return Err(Error::Corrupted("Duplicate plaintext export paths".into()));
    }
    Ok(directories)
}

impl Vault {
    /// Stream a consistent snapshot into a **new** plaintext directory.
    ///
    /// `target` must not exist, even as an empty directory or symlink; its
    /// parent must exist and contain no symlink path components. Relative
    /// targets are supported. A caller may explicitly canonicalize a trusted
    /// parent alias before calling. Every file/directory layout, including
    /// host case and normalization aliases, must be representable without
    /// renaming. `.cipherfs-history` is reserved when either option is enabled.
    /// Explicit empty directories are created.
    ///
    /// Current files use the list/head winner at each materialized path. Old
    /// versions use their original path, and additional heads use the current
    /// path of their FileId. Archive names are
    /// `.cipherfs-history/<path>/<time_ms>-<full-device-id>-<full-version-id>`,
    /// using complete canonical `ed25519-` and `b3-` identities.
    /// Versions selected under one Vault lock remain immutable and pin their
    /// CAS units during concurrent changes, retirement and partial eviction.
    /// Content is streamed outside that lock, including on-demand reads from
    /// registered sources; offline missing content is reported explicitly.
    ///
    /// Modification time is applied at millisecond precision. Files and
    /// directories are private (Unix 0600/0700; on Windows an access list for
    /// the current user only); executable files receive owner
    /// execute permission where supported. Owner, ACL and other permissions
    /// are not copied. Corruption, authentication and I/O errors fail the
    /// export; only `ContentUnavailable` goes into the report. A private
    /// staging tree is published atomically without replacing any target,
    /// including one created during streaming. Failures before publication
    /// leave no target. A directory sync failure after publication is
    /// reported explicitly as an already-published export.
    ///
    /// This exclusive, anchored filesystem implementation supports Linux,
    /// Android and Apple platforms. Windows publishes the same way from a
    /// private staging tree, refuses a parent reached through a symbolic link
    /// or junction, and rejects names Windows cannot store unchanged, such as
    /// device names. Other platforms return `Unsupported`.
    pub fn export_plaintext(
        &self,
        target: impl AsRef<Path>,
        options: ExportOptions,
    ) -> Result<ExportReport> {
        self.audited(crate::core::audit::AuditOperation::Export, || {
            let (files, directories, objects) = {
                let mut inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                let objects = object_export(&tx, options)?;
                let selected = select_files(&tx, options, objects.as_ref())?;
                let mut directories = directory_layout(
                    &selected,
                    explicit_directories(&tx, options.include_local_only)?,
                    options,
                )?;
                if let Some(objects) = &objects {
                    directories.insert(objects.directory.clone());
                }
                drop(tx);
                let (metadata, bodies): (Vec<_>, Vec<_>) = selected
                    .into_iter()
                    .map(|file| {
                        let is_symlink = file.body.is_symlink;
                        (
                            (
                                file.file,
                                file.version,
                                file.path,
                                file.body.mtime_ns,
                                file.body.executable,
                                is_symlink,
                            ),
                            file.body,
                        )
                    })
                    .unzip();
                let snapshots =
                    handles::capture_read_snapshots_locked(&mut inner, &self.inner, bodies)?;
                let files = metadata
                    .into_iter()
                    .zip(snapshots)
                    .map(
                        |((file, version, path, mtime_ns, executable, is_symlink), snapshot)| {
                            ExportFile {
                                file,
                                version,
                                path,
                                mtime_ns,
                                executable,
                                is_symlink,
                                snapshot,
                            }
                        },
                    )
                    .collect::<Vec<_>>();
                (files, directories, objects)
            };
            #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
            {
                filesystem::export(
                    self,
                    target.as_ref(),
                    &files,
                    &directories,
                    objects.as_ref(),
                )
            }
            #[cfg(windows)]
            {
                windows::export(
                    self,
                    target.as_ref(),
                    &files,
                    &directories,
                    objects.as_ref(),
                )
            }
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_vendor = "apple",
                windows
            )))]
            {
                let _ = (target, files, directories, objects);
                Err(Error::Unsupported(
                    "Exclusive anchored plaintext export on this platform".into(),
                ))
            }
        })
    }
}

#[cfg(test)]
mod symlink_tests {
    use super::*;

    #[test]
    fn symlink_target_validation_enforces_utf8_no_nul_and_bounds() {
        assert!(validate_symlink_target("link", b"").is_err());
        assert_eq!(validate_symlink_target("link", b"a").ok(), Some("a"));
        let max = vec![b'x'; MAX_SYMLINK_TARGET_BYTES];
        assert!(validate_symlink_target("link", &max).is_ok());
        let too_long = vec![b'x'; MAX_SYMLINK_TARGET_BYTES + 1];
        assert!(validate_symlink_target("link", &too_long).is_err());
        assert!(validate_symlink_target("link", &[0xff, 0xfe]).is_err());
        assert!(validate_symlink_target("link", b"foo\0bar").is_err());
    }

    #[test]
    fn symlink_escape_detection_catches_absolute_and_parent_traversals() {
        assert!(!symlink_target_escapes_root("dir/link", "sibling.txt"));
        assert!(!symlink_target_escapes_root("a/b/link", "../../c/file"));
        assert!(symlink_target_escapes_root("a/b/link", "../../../outside"));
        assert!(symlink_target_escapes_root("link", "../outside"));
        assert!(symlink_target_escapes_root("link", "/etc/passwd"));
        assert!(symlink_target_escapes_root("link", "\\\\server\\share"));
        assert!(symlink_target_escapes_root("link", "C:\\Windows"));
    }

    fn write_test_symlink(vault: &Vault, path: &str, target: &[u8]) -> Result<()> {
        vault.write_file(path, target)?;
        let mut inner = vault.lock_inner()?;
        let live = match inner.locate_file(path)? {
            Some(crate::core::vault::Located::Shared(live)) => live,
            _ => return Err(Error::not_found(path)),
        };
        let mut body = live.body()?.clone();
        body.content_type = crate::core::attributes::OCTET_STREAM.into();
        body.is_symlink = true;
        inner.republish(&live, path, body)?;
        Ok(())
    }

    #[test]
    fn symlink_export_validates_targets_and_materializes_safely() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        write_test_symlink(&vault, "dir/ok-link", b"../target.txt")?;
        write_test_symlink(&vault, "dir/escape-link", b"../../../etc/passwd")?;
        let out = root.path().join("out-valid");
        let report = vault.export_plaintext(&out, ExportOptions::default())?;
        assert_eq!(report.files, 2);
        assert!(report.missing_content.is_empty());
        for (rel, expected) in [
            ("dir/ok-link", b"../target.txt".as_slice()),
            ("dir/escape-link", b"../../../etc/passwd".as_slice()),
        ] {
            let exported = out.join(rel);
            let meta = std::fs::symlink_metadata(&exported)?;
            assert!(
                meta.file_type().is_file(),
                "{rel} must materialize as a regular file"
            );
            assert_eq!(std::fs::read(&exported)?, expected);
        }

        // Empty and > 12,288 B symlink targets are rejected by index validation.
        let oversized = vec![b'a'; MAX_SYMLINK_TARGET_BYTES + 1];
        for (idx, bad) in [b"".as_slice(), oversized.as_slice()]
            .into_iter()
            .enumerate()
        {
            let bad_vault = Vault::create(root.path().join(format!("bad-idx-{idx}")), "pw")?;
            assert!(write_test_symlink(&bad_vault, "bad-link", bad).is_err());
        }

        // Non-UTF-8 and NUL-containing symlink targets pass index length bounds
        // and are cleanly rejected at export time.
        for (idx, bad) in [b"bad\0target".as_slice(), &[0xff, 0xfe]]
            .into_iter()
            .enumerate()
        {
            let bad_vault = Vault::create(root.path().join(format!("bad-{idx}")), "pw")?;
            write_test_symlink(&bad_vault, "bad-link", bad)?;
            let bad_out = root.path().join(format!("out-bad-{idx}"));
            assert!(matches!(
                bad_vault.export_plaintext(&bad_out, ExportOptions::default()),
                Err(Error::InvalidPath(_))
            ));
            assert!(!bad_out.exists());
        }
        Ok(())
    }
}
