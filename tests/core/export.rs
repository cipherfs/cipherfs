//! Real directory exports, missing bodies and publication/concurrency boundaries.
#![cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
use cipherfs::core::{
    Clock, Error, ExportOptions, ImportOutcome, Result, Role, Vault, VaultWriteOptions,
    VersionInfo, chunking::ChunkingStrategy, index::retirement::DAY_MS, storage::CiphertextSource,
};
use common::{device, exchange, second_device};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, UNIX_EPOCH},
};

fn target(root: &tempfile::TempDir, name: &str) -> PathBuf {
    root.path().canonicalize().unwrap().join(name)
}

/// A directory junction, the link Windows creates without a privilege.
#[cfg(windows)]
fn junction(destination: &Path, link: &Path) {
    // `mklink` does not accept the `\\?\` prefix of canonical paths.
    let plain = |path: &Path| {
        let text = path.to_str().unwrap();
        text.strip_prefix(r"\\?\").unwrap_or(text).to_owned()
    };
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J", &plain(link), &plain(destination)])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
}

fn archive(version: &VersionInfo, path: &str) -> String {
    format!(
        ".cipherfs-history/{path}/{}-{}-{}",
        version.time_ms, version.origin_device, version.version
    )
}

/// Signed Unix epoch nanoseconds of a file's modification time.
fn mtime_ns(path: &Path) -> i64 {
    let modified = fs::metadata(path).unwrap().modified().unwrap();
    match modified.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_nanos()).unwrap(),
        Err(before) => -i64::try_from(before.duration().as_nanos()).unwrap(),
    }
}

/// `time_ns` at the resolution the native filesystem stores: NTFS keeps
/// 100 ns units (export promises millisecond precision).
fn native_ns(time_ns: i64) -> i64 {
    if cfg!(windows) {
        time_ns - time_ns.rem_euclid(100)
    } else {
        time_ns
    }
}

fn import_index(from: &Vault, to: &Vault) {
    let frontier: Vec<_> = to
        .local_frontier()
        .unwrap()
        .into_iter()
        .map(|s| (s.device, s.seq))
        .collect();
    let mut segments = from.export_segments_since(&frontier).unwrap();
    while !segments.is_empty() {
        let before = segments.len();
        segments.retain(|(_, bytes)| {
            matches!(
                to.import_segment(bytes).unwrap(),
                ImportOutcome::Deferred { .. }
            )
        });
        assert!(segments.len() < before);
    }
}

fn assert_no_staging(root: &tempfile::TempDir) {
    assert!(fs::read_dir(root.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".cipherfs-export-")
    }));
}

struct PatternReader {
    remaining_bytes: u64,
    offset_bytes: u64,
}
impl Read for PatternReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = buffer.len().min(self.remaining_bytes as usize);
        for (index, byte) in buffer[..length].iter_mut().enumerate() {
            *byte = ((self.offset_bytes + index as u64) % 251) as u8;
        }
        self.remaining_bytes -= length as u64;
        self.offset_bytes += length as u64;
        Ok(length)
    }
}

#[test]
fn current_export_round_trips_streaming_bytes_mtimes_empty_files_and_execute() {
    let root = tempfile::tempdir().unwrap();
    let v = device(root.path(), "v");
    v.write_file("empty", b"").unwrap();
    v.write_file("binary", &[0, 255, 128, b'\n']).unwrap();
    v.write_file("bin/run", b"#!/bin/sh\nexit 0\n").unwrap();
    let size_bytes = 16 * 1024 * 1024 + 17;
    v.write_from_reader(
        "nested/large",
        PatternReader {
            remaining_bytes: size_bytes,
            offset_bytes: 0,
        },
    )
    .unwrap();
    for (path, time_ns) in [
        ("empty", 1),
        ("binary", 1_600_123_456_789_012_345),
        ("bin/run", 1_700_100_200_321_654_987),
        ("nested/large", 1_750_987_654_123_000_001),
    ] {
        v.set_mtime(path, time_ns).unwrap();
    }
    v.set_executable("bin/run", true).unwrap();
    v.create_directory("empty-dir").unwrap();
    v.create_directory("empty-dir/nested").unwrap();
    let output = target(&root, "export");
    let report = v
        .export_plaintext(&output, ExportOptions::default())
        .unwrap();
    assert_eq!(report.files, 4);
    assert!(report.missing_content.is_empty());
    assert_eq!(fs::read(output.join("empty")).unwrap(), b"");
    assert_eq!(
        fs::read(output.join("binary")).unwrap(),
        [0, 255, 128, b'\n']
    );
    assert_eq!(
        fs::read(output.join("bin/run")).unwrap(),
        b"#!/bin/sh\nexit 0\n"
    );
    let mut input = fs::File::open(output.join("nested/large")).unwrap();
    let mut buffer = [0u8; 64 * 1024];
    let mut offset_bytes = 0u64;
    loop {
        let length = input.read(&mut buffer).unwrap();
        if length == 0 {
            break;
        }
        for (index, byte) in buffer[..length].iter().enumerate() {
            assert_eq!(*byte, ((offset_bytes + index as u64) % 251) as u8);
        }
        offset_bytes += length as u64;
    }
    assert_eq!(offset_bytes, size_bytes);
    for path in ["empty", "binary", "bin/run", "nested/large"] {
        assert_eq!(
            mtime_ns(&output.join(path)),
            native_ns(v.head(path).unwrap().mtime_ns)
        );
        // Windows has no execute bit; access is the user's alone either way.
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(output.join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            if path == "bin/run" { 0o700 } else { 0o600 }
        );
    }
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(!output.join(".cipherfs-history").exists());
    // Explicit empty directories are exported as empty directories.
    assert!(output.join("empty-dir/nested").is_dir());
    assert_eq!(
        fs::read_dir(output.join("empty-dir/nested"))
            .unwrap()
            .count(),
        0
    );
    assert_no_staging(&root);
}

#[test]
fn history_and_conflicts_are_independent_and_include_deleted_content() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("notes/report", b"base").unwrap();
    exchange(&a, &b);
    a.write_file("notes/report", b"a edit").unwrap();
    b.write_file("notes/report", b"b edit").unwrap();
    exchange(&a, &b);
    a.write_file("gone", b"deleted content").unwrap();
    a.delete_file("gone").unwrap();
    let shown = a.head("notes/report").unwrap().version;
    let history = a.file_history("notes/report").unwrap();
    let deleted = a.file_history("gone").unwrap();
    for (label, options) in [
        (
            "history",
            ExportOptions {
                include_history: true,
                include_conflicts: false,
                include_local_only: false,
            },
        ),
        (
            "conflicts",
            ExportOptions {
                include_history: false,
                include_conflicts: true,
                include_local_only: false,
            },
        ),
        (
            "both",
            ExportOptions {
                include_history: true,
                include_conflicts: true,
                include_local_only: false,
            },
        ),
    ] {
        let output = target(&root, label);
        let report = a.export_plaintext(&output, options).unwrap();
        let mut expected_files = 1;
        for version in history.iter().chain(&deleted) {
            let eligible = !version.is_tombstone
                && version.version != shown
                && if version.is_head {
                    options.include_conflicts
                } else {
                    options.include_history
                };
            let destination = output.join(archive(version, &version.path));
            assert_eq!(destination.is_file(), eligible, "{label}: {version:?}");
            if eligible {
                expected_files += 1;
                let mut expected = Vec::new();
                a.read_version_to_writer(&version.version, &mut expected)
                    .unwrap();
                assert_eq!(fs::read(&destination).unwrap(), expected);
                assert_eq!(mtime_ns(&destination), native_ns(version.mtime_ns));
            }
        }
        assert_eq!(report.files, expected_files);
        assert!(report.missing_content.is_empty());
        assert!(!output.join("gone").exists());
    }
}

#[test]
fn losing_path_heads_use_materialized_paths_and_old_versions_keep_original_paths() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("original", b"base").unwrap();
    exchange(&a, &b);
    a.move_file("original", "moved").unwrap();
    b.write_file("original", b"edited").unwrap();
    exchange(&a, &b);
    let moved = a.head("moved").unwrap();
    let output = target(&root, "moved-output");
    a.export_plaintext(
        &output,
        ExportOptions {
            include_history: true,
            include_conflicts: true,
            include_local_only: false,
        },
    )
    .unwrap();
    assert_eq!(fs::read(output.join("moved")).unwrap(), b"edited");
    assert!(!output.join("original").exists());
    for version in a
        .file_history("moved")
        .unwrap()
        .iter()
        .filter(|v| v.version != moved.version)
    {
        let path = if version.is_head {
            "moved"
        } else {
            &version.path
        };
        assert!(output.join(archive(version, path)).is_file());
    }
    let c = second_device(root.path(), "c", &a);
    a.write_file("same", b"first identity").unwrap();
    c.write_file("same", b"second identity").unwrap();
    exchange(&a, &c);
    let heads = a.head("same").unwrap().heads;
    let output = target(&root, "path-conflict-output");
    a.export_plaintext(
        &output,
        ExportOptions {
            include_history: false,
            include_conflicts: true,
            include_local_only: false,
        },
    )
    .unwrap();
    for head in &heads[1..] {
        let filename = format!(
            ".cipherfs-history/same/{}-{}-{}",
            head.time_ms, head.origin_device, head.version
        );
        let mut expected = Vec::new();
        a.read_head_to_writer("same", &head.version, &mut expected)
            .unwrap();
        assert_eq!(fs::read(output.join(filename)).unwrap(), expected);
    }
}

#[test]
fn partial_device_reports_each_missing_current_and_historical_destination() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    a.write_file("remote", b"old").unwrap();
    a.write_file("remote", b"new").unwrap();
    a.write_file("empty", b"").unwrap();
    let b = second_device(root.path(), "b", &a);
    b.set_role(Role::Partial).unwrap();
    import_index(&a, &b);
    b.write_file("local", b"available").unwrap();
    let old = a
        .file_history("remote")
        .unwrap()
        .into_iter()
        .find(|v| !v.is_head)
        .unwrap();
    let output = target(&root, "partial");
    let report = b
        .export_plaintext(
            &output,
            ExportOptions {
                include_history: true,
                include_conflicts: true,
                include_local_only: false,
            },
        )
        .unwrap();
    assert_eq!(report.files, 2);
    let mut expected_missing = vec!["remote".to_owned(), archive(&old, "remote")];
    expected_missing.sort();
    assert_eq!(report.missing_content, expected_missing);
    assert_eq!(fs::read(output.join("local")).unwrap(), b"available");
    assert!(output.join("empty").is_file());
    assert!(!output.join("remote").exists());
    assert!(!output.join(archive(&old, "remote")).exists());
    assert_no_staging(&root);
}

struct FaultSource {
    original: Arc<dyn CiphertextSource>,
    first_hash: [u8; 32],
    fault: &'static str,
    supplied_count: AtomicU64,
}
impl CiphertextSource for FaultSource {
    fn fetch_ciphertext(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
        if hash == self.first_hash {
            self.supplied_count.fetch_add(1, Ordering::SeqCst);
            return self.original.fetch_ciphertext(hash);
        }
        match self.fault {
            "missing" => Ok(None),
            "corrupt" => Ok(Some(vec![
                0;
                4096 + cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES
                    as usize
            ])),
            "io" => Err(Error::Io(io::Error::other("injected source failure"))),
            _ => unreachable!(),
        }
    }
    fn fetch_units_to(
        &self,
        _: &[[u8; 32]],
        _: &mut dyn FnMut(
            [u8; 32],
            cipherfs::core::storage::StatedEncryption,
            &[u8],
        ) -> cipherfs::core::Result<()>,
    ) -> cipherfs::core::Result<()> {
        // Keep prefetch disabled so the test reaches the reader's fault.
        Ok(())
    }
    fn fetch_units(&self, _: &[[u8; 32]]) -> Result<Vec<([u8; 32], Vec<u8>)>> {
        Ok(Vec::new())
    }
}

#[test]
fn midstream_missing_removes_the_file_but_corruption_and_io_abort_publication() {
    for fault in ["missing", "corrupt", "io"] {
        let root = tempfile::tempdir().unwrap();
        let a = device(root.path(), "a");
        a.set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 4096,
            },
            ..Default::default()
        })
        .unwrap();
        // Distinct blocks: equal plaintext would name a single unit.
        let body = [[7; 4096], [8; 4096], [9; 4096]].concat();
        a.write_file("body", &body).unwrap();
        let first_hash = a.content_units("body").unwrap()[0];
        let b = second_device(root.path(), "b", &a);
        import_index(&a, &b);
        let source = Arc::new(FaultSource {
            original: a.cached_ciphertext_source().unwrap(),
            first_hash,
            fault,
            supplied_count: AtomicU64::new(0),
        });
        b.add_content_source(source.clone()).unwrap();
        let output = target(&root, "export");
        let result = b.export_plaintext(&output, ExportOptions::default());
        assert!(source.supplied_count.load(Ordering::SeqCst) >= 1);
        match fault {
            "missing" => {
                let report = result.unwrap();
                assert_eq!(report.files, 0);
                assert_eq!(report.missing_content, ["body"]);
                assert!(output.is_dir());
                assert!(!output.join("body").exists());
            }
            "corrupt" => {
                assert!(matches!(
                    result,
                    Err(Error::ChecksumMismatch { .. }) | Err(Error::Corrupted(_))
                ));
                assert!(!output.exists());
            }
            "io" => {
                assert!(matches!(result, Err(Error::Io(_))));
                assert!(!output.exists());
            }
            _ => unreachable!(),
        }
        assert_no_staging(&root);
    }
}

struct GateSource {
    original: Arc<dyn CiphertextSource>,
    block_next: AtomicBool,
    ready: mpsc::Sender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
}
impl CiphertextSource for GateSource {
    fn fetch_ciphertext(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.block_next.swap(false, Ordering::SeqCst) {
            self.ready.send(()).unwrap();
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(45))
                .unwrap();
        }
        self.original.fetch_ciphertext(hash)
    }
    fn fetch_units_to(
        &self,
        _: &[[u8; 32]],
        _: &mut dyn FnMut(
            [u8; 32],
            cipherfs::core::storage::StatedEncryption,
            &[u8],
        ) -> cipherfs::core::Result<()>,
    ) -> cipherfs::core::Result<()> {
        // Keep prefetch disabled so the test reaches the reader's fault.
        Ok(())
    }
    fn fetch_units(&self, _: &[[u8; 32]]) -> Result<Vec<([u8; 32], Vec<u8>)>> {
        Ok(Vec::new())
    }
}

fn gated_source(
    from: &Vault,
    to: &Vault,
) -> (Arc<GateSource>, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (ready_sender, ready) = mpsc::channel();
    let (resume, resume_receiver) = mpsc::channel();
    let source = Arc::new(GateSource {
        original: from.cached_ciphertext_source().unwrap(),
        block_next: AtomicBool::new(false),
        ready: ready_sender,
        resume: Mutex::new(resume_receiver),
    });
    to.add_content_source(source.clone()).unwrap();
    (source, ready, resume)
}

struct FakeClock(AtomicU64);
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
fn acknowledge(v: &Vault) {
    v.flush_pending_records().unwrap();
    let device = v.device_id().unwrap();
    let seq = v
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|f| f.device == device)
        .unwrap()
        .seq;
    v.mark_published(seq).unwrap();
}

#[test]
fn one_snapshot_survives_concurrent_changes_retirement_and_partial_eviction() {
    let root = tempfile::tempdir().unwrap();
    let clock = Arc::new(FakeClock(AtomicU64::new(2_000_000_000_000)));
    let a = Vault::create_with_clock(root.path().join("a"), "password", clock.clone()).unwrap();
    a.write_file("a-first", b"first body").unwrap();
    a.write_file("z-later", b"old later body").unwrap();
    a.set_mtime("z-later", 1_234_567).unwrap();
    let old = a.head("z-later").unwrap().version;
    let old_hash = a.content_units("z-later").unwrap()[0];
    let b = second_device(root.path(), "b", &a);
    b.set_clock(clock.clone()).unwrap();
    b.set_role(Role::Partial).unwrap();
    a.publish_sync_position().unwrap();
    import_index(&a, &b);
    let (source, ready, resume) = gated_source(&a, &b);
    assert_eq!(b.read_file("z-later").unwrap(), b"old later body");
    let mut policy = b.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 0;
    b.set_local_content_policy(&policy).unwrap();
    source.block_next.store(true, Ordering::SeqCst);
    let output = target(&root, "export");
    let exporting = b.clone();
    let destination = output.clone();
    let worker = std::thread::spawn(move || {
        exporting.export_plaintext(destination, ExportOptions::default())
    });
    ready.recv_timeout(Duration::from_secs(45)).unwrap();
    assert!(!output.exists());
    b.evict_read_cache().unwrap();
    assert!(b.get_cached_ciphertext(&old_hash).unwrap().is_some());
    b.write_file("z-later", b"new later body").unwrap();
    b.write_file("new-file", b"after snapshot").unwrap();
    acknowledge(&b);
    b.purge_history("z-later").unwrap().unwrap();
    clock.0.fetch_add(40 * DAY_MS, Ordering::SeqCst);
    b.rebuild_content_references().unwrap();
    assert!(b.get_cached_ciphertext(&old_hash).unwrap().is_some());
    resume.send(()).unwrap();
    let report = worker.join().unwrap().unwrap();
    assert_eq!(report.files, 2);
    assert!(report.missing_content.is_empty());
    assert_eq!(fs::read(output.join("z-later")).unwrap(), b"old later body");
    assert_eq!(mtime_ns(&output.join("z-later")), native_ns(1_234_567));
    assert!(!output.join("new-file").exists());
    b.rebuild_content_references().unwrap();
    assert!(b.get_cached_ciphertext(&old_hash).unwrap().is_none());
    let next = target(&root, "after-retirement");
    b.export_plaintext(
        &next,
        ExportOptions {
            include_history: true,
            include_conflicts: false,
            include_local_only: false,
        },
    )
    .unwrap();
    assert!(
        b.file_history("z-later")
            .unwrap()
            .iter()
            .all(|v| v.version != old)
    );
    assert!(!next.join(".cipherfs-history/z-later").exists());
    assert_no_staging(&root);
}

#[test]
fn existing_targets_and_symlink_parents_are_never_followed_or_replaced() {
    let root = tempfile::tempdir().unwrap();
    let v = device(root.path(), "v");
    v.write_file("file", b"plaintext").unwrap();
    let existing_file = target(&root, "file-target");
    fs::write(&existing_file, b"original").unwrap();
    let existing_dir = target(&root, "dir-target");
    fs::create_dir(&existing_dir).unwrap();
    let link = target(&root, "link-target");
    let dangling = target(&root, "dangling-target");
    #[cfg(unix)]
    {
        symlink(&existing_file, &link).unwrap();
        symlink(target(&root, "absent"), &dangling).unwrap();
    }
    #[cfg(windows)]
    {
        junction(&existing_dir, &link);
        junction(&target(&root, "absent"), &dangling);
    }
    for destination in [&existing_file, &existing_dir, &link, &dangling] {
        assert!(matches!(
            v.export_plaintext(destination, ExportOptions::default()),
            Err(Error::AlreadyExists(_))
        ));
    }
    assert_eq!(fs::read(&existing_file).unwrap(), b"original");
    let parent_link = target(&root, "parent-link");
    #[cfg(unix)]
    symlink(&existing_dir, &parent_link).unwrap();
    #[cfg(windows)]
    junction(&existing_dir, &parent_link);
    assert!(
        v.export_plaintext(parent_link.join("export"), ExportOptions::default())
            .is_err()
    );
    assert!(!existing_dir.join("export").exists());
    assert_no_staging(&root);
}

#[test]
fn a_target_created_during_streaming_is_preserved_and_parent_swaps_stay_anchored() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    a.write_file("file", b"body").unwrap();
    let b = second_device(root.path(), "b", &a);
    import_index(&a, &b);
    let (source, ready, resume) = gated_source(&a, &b);
    source.block_next.store(true, Ordering::SeqCst);
    let output = target(&root, "late-target");
    let exporting = b.clone();
    let destination = output.clone();
    let worker = std::thread::spawn(move || {
        exporting.export_plaintext(destination, ExportOptions::default())
    });
    ready.recv_timeout(Duration::from_secs(45)).unwrap();
    fs::create_dir(&output).unwrap();
    resume.send(()).unwrap();
    assert!(
        matches!(worker.join().unwrap(), Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists)
    );
    assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
    assert_no_staging(&root);

    // A fresh device needs the body again, allowing a controlled parent swap.
    let c = second_device(root.path(), "c", &a);
    import_index(&a, &c);
    let (source, ready, resume) = gated_source(&a, &c);
    source.block_next.store(true, Ordering::SeqCst);
    let parent = target(&root, "parent");
    let moved_parent = target(&root, "moved-parent");
    let outside = target(&root, "outside");
    fs::create_dir(&parent).unwrap();
    fs::create_dir(&outside).unwrap();
    let exporting = c.clone();
    let destination = parent.join("export");
    let worker = std::thread::spawn(move || {
        exporting.export_plaintext(destination, ExportOptions::default())
    });
    ready.recv_timeout(Duration::from_secs(45)).unwrap();
    // Windows refuses to rename a directory while the export holds it open.
    #[cfg(windows)]
    let moved_parent = {
        assert!(fs::rename(&parent, &moved_parent).is_err());
        parent.clone()
    };
    #[cfg(unix)]
    {
        fs::rename(&parent, &moved_parent).unwrap();
        symlink(&outside, &parent).unwrap();
    }
    resume.send(()).unwrap();
    assert_eq!(worker.join().unwrap().unwrap().files, 1);
    assert_eq!(fs::read(moved_parent.join("export/file")).unwrap(), b"body");
    assert!(!outside.join("export").exists());
    assert!(fs::read_dir(&moved_parent).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".cipherfs-export-")
    }));
}

#[test]
fn replacing_the_staging_container_name_cannot_substitute_the_published_tree() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    a.write_file("file", b"authenticated body").unwrap();
    let b = second_device(root.path(), "b", &a);
    import_index(&a, &b);
    let (source, ready, resume) = gated_source(&a, &b);
    source.block_next.store(true, Ordering::SeqCst);
    let output = target(&root, "export");
    let exporting = b.clone();
    let destination = output.clone();
    let worker = std::thread::spawn(move || {
        exporting.export_plaintext(destination, ExportOptions::default())
    });
    ready.recv_timeout(Duration::from_secs(45)).unwrap();
    let container = fs::read_dir(root.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".cipherfs-export-")
        })
        .unwrap();
    let moved = target(&root, "moved-container");
    let outside = target(&root, "outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file"), b"untrusted content").unwrap();
    // Windows refuses to rename the container while the export holds it open.
    #[cfg(windows)]
    assert!(fs::rename(&container, &moved).is_err());
    #[cfg(unix)]
    {
        fs::rename(&container, &moved).unwrap();
        symlink(&outside, &container).unwrap();
    }
    resume.send(()).unwrap();
    assert_eq!(worker.join().unwrap().unwrap().files, 1);
    assert!(
        !fs::symlink_metadata(&output)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read(output.join("file")).unwrap(),
        b"authenticated body"
    );
    assert_eq!(
        fs::read(outside.join("file")).unwrap(),
        b"untrusted content"
    );
    #[cfg(unix)]
    {
        assert!(
            fs::symlink_metadata(&container)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_dir(&moved).unwrap().count(), 0);
    }
    #[cfg(windows)]
    assert_no_staging(&root);
}

#[test]
fn unrepresentable_current_and_reserved_history_names_fail_before_publication() {
    let root = tempfile::tempdir().unwrap();
    let v = device(root.path(), "v");
    v.write_file("a", b"file").unwrap();
    v.write_file("a/b", b"child").unwrap();
    let output = target(&root, "collision");
    let error = v
        .export_plaintext(
            &output,
            ExportOptions {
                include_history: true,
                include_conflicts: true,
                include_local_only: false,
            },
        )
        .unwrap_err();
    assert!(matches!(error, Error::InvalidPath(ref path) if path.contains("a")));
    assert!(!output.exists());
    v.delete_file("a").unwrap();
    v.write_file(".cipherfs-history/user", b"reserved").unwrap();
    let plain = target(&root, "ordinary");
    v.export_plaintext(&plain, ExportOptions::default())
        .unwrap();
    assert_eq!(
        fs::read(plain.join(".cipherfs-history/user")).unwrap(),
        b"reserved"
    );
    for options in [
        ExportOptions {
            include_history: true,
            include_conflicts: false,
            include_local_only: false,
        },
        ExportOptions {
            include_history: false,
            include_conflicts: true,
            include_local_only: false,
        },
    ] {
        assert!(matches!(
            v.export_plaintext(&output, options),
            Err(Error::InvalidPath(_))
        ));
        assert!(!output.exists());
    }
    assert_no_staging(&root);
}

#[test]
fn nested_historical_paths_that_alias_version_filenames_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let v = device(root.path(), "v");
    v.write_file("a", b"old").unwrap();
    v.write_file("a", b"new").unwrap();
    let old = v
        .file_history("a")
        .unwrap()
        .into_iter()
        .find(|v| !v.is_head)
        .unwrap();
    let filename = format!("{}-{}-{}", old.time_ms, old.origin_device, old.version);
    v.delete_file("a").unwrap();
    let path = format!("a/{filename}/child");
    v.write_file(&path, b"nested old").unwrap();
    v.write_file(&path, b"nested current").unwrap();
    let output = target(&root, "export");
    let result = v.export_plaintext(
        &output,
        ExportOptions {
            include_history: true,
            include_conflicts: false,
            include_local_only: false,
        },
    );
    assert!(matches!(result, Err(Error::InvalidPath(_))));
    assert!(!output.exists());
    assert_no_staging(&root);
}

#[test]
fn history_of_near_limit_keys_preserves_bytes_beyond_the_vault_key_length_limit() {
    #[cfg(windows)]
    fn read_by_descriptor(root: &Path, path: &str) -> Vec<u8> {
        // `root` is canonical, so its `\\?\` prefix lifts the path length limit.
        fs::read(
            path.split('/')
                .fold(root.to_path_buf(), |path, part| path.join(part)),
        )
        .unwrap()
    }

    #[cfg(unix)]
    fn read_by_descriptor(root: &Path, path: &str) -> Vec<u8> {
        use rustix::fs::{Mode, OFlags, openat};
        let mut parts = path.split('/').peekable();
        let mut directory = fs::File::open(root).unwrap();
        while let Some(part) = parts.next() {
            let is_directory = parts.peek().is_some();
            let flags = OFlags::RDONLY
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC
                | if is_directory {
                    OFlags::DIRECTORY
                } else {
                    OFlags::empty()
                };
            directory = fs::File::from(openat(&directory, part, flags, Mode::empty()).unwrap());
        }
        let mut bytes = Vec::new();
        directory.read_to_end(&mut bytes).unwrap();
        bytes
    }

    let root = tempfile::tempdir().unwrap();
    let v = device(root.path(), "v");
    let path_limit = cipherfs::core::index::MAX_PATH_BYTES;
    let component = format!("{}/", "x".repeat(100));
    let mut path = component.repeat((path_limit - 1) / component.len());
    path.push_str(&"x".repeat(path_limit - path.len()));
    assert_eq!(path.len(), path_limit);
    v.write_file(&path, b"old bytes\0\xff").unwrap();
    v.write_file(&path, b"current bytes\0\xfe").unwrap();
    let old = v
        .file_history(&path)
        .unwrap()
        .into_iter()
        .find(|v| !v.is_head)
        .unwrap();
    let historical_path = archive(&old, &path);
    assert!(historical_path.len() > cipherfs::core::index::MAX_PATH_BYTES);
    let output = target(&root, "export");
    let report = v
        .export_plaintext(
            &output,
            ExportOptions {
                include_history: true,
                include_conflicts: false,
                include_local_only: false,
            },
        )
        .unwrap();
    assert_eq!(report.files, 2);
    assert!(report.missing_content.is_empty());
    assert_eq!(read_by_descriptor(&output, &path), b"current bytes\0\xfe");
    assert_eq!(
        read_by_descriptor(&output, &historical_path),
        b"old bytes\0\xff"
    );
    assert!(matches!(
        v.write_file(
            &"x".repeat(cipherfs::core::index::MAX_PATH_BYTES + 1),
            b"rejected"
        ),
        Err(Error::InvalidPath(_))
    ));
    assert_no_staging(&root);
}

#[test]
fn native_case_and_normalization_aliases_are_either_preserved_or_rejected() {
    let root = tempfile::tempdir().unwrap();
    let v = device(root.path(), "v");
    for (index, path) in ["Case/one", "case/two", "Unicode/é"].iter().enumerate() {
        v.write_file(path, &[index as u8]).unwrap();
    }
    // Stored paths are NFC, so the decomposed spelling is the same file.
    v.write_file("Unicode/e\u{301}", &[3]).unwrap();
    assert_eq!(v.read_file("Unicode/é").unwrap(), [3]);
    let probe = target(&root, "probe");
    fs::create_dir(&probe).unwrap();
    fs::create_dir(probe.join("Case")).unwrap();
    let aliases = probe.join("case").exists();
    let output = target(&root, "export");
    let result = v.export_plaintext(&output, ExportOptions::default());
    if aliases {
        assert!(matches!(result, Err(Error::InvalidPath(_))));
        assert!(!output.exists());
    } else {
        assert_eq!(result.unwrap().files, 3);
        for (path, byte) in [("Case/one", 0u8), ("case/two", 1), ("Unicode/é", 3)] {
            assert_eq!(fs::read(output.join(path)).unwrap(), [byte]);
        }
    }
    assert_no_staging(&root);
}
