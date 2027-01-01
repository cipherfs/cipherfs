//! Whole-vault export uses the Core selection, metadata and failure boundaries.
#![cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
))]

use super::{
    TestVault, assert_failure, assert_output_contains, assert_success, run_cipherfs_command,
};
use cipherfs::core::{ImportOutcome, Role, Vault, VersionInfo};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::{fs, path::Path, time::UNIX_EPOCH};

/// A directory junction, the link Windows creates without a privilege.
#[cfg(windows)]
fn symlink(destination: &Path, link: &Path) -> std::io::Result<()> {
    // `mklink` does not accept the `\\?\` prefix of canonical paths.
    let plain = |path: &Path| {
        let text = path.to_str().unwrap();
        text.strip_prefix(r"\\?\").unwrap_or(text).to_owned()
    };
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J", &plain(link), &plain(destination)])
        .stdout(std::process::Stdio::null())
        .status()?;
    assert!(status.success());
    Ok(())
}

fn archive(version: &VersionInfo) -> String {
    format!(
        ".cipherfs-history/{}/{}-{}-{}",
        version.path, version.time_ms, version.origin_device, version.version
    )
}

/// Unix epoch nanoseconds of a file's modification time.
fn mtime_ns(path: &Path) -> i64 {
    i64::try_from(
        fs::metadata(path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )
    .unwrap()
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

fn exchange(a: &Vault, b: &Vault) {
    a.add_content_source(b.cached_ciphertext_source().unwrap())
        .unwrap();
    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    for _ in 0..8 {
        let mut progress = false;
        for (from, to) in [(a, b), (b, a)] {
            let frontier: Vec<_> = to
                .local_frontier()
                .unwrap()
                .into_iter()
                .map(|r| (r.device, r.seq))
                .collect();
            for (_, bytes) in from.export_segments_since(&frontier).unwrap() {
                progress |= to.import_segment(&bytes).unwrap() == ImportOutcome::Imported;
            }
        }
        if !progress {
            break;
        }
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

#[test]
fn export_streams_the_whole_vault_with_metadata_and_get_still_exports_one_file() {
    let fixture = TestVault::new().unwrap();
    let root = tempfile::tempdir().unwrap();
    let output = root.path().canonicalize().unwrap().join("export");
    let v = Vault::open(&fixture.path, &fixture.password).unwrap();
    v.write_file("nested/binary", &[0, 255, 127, b'\n'])
        .unwrap();
    v.set_mtime("nested/binary", 1_600_000_123_456_789_012)
        .unwrap();
    v.write_file("run", b"#!/bin/sh\n").unwrap();
    v.set_executable("run", true).unwrap();
    v.write_file("empty", b"").unwrap();
    drop(v);
    let exported = fixture
        .run(&["export", "--target", output.to_str().unwrap()])
        .unwrap();
    assert_success(&exported).unwrap();
    assert_output_contains(&exported, "Exported 3 complete file(s)").unwrap();
    assert_eq!(
        fs::read(output.join("nested/binary")).unwrap(),
        [0, 255, 127, b'\n']
    );
    assert_eq!(
        mtime_ns(&output.join("nested/binary")),
        native_ns(1_600_000_123_456_789_012)
    );
    // Windows has no execute bit.
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(output.join("run"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(fs::metadata(output.join("empty")).unwrap().len(), 0);
    assert!(!output.join(".cipherfs-history").exists());
    let single = output.parent().unwrap().join("single.bin");
    let get = fixture
        .run(&[
            "get",
            "--source",
            "nested/binary",
            "--target",
            single.to_str().unwrap(),
        ])
        .unwrap();
    assert_success(&get).unwrap();
    assert_eq!(fs::read(single).unwrap(), [0, 255, 127, b'\n']);
    let repeated = fixture
        .run(&["export", "--target", output.to_str().unwrap()])
        .unwrap();
    assert_failure(&repeated).unwrap();
    assert_eq!(
        fs::read(output.join("nested/binary")).unwrap(),
        [0, 255, 127, b'\n']
    );
}

#[test]
fn history_flag_includes_old_and_unresolved_conflict_versions() {
    let fixture = TestVault::new().unwrap();
    let other = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let a = Vault::open(&fixture.path, &fixture.password).unwrap();
    a.write_file("notes", b"old").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("other").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            other.path().join("b"),
            &fixture.password,
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    import_index(&a, &b);
    a.write_file("notes", b"edit a").unwrap();
    b.write_file("notes", b"edit b").unwrap();
    exchange(&a, &b);
    let shown = a.head("notes").unwrap().version;
    let versions = a.file_history("notes").unwrap();
    let expected: Vec<_> = versions
        .iter()
        .filter(|v| v.version != shown)
        .map(|version| {
            let mut bytes = Vec::new();
            a.read_version_to_writer(&version.version, &mut bytes)
                .unwrap();
            (version.clone(), bytes)
        })
        .collect();
    a.read_file("notes").unwrap();
    drop(a);
    drop(b);
    for (label, flag) in [("history", "--history"), ("conflicts", "--conflicts")] {
        let output = root.path().canonicalize().unwrap().join(label);
        let exported = fixture
            .run(&["export", "--target", output.to_str().unwrap(), flag])
            .unwrap();
        assert_success(&exported).unwrap();
        for (version, bytes) in &expected {
            let included = flag == "--history" || version.is_head;
            let path = output.join(archive(version));
            assert_eq!(path.is_file(), included);
            if included {
                assert_eq!(fs::read(path).unwrap(), *bytes);
            }
        }
    }
}

#[test]
fn partial_export_lists_missing_versions_returns_failure_and_keeps_complete_files() {
    let fixture = TestVault::new().unwrap();
    let other = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let a = Vault::open(&fixture.path, &fixture.password).unwrap();
    a.write_file("remote", b"old").unwrap();
    a.write_file("remote", b"new").unwrap();
    let old = a
        .file_history("remote")
        .unwrap()
        .into_iter()
        .find(|v| !v.is_head)
        .unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("partial").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let path = other.path().join("b");
    let b = pending
        .complete(
            &path,
            &fixture.password,
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    import_index(&a, &b);
    b.set_role(Role::Partial).unwrap();
    b.write_file("local", b"complete").unwrap();
    b.write_file("empty", b"").unwrap();
    drop(a);
    drop(b);
    let output = root.path().canonicalize().unwrap().join("export");
    let exported = run_cipherfs_command(
        &[
            "export",
            "--target",
            output.to_str().unwrap(),
            "--history",
            "--vault",
            path.to_str().unwrap(),
        ],
        Some(&fixture.password),
    )
    .unwrap();
    assert_failure(&exported).unwrap();
    assert_output_contains(&exported, "Exported 2 complete file(s)").unwrap();
    assert_output_contains(&exported, "Missing content: remote").unwrap();
    assert_output_contains(&exported, &archive(&old)).unwrap();
    assert_eq!(fs::read(output.join("local")).unwrap(), b"complete");
    assert!(output.join("empty").is_file());
    assert!(!output.join("remote").exists());
    assert!(!output.join(archive(&old)).exists());
}

#[test]
fn export_rejects_native_namespace_collisions_and_symlink_boundaries() {
    let fixture = TestVault::new().unwrap();
    let root = tempfile::tempdir().unwrap();
    let v = Vault::open(&fixture.path, &fixture.password).unwrap();
    v.write_file("a", b"file").unwrap();
    v.write_file("a/b", b"child").unwrap();
    drop(v);
    let output = root.path().canonicalize().unwrap().join("export");
    let collision = fixture
        .run(&["export", "--target", output.to_str().unwrap()])
        .unwrap();
    assert_failure(&collision).unwrap();
    assert_output_contains(&collision, "both a file and a directory").unwrap();
    assert!(!output.exists());
    let v = Vault::open(&fixture.path, &fixture.password).unwrap();
    v.delete_file("a").unwrap();
    drop(v);
    let outside = root.path().canonicalize().unwrap().join("outside");
    fs::create_dir(&outside).unwrap();
    let link = root.path().canonicalize().unwrap().join("link");
    symlink(&outside, &link).unwrap();
    for destination in [link.clone(), link.join("export")] {
        let refused = fixture
            .run(&["export", "--target", destination.to_str().unwrap()])
            .unwrap();
        assert_failure(&refused).unwrap();
    }
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}
