//! Actual kernel FUSE regression, explicitly requiring a working FUSE mount.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "fuse")]
#![allow(clippy::unwrap_used)]

use cipherfs::core::{EncryptionAlgorithm, Vault, VaultWriteOptions, chunking::ChunkingStrategy};
use cipherfs::fuse::{EncryptedFuse, FuseMount, MountBackend};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use tempfile::TempDir;

#[test]
#[ignore = "requires real FUSE; bounded audit throughput measurement, use --nocapture"]
fn mounted_audit_sequential_read_measurement() {
    use cipherfs::core::audit::{AuditEntryPoint, AuditMode};
    for mode in [AuditMode::Off, AuditMode::BestEffort, AuditMode::Required] {
        let storage = TempDir::new().unwrap();
        let mountpoint = TempDir::new().unwrap();
        let vault = Vault::create(storage.path(), "password").unwrap();
        vault
            .write_file("measurement", &vec![0x61; 16 * 1024 * 1024])
            .unwrap();
        let mut config = vault.audit_config().unwrap();
        config.mode_overrides.insert(AuditEntryPoint::Fuse, mode);
        vault.set_audit_config(config.clone()).unwrap();
        let session = FuseMount::new(EncryptedFuse::with_vault(vault.clone()))
            .backend(MountBackend::Kernel)
            .mount_point(mountpoint.path())
            .unwrap()
            .mount()
            .unwrap()
            .spawn()
            .unwrap();
        let mut file = fs::File::open(mountpoint.path().join("measurement")).unwrap();
        let mut buffer = vec![0; 128 * 1024];
        let mut durations = Vec::new();
        let start = std::time::Instant::now();
        for _ in 0..128 {
            let read_start = std::time::Instant::now();
            file.read_exact(&mut buffer).unwrap();
            assert!(buffer.iter().all(|b| *b == 0x61));
            durations.push(read_start.elapsed().as_secs_f64() * 1000.0);
        }
        let elapsed = start.elapsed();
        drop(file);
        drop(session);
        vault.flush_audit().unwrap();
        let status = vault.audit_status().unwrap();
        assert_eq!(status.lost_events_count, 0);
        assert!(status.queued_length_bytes <= config.queue_max_bytes);
        assert!(
            status.spool_length_bytes + status.outbox_length_bytes + status.reserved_length_bytes
                <= config.spool_max_bytes
        );
        durations.sort_by(f64::total_cmp);
        let close_start = std::time::Instant::now();
        vault.close().unwrap();
        println!(
            "{}",
            serde_json::json!({"entry":"fuse", "mode":mode, "requests_count":128, "output_bytes":16*1024*1024, "elapsed_ms":elapsed.as_secs_f64()*1000.0, "throughput_bytes_per_second":(16.0*1024.0*1024.0)/elapsed.as_secs_f64(), "p50_ms":durations[64], "p95_ms":durations[121], "spool_length_bytes":status.spool_length_bytes, "lost_events_count":status.lost_events_count, "shutdown_ms":close_start.elapsed().as_secs_f64()*1000.0})
        );
    }
}

#[test]
#[ignore = "requires /dev/fuse, mount privileges, and a running FUSE kernel"]
fn mounted_cipher_and_storage_policy_changes_preserve_content() {
    for algorithm in [EncryptionAlgorithm::XChaCha20Poly1305] {
        let storage = TempDir::new().unwrap();
        let mountpoint = TempDir::new().unwrap();
        let vault = Vault::create(storage.path(), "password").unwrap();
        let mut audit = vault.audit_config().unwrap();
        audit.mode_overrides.insert(
            cipherfs::core::audit::AuditEntryPoint::Fuse,
            cipherfs::core::audit::AuditMode::Required,
        );
        vault.set_audit_config(audit).unwrap();
        let mut options = VaultWriteOptions::default();
        options.encryption_algorithm = algorithm;
        options.chunking = ChunkingStrategy::Fixed {
            chunk_size_bytes: 4096,
        };
        vault.set_write_options(options).unwrap();
        let mut expected_files = Vec::new();
        for size_bytes in [127, 513, 3 * 4096 + 19] {
            let name = format!("seed-{size_bytes}");
            let bytes: Vec<_> = (0..size_bytes).map(|index| (index % 251) as u8).collect();
            vault.write_file(&name, &bytes).unwrap();
            assert_eq!(vault.get_file_info(&name).unwrap().encryption, algorithm);
            expected_files.push((name, bytes));
        }
        let session = FuseMount::new(EncryptedFuse::with_vault(vault))
            .backend(MountBackend::Kernel)
            .mount_point(mountpoint.path())
            .unwrap()
            .mount()
            .unwrap()
            .spawn()
            .unwrap();
        for (name, expected) in &mut expected_files {
            let path = mountpoint.path().join(name.as_str());
            assert_eq!(fs::read(&path).unwrap(), *expected);
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let offset_bytes = expected.len().min(4093);
            file.seek(SeekFrom::Start(offset_bytes as u64)).unwrap();
            file.write_all(b"range-change").unwrap();
            expected.resize(expected.len().max(offset_bytes + 12), 0);
            expected[offset_bytes..offset_bytes + 12].copy_from_slice(b"range-change");
            file.set_len((expected.len() + 9) as u64).unwrap();
            expected.extend_from_slice(&[0; 9]);
            file.sync_all().unwrap();
            drop(file);
            let mut append = OpenOptions::new().append(true).open(&path).unwrap();
            append.write_all(b"append").unwrap();
            append.sync_all().unwrap();
            drop(append);
            expected.extend_from_slice(b"append");
            assert_eq!(fs::read(&path).unwrap(), *expected);
        }
        drop(session);
        let reopened = Vault::open(storage.path(), "password").unwrap();
        use cipherfs::core::audit::*;
        let events: Vec<_> = reopened
            .local_audit_query_objects()
            .unwrap()
            .into_iter()
            .flat_map(|(_, b)| reopened.decode_audit_segment(&b).unwrap().events)
            .collect();
        let read = events
            .iter()
            .find(|e| {
                e.operation_layer == AuditOperationLayer::Frontend
                    && e.operation == AuditOperation::Read
                    && e.event_kind == AuditEventKind::OperationFinished
                    && e.output_bytes.is_some_and(|n| n > 0)
            })
            .unwrap();
        assert_eq!(
            read.actor.identity_assurance,
            AuditIdentityAssurance::OsObserved
        );
        assert!(read.actor.uid.is_some() && read.actor.gid.is_some() && read.actor.pid.is_some());
        assert_eq!(read.delivery_state, AuditDeliveryState::Unknown);
        assert!(read.file_id.is_some() && read.version_id.is_some());
        // One user-visible operation per callback: Core work records on it.
        assert!(
            !events
                .iter()
                .any(|e| e.parent_operation_id == Some(read.operation_id))
        );
        assert!(
            events
                .iter()
                .any(|e| e.operation_layer == AuditOperationLayer::Frontend
                    && e.operation == AuditOperation::Write
                    && e.event_kind == AuditEventKind::OperationFinished
                    && e.commit_state == AuditCommitState::Committed)
        );
        assert_eq!(
            reopened.write_options().unwrap(),
            VaultWriteOptions::default()
        );
        for (name, expected) in expected_files {
            assert_eq!(reopened.read_file(&name).unwrap(), expected);
            assert_eq!(reopened.get_file_info(&name).unwrap().encryption, algorithm);
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
#[ignore = "requires /dev/fuse, mount privileges, and a running FUSE kernel"]
fn mounted_rename_noreplace_preserves_existing_destination() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let storage = TempDir::new().unwrap();
    let mountpoint = TempDir::new().unwrap();
    let vault = Vault::create(storage.path(), "password").unwrap();
    vault.write_file("source", b"source").unwrap();
    vault.write_file("occupied", b"destination").unwrap();
    let _session = FuseMount::new(EncryptedFuse::with_vault(vault.clone()))
        .backend(MountBackend::Kernel)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    let rename = |destination: &str| -> std::io::Result<()> {
        let source = mountpoint.path().join("source");
        let destination = mountpoint.path().join(destination);
        let source = CString::new(source.as_os_str().as_bytes()).unwrap();
        let destination = CString::new(destination.as_os_str().as_bytes()).unwrap();
        // Both C strings are valid for the duration of the syscall.
        let result = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    };
    assert_eq!(
        rename("occupied").unwrap_err().raw_os_error(),
        Some(libc::EEXIST)
    );
    assert_eq!(
        fs::read(mountpoint.path().join("source")).unwrap(),
        b"source"
    );
    assert_eq!(
        fs::read(mountpoint.path().join("occupied")).unwrap(),
        b"destination"
    );
    let units = vault.content_units("source").unwrap();
    rename("renamed").unwrap();
    assert!(!mountpoint.path().join("source").exists());
    assert_eq!(
        fs::read(mountpoint.path().join("renamed")).unwrap(),
        b"source"
    );
    assert_eq!(vault.content_units("renamed").unwrap(), units);
}

#[test]
#[ignore = "requires /dev/fuse, mount privileges, and a running FUSE kernel"]
fn mounted_create_copy_append_edit_truncate_rename_and_delete() {
    let storage = TempDir::new().unwrap();
    let mountpoint = TempDir::new().unwrap();
    let vault = Vault::create(storage.path(), "password").unwrap();
    vault.write_file("file", b"abcdef").unwrap();
    vault.write_file("directory/nested", b"nested").unwrap();
    let session = FuseMount::new(EncryptedFuse::with_vault(vault))
        .backend(MountBackend::Kernel)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    assert_eq!(
        fs::read(mountpoint.path().join("directory/nested")).unwrap(),
        b"nested"
    );
    let long_name = "界".repeat(255);
    fs::write(mountpoint.path().join(&long_name), b"long name").unwrap();
    assert!(
        fs::read_dir(mountpoint.path())
            .unwrap()
            .any(|entry| entry.unwrap().file_name() == long_name.as_str())
    );
    assert_eq!(
        fs::read(mountpoint.path().join(&long_name)).unwrap(),
        b"long name"
    );
    let path = mountpoint.path().join("file");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(SeekFrom::Start(2)).unwrap();
    file.write_all(b"XY").unwrap();
    file.sync_all().unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut content = Vec::new();
    file.read_to_end(&mut content).unwrap();
    assert_eq!(content, b"abXYef");
    file.set_len(4).unwrap();
    drop(file);
    assert_eq!(fs::read(&path).unwrap(), b"abXY");
    let destination = mountpoint.path().join("renamed");
    fs::rename(&path, &destination).unwrap();
    assert!(!path.exists());
    assert_eq!(fs::read(&destination).unwrap(), b"abXY");
    let created = mountpoint.path().join("created");
    fs::write(&created, b"created content").unwrap();
    assert_eq!(fs::read(&created).unwrap(), b"created content");
    assert_eq!(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&created)
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::AlreadyExists
    );
    let copied = mountpoint.path().join("copied");
    fs::copy(&created, &copied).unwrap();
    assert_eq!(fs::read(&copied).unwrap(), b"created content");
    let mut append = OpenOptions::new().append(true).open(&copied).unwrap();
    append.seek(SeekFrom::Start(0)).unwrap();
    append.write_all(b" plus").unwrap();
    drop(append);
    assert_eq!(fs::read(&copied).unwrap(), b"created content plus");
    let temporary = mountpoint.path().join(".edit.tmp");
    fs::write(&temporary, b"edited replacement").unwrap();
    fs::rename(&temporary, &created).unwrap();
    assert_eq!(fs::read(&created).unwrap(), b"edited replacement");
    fs::write(&created, b"short").unwrap();
    assert_eq!(fs::read(&created).unwrap(), b"short");
    fs::remove_file(&copied).unwrap();
    assert!(!copied.exists());
    let empty = mountpoint.path().join("persistent-empty");
    fs::create_dir(&empty).unwrap();
    let renamed_empty = mountpoint.path().join("renamed-empty");
    fs::rename(&empty, &renamed_empty).unwrap();
    assert!(renamed_empty.is_dir());
    // Symbolic links are refused explicitly with EPERM.
    let link_error =
        std::os::unix::fs::symlink("created", mountpoint.path().join("link")).unwrap_err();
    assert_eq!(link_error.raw_os_error(), Some(1));
    let mut orphan = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&created)
        .unwrap();
    fs::remove_file(&created).unwrap();
    orphan.seek(SeekFrom::Start(0)).unwrap();
    let mut retained = Vec::new();
    orphan.read_to_end(&mut retained).unwrap();
    assert_eq!(retained, b"short");
    orphan.seek(SeekFrom::Start(0)).unwrap();
    orphan.write_all(b"orphan").unwrap();
    orphan.sync_all().unwrap();
    drop(orphan);
    fs::write(&created, b"new inode").unwrap();
    drop(session);
    let reopened = Vault::open(storage.path(), "password").unwrap();
    assert_eq!(reopened.read_file("created").unwrap(), b"new inode");
    assert_eq!(
        reopened.get_entry_info("renamed-empty").unwrap().kind,
        cipherfs::core::EntryKind::Directory
    );
    assert!(!reopened.exists("copied").unwrap());
    assert!(!reopened.exists(".edit.tmp").unwrap());
}
