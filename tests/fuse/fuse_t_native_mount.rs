//! Real macOS FUSE-T acceptance. This is deliberately separate from callback
//! tests: it requires the installed native runtime and an actual NFS mount.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(all(target_os = "macos", feature = "fuse-t"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use cipherfs::core::chunking::ChunkingStrategy;
use cipherfs::core::crypto::EncryptionAlgorithm;
use cipherfs::core::{EntryKind, StoragePolicy, Vault, VaultWriteOptions};
use cipherfs::fuse::{EncryptedFuse, FuseMount, MountBackend};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use tempfile::TempDir;

fn assert_payload_entries(directory: &std::path::Path, expected: &BTreeSet<String>) {
    let mut observed = BTreeSet::new();
    let mut sidecars = 0;
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        assert!(
            observed.insert(name.clone()),
            "duplicate directory entry {name}"
        );
        if expected.contains(&name) {
            continue;
        }
        // macOS can persist metadata in AppleDouble files on NFS. Accept only
        // the format header and a corresponding known fixture payload;
        // ordinary ._ user files remain ordinary entries in the product.
        let payload = name
            .strip_prefix("._")
            .unwrap_or_else(|| panic!("unexpected entry {name}"));
        assert!(
            expected.contains(payload),
            "sidecar has no expected payload: {name}"
        );
        let bytes = fs::read(entry.path()).unwrap();
        assert!(bytes.len() >= 8, "truncated AppleDouble sidecar {name}");
        assert_eq!(&bytes[..8], &[0, 5, 22, 7, 0, 2, 0, 0]);
        sidecars += 1;
    }
    assert!(expected.is_subset(&observed));
    if sidecars > 0 {
        eprintln!(
            "verified {sidecars} macOS AppleDouble sidecars alongside {} payloads",
            expected.len()
        );
    }
}

fn assert_retained_native_link(directory: &std::path::Path, file: &fs::File) {
    let attr = file.metadata().unwrap();
    match attr.nlink() {
        0 => {}
        1 => {
            // The macOS NFS client keeps an open, unlinked inode under a
            // temporary .nfs name until close. Check identity rather than
            // pretending the NFS descriptor reports POSIX nlink=0.
            let links: Vec<_> = fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap())
                .filter(|entry| entry.file_name().to_str().unwrap().starts_with(".nfs."))
                .collect();
            assert_eq!(links.len(), 1);
            assert_eq!(links[0].metadata().unwrap().ino(), attr.ino());
            eprintln!("verified macOS NFS retained descriptor temporary link");
        }
        count => panic!("unexpected retained native link count {count}"),
    }
}

fn assert_no_nfs_links(vault: &Vault) {
    assert!(
        vault.list_entries().unwrap().iter().all(|entry| !entry
            .path
            .rsplit('/')
            .next()
            .unwrap()
            .starts_with(".nfs."))
    );
}

fn native_ctime(metadata: &fs::Metadata) -> (i64, i64) {
    (metadata.ctime(), metadata.ctime_nsec())
}

#[test]
#[ignore = "requires installed FUSE-T and permission for a real macOS NFS mount"]
fn fuse_t_native_required_audit_uses_real_callback_identity_and_handoff() {
    use cipherfs::core::audit::*;
    let storage = TempDir::new().unwrap();
    let mountpoint = TempDir::new().unwrap();
    let vault = Vault::create(storage.path(), "password").unwrap();
    vault.write_file("payload", b"native-audit-body").unwrap();
    let mut config = vault.audit_config().unwrap();
    config
        .mode_overrides
        .insert(AuditEntryPoint::Fuse, AuditMode::Required);
    vault.set_audit_config(config).unwrap();
    let session = FuseMount::new(EncryptedFuse::with_vault(vault.clone()))
        .backend(MountBackend::FuseT)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    let path = mountpoint.path().join("payload");
    assert_eq!(fs::read(&path).unwrap(), b"native-audit-body");
    let mut output = OpenOptions::new().write(true).open(&path).unwrap();
    output.write_all(b"changed").unwrap();
    output.sync_all().unwrap();
    drop(output);
    drop(session);
    let events: Vec<_> = vault
        .local_audit_query_objects()
        .unwrap()
        .into_iter()
        .flat_map(|(_, bytes)| vault.decode_audit_segment(&bytes).unwrap().events)
        .collect();
    let read = events
        .iter()
        .find(|e| {
            e.operation_layer == AuditOperationLayer::Frontend
                && e.operation == AuditOperation::Read
                && e.event_kind == AuditEventKind::OperationFinished
                && e.output_bytes.is_some_and(|n| n > 0)
        })
        .expect("real native read has a completion with its reply bytes");
    assert_eq!(read.actor.identity_source, AuditIdentitySource::OsCallback);
    assert_eq!(
        read.actor.identity_assurance,
        AuditIdentityAssurance::OsObserved
    );
    assert!(read.actor.uid.is_some() && read.actor.gid.is_some());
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
                && e.commit_state == AuditCommitState::Committed)
    );
    assert_eq!(vault.audit_status().unwrap().lost_events_count, 0);
    vault.close().unwrap();
}

#[test]
#[ignore = "requires installed FUSE-T and permission for a real macOS NFS mount"]
fn fuse_t_native_cipher_and_storage_policy_roundtrip() {
    for algorithm in [EncryptionAlgorithm::XChaCha20Poly1305] {
        let storage = TempDir::new().unwrap();
        let mountpoint = TempDir::new().unwrap();
        let unmounted_device = fs::metadata(mountpoint.path()).unwrap().dev();
        let vault = Vault::create(storage.path(), "password").unwrap();
        let options = VaultWriteOptions {
            encryption_algorithm: algorithm,
            storage: StoragePolicy {
                mutation_unit_size_bytes: 1024,
                ..StoragePolicy::default()
            },
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 4096,
            },
            ..VaultWriteOptions::default()
        };
        vault.set_write_options(options.clone()).unwrap();
        let payload = |size: usize| {
            (0..size)
                .map(|index| ((index * 17 + algorithm as usize * 11) % 251) as u8)
                .collect::<Vec<_>>()
        };
        let mut expected = BTreeMap::new();
        for (name, size) in [
            ("seed-inline", 127),
            ("seed-packed", 513),
            ("seed-chunked", 3 * 4096 + 19),
        ] {
            let bytes = payload(size);
            vault.write_file(name, &bytes).unwrap();
            assert_eq!(vault.get_file_info(name).unwrap().encryption, algorithm);
            expected.insert(name.to_owned(), bytes);
        }
        let session = FuseMount::new(EncryptedFuse::with_vault(vault))
            .backend(MountBackend::FuseT)
            .mount_point(mountpoint.path())
            .unwrap()
            .mount()
            .unwrap()
            .spawn()
            .unwrap();
        assert_ne!(
            fs::metadata(mountpoint.path()).unwrap().dev(),
            unmounted_device
        );
        for (name, bytes) in &expected {
            assert_eq!(fs::read(mountpoint.path().join(name)).unwrap(), *bytes);
        }
        let chunked_path = mountpoint.path().join("seed-chunked");
        let mut chunked = fs::File::open(&chunked_path).unwrap();
        for offset in [119, 1015, 4087, 8183] {
            chunked.seek(SeekFrom::Start(offset)).unwrap();
            let mut range = vec![0; 37];
            chunked.read_exact(&mut range).unwrap();
            assert_eq!(
                range,
                expected["seed-chunked"][offset as usize..offset as usize + 37]
            );
        }
        drop(chunked);

        for (name, size) in [
            ("written-inline", 37),
            ("written-packed", 257),
            ("written-chunked", 2 * 4096 + 53),
        ] {
            let bytes = payload(size);
            let path = mountpoint.path().join(name);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            file.write_all(&bytes).unwrap();
            file.sync_all().unwrap();
            assert_eq!(fs::read(&path).unwrap(), bytes);
            expected.insert(name.to_owned(), bytes);
        }
        let written_path = mountpoint.path().join("written-chunked");
        let mut written = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&written_path)
            .unwrap();
        for offset in [1021, 4093] {
            let patch = b"mounted-cross-unit-patch";
            written.seek(SeekFrom::Start(offset)).unwrap();
            written.write_all(patch).unwrap();
            expected.get_mut("written-chunked").unwrap()
                [offset as usize..offset as usize + patch.len()]
                .copy_from_slice(patch);
        }
        written.sync_all().unwrap();
        drop(written);
        let tail = b"|mounted-append|";
        let mut append = OpenOptions::new().append(true).open(&written_path).unwrap();
        append.write_all(tail).unwrap();
        append.sync_all().unwrap();
        drop(append);
        expected
            .get_mut("written-chunked")
            .unwrap()
            .extend_from_slice(tail);
        let length = expected["written-chunked"].len() - 7;
        let truncate = OpenOptions::new().write(true).open(&written_path).unwrap();
        truncate.set_len(length as u64).unwrap();
        truncate.sync_all().unwrap();
        drop(truncate);
        expected
            .get_mut("written-chunked")
            .unwrap()
            .truncate(length);
        assert_eq!(
            fs::read(&written_path).unwrap(),
            expected["written-chunked"]
        );

        let mut retained = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&chunked_path)
            .unwrap();
        let replacement_path = mountpoint.path().join(".editor.tmp");
        let replacement = b"replacement independent inode";
        fs::write(&replacement_path, replacement).unwrap();
        fs::rename(&replacement_path, &chunked_path).unwrap();
        assert_retained_native_link(mountpoint.path(), &retained);
        assert_ne!(
            retained.metadata().unwrap().ino(),
            fs::metadata(&chunked_path).unwrap().ino()
        );
        let mut old = Vec::new();
        retained.read_to_end(&mut old).unwrap();
        assert_eq!(old, expected["seed-chunked"]);
        let patch = b"retained-cipher-boundary-patch";
        retained.seek(SeekFrom::Start(4093)).unwrap();
        retained.write_all(patch).unwrap();
        old[4093..4093 + patch.len()].copy_from_slice(patch);
        retained.set_len(8197).unwrap();
        old.truncate(8197);
        retained.sync_all().unwrap();
        retained.seek(SeekFrom::Start(0)).unwrap();
        let mut observed = Vec::new();
        retained.read_to_end(&mut observed).unwrap();
        assert_eq!(observed, old);
        assert_eq!(fs::read(&chunked_path).unwrap(), replacement);
        drop(retained);
        expected.insert("seed-chunked".to_owned(), replacement.to_vec());
        session.shutdown_handle().shutdown().unwrap();
        session.join().unwrap();
        assert_eq!(
            fs::metadata(mountpoint.path()).unwrap().dev(),
            unmounted_device
        );

        // Default options use different storage geometry, and for AES/ChaCha
        // also a different writer cipher. Old files retain their recorded suite.
        let vault = Vault::open(storage.path(), "password").unwrap();
        assert_eq!(vault.write_options().unwrap(), VaultWriteOptions::default());
        assert_ne!(vault.write_options().unwrap(), options);
        for (name, bytes) in &expected {
            assert_eq!(vault.read_file(name).unwrap(), *bytes);
            assert_eq!(vault.get_file_info(name).unwrap().encryption, algorithm);
        }
        assert_no_nfs_links(&vault);
        let session = FuseMount::new(EncryptedFuse::with_vault(vault))
            .backend(MountBackend::FuseT)
            .mount_point(mountpoint.path())
            .unwrap()
            .mount()
            .unwrap()
            .spawn()
            .unwrap();
        assert_ne!(
            fs::metadata(mountpoint.path()).unwrap().dev(),
            unmounted_device
        );
        for (name, bytes) in &expected {
            assert_eq!(fs::read(mountpoint.path().join(name)).unwrap(), *bytes);
        }
        let packed_path = mountpoint.path().join("seed-packed");
        let tail = b"|default-policy-append|";
        let mut packed = OpenOptions::new().append(true).open(&packed_path).unwrap();
        packed.write_all(tail).unwrap();
        packed.sync_all().unwrap();
        drop(packed);
        expected
            .get_mut("seed-packed")
            .unwrap()
            .extend_from_slice(tail);
        assert_eq!(fs::read(&packed_path).unwrap(), expected["seed-packed"]);
        let default_bytes = b"created using the default writer";
        fs::write(mountpoint.path().join("after-default"), default_bytes).unwrap();
        let default_file = OpenOptions::new()
            .write(true)
            .open(mountpoint.path().join("after-default"))
            .unwrap();
        default_file.sync_all().unwrap();
        drop(default_file);
        drop(session);
        assert_eq!(
            fs::metadata(mountpoint.path()).unwrap().dev(),
            unmounted_device
        );
        let vault = Vault::open(storage.path(), "password").unwrap();
        for (name, bytes) in &expected {
            assert_eq!(vault.read_file(name).unwrap(), *bytes);
            assert_eq!(vault.get_file_info(name).unwrap().encryption, algorithm);
        }
        assert_eq!(vault.read_file("after-default").unwrap(), default_bytes);
        assert_eq!(
            vault.get_file_info("after-default").unwrap().encryption,
            EncryptionAlgorithm::XChaCha20Poly1305
        );
        assert_no_nfs_links(&vault);
        eprintln!(
            "native {algorithm:?} with inline128/pack1024/fixed4KiB survived default-policy reopen and remount"
        );
    }
}

#[test]
#[ignore = "requires installed FUSE-T and permission for a real macOS NFS mount"]
#[allow(unsafe_code)]
fn fuse_t_native_metadata_roundtrip() {
    use std::os::fd::AsRawFd;
    let storage = TempDir::new().unwrap();
    let mountpoint = TempDir::new().unwrap();
    let vault = Vault::create(storage.path(), "password").unwrap();
    let session = FuseMount::new(EncryptedFuse::with_vault(vault))
        .backend(MountBackend::FuseT)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    let source = mountpoint.path().join("source");
    fs::write(&source, b"custom metadata payload").unwrap();
    let ordinary = mountpoint.path().join("._ordinary");
    fs::write(&ordinary, b"ordinary user file").unwrap();
    assert_eq!(fs::read(&ordinary).unwrap(), b"ordinary user file");
    assert!(
        fs::read_dir(mountpoint.path())
            .unwrap()
            .any(|entry| entry.unwrap().file_name() == "._ordinary")
    );
    let input = fs::File::open(&source).unwrap();
    let attribute = std::ffi::CString::new("com.cipherfs.acceptance").unwrap();
    let value = b"metadata-roundtrip";
    let set = unsafe {
        libc::fsetxattr(
            input.as_raw_fd(),
            attribute.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        )
    };
    if set != 0 {
        let error = std::io::Error::last_os_error();
        assert_eq!(
            error.raw_os_error(),
            Some(libc::ENOTSUP),
            "unexpected custom xattr failure: {error}"
        );
        eprintln!("custom xattr explicitly unsupported: {error}");
    } else {
        let mut observed = vec![0u8; 128];
        let read = unsafe {
            libc::fgetxattr(
                input.as_raw_fd(),
                attribute.as_ptr(),
                observed.as_mut_ptr().cast(),
                observed.len(),
                0,
                0,
            )
        };
        assert_eq!(read, value.len() as isize);
        assert_eq!(&observed[..read as usize], value);
    }
    let before_reopen = fs::metadata(&source).unwrap();
    drop(input);
    drop(session);
    let vault = Vault::open(storage.path(), "password").unwrap();
    assert_eq!(
        vault.read_file("._ordinary").unwrap(),
        b"ordinary user file"
    );
    let session = FuseMount::new(EncryptedFuse::with_vault(vault))
        .backend(MountBackend::FuseT)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    assert_eq!(fs::read(&ordinary).unwrap(), b"ordinary user file");
    let after_reopen = fs::metadata(&source).unwrap();
    assert_eq!(after_reopen.mtime(), before_reopen.mtime());
    assert_ne!(native_ctime(&after_reopen), native_ctime(&before_reopen));
    if set == 0 {
        let input = fs::File::open(&source).unwrap();
        let mut observed = vec![0u8; 128];
        let read = unsafe {
            libc::fgetxattr(
                input.as_raw_fd(),
                attribute.as_ptr(),
                observed.as_mut_ptr().cast(),
                observed.len(),
                0,
                0,
            )
        };
        assert_eq!(read, value.len() as isize);
        assert_eq!(&observed[..read as usize], value);
        eprintln!("custom xattr survived full Vault reopen and native remount");
    }
    drop(session);
}

#[test]
#[ignore = "requires installed FUSE-T and permission for a real macOS NFS mount"]
fn fuse_t_native_platform_copy() {
    let storage = TempDir::new().unwrap();
    let mountpoint = TempDir::new().unwrap();
    let vault = Vault::create(storage.path(), "password").unwrap();
    let session = FuseMount::new(EncryptedFuse::with_vault(vault))
        .backend(MountBackend::FuseT)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    let source = mountpoint.path().join("source");
    let copied = mountpoint.path().join("copied");
    fs::write(&source, b"abcdef").unwrap();
    let mut retained = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&source)
        .unwrap();
    let replacement = mountpoint.path().join(".editor.tmp");
    fs::write(&replacement, b"replacement").unwrap();
    fs::rename(&replacement, &source).unwrap();
    assert_eq!(fs::read(&source).unwrap(), b"replacement");
    assert_retained_native_link(mountpoint.path(), &retained);
    let mut bytes = Vec::new();
    retained.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"abcdef");
    retained.seek(SeekFrom::Start(0)).unwrap();
    retained.write_all(b"orphan").unwrap();
    retained.set_len(3).unwrap();
    retained.sync_all().unwrap();
    assert_eq!(fs::read(&source).unwrap(), b"replacement");
    drop(retained);
    assert_eq!(fs::copy(&source, &copied).unwrap(), 11);
    assert_eq!(fs::read(&copied).unwrap(), b"replacement");
    drop(session);
    let vault = Vault::open(storage.path(), "password").unwrap();
    assert_eq!(vault.read_file("copied").unwrap(), b"replacement");
    assert_no_nfs_links(&vault);
}

#[test]
#[ignore = "requires installed FUSE-T and permission for a real macOS NFS mount"]
fn fuse_t_native_retained_file_handles() {
    let storage = TempDir::new().unwrap();
    let mountpoint = TempDir::new().unwrap();
    let vault = Vault::create(storage.path(), "password").unwrap();
    let session = FuseMount::new(EncryptedFuse::with_vault(vault))
        .backend(MountBackend::FuseT)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    let path = mountpoint.path().join("created");
    fs::write(&path, b"abcdef").unwrap();
    let initial = native_ctime(&fs::metadata(&path).unwrap());
    assert_eq!(native_ctime(&fs::metadata(&path).unwrap()), initial);
    let mut retained = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    retained.set_len(6).unwrap();
    assert_eq!(native_ctime(&retained.metadata().unwrap()), initial);
    let readonly = fs::File::open(&path).unwrap();
    assert!(readonly.set_len(1).is_err());
    assert_eq!(native_ctime(&retained.metadata().unwrap()), initial);
    drop(readonly);
    let replacement = mountpoint.path().join(".editor.tmp");
    fs::write(&replacement, b"replacement").unwrap();
    fs::rename(&replacement, &path).unwrap();
    assert_retained_native_link(mountpoint.path(), &retained);
    let detached = native_ctime(&retained.metadata().unwrap());
    assert_ne!(detached, initial);
    let replacement_ctime = native_ctime(&fs::metadata(&path).unwrap());
    assert_ne!(
        retained.metadata().unwrap().ino(),
        fs::metadata(&path).unwrap().ino()
    );
    let mut bytes = Vec::new();
    retained.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"abcdef");
    retained.seek(SeekFrom::Start(0)).unwrap();
    retained.write_all(b"orphan").unwrap();
    retained.sync_all().unwrap();
    let written = native_ctime(&retained.metadata().unwrap());
    assert_ne!(written, detached);
    retained.set_len(3).unwrap();
    retained.sync_all().unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
    assert_ne!(native_ctime(&retained.metadata().unwrap()), written);
    assert_eq!(
        native_ctime(&fs::metadata(&path).unwrap()),
        replacement_ctime
    );
    drop(retained);
    let path = mountpoint.path().join("unlink-retained");
    fs::write(&path, b"before unlink").unwrap();
    let mut retained = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    fs::remove_file(&path).unwrap();
    assert_retained_native_link(mountpoint.path(), &retained);
    assert!(!path.exists());
    bytes.clear();
    retained.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"before unlink");
    fs::write(&path, b"new identity").unwrap();
    retained.seek(SeekFrom::Start(0)).unwrap();
    retained.write_all(b"detached").unwrap();
    retained.set_len(8).unwrap();
    retained.sync_all().unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new identity");
    drop(retained);
    session.shutdown_handle().shutdown().unwrap();
    session.join().unwrap();
    let vault = Vault::open(storage.path(), "password").unwrap();
    assert_no_nfs_links(&vault);
    assert_eq!(vault.read_file("created").unwrap(), b"replacement");
    assert_eq!(vault.read_file("unlink-retained").unwrap(), b"new identity");
}

#[test]
#[ignore = "requires installed FUSE-T and permission for a real macOS NFS mount"]
fn fuse_t_native_directory_listing() {
    let storage = TempDir::new().unwrap();
    let mountpoint = TempDir::new().unwrap();
    let vault = Vault::create(storage.path(), "password").unwrap();
    let session = FuseMount::new(EncryptedFuse::with_vault(vault))
        .backend(MountBackend::FuseT)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    let dir = mountpoint.path().join("目录");
    fs::create_dir(&dir).unwrap();
    let entries: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    assert!(entries.is_empty());
    let long_name = "界".repeat(255);
    for name in ["small", "二", "three", long_name.as_str()] {
        fs::write(dir.join(name), name.as_bytes()).unwrap();
    }
    let expected = ["small", "three", "二", long_name.as_str()]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_payload_entries(&dir, &expected);
    for name in &expected {
        assert_eq!(fs::read(dir.join(name)).unwrap(), name.as_bytes());
    }
    let moved = mountpoint.path().join("renamed-目录");
    fs::rename(&dir, &moved).unwrap();
    assert_payload_entries(&moved, &expected);
    let pagination = mountpoint.path().join("pagination");
    fs::create_dir(&pagination).unwrap();
    let expected: BTreeSet<_> = (0..384)
        .map(|index| format!("entry-{index:04}-{}-目录", "x".repeat(100)))
        .collect();
    for name in &expected {
        fs::write(pagination.join(name), b"listed").unwrap();
    }
    assert_payload_entries(&pagination, &expected);
    eprintln!("native FUSE-T empty/nonempty/renamed/paginated directory listing passed");
    drop(session);
}

#[test]
#[ignore = "requires installed FUSE-T and permission for a real macOS NFS mount"]
fn fuse_t_native_mount_lifecycle_and_filesystem_semantics() {
    let storage = TempDir::new().unwrap();
    let mountpoint = TempDir::new().unwrap();
    let unmounted_device = fs::metadata(mountpoint.path()).unwrap().dev();
    let vault = Vault::create(storage.path(), "password").unwrap();
    for size in [37, 4097, 65537, 8 * 1024 * 1024 + 19] {
        let bytes: Vec<_> = (0..size).map(|index| (index % 251) as u8).collect();
        vault
            .write_file(&format!("threshold-{size}"), &bytes)
            .unwrap();
    }
    let session = FuseMount::new(EncryptedFuse::with_vault(vault))
        .backend(MountBackend::FuseT)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    // spawn must not report success for only an initialized transport socket.
    assert_ne!(
        fs::metadata(mountpoint.path()).unwrap().dev(),
        unmounted_device
    );
    eprintln!("native FUSE-T mounted; checking threshold files and range reads");
    for size in [37, 4097, 65537, 8 * 1024 * 1024 + 19] {
        let bytes: Vec<_> = (0..size).map(|index| (index % 251) as u8).collect();
        assert_eq!(
            fs::read(mountpoint.path().join(format!("threshold-{size}"))).unwrap(),
            bytes
        );
        let mut file = fs::File::open(mountpoint.path().join(format!("threshold-{size}"))).unwrap();
        for offset in [0, 4093, 65529, size - 19] {
            if offset < size {
                file.seek(SeekFrom::Start(offset as u64)).unwrap();
                let mut range = vec![0; 23.min(size - offset)];
                file.read_exact(&mut range).unwrap();
                assert_eq!(range, bytes[offset..offset + range.len()]);
            }
        }
    }
    let large_size = 8 * 1024 * 1024 + 19;
    let large_path = mountpoint.path().join(format!("threshold-{large_size}"));
    let mut large_expected: Vec<_> = (0..large_size).map(|index| (index % 251) as u8).collect();
    let mut large = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&large_path)
        .unwrap();
    // Exercise seek-based writes across the small-file boundaries and beyond
    // one maximum-size chunk, through the actual macOS NFS client.
    for offset in [4093, 65529, 8 * 1024 * 1024 - 5] {
        let patch = b"cross-boundary-patch";
        large.seek(SeekFrom::Start(offset as u64)).unwrap();
        large.write_all(patch).unwrap();
        large_expected[offset..offset + patch.len()].copy_from_slice(patch);
    }
    large.sync_all().unwrap();
    drop(large);
    assert_eq!(fs::read(&large_path).unwrap(), large_expected);
    eprintln!("threshold/range checks passed; checking directory and retained handles");
    let empty = mountpoint.path().join("empty-目录");
    fs::create_dir(&empty).unwrap();
    let renamed = mountpoint.path().join("renamed-empty");
    fs::rename(&empty, &renamed).unwrap();
    assert!(renamed.is_dir());
    assert!(fs::read_dir(&renamed).unwrap().next().is_none());
    // Symbolic links are refused explicitly with EPERM.
    let link_error =
        std::os::unix::fs::symlink("renamed-empty", mountpoint.path().join("link")).unwrap_err();
    assert_eq!(link_error.raw_os_error(), Some(1));
    let path = mountpoint.path().join("created");
    fs::write(&path, b"abcdef").unwrap();
    let mut retained = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let replacement = mountpoint.path().join(".editor.tmp");
    fs::write(&replacement, b"replacement").unwrap();
    fs::rename(&replacement, &path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
    assert_retained_native_link(mountpoint.path(), &retained);
    retained.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = Vec::new();
    retained.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"abcdef");
    retained.seek(SeekFrom::Start(0)).unwrap();
    retained.write_all(b"orphan").unwrap();
    retained.set_len(3).unwrap();
    retained.sync_all().unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
    drop(retained);
    let copied = mountpoint.path().join("copied");
    fs::copy(&path, &copied).unwrap();
    OpenOptions::new()
        .append(true)
        .open(&copied)
        .unwrap()
        .write_all(b" plus")
        .unwrap();
    assert_eq!(fs::read(&copied).unwrap(), b"replacement plus");
    fs::remove_file(&copied).unwrap();
    let unlinked_path = mountpoint.path().join("unlink-retained");
    fs::write(&unlinked_path, b"before unlink").unwrap();
    let mut unlinked = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&unlinked_path)
        .unwrap();
    fs::remove_file(&unlinked_path).unwrap();
    assert!(!unlinked_path.exists());
    assert_retained_native_link(mountpoint.path(), &unlinked);
    let mut unlinked_bytes = Vec::new();
    unlinked.read_to_end(&mut unlinked_bytes).unwrap();
    assert_eq!(unlinked_bytes, b"before unlink");
    fs::write(&unlinked_path, b"new identity").unwrap();
    unlinked.seek(SeekFrom::Start(0)).unwrap();
    unlinked.write_all(b"detached").unwrap();
    unlinked.set_len(8).unwrap();
    unlinked.sync_all().unwrap();
    unlinked.seek(SeekFrom::Start(0)).unwrap();
    unlinked_bytes.clear();
    unlinked.read_to_end(&mut unlinked_bytes).unwrap();
    assert_eq!(unlinked_bytes, b"detached");
    assert_eq!(fs::read(&unlinked_path).unwrap(), b"new identity");
    drop(unlinked);
    fs::remove_file(&unlinked_path).unwrap();
    eprintln!("filesystem/retained-handle checks passed; checking shutdown and reopen");
    session.shutdown_handle().shutdown().unwrap();
    session.join().unwrap();
    assert_eq!(
        fs::metadata(mountpoint.path()).unwrap().dev(),
        unmounted_device
    );
    let vault = Vault::open(storage.path(), "password").unwrap();
    assert_eq!(
        vault.get_entry_info("renamed-empty").unwrap().kind,
        EntryKind::Directory
    );
    assert_eq!(vault.read_file("created").unwrap(), b"replacement");
    assert!(!vault.exists(".editor.tmp").unwrap());
    assert!(!vault.exists("copied").unwrap());
    assert!(!vault.exists("unlink-retained").unwrap());
    assert_no_nfs_links(&vault);
    assert_eq!(
        vault.read_file(&format!("threshold-{large_size}")).unwrap(),
        large_expected
    );

    // A second native session proves the helper/monitor and process guard were
    // released. Readonly is enforced by both the mount and mutation dispatcher.
    let session = FuseMount::new(EncryptedFuse::with_vault(vault))
        .read_only(true)
        .backend(MountBackend::FuseT)
        .mount_point(mountpoint.path())
        .unwrap()
        .mount()
        .unwrap()
        .spawn()
        .unwrap();
    eprintln!("reopen checks passed; checking second readonly mount and drop cleanup");
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
    assert!(fs::write(&path, b"denied").is_err());
    assert!(fs::create_dir(mountpoint.path().join("denied")).is_err());
    assert!(fs::remove_file(&path).is_err());
    drop(session);
    assert_eq!(
        fs::metadata(mountpoint.path()).unwrap().dev(),
        unmounted_device
    );
    let vault = Vault::open(storage.path(), "password").unwrap();
    assert_eq!(vault.read_file("created").unwrap(), b"replacement");

    // Refuse to hide an existing directory's contents, before starting a helper.
    fs::write(mountpoint.path().join("existing"), b"visible").unwrap();
    assert!(
        FuseMount::new(EncryptedFuse::with_vault(vault))
            .backend(MountBackend::FuseT)
            .mount_point(mountpoint.path())
            .unwrap()
            .mount()
            .is_err()
    );
    assert_eq!(
        fs::read(mountpoint.path().join("existing")).unwrap(),
        b"visible"
    );
    eprintln!("native FUSE-T lifecycle acceptance passed");
}
