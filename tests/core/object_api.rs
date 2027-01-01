use cipherfs::core::vault::PendingDevice;
use cipherfs::core::{Error, LogicalArtifactLimits, Vault};

fn exchange(a: &Vault, b: &Vault) -> cipherfs::core::Result<()> {
    a.add_content_source(b.cached_ciphertext_source()?)?;
    b.add_content_source(a.cached_ciphertext_source()?)?;
    for _ in 0..8 {
        let mut changed = false;
        for (from, to) in [(a, b), (b, a)] {
            let frontier = to
                .local_frontier()?
                .into_iter()
                .map(|entry| (entry.device, entry.seq))
                .collect::<Vec<_>>();
            for (_, bytes) in from.export_segments_since(&frontier)? {
                changed |= to.import_segment(&bytes)? == cipherfs::core::ImportOutcome::Imported;
            }
        }
        if !changed {
            return Ok(());
        }
    }
    Err(Error::Other("exchange did not converge".into()))
}

fn joined(a: &Vault, path: &std::path::Path) -> cipherfs::core::Result<Vault> {
    let pending = PendingDevice::new("partial")?.with_role(cipherfs::core::Role::Partial);
    let bundle = a.enroll_device(&pending.request()?)?;
    pending.complete(path, "pw", &bundle, LogicalArtifactLimits::default())
}

#[test]
fn object_binary_keys_and_import_identity() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "pw").unwrap();
    let b = joined(&a, &root.path().join("b")).unwrap();
    a.write_file("objects/visible", b"path body").unwrap();
    let keys = [
        b"a\0/b".to_vec(),
        vec![0xff; 160],
        vec![0xa5; 1024],
        "é".as_bytes().to_vec(),
        "e\u{301}".as_bytes().to_vec(),
    ];
    for (index, key) in keys.iter().enumerate() {
        let body = vec![index as u8; 70000 + index];
        let written = a.put_object(key, &body).unwrap();
        assert!(!written.local_only);
        assert_eq!(a.get_object(key).unwrap(), body);
        let head = a.head_object(key).unwrap();
        assert_eq!(
            (head.file, head.version, head.key, head.size_bytes),
            (
                written.file,
                written.version,
                key.clone(),
                body.len() as u64
            )
        );
        assert_eq!(head.content_type, "application/octet-stream");
    }
    exchange(&a, &b).unwrap();
    for key in &keys {
        assert_eq!(a.head_object(key).unwrap(), b.head_object(key).unwrap());
        assert_eq!(a.get_object(key).unwrap(), b.get_object(key).unwrap());
    }
    assert_eq!(a.list_objects().unwrap().len(), keys.len());
    assert_eq!(a.list_files().unwrap().len(), 1);
    assert_eq!(
        a.list_path_versions_page("", None, None, 100)
            .unwrap()
            .entries
            .len(),
        1
    );
    assert_eq!(b.read_file("objects/visible").unwrap(), b"path body");
    assert!(matches!(
        a.get_object(b"objects/visible"),
        Err(Error::NotFound(_))
    ));
    assert!(a.put_object(b"", b"bad").is_err());
    assert!(a.put_object(&vec![0; 1025], b"bad").is_err());
    let before = a.list_objects().unwrap();
    // A real source failure still cancels without publishing an object.
    use std::io::{self, Read};
    struct Failure;
    impl Read for Failure {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("object fixture interruption"))
        }
    }
    assert!(matches!(
        a.put_object_from_reader(
            b"multi-unit",
            io::repeat(0).take(20 * 1024 * 1024).chain(Failure)
        ),
        Err(Error::Io(_))
    ));
    assert_eq!(a.list_objects().unwrap(), before);
    assert_eq!(a.fsck(true).unwrap().staged_reference_count, 0);
    // The former single-unit ceiling is now a streaming boundary, not a body cap.
    let large = vec![0; 16 * 1024 * 1024 + 1];
    let receipt = a.put_object(b"multi-unit", &large).unwrap();
    assert_eq!(
        a.head_object(b"multi-unit").unwrap().size_bytes,
        large.len() as u64
    );
    exchange(&a, &b).unwrap();
    assert_eq!(b.get_object(b"multi-unit").unwrap(), large);
    assert_eq!(
        b.head_object(b"multi-unit").unwrap().version,
        receipt.version
    );
    a.close().unwrap();
    let a = Vault::open(root.path().join("a"), "pw").unwrap();
    for key in keys {
        assert_eq!(a.get_object(&key).unwrap(), b.get_object(&key).unwrap());
    }
    assert_eq!(a.get_object(b"multi-unit").unwrap(), large);
    a.fsck(true).unwrap();
}

#[test]
fn object_concurrent_put_delete_recreate() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "pw").unwrap();
    let b = joined(&a, &root.path().join("b")).unwrap();
    a.put_object(b"new-concurrent", b"left creation").unwrap();
    b.put_object(b"new-concurrent", b"right creation").unwrap();
    exchange(&a, &b).unwrap();
    let created = a.head_object(b"new-concurrent").unwrap();
    assert_eq!(created, b.head_object(b"new-concurrent").unwrap());
    assert_eq!(created.heads.len(), 2);
    assert_eq!(
        a.get_object(b"new-concurrent").unwrap(),
        b.get_object(b"new-concurrent").unwrap()
    );
    a.delete_object(b"new-concurrent").unwrap();
    exchange(&a, &b).unwrap();
    let first = a.put_object(b"key", b"initial").unwrap();
    exchange(&a, &b).unwrap();
    a.put_object(b"key", b"left").unwrap();
    b.put_object(b"key", b"right").unwrap();
    exchange(&a, &b).unwrap();
    let head = a.head_object(b"key").unwrap();
    assert_eq!(head, b.head_object(b"key").unwrap());
    assert_eq!(head.heads.len(), 2);
    assert_eq!(a.get_object(b"key").unwrap(), b.get_object(b"key").unwrap());
    let deleted = a.delete_object(b"key").unwrap();
    assert_eq!(deleted.file, first.file);
    assert!(matches!(a.get_object(b"key"), Err(Error::NotFound(_))));
    assert!(matches!(a.delete_object(b"key"), Err(Error::NotFound(_))));
    assert!(a.list_objects().unwrap().is_empty());
    let recreated = a.put_object(b"key", b"again").unwrap();
    assert_eq!(recreated.file, first.file);
    assert_ne!(recreated.version, first.version);
    exchange(&a, &b).unwrap();
    assert_eq!(b.get_object(b"key").unwrap(), b"again");
    let repeated = a.put_object(b"key", b"again").unwrap();
    assert_ne!(repeated.version, recreated.version);
    assert!(a.list_trash("").unwrap().is_empty());
}

#[test]
fn object_export_maps_binary_keys_without_path_collisions() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "pw").unwrap();
    a.write_file("objects/visible", b"path").unwrap();
    a.create_directory("objects-1").unwrap();
    let key = b"../\0binary/key";
    let receipt = a.put_object(key, b"object").unwrap();
    let target = root.path().canonicalize().unwrap().join("export");
    let report = a.export_plaintext(&target, Default::default()).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(report.objects_directory.as_deref(), Some("objects-2"));
    assert_eq!(
        std::fs::read(target.join("objects/visible")).unwrap(),
        b"path"
    );
    let file_id = receipt.file.to_string();
    assert_eq!(
        std::fs::read(target.join(format!("objects-2/{file_id}"))).unwrap(),
        b"object"
    );
    let mapping: serde_json::Value =
        serde_json::from_slice(&std::fs::read(target.join("objects-2/keys.jsonl")).unwrap())
            .unwrap();
    assert_eq!(mapping["file_id"], file_id);
    use base64::Engine;
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(mapping["key_base64"].as_str().unwrap())
            .unwrap(),
        key
    );
}

#[test]
fn deleted_object_history_exports_with_its_key_mapping() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "pw").unwrap();
    let first = a.put_object(b"history\0key", b"first").unwrap();
    let second = a.put_object(b"history\0key", b"second").unwrap();
    a.delete_object(b"history\0key").unwrap();
    let target = root.path().canonicalize().unwrap().join("history-export");
    let report = a
        .export_plaintext(
            &target,
            cipherfs::core::ExportOptions {
                include_history: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(report.objects_directory.as_deref(), Some("objects"));
    let file_id = first.file.to_string();
    assert!(!target.join(format!("objects/{file_id}")).exists());
    let directory = target.join(format!(".cipherfs-history/objects/{file_id}"));
    let mut bodies = std::collections::BTreeSet::new();
    let names = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            bodies.insert(std::fs::read(entry.path()).unwrap());
            entry.file_name().to_str().unwrap().to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        bodies,
        [b"first".to_vec(), b"second".to_vec()]
            .into_iter()
            .collect()
    );
    assert!(
        names
            .iter()
            .any(|name| name.ends_with(&first.version.to_string()))
    );
    assert!(
        names
            .iter()
            .any(|name| name.ends_with(&second.version.to_string()))
    );
    let mapping: serde_json::Value =
        serde_json::from_slice(&std::fs::read(target.join("objects/keys.jsonl")).unwrap()).unwrap();
    assert_eq!(mapping["file_id"], file_id);
}
