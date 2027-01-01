//! Identical version bodies can have several authentic publication witnesses.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
use cipherfs::core::{
    Clock, ImportOutcome, LogicalArtifactLimits, Role, Vault, VersionId, vault::PendingDevice,
};
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
fn enroll(a: &Vault, path: &std::path::Path, name: &str) -> Result<Vault, cipherfs::core::Error> {
    let pending = PendingDevice::new(name)?;
    let bundle = a.enroll_device(&pending.request()?)?;
    pending.complete(path, "pw", &bundle, LogicalArtifactLimits::default())
}
fn import(from: &Vault, to: &Vault) -> TestResult {
    let frontier: Vec<_> = to
        .local_frontier()?
        .iter()
        .map(|position| (position.device, position.seq))
        .collect();
    let mut pending = from.export_segments_since(&frontier)?;
    while !pending.is_empty() {
        let before = pending.len();
        let mut deferred = Vec::new();
        for (name, bytes) in pending {
            match to.import_segment(&bytes)? {
                ImportOutcome::Imported | ImportOutcome::Duplicate => {}
                ImportOutcome::Deferred { .. } => deferred.push((name, bytes)),
                ImportOutcome::Rejected(reason) => {
                    return Err(format!("Legitimate source rejected: {reason}").into());
                }
                ImportOutcome::Ignored | ImportOutcome::Held => {
                    return Err("Legitimate source was ignored".into());
                }
            }
        }
        assert!(
            deferred.len() < before,
            "Legitimate source dependency did not advance"
        );
        pending = deferred;
    }
    Ok(())
}
fn heads(vaults: [&Vault; 3]) -> Result<Vec<VersionId>, cipherfs::core::Error> {
    vaults
        .into_iter()
        .map(|vault| Ok(vault.head("key")?.version))
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn repeated_version_id_uses_the_same_comparison_facts_across_own_sources_replay_and_reopen()
-> TestResult {
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    a.write_file("key", b"original content")?;
    let original = a.head("key")?.version;
    a.write_file("key", b"shared intermediate content before the fork")?;
    let shared = a.head("key")?.version;
    assert_ne!(shared, original);
    let b = enroll(&a, &root.path().join("b"), "duplicate witness")?;
    let c = enroll(&a, &root.path().join("c"), "concurrent writer")?;
    import(&a, &b)?;
    import(&a, &c)?;
    import(&b, &a)?;
    import(&c, &a)?;
    import(&a, &b)?;
    import(&a, &c)?;
    assert_eq!(heads([&a, &b, &c])?, vec![shared; 3]);
    let base = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())? + 60_000;
    a.close()?;
    b.close()?;
    c.close()?;
    let a = Vault::open_with_clock(
        root.path().join("a"),
        "pw",
        Arc::new(FixedClock(base + 100)),
    )?;
    let b = Vault::open_with_clock(
        root.path().join("b"),
        "pw",
        Arc::new(FixedClock(base + 300)),
    )?;
    let c = Vault::open_with_clock(
        root.path().join("c"),
        "pw",
        Arc::new(FixedClock(base + 200)),
    )?;
    let restored = a.restore_version(&original)?;
    assert_eq!(
        restored,
        b.restore_version(&original)?,
        "The same original body and parents must have the same VersionId"
    );
    assert_ne!(restored, original);
    c.write_file("key", b"concurrent content with the middle clock")?;
    let expected = c.head("key")?.version;
    assert_ne!(expected, restored);
    // First materialize the contender against B's only known witness at +300.
    // A's earlier witness of that same VersionId arrives after this choice.
    import(&c, &b)?;
    assert_eq!(b.head("key")?.version, restored);
    import(&a, &b)?;
    import(&b, &a)?;
    import(&c, &a)?;
    import(&a, &b)?;
    import(&a, &c)?;
    let mut observations = vec![("merged", heads([&a, &b, &c])?)];
    // A management original forces reconstruction from all retained carriers.
    a.set_role(Role::Partial)?;
    import(&a, &b)?;
    import(&a, &c)?;
    observations.push(("authority_replay", heads([&a, &b, &c])?));
    let mut witnesses = BTreeSet::new();
    for (name, bytes) in a.export_segments_since(&[])? {
        let source = a
            .inspect_checkpoint_source_envelope(name, &bytes)?
            .ok_or("Source epoch missing")?;
        for (ordinal, record) in source.records.iter().enumerate() {
            if matches!(record, cipherfs::core::index::IndexRecord::Version(version) if version.id == restored)
            {
                witnesses.insert((source.device, source.record_commit(ordinal)?.commit_time_ms));
            }
        }
    }
    assert_eq!(witnesses.len(), 2);
    assert!(witnesses.contains(&(a.device_id()?, base + 100)));
    assert!(witnesses.contains(&(b.device_id()?, base + 300)));
    a.close()?;
    b.close()?;
    c.close()?;
    let a = Vault::open(root.path().join("a"), "pw")?;
    let b = Vault::open(root.path().join("b"), "pw")?;
    let c = Vault::open(root.path().join("c"), "pw")?;
    observations.push(("reopened", heads([&a, &b, &c])?));
    for vault in [&a, &b, &c] {
        vault.fsck(false)?;
        let history = vault.file_history("key")?;
        let head_ids: BTreeSet<_> = history
            .iter()
            .filter(|version| version.is_head)
            .map(|version| version.version)
            .collect();
        assert_eq!(head_ids, BTreeSet::from([restored, expected]));
        let witness = history
            .iter()
            .find(|version| version.version == restored)
            .ok_or("Restored witness missing")?;
        assert!(
            witnesses.contains(&(witness.origin_device, witness.time_ms)),
            "Provenance must retain an actual signed commit pair"
        );
    }
    println!(
        "{}",
        serde_json::json!({"expected_version_id_hex":hex(&expected.0),
        "repeated_version_id_hex":hex(&restored.0),
        "observations":observations.iter().map(|(stage, ids)| serde_json::json!({"stage":stage,
            "head_version_ids_hex":ids.iter().map(|id|hex(&id.0)).collect::<Vec<_>>()})).collect::<Vec<_>>() })
    );
    assert!(
        observations
            .iter()
            .all(|(_, ids)| ids.iter().all(|id| *id == expected)),
        "Current choice must use the same canonical source facts on every replica"
    );
    a.close()?;
    b.close()?;
    c.close()?;
    if let Some(path) = std::env::var_os("CIPHERFS_VERSION_SOURCE_FIXTURE_PATH") {
        let target = std::path::PathBuf::from(path);
        fn copy(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
            std::fs::create_dir_all(to)?;
            std::fs::set_permissions(to, std::fs::metadata(from)?.permissions())?;
            for entry in std::fs::read_dir(from)? {
                let entry = entry?;
                let target = to.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    copy(&entry.path(), &target)?;
                } else {
                    std::fs::copy(entry.path(), &target)?;
                    std::fs::set_permissions(&target, entry.metadata()?.permissions())?;
                }
            }
            Ok(())
        }
        copy(&root.path().join("b"), &target.join("vault"))?;
        std::fs::write(
            target.join("expected.json"),
            serde_json::to_vec(&serde_json::json!({
                "repeated_version_id_hex": hex(&restored.0), "expected_version_id_hex": hex(&expected.0),
                "comparison_time_epoch_ms": base + 100, "provenance_time_epoch_ms": base + 300
            }))?,
        )?;
    }
    Ok(())
}
