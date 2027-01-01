// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;

#[test]
#[ignore = "Stage B: native checkpoint own-source activation and bounded recovery"]
fn checkpoint_own_activation_streams_parent_unit_validation_and_recovers_real_exits() -> Result<()>
{
    const NAME: &str = "core::vault::checkpoint_publication::importer::shadow::own_activation_tests::checkpoint_own_activation_streams_parent_unit_validation_and_recovers_real_exits";
    if std::env::var("CIPHERFS_CHECKPOINT_OWN_CHILD").as_deref() != Ok(NAME) {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                NAME,
                "--nocapture",
                "--include-ignored",
                "--test-threads=1",
            ])
            .env("CIPHERFS_CHECKPOINT_OWN_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut vault = Vault::create(root.path(), "pw")?;
    vault.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 128,
        },
        ..Default::default()
    })?;
    let mut content = vec![0; 1025 * 128];
    blake3::Hasher::new_derive_key("CipherFS bounded own activation fixture")
        .finalize_xof()
        .fill(&mut content);
    vault.write_file("own", &content)?;
    let version = vault.head("own")?.version;
    let own = vault.device_id()?;
    let (publication, claim) = super::super::super::attestation::tests::prepare(&vault)?;
    vault.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..4096 {
        if vault
            .checkpoint_import_step(
                claim.name(),
                &mut |name| vault.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |_, _| panic!("Approved input must not reconstruct"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 4095);
    }
    vault.start_checkpoint_shadow(claim.name(), super::tests::options())?;
    for round in 0..8192 {
        if vault.checkpoint_shadow_step(claim.name())?.originals_merged {
            break;
        }
        assert!(round < 8191);
    }
    for round in 0..8192 {
        if vault
            .checkpoint_materialization_step(claim.name())?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 8191);
    }
    vault.start_checkpoint_materialization(claim.name())?;
    let before = vault.local_frontier()?;
    vault.close()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
        .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
        .env("CIPHERFS_TEST_SHADOW_NAME", claim.name().to_string())
        .env("CIPHERFS_TEST_SHADOW_EXIT", "after-version-reference-retained").status()?;
    assert_eq!(status.code(), Some(73));
    vault = Vault::open(root.path(), "pw")?;
    vault.fsck(true)?;
    assert_eq!(vault.local_frontier()?, before);
    assert_eq!(vault.read_file("own")?, content);
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, claim.name())?;
        let shadow = Shadow::open(root.path(), &inner, claim.name(), &row)?;
        let tx = shadow.db.read()?;
        let p = execute::read(&tx, &shadow.state(&row)?)?.unwrap();
        let retained = p.0.retention.unwrap();
        assert_eq!(retained.version_id, version.0);
        assert_eq!(retained.next_unit_ordinal, 1);
        assert!(crate::core::storage::entry_store::location(&tx, &version)?.is_none());
    }
    vault.close()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
        .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
        .env("CIPHERFS_TEST_SHADOW_NAME", claim.name().to_string())
        .env("CIPHERFS_TEST_SHADOW_EXIT", "after-version-value-root-switched").status()?;
    assert_eq!(status.code(), Some(73));
    vault = Vault::open(root.path(), "pw")?;
    vault.fsck(true)?;
    assert_eq!(vault.local_frontier()?, before);
    assert_eq!(vault.read_file("own")?, content);
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, claim.name())?;
        let shadow = Shadow::open(root.path(), &inner, claim.name(), &row)?;
        let tx = shadow.db.read()?;
        let p = execute::read(&tx, &shadow.state(&row)?)?.unwrap();
        let retained = p.0.retention.unwrap();
        let replacement = retained.replacement.unwrap();
        assert!(
            replacement.phase
                >= crate::core::storage::local_value_pages::replacement::REPLACE_CLEANUP
                && !replacement.unchanged
        );
        let input = tx
            .get_sealed::<crate::core::storage::entry_store::VersionInput>(
                Table::Versions,
                &replacement.destination_key,
            )?
            .unwrap()
            .0;
        assert_eq!(input.record.id, version);
        assert_eq!(input.device, own);
        assert!(crate::core::storage::entry_store::location(&tx, &version)?.is_none());
    }
    vault.close()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
        .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
        .env("CIPHERFS_TEST_SHADOW_NAME", claim.name().to_string())
        .env("CIPHERFS_TEST_SHADOW_EXIT", "after-own-protection-input").status()?;
    assert_eq!(status.code(), Some(73));
    vault = Vault::open(root.path(), "pw")?;
    vault.fsck(true)?;
    assert_eq!(vault.local_frontier()?, before);
    assert_eq!(vault.read_file("own")?, content);
    let mut partial = 0u64;
    for round in 0..16384 {
        let p = vault.checkpoint_materialization_step(claim.name())?;
        {
            let inner = vault.lock_inner()?;
            let row = registered(&inner, claim.name())?;
            let shadow = Shadow::open(root.path(), &inner, claim.name(), &row)?;
            let read = shadow.db.read()?;
            if let Some(cursor) = read
                .get_sealed_bounded::<crate::core::storage::unpublished::activation::Progress>(
                    Table::Settings,
                    execute::OWN_KEY,
                    crate::core::storage::unpublished::activation::MAX_BYTES,
                )?
            {
                partial += 1;
                if cursor.0.current_source.len() == 12
                    && cursor
                        .0
                        .input
                        .as_ref()
                        .is_some_and(|v| v.input_scan.as_ref().is_some_and(|s| !s.complete))
                {
                    let state = crate::core::storage::unpublished::read_source_state(
                        &read,
                        &cursor.0.current_source,
                    )?;
                    if state.version_id == version {
                        assert!(!state.protected);
                        let location =
                            crate::core::storage::entry_store::location(&read, &version)?.unwrap();
                        assert_eq!(location.unpublished_source_count, 0);
                    }
                }
            }
        }
        if partial == 17 {
            vault.fsck(true)?;
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
        }
        if p.original_effects_applied {
            break;
        }
        assert!(round < 16383);
    }
    assert!(partial >= 512);
    vault.fsck(true)?;
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, claim.name())?;
        let shadow = Shadow::open(root.path(), &inner, claim.name(), &row)?;
        let tx = shadow.db.read()?;
        assert!(tx.get_raw(Table::Settings, execute::OWN_KEY)?.is_none());
        let location = crate::core::storage::entry_store::location(&tx, &version)?.unwrap();
        assert_eq!(location.unpublished_source_count, 1);
        assert!(crate::core::storage::unpublished::protects(
            &tx, own, &version, 1
        )?);
    }
    for round in 0..8192 {
        if vault.checkpoint_activation_step(claim.name())?.published {
            break;
        }
        assert!(round < 8191);
    }
    assert_eq!(vault.read_file("own")?, content);
    vault.close()?;
    let vault = Vault::open(root.path(), "pw")?;
    assert_eq!(vault.read_file("own")?, content);
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_own_activation_closes_small_sources_with_minimum_byte_allowance() -> Result<()> {
    const NAME: &str = "core::vault::checkpoint_publication::importer::shadow::own_activation_tests::checkpoint_own_activation_closes_small_sources_with_minimum_byte_allowance";
    if std::env::var("CIPHERFS_OWN_MINIMUM_CHILD").as_deref() != Ok(NAME) {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_OWN_MINIMUM_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let (vault, name) = super::tests::admitted(root.path())?;
    vault.start_checkpoint_shadow(
        name,
        CheckpointShadowOptions {
            step_max_count: 1,
            step_max_bytes: 64 * 1024,
            ..Default::default()
        },
    )?;
    for round in 0..8192 {
        if vault.checkpoint_shadow_step(name)?.originals_merged {
            break;
        }
        assert!(round < 8191);
    }
    for round in 0..8192 {
        if vault
            .checkpoint_materialization_step(name)?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 8191);
    }
    vault.start_checkpoint_materialization(name)?;
    for round in 0..8192 {
        if vault
            .checkpoint_materialization_step(name)?
            .original_effects_applied
        {
            break;
        }
        assert!(round < 8191);
    }
    vault.fsck(true)?;
    for round in 0..8192 {
        if vault.checkpoint_activation_step(name)?.published {
            break;
        }
        assert!(round < 8191);
    }
    assert_eq!(vault.read_file("prefix")?, b"checkpoint prefix");
    vault.fsck(true)?;
    assert!(!vault.reclaim_checkpoint_generation(1)?);
    while !vault.reclaim_checkpoint_generation(4096)? {}
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert!(
            tx.get_raw(Table::CompactionJournal, b"checkpoint-local-compaction/v1")?
                .is_some()
        );
    }
    vault.close()?;
    let vault = Vault::open(root.path(), "pw")?;
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert!(
            tx.get_raw(Table::CompactionJournal, b"checkpoint-local-compaction/v1")?
                .is_none()
        );
    }
    assert_eq!(vault.read_file("prefix")?, b"checkpoint prefix");
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_spool_reclaims_exact_bytes_and_resumes_offline_export() -> Result<()> {
    use crate::core::StoreId;
    use crate::core::vault::checkpoint_publication::{CheckpointExportNext, spool, spool_name};
    use std::collections::BTreeMap;

    for phase in [
        "after-spool-shard-proof",
        "after-spool-shard-unlink",
        "after-spool-manifest-proof",
        "after-spool-manifest-unlink",
    ] {
        let root = tempfile::tempdir()?;
        let (vault, name) = super::tests::admitted(root.path())?;
        let publication = vault.checkpoint_publication_reservation(1)?;
        let manifest = vault.prepared_checkpoint_manifest(publication)?;
        let names =
            vault.checkpoint_manifest_data_names(name, manifest.bytes(), &mut |object| {
                vault
                    .prepared_checkpoint_data(publication, *object)
                    .map(Some)
            })?;
        let mut originals = BTreeMap::from([(name, manifest.bytes().to_vec())]);
        for &object in &names {
            originals.insert(object, vault.prepared_checkpoint_data(publication, object)?);
        }
        let directory = spool(root.path(), publication, false)?;
        let shard_files: Vec<_> = names
            .iter()
            .filter(|object| {
                crate::core::format::page_frame::peek_header(&originals[*object]).is_ok_and(
                    |header| header.kind == crate::core::format::page_frame::PageKind::Shard,
                )
            })
            .map(|&object| spool_name(object).map(|(file, _)| directory.path().join(file)))
            .collect::<Result<_>>()?;
        assert!(!shard_files.is_empty());
        assert!(shard_files.iter().all(|file| file.is_file()));
        assert!(directory.path().join("manifest.c").is_file());

        let original_store = StoreId([70; 16]);
        vault.start_checkpoint_export(publication, original_store)?;
        for _ in 0..=originals.len() {
            match vault.checkpoint_export_next(publication, original_store)? {
                CheckpointExportNext::Delivery(delivery) => {
                    assert_eq!(originals[&delivery.name], delivery.bytes);
                    vault.acknowledge_checkpoint_export(
                        publication,
                        original_store,
                        delivery.sequence,
                        delivery.name,
                    )?;
                }
                CheckpointExportNext::Complete(_) => break,
                other => panic!("Unexpected original export state: {other:?}"),
            }
        }
        assert!(
            vault
                .checkpoint_export_progress(publication, original_store)?
                .complete
        );
        vault.start_checkpoint_shadow(name, Default::default())?;
        while !vault.checkpoint_shadow_step(name)?.originals_merged {}
        while !vault
            .checkpoint_materialization_step(name)?
            .causal_sources_ready
        {}
        vault.start_checkpoint_materialization(name)?;
        while !vault
            .checkpoint_materialization_step(name)?
            .original_effects_applied
        {}
        while !vault.checkpoint_activation_step(name)?.published {}
        vault.close()?;

        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
            .env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
            .env("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE", phase)
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(71),
            "{phase}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let manifest_file = directory.path().join("manifest.c");
        let remaining = shard_files.iter().filter(|file| file.exists()).count();
        match phase {
            "after-spool-shard-proof" => assert_eq!(remaining, shard_files.len()),
            "after-spool-shard-unlink" => assert_eq!(remaining + 1, shard_files.len()),
            _ => assert_eq!(remaining, 0),
        }
        assert_eq!(
            manifest_file.is_file(),
            phase != "after-spool-manifest-unlink"
        );
        let vault = Vault::open(root.path(), "pw")?;
        assert!(shard_files.iter().all(|file| !file.exists()));
        assert!(!manifest_file.exists());
        assert_eq!(vault.prepared_checkpoint_manifest(publication)?, manifest);
        vault.fsck(true)?;

        vault.write_file("later", b"successor only")?;
        let (successor, next) = super::super::super::attestation::tests::prepare(&vault)?;
        assert!(
            spool(root.path(), successor, false)?
                .path()
                .join("manifest.c")
                .is_file()
        );
        vault.start_checkpoint_export(successor, original_store)?;
        for _ in 0..128 {
            match vault.checkpoint_export_next(successor, original_store)? {
                CheckpointExportNext::Delivery(delivery) => {
                    vault.acknowledge_checkpoint_export(
                        successor,
                        original_store,
                        delivery.sequence,
                        delivery.name,
                    )?;
                }
                CheckpointExportNext::Complete(_) => break,
                other => panic!("Unexpected successor publication state: {other:?}"),
            }
        }
        assert!(
            vault
                .checkpoint_export_progress(successor, original_store)?
                .complete
        );
        let store = StoreId([71; 16]);
        vault.add_store(crate::core::storage::local_policy::StoreConfig::new(
            store,
            crate::core::storage::local_policy::StoreLocation::Directory {
                path: root.path().join("offline-store"),
                cloud_folder: false,
            },
        ))?;
        vault.start_checkpoint_export(successor, store)?;
        let mut saw_successor_manifest = false;
        loop {
            match vault.checkpoint_export_next(successor, store)? {
                CheckpointExportNext::Delivery(delivery) => {
                    if delivery.name == next.name() {
                        saw_successor_manifest = true;
                    }
                    vault.acknowledge_checkpoint_export(
                        successor,
                        store,
                        delivery.sequence,
                        delivery.name,
                    )?;
                }
                CheckpointExportNext::Complete(progress) => {
                    assert_eq!(progress.manifest, next.name());
                    assert!(progress.complete);
                    break;
                }
                other => panic!("Unexpected successor export state: {other:?}"),
            }
        }
        assert!(saw_successor_manifest);

        vault.start_checkpoint_export(publication, store)?;
        for _ in 0..=originals.len() {
            match vault.checkpoint_export_next(publication, store)? {
                CheckpointExportNext::Delivery(delivery) => {
                    assert_eq!(
                        originals.remove(&delivery.name).as_deref(),
                        Some(delivery.bytes.as_slice())
                    );
                    vault.acknowledge_checkpoint_export(
                        publication,
                        store,
                        delivery.sequence,
                        delivery.name,
                    )?;
                }
                CheckpointExportNext::Complete(_) => break,
                other => panic!("Unexpected historical export state: {other:?}"),
            }
        }
        assert!(originals.is_empty());
        assert!(vault.checkpoint_export_progress(successor, store)?.complete);
        vault.fsck(true)?;
    }
    Ok(())
}
