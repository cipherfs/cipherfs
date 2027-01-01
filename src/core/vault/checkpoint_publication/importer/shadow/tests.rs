// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::vault::checkpoint_publication::attestation::tests::prepare;

pub(super) fn admitted(path: &std::path::Path) -> Result<(Vault, ObjectName)> {
    let vault = Vault::create(path, "pw")?;
    vault.write_file("prefix", b"checkpoint prefix")?;
    let (publication, claim) = prepare(&vault)?;
    vault.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..128 {
        if vault
            .checkpoint_import_step(
                claim.name(),
                &mut |name| vault.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |_, _| panic!("Approved prefix must not replay"),
            )?
            .verified
        {
            return Ok((vault, claim.name()));
        }
        assert!(round < 127);
    }
    unreachable!()
}
pub(super) fn options() -> CheckpointShadowOptions {
    CheckpointShadowOptions {
        step_max_count: 1,
        ..Default::default()
    }
}

#[test]
fn checkpoint_shadow_preserves_exact_sealed_native_rows_and_cached_readers() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (vault, name) = admitted(root.path())?;
    let store = crate::core::storage::local_policy::StoreConfig::new(
        crate::core::StoreId([91; 16]),
        crate::core::storage::local_policy::StoreLocation::Directory {
            path: root.path().join("store"),
            cloud_folder: false,
        },
    );
    vault.add_store(store.clone())?;
    vault.set_store_reclaimer(
        &store.id,
        Some(crate::core::vault::StoreReclaimer::SameAccess),
    )?;
    vault.write_file("suffix", b"receipt beyond F")?;
    vault.set_local_only_patterns(&["private".into()])?;
    vault.write_file("private", b"local source")?;
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        tx.put_plain(
            Table::Settings,
            b"opaque-extension",
            &b"opaque native extension".to_vec(),
        )?;
        tx.commit()?;
    }
    let first = vault.start_checkpoint_shadow(name, options())?;
    assert_eq!(first, vault.start_checkpoint_shadow(name, options())?);
    assert!(
        vault
            .start_checkpoint_shadow(name, Default::default())
            .is_err()
    );
    for round in 0..4096 {
        let p = vault.checkpoint_shadow_step(name)?;
        if p.base_copied {
            break;
        }
        assert!(round < 4095);
    }
    let inner = vault.lock_inner()?;
    let row = registered(&inner, name)?;
    let shadow = Shadow::open(root.path(), &inner, name, &row)?;
    let tx = shadow.db.read()?;
    assert_eq!(
        tx.get_sealed::<crate::core::vault::StoreReclaimer>(Table::StoreReclaimers, &store.id.0)?,
        None
    );
    assert!(
        tx.all_paths()?
            .iter()
            .any(|(_, entry)| entry.path == "suffix")
    );
    assert!(crate::core::storage::local_entries::by_path(&tx, "private")?.is_some());
    assert_eq!(tx.all_frontiers()?, inner.db.read()?.all_frontiers()?);
    let primary_tx = inner.db.read()?;
    assert!(primary_tx.row_count(Table::CheckpointMergedOriginals)? > 0);
    assert_eq!(tx.row_count(Table::CheckpointMergedOriginals)?, 0);
    for table in crate::core::storage::cas::checkpoint_baseline_tables() {
        let primary = primary_tx.native().open_table(table).map_err(db_error)?;
        let copied = tx.native().open_table(table).map_err(db_error)?;
        for entry in primary
            .range(baseline_range(table, None))
            .map_err(db_error)?
        {
            let (key, value) = entry.map_err(db_error)?;
            assert_eq!(
                copied
                    .get(key.value())
                    .map_err(db_error)?
                    .map(|row| row.value().to_vec()),
                Some(value.value().to_vec())
            );
        }
    }
    drop(primary_tx);
    drop(tx);
    drop(shadow);
    drop(inner);
    assert_eq!(vault.read_file("suffix")?, b"receipt beyond F");
    assert_eq!(vault.read_file("private")?, b"local source");
    vault.fsck(true)?;
    vault.abort_checkpoint_shadow(name)?;
    assert_eq!(
        vault.store_reclaimer(&store.id)?,
        Some(crate::core::vault::StoreReclaimer::SameAccess)
    );
    Ok(())
}

#[test]
fn checkpoint_shadow_fences_metadata_credentials_and_physical_cas_until_abort() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut vault, name) = admitted(root.path())?;
    vault.start_checkpoint_shadow(name, options())?;
    let before = vault.local_frontier()?;
    assert!(matches!(
        vault.write_file("denied", b"body"),
        Err(Error::Locked(_))
    ));
    assert!(matches!(
        vault.set_role(Role::Partial),
        Err(Error::Locked(_))
    ));
    assert!(matches!(
        vault.set_local_only_patterns(&["denied".into()]),
        Err(Error::Locked(_))
    ));
    assert!(matches!(
        vault.add_unlock_key_source("extra", &[9; 32]),
        Err(Error::Locked(_))
    ));
    assert!(matches!(
        vault.change_password("pw", "changed"),
        Err(Error::Locked(_))
    ));
    assert!(vault.verify_password("pw").is_ok());
    {
        let inner = vault.lock_inner()?;
        assert!(matches!(
            inner.cas.put_chunk(b"raw ciphertext"),
            Err(Error::Locked(_))
        ));
        assert!(matches!(
            inner.cas.reclaim_unreferenced_chunks(),
            Err(Error::Locked(_))
        ));
        assert!(matches!(
            inner.db.put_vault_config(
                &inner
                    .db
                    .get_vault_config()?
                    .ok_or_else(|| invalid("Config missing"))?
            ),
            Err(Error::Locked(_))
        ));
    }
    assert_eq!(vault.local_frontier()?, before);
    assert_eq!(vault.read_file("prefix")?, b"checkpoint prefix");
    vault.fsck(true)?;
    let cancelled = vault.abort_checkpoint_shadow(name)?;
    assert!(cancelled.cancelled);
    assert_eq!(cancelled, vault.abort_checkpoint_shadow(name)?);
    assert!(vault.checkpoint_shadow_step(name)?.cancelled);
    assert!(vault.start_checkpoint_shadow(name, options()).is_err());
    vault.write_file("resumed", b"committed after abort")?;
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_shadow_requires_verified_inputs_and_drained_uncommitted_ciphertext() -> Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    vault.write_file("prefix", b"prefix")?;
    let (_, claim) = prepare(&vault)?;
    assert!(
        vault
            .start_checkpoint_shadow(claim.name(), options())
            .is_err()
    );
    vault.write_file("no-fence-yet", b"valid receipt")?;
    let (publication, claim) = prepare(&vault)?;
    vault.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..128 {
        if vault
            .checkpoint_import_step(
                claim.name(),
                &mut |name| vault.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |_, _| panic!("No original replay"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 127);
    }
    let staged = vault
        .prepare_write("uncommitted")?
        .read_from_reader(std::io::Cursor::new(b"in-flight encrypted body"))?;
    assert!(matches!(
        vault.start_checkpoint_shadow(claim.name(), options()),
        Err(Error::Locked(_))
    ));
    assert!(fences::current(&vault.lock_inner()?.db.read()?)?.is_none());
    drop(staged);
    vault.start_checkpoint_shadow(claim.name(), options())?;
    vault.abort_checkpoint_shadow(claim.name())?;
    Ok(())
}

#[test]
fn checkpoint_shadow_reallocated_fence_rejects_a_delayed_previous_owner() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (vault, name) = admitted(root.path())?;
    vault.start_checkpoint_shadow(name, options())?;
    let old = registered(&*vault.lock_inner()?, name)?.fence()?;
    vault.abort_checkpoint_shadow(name)?;
    vault.write_file("new-source", b"later cut")?;
    let (publication, claim) = prepare(&vault)?;
    vault.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..128 {
        if vault
            .checkpoint_import_step(
                claim.name(),
                &mut |name| vault.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |_, _| panic!("No original replay"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 127);
    }
    let next = vault.start_checkpoint_shadow(claim.name(), options())?;
    assert!(next.generation > old.0.generation);
    assert!(vault.lock_inner()?.db.write_for_checkpoint(&old).is_err());
    assert!(vault.abort_checkpoint_shadow(name)?.cancelled);
    assert!(vault.lock_inner()?.db.write().is_err());
    vault.abort_checkpoint_shadow(claim.name())?;
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_shadow_process_exit_child() -> Result<()> {
    let Ok(path) = std::env::var("CIPHERFS_TEST_SHADOW_PATH") else {
        return Ok(());
    };
    let name =
        ObjectName::parse_checked(&std::env::var("CIPHERFS_TEST_SHADOW_NAME").map_err(db_error)?)?;
    let vault = Vault::open(path, "pw")?;
    if matches!(
        std::env::var("CIPHERFS_TEST_SHADOW_EXIT").as_deref(),
        Ok("after-own-protection-input"
            | "after-parent-children-count"
            | "after-version-reference-retained"
            | "after-version-value-root-switched")
    ) {
        for _ in 0..16384 {
            vault.checkpoint_materialization_step(name)?;
        }
        return Err(invalid("Expected an actual original-input process exit"));
    }
    if std::env::var("CIPHERFS_TEST_SHADOW_EXIT")
        .is_ok_and(|p| p.contains("checkpoint-maintenance"))
    {
        for _ in 0..4096 {
            vault.checkpoint_maintenance_step(name)?;
        }
        return Err(invalid(
            "Expected an actual checkpoint maintenance process exit",
        ));
    }
    if let Ok(source_path) = std::env::var("CIPHERFS_TEST_SHARD_IMPORT_SOURCE") {
        let source = Vault::open(source_path, "pw")?;
        let ObjectName::Checkpoint {
            publication_seq, ..
        } = name
        else {
            return Err(invalid("Expected a checkpoint publication"));
        };
        let publication = {
            let inner = source.lock_inner()?;
            super::super::super::reservation(&inner, publication_seq)?
        };
        for _ in 0..4096 {
            if vault
                .checkpoint_import_step(
                    name,
                    &mut |name| {
                        source
                            .prepared_checkpoint_data(publication, *name)
                            .map(Some)
                    },
                    &mut |_, _| Err(invalid("Unexpected original in shard import")),
                )?
                .verified
            {
                break;
            }
        }
        return Err(invalid("Expected an actual shard import process exit"));
    }
    if matches!(
        std::env::var("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE").as_deref(),
        Ok("before-bootstrap-shard-unlink" | "after-bootstrap-shard-unlink")
    ) {
        let inner = vault.lock_inner()?;
        reclaim_checkpoint_shards(&inner, &vault.path, name)?;
        return Err(invalid("Expected an actual shard reclamation process exit"));
    }
    #[cfg(feature = "sync")]
    if matches!(
        std::env::var("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE").as_deref(),
        Ok("before-early-bootstrap-shard-unlink" | "after-early-bootstrap-shard-unlink")
    ) {
        vault.reclaim_verified_bootstrap_shards(name)?;
        return Err(invalid(
            "Expected an actual early shard reclamation process exit",
        ));
    }
    if std::env::var("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE").is_ok() {
        for _ in 0..4096 {
            vault.reclaim_checkpoint_import(name)?;
        }
        return Err(invalid(
            "Expected an actual admission retirement process exit",
        ));
    }
    if let Ok(generation) = std::env::var("CIPHERFS_TEST_SHADOW_RESTART_GENERATION") {
        let generation = generation.parse().map_err(db_error)?;
        vault.restart_checkpoint_shadow(name, generation, Default::default())?;
        return Err(invalid(
            "Expected an actual checkpoint restart process exit",
        ));
    }
    if std::env::var("CIPHERFS_TEST_SHADOW_EXIT")
        .is_ok_and(|p| p.starts_with("after-shadow-retirement"))
    {
        for _ in 0..4 {
            vault.reclaim_checkpoint_shadow(name)?;
        }
        return Err(invalid("Expected an actual private shadow retirement exit"));
    }
    if std::env::var("CIPHERFS_TEST_SHADOW_EXIT").is_ok_and(|p| {
        p.starts_with("after-native-generation") || p == "before-native-generation-published"
    }) {
        for round in 0..4096 {
            #[cfg(feature = "sync")]
            if std::env::var_os("CIPHERFS_TEST_SHADOW_BOOTSTRAP_ACTIVATION").is_some() {
                vault.checkpoint_bootstrap_activation_step(name)?;
            } else {
                vault.checkpoint_activation_step(name)?;
            }
            #[cfg(not(feature = "sync"))]
            vault.checkpoint_activation_step(name)?;
            assert!(round < 4095);
        }
        return Err(invalid("Expected an actual native activation process exit"));
    }
    #[cfg(feature = "work-metrics")]
    if std::env::var_os("CIPHERFS_TEST_SHADOW_MEASURE").is_some() {
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        vault.start_checkpoint_shadow(name, options())?;
        let initial = measurement.finish();
        assert_eq!(
            initial.metadata_commit_count, 4,
            "Fence/registration, native roots, identity/progress and ready publication all commit"
        );
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        vault.start_checkpoint_shadow(name, options())?;
        let retry = measurement.finish();
        assert_eq!(retry.metadata_commit_count, 0);
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        vault.checkpoint_shadow_step(name)?;
        let page = measurement.finish();
        assert_eq!(page.metadata_commit_count, 1);
        println!(
            "{}",
            serde_json::json!({"initial":initial,"retry":retry,"page":page})
        );
        vault.abort_checkpoint_shadow(name)?;
        return Ok(());
    }
    if std::env::var("CIPHERFS_TEST_SHADOW_EXIT").as_deref() == Ok("after-projection-page-cleared")
    {
        assert!(
            vault
                .checkpoint_shadow_progress(name)?
                .shared_references_reset
        );
        for round in 0..4096 {
            vault.checkpoint_materialization_step(name)?;
            assert!(round < 4095);
        }
        unreachable!();
    }
    vault.start_checkpoint_shadow(name, options())?;
    if std::env::var("CIPHERFS_TEST_SHADOW_EXIT").as_deref() == Ok("after-shadow-abort") {
        vault.abort_checkpoint_shadow(name)?;
    } else if matches!(
        std::env::var("CIPHERFS_TEST_SHADOW_EXIT").as_deref(),
        Ok("after-baseline-complete"
            | "after-source-facts"
            | "after-reconstructed-container"
            | "after-original-inputs"
            | "after-input-facts-ready"
            | "after-merged-original"
            | "after-originals-merged"
            | "after-schedule-node"
            | "after-schedule-edge"
            | "after-schedule-emitted"
            | "after-schedule-fanout"
            | "after-sources-scheduled"
            | "after-reference-reset-start"
            | "after-reference-input-validated"
            | "after-reference-counts-validated"
            | "after-reference-released"
            | "after-reference-flags-cleared"
            | "after-references-reset"
            | "after-projection-row-cleared"
            | "after-projection-rows-cleared"
            | "after-control-policy-reset"
            | "after-control-own-deactivated"
            | "after-controls-prepared"
            | "after-pack-preflight-publication"
            | "after-pack-preflight-unit"
            | "after-pack-preflight-verified"
            | "after-pack-preflight-complete"
            | "after-catalogue-intern-installed"
            | "after-catalogue-range-installed"
            | "after-catalogue-slot-activated"
            | "after-catalogues-installed"
            | "after-member-projected"
            | "after-members-projected"
            | "after-execution-base-pinned"
            | "after-version-effects-applied"
            | "after-original-effects-applied"
            | "after-source-effects-applied"
            | "after-original-execution-complete"
            | "after-local-namespace-checked"
            | "after-native-generation-ready"
            | "before-native-generation-published"
            | "after-native-generation-published")
    ) {
        for round in 0..4096 {
            let p = vault.checkpoint_shadow_step(name)?;
            if p.originals_merged {
                let prepared = vault.checkpoint_materialization_step(name)?;
                if prepared.causal_sources_ready
                    && std::env::var("CIPHERFS_TEST_SHADOW_EXIT").is_ok_and(|p| {
                        p.starts_with("after-reference")
                            || p.starts_with("after-projection")
                            || p.starts_with("after-control")
                            || p.starts_with("after-pack")
                            || p.starts_with("after-catalogue")
                            || p.starts_with("after-member")
                            || p.starts_with("after-execution")
                            || p.starts_with("after-version-effects")
                            || p.starts_with("after-original-effects")
                            || p.starts_with("after-source-effects")
                            || p.starts_with("after-original-execution")
                            || p.starts_with("after-local-namespace")
                            || p.starts_with("after-native-generation")
                            || p == "before-native-generation-published"
                    })
                {
                    vault.start_checkpoint_materialization(name)?;
                }
                if prepared.original_effects_applied
                    && std::env::var("CIPHERFS_TEST_SHADOW_EXIT").is_ok_and(|p| {
                        p.starts_with("after-native-generation")
                            || p == "before-native-generation-published"
                    })
                {
                    vault.checkpoint_activation_step(name)?;
                }
            }
            assert!(round < 4095);
        }
    } else {
        vault.checkpoint_shadow_step(name)?;
    }
    Err(invalid("Expected a real checkpoint shadow process exit"))
}

#[test]
fn checkpoint_shadow_process_exits_preserve_fence_copy_boundary_and_explicit_abort() -> Result<()> {
    #[cfg(feature = "work-metrics")]
    {
        let root = tempfile::tempdir()?;
        let (vault, name) = admitted(root.path())?;
        vault.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
            .env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
            .env("CIPHERFS_TEST_SHADOW_MEASURE", "1").status()?;
        assert!(status.success());
    }
    for point in [
        "after-fence",
        "after-shadow-roots",
        "after-shadow-init",
        "after-shadow-ready",
        "after-baseline-page",
        "after-baseline-complete",
        "after-shadow-abort",
    ] {
        let root = tempfile::tempdir()?;
        let (vault, name) = admitted(root.path())?;
        vault.write_file("successful-pending", b"durable receipt before fencing")?;
        vault.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
            .env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
            .env("CIPHERFS_TEST_SHADOW_EXIT", point).status()?;
        assert_eq!(status.code(), Some(73), "{point}");
        let mut vault = Vault::open(root.path(), "pw")?;
        assert_eq!(
            vault.read_file("successful-pending")?,
            b"durable receipt before fencing"
        );
        vault.fsck(true)?;
        if point == "after-shadow-abort" {
            assert!(vault.checkpoint_shadow_progress(name)?.cancelled);
            vault.write_file("after-abort", b"resumed")?;
            continue;
        }
        assert!(matches!(
            vault.write_file("must-wait", b"blocked"),
            Err(Error::Locked(_))
        ));
        let initial = vault.start_checkpoint_shadow(name, options())?;
        if point == "after-baseline-page" {
            assert_eq!(initial.copied_row_count, 1);
        }
        if point == "after-baseline-complete" {
            assert!(initial.base_copied);
        }
        for round in 0..4096 {
            if round % 31 == 0 {
                vault.close()?;
                vault = Vault::open(root.path(), "pw")?;
            }
            let p = vault.checkpoint_shadow_step(name)?;
            if p.base_copied {
                break;
            }
            assert!(round < 4095);
        }
        assert!(vault.checkpoint_shadow_progress(name)?.base_copied);
        vault.fsck(true)?;
        vault.abort_checkpoint_shadow(name)?;
        vault.write_file("after-abort", b"resumed")?;
        vault.fsck(true)?;
    }
    Ok(())
}

#[test]
fn checkpoint_shadow_missing_committed_root_never_resets_and_abort_still_releases_writers()
-> Result<()> {
    let root = tempfile::tempdir()?;
    let (vault, name) = admitted(root.path())?;
    vault.start_checkpoint_shadow(name, options())?;
    vault.checkpoint_shadow_step(name)?;
    let saved = crate::core::storage::kv::TableDef::new("test_hidden_checkpoint_settings");
    let staged = crate::core::storage::kv::TableDef::new("checkpoint_stage_settings");
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let tx = inner.db.write_for_checkpoint(&row.fence()?)?;
        tx.coordinated_transaction()?
            .rename_table(staged, saved)
            .map_err(db_error)?;
        tx.commit()?;
    }
    assert!(vault.checkpoint_shadow_step(name).is_err());
    assert!(vault.start_checkpoint_shadow(name, options()).is_err());
    assert!(vault.fsck(true).is_err());
    let receipt = vault.abort_checkpoint_shadow(name)?;
    assert!(receipt.cancelled);
    vault.write_file("after-missing-shadow-abort", b"successful receipt")?;
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        let prefix =
            crate::core::storage::metadata_store::closed_checkpoint_root_prefix(receipt.generation);
        let restored = format!("{prefix}settings");
        tx.coordinated_transaction()?
            .rename_table(saved, crate::core::storage::kv::TableDef::new(&restored))
            .map_err(db_error)?;
        tx.commit()?;
    }
    assert!(vault.checkpoint_shadow_progress(name)?.cancelled);
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_shadow_keeps_lazy_partial_reads_available_without_mutating_the_fenced_cache()
-> Result<()> {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = crate::core::vault::PendingDevice::new("partial reader")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        root.path().join("reader"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    reader.set_role(Role::Partial)?;
    // Every read must reach the ciphertext path this test observes.
    reader.set_write_options(crate::core::VaultWriteOptions {
        plaintext_unit_cache_max_bytes: 0,
        ..reader.write_options()?
    })?;
    let body = vec![0x61; 128 * 1024];
    source.write_file("remote", &body)?;
    source.flush_pending_records()?;
    for (_, bytes) in source.export_segments_since(&[])? {
        assert!(!matches!(
            reader.import_segment(&bytes)?,
            crate::core::index::ImportOutcome::Rejected(_)
                | crate::core::index::ImportOutcome::Deferred { .. }
        ));
    }
    let hash = {
        let inner = reader.lock_inner()?;
        let file = live_file(&inner.db.read()?, "remote")?
            .ok_or_else(|| invalid("Remote fixture missing"))?;
        file.current
            .record
            .content()
            .ok_or_else(|| invalid("Remote content missing"))?
            .units[0]
            .id
    };
    assert!(!reader.lock_inner()?.cas.has_cached_chunk(&hash)?);
    reader.add_content_source(source.cached_ciphertext_source()?)?;
    let (publication, claim) = prepare(&source)?;
    reader.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..128 {
        if reader
            .checkpoint_import_step(
                claim.name(),
                &mut |name| {
                    source
                        .prepared_checkpoint_data(publication, *name)
                        .map(Some)
                },
                &mut |_, _| panic!("No approved original replay"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 127);
    }
    reader.start_checkpoint_shadow(claim.name(), options())?;
    assert_eq!(reader.read_file("remote")?, body);
    assert!(!reader.lock_inner()?.cas.has_cached_chunk(&hash)?);
    reader.fsck(true)?;
    reader.abort_checkpoint_shadow(claim.name())?;
    assert_eq!(reader.read_file("remote")?, body);
    assert!(reader.lock_inner()?.cas.has_cached_chunk(&hash)?);
    Ok(())
}

#[test]
fn checkpoint_shadow_installs_verified_source_facts_and_retains_originals_before_selection()
-> Result<()> {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = crate::core::vault::PendingDevice::new("cold shadow receiver")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let path = root.path().join("receiver");
    let mut receiver = pending.complete(&path, "pw", &enrollment, Default::default())?;
    receiver.set_role(Role::Partial)?;
    source.write_file("from-checkpoint", b"author-approved original")?;
    let (publication, claim) = prepare(&source)?;
    receiver.receive_checkpoint_authority_proof(
        &source.checkpoint_authority_proof()?,
        Default::default(),
    )?;
    receiver.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..256 {
        if receiver
            .checkpoint_import_step(
                claim.name(),
                &mut |name| {
                    source
                        .prepared_checkpoint_data(publication, *name)
                        .map(Some)
                },
                &mut |_, _| panic!("Approved author must not replay its signed prefix"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 255);
    }
    receiver.write_file("successful-local-suffix", b"own successful receipt after F")?;
    receiver.set_local_only_patterns(&["private".into()])?;
    receiver.write_file("private", b"local-only owner")?;
    receiver.start_checkpoint_shadow(claim.name(), options())?;
    let before = receiver.local_frontier()?;
    for round in 0..4096 {
        if round % 19 == 0 {
            receiver.close()?;
            receiver = Vault::open(&path, "pw")?;
        }
        let progress = receiver.checkpoint_shadow_step(claim.name())?;
        assert_eq!(receiver.local_frontier()?, before);
        assert!(!receiver.exists("from-checkpoint")?);
        receiver.fsck(true)?;
        if progress.retained_original_record_count > 0 && !progress.originals_merged {
            let inner = receiver.lock_inner()?;
            let row = registered(&inner, claim.name())?;
            let shadow = Shadow::open(&path, &inner, claim.name(), &row)?;
            let tx = shadow.db.read()?;
            let table = tx
                .native()
                .open_table(inputs::CANDIDATES)
                .map_err(db_error)?;
            let (position, sealed) = table.first().map_err(db_error)?.unwrap();
            assert_eq!(
                tx.crypto()
                    .open(inputs::CANDIDATES.name(), position.value(), sealed.value())?
                    .as_slice(),
                &[ContributionKind::Entries as u8]
            );
        }
        if progress.originals_merged {
            assert!(progress.staged_source_count > 0);
            assert_eq!(progress.retained_original_record_count, 1);
            assert_eq!(progress.reconstructed_container_count, 0);
            let inner = receiver.lock_inner()?;
            let row = registered(&inner, claim.name())?;
            let shadow = Shadow::open(&path, &inner, claim.name(), &row)?;
            let tx = shadow.db.read()?;
            assert!(
                tx.native()
                    .open_table(inputs::CANDIDATES)
                    .map_err(db_error)?
                    .is_empty()
                    .map_err(db_error)?
            );
            let manifest = super::super::store::claim(
                &inner,
                claim.name(),
                &super::super::store::registration(&inner, claim.name())?,
            )?;
            for tip in &manifest.frontier {
                assert_eq!(tx.segment_hash(&tip.device, tip.seq)?, Some(tip.hash));
                assert_eq!(
                    tx.frontier(&tip.device)?.map(|entry| entry.seq),
                    Some(tip.seq)
                );
            }
            let own = inner.device_id;
            assert_eq!(tx.frontier(&own)?, inner.db.read()?.frontier(&own)?);
            assert!(
                tx.all_paths()?
                    .iter()
                    .any(|(_, entry)| entry.path == "successful-local-suffix")
            );
            assert!(
                !tx.all_paths()?
                    .iter()
                    .any(|(_, entry)| entry.path == "from-checkpoint")
            );
            drop(tx);
            drop(shadow);
            drop(inner);
            receiver.abort_checkpoint_shadow(claim.name())?;
            return Ok(());
        }
        assert!(round < 4095);
    }
    unreachable!()
}

#[test]
fn checkpoint_shadow_retains_reconstructed_containers_and_resumes_each_input_commit() -> Result<()>
{
    for point in [
        "after-source-facts",
        "after-reconstructed-container",
        "after-original-inputs",
        "after-input-facts-ready",
        "after-merged-original",
        "after-originals-merged",
        "after-schedule-node",
        "after-schedule-edge",
        "after-schedule-emitted",
        "after-schedule-fanout",
        "after-sources-scheduled",
        "after-reference-reset-start",
        "after-reference-input-validated",
        "after-reference-counts-validated",
        "after-reference-released",
        "after-reference-flags-cleared",
        "after-references-reset",
        "after-projection-row-cleared",
        "after-projection-rows-cleared",
        "after-control-policy-reset",
        "after-control-own-deactivated",
        "after-controls-prepared",
        "after-pack-preflight-publication",
        "after-pack-preflight-unit",
        "after-pack-preflight-verified",
        "after-pack-preflight-complete",
    ] {
        let root = tempfile::tempdir()?;
        let (a, b, c) = super::super::tests::three(root.path())?;
        let author = b.device_id()?;
        let (publication, claim) = prepare(&a)?;
        let originals = super::super::tests::originals(&a)?;
        c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
        c.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
        let mut reconstructed = 0;
        for round in 0..512 {
            if c.checkpoint_import_step(
                claim.name(),
                &mut |name| a.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |device, seq| {
                    assert_eq!(device, author);
                    reconstructed += 1;
                    Ok(originals.get(&(device, seq)).cloned())
                },
            )?
            .verified
            {
                break;
            }
            assert!(round < 511);
        }
        assert!(reconstructed > 0);
        c.write_file("suffix", b"successful owner receipt")?;
        c.flush_pending_records()?;
        if point.starts_with("after-pack") {
            super::pack_tests::publish_pack(&c, "suffix", 1)?;
        }
        let before = c.local_frontier()?;
        c.close()?;
        let path = root.path().join("c");
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", &path)
            .env("CIPHERFS_TEST_SHADOW_NAME", claim.name().to_string())
            .env("CIPHERFS_TEST_SHADOW_EXIT", point).status()?;
        assert_eq!(status.code(), Some(73), "{point}");
        let mut c = Vault::open(&path, "pw")?;
        c.fsck(true)?;
        let initial = c.checkpoint_shadow_progress(claim.name())?;
        match point {
            "after-source-facts" => assert_eq!(initial.staged_source_count, 1),
            "after-reconstructed-container" => assert_eq!(initial.reconstructed_container_count, 1),
            "after-original-inputs" => assert_eq!(initial.retained_original_record_count, 1),
            "after-input-facts-ready" => assert!(initial.input_facts_ready),
            "after-merged-original" => assert_eq!(initial.merged_original_record_count, 1),
            "after-originals-merged" => assert!(initial.originals_merged),
            "after-schedule-node" | "after-schedule-edge" | "after-schedule-fanout" => {
                assert_eq!(initial.phase, CheckpointShadowPhase::SchedulingSources)
            }
            "after-schedule-emitted" => assert_eq!(initial.scheduled_source_count, 1),
            "after-sources-scheduled" => assert!(initial.causal_sources_ready),
            "after-reference-reset-start"
            | "after-reference-input-validated"
            | "after-reference-counts-validated"
            | "after-reference-flags-cleared" => assert_eq!(
                initial.phase,
                CheckpointShadowPhase::ResettingSharedReferences
            ),
            "after-reference-released" => assert_eq!(initial.released_shared_reference_count, 1),
            "after-references-reset" => assert!(initial.shared_references_reset),
            "after-projection-row-cleared" => assert_eq!(initial.cleared_projection_row_count, 1),
            "after-projection-rows-cleared" => assert!(initial.shared_projection_rows_cleared),
            "after-control-policy-reset" | "after-control-own-deactivated" => {
                assert_eq!(initial.phase, CheckpointShadowPhase::PreparingControls)
            }
            "after-controls-prepared" => assert!(initial.control_state_prepared),
            "after-pack-preflight-publication"
            | "after-pack-preflight-unit"
            | "after-pack-preflight-verified" => assert_eq!(
                initial.phase,
                CheckpointShadowPhase::PreflightingPackCatalogues
            ),
            "after-pack-preflight-complete" => assert!(initial.pack_catalogues_prepared),
            _ => unreachable!(),
        }
        for round in 0..4096 {
            if round % 17 == 0 {
                c.close()?;
                c = Vault::open(&path, "pw")?;
            }
            let mut progress = c.checkpoint_shadow_step(claim.name())?;
            let preflighting = point.starts_with("after-pack");
            let preparing = preflighting || point.starts_with("after-control");
            let scheduling = preparing
                || point.starts_with("after-schedule-")
                || point == "after-sources-scheduled"
                || point.starts_with("after-reference")
                || point.starts_with("after-projection");
            let clearing = preparing || point.starts_with("after-projection");
            let resetting = point.starts_with("after-reference") || clearing;
            if scheduling && progress.originals_merged {
                progress = c.checkpoint_materialization_step(claim.name())?;
                if resetting && progress.causal_sources_ready {
                    progress = c.start_checkpoint_materialization(claim.name())?;
                }
            }
            c.fsck(true)?;
            assert_eq!(c.local_frontier()?, before);
            assert!(!c.exists("publisher")?);
            assert!(!c.exists("other-author")?);
            assert_eq!(c.read_file("suffix")?, b"successful owner receipt");
            if progress.originals_merged
                && (!scheduling || progress.causal_sources_ready)
                && (!resetting || progress.shared_references_reset)
                && (!clearing || progress.shared_projection_rows_cleared)
                && (!preparing || progress.control_state_prepared)
                && (!preflighting || progress.pack_catalogues_prepared)
            {
                assert_eq!(progress.reconstructed_container_count, reconstructed);
                assert_eq!(progress.retained_original_record_count, 2);
                let inner = c.lock_inner()?;
                let row = registered(&inner, claim.name())?;
                let shadow = Shadow::open(&path, &inner, claim.name(), &row)?;
                let tx = shadow.db.read()?;
                for ((device, seq), bytes) in &originals {
                    if *device == author {
                        assert_eq!(
                            tx.get_plain::<Vec<u8>>(
                                Table::Segments,
                                &crate::core::storage::metadata_store::segment_key(device, *seq)
                            )?
                            .as_deref(),
                            Some(bytes.as_slice())
                        );
                    }
                }
                drop(tx);
                drop(shadow);
                drop(inner);
                let ready = c.checkpoint_shadow_progress(claim.name())?;
                assert_eq!(c.checkpoint_shadow_step(claim.name())?, ready);
                c.abort_checkpoint_shadow(claim.name())?;
                break;
            }
            assert!(round < 4095);
        }
    }
    Ok(())
}

#[test]
fn checkpoint_shadow_merges_checkpoint_and_frozen_original_carriers_before_selection() -> Result<()>
{
    let root = tempfile::tempdir()?;
    let (mut vault, name) = admitted(root.path())?;
    vault.write_file("after-cut", b"successful ordinary suffix")?;
    vault.set_local_only_patterns(&["private".into()])?;
    vault.write_file("private", b"private original")?;
    vault.start_checkpoint_shadow(name, options())?;
    let frontier = vault.local_frontier()?;
    let mut previous_merged_count = 0u64;
    for round in 0..8192 {
        if round % 23 == 0 {
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
        }
        let progress = vault.checkpoint_shadow_step(name)?;
        assert!(progress.merged_original_record_count >= previous_merged_count);
        assert!(progress.merged_original_record_count - previous_merged_count <= 1);
        previous_merged_count = progress.merged_original_record_count;
        assert_eq!(vault.local_frontier()?, frontier);
        assert_eq!(vault.read_file("after-cut")?, b"successful ordinary suffix");
        assert_eq!(vault.read_file("private")?, b"private original");
        vault.fsck(true)?;
        if progress.originals_merged {
            assert!(progress.input_facts_ready);
            assert!(progress.merged_original_record_count >= 2);
            assert!(
                progress.merged_original_record_count >= progress.retained_original_record_count
            );
            let inner = vault.lock_inner()?;
            let row = registered(&inner, name)?;
            let shadow = Shadow::open(root.path(), &inner, name, &row)?;
            let tx = shadow.db.read()?;
            let primary = inner.db.read()?;
            for (_, version) in primary.original_versions()? {
                let retained = crate::core::storage::checkpoint_merge::original(
                    &tx,
                    version.device,
                    version.seq,
                    version.ordinal,
                )?;
                assert_eq!(retained.record_body, version.original_record_body);
                assert_eq!(retained.epoch, version.epoch);
                assert_eq!(retained.time_ms, version.time_ms);
            }
            assert_eq!(tx.all_paths()?, primary.all_paths()?);
            drop(primary);
            drop(tx);
            drop(shadow);
            drop(inner);
            vault.abort_checkpoint_shadow(name)?;
            return Ok(());
        }
        assert!(round < 8191);
    }
    unreachable!()
}

#[test]
#[ignore = "Stage B: native checkpoint opaque original merge and bounded replay"]
fn checkpoint_shadow_merges_large_opaque_frozen_original_with_bounded_reopen_scans() -> Result<()> {
    const TEST: &str = "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_merges_large_opaque_frozen_original_with_bounded_reopen_scans";
    if std::env::var_os("CIPHERFS_MERGE_LARGE_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                TEST,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_MERGE_LARGE_CHILD", "1")
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    use crate::core::index::{VersionId, VersionRecord};
    let root = tempfile::tempdir()?;
    let (mut vault, name) = admitted(root.path())?;
    vault.write_file("large-after-cut", b"content survives the entire merge")?;
    let old = vault.head("large-after-cut")?.version;
    let record = {
        let inner = vault.lock_inner()?;
        let input = inner
            .db
            .read()?
            .version(&old)?
            .ok_or_else(|| invalid("Large fixture original is missing"))?;
        VersionRecord::new_with_identity(
            input.record.file,
            vec![old],
            input.record.path.clone(),
            input.record.body.clone(),
            input.record.identity.clone(),
        )?
    };
    let mut bytes = record.original_body().body().to_vec();
    let padding_bytes = 9 * 1024 * 1024;
    for mut value in [(101 << 3) | 2, padding_bytes] {
        while value >= 128 {
            bytes.push((value as u8 & 127) | 128);
            value >>= 7;
        }
        bytes.push(value as u8);
    }
    bytes.resize(bytes.len() + padding_bytes, 11);
    let id = VersionId(blake3::derive_key(
        crate::core::format::labels::VERSION_ID,
        &bytes,
    ));
    let record = VersionRecord::from_original_with_file(
        id,
        crate::core::wire::HashedBytes::new(bytes),
        crate::core::wire::VersionFile::Local(record.file),
        &crate::core::index::manifest::NoPages,
    )?;
    let expected = *blake3::hash(record.original_body().body()).as_bytes();
    vault
        .lock_inner()?
        .commit_with_time(vec![IndexRecord::Version(record)], None)?;
    vault.start_checkpoint_shadow(
        name,
        CheckpointShadowOptions {
            step_max_count: 4,
            ..Default::default()
        },
    )?;
    let frontier = vault.local_frontier()?;
    let mut partial_version_scan = false;
    let mut previous_merged_count = 0u64;
    for round in 0..4096 {
        if round % 11 == 0 {
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
        }
        #[cfg(feature = "work-metrics")]
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let progress = vault.checkpoint_shadow_step(name)?;
        assert!(progress.merged_original_record_count >= previous_merged_count);
        assert!(progress.merged_original_record_count - previous_merged_count <= 4);
        previous_merged_count = progress.merged_original_record_count;
        #[cfg(feature = "work-metrics")]
        {
            let work = measurement.finish();
            assert!(work.metadata_commit_count <= 1);
            assert!(
                work.metadata_value_read_bytes <= 48 * 1024 * 1024,
                "{work:?}"
            );
            assert!(
                work.metadata_decrypted_bytes <= 48 * 1024 * 1024,
                "{work:?}"
            );
        }
        assert_eq!(vault.local_frontier()?, frontier);
        assert_eq!(
            vault.read_file("large-after-cut")?,
            b"content survives the entire merge"
        );
        if round % 19 == 0 {
            vault.fsck(true)?;
        }
        if progress.phase == CheckpointShadowPhase::MergingOriginals {
            let inner = vault.lock_inner()?;
            let row = registered(&inner, name)?;
            let shadow = Shadow::open(root.path(), &inner, name, &row)?;
            let tx = shadow.db.read()?;
            let p = tx
                .get_sealed::<crate::core::storage::checkpoint_merge::Progress>(
                    Table::Settings,
                    crate::core::storage::checkpoint_merge::PROGRESS,
                )?
                .ok_or_else(|| invalid("Large original merge progress is missing"))?;
            partial_version_scan |= p.0.phase == crate::core::storage::checkpoint_merge::VERSIONS
                && p.0
                    .input_bytes
                    .as_ref()
                    .is_some_and(|raw| raw.next_page > 0 && !raw.complete);
        }
        if progress.originals_merged {
            assert!(partial_version_scan);
            let inner = vault.lock_inner()?;
            let primary = inner.db.read()?;
            let version = primary
                .retained_version(&id)?
                .ok_or_else(|| invalid("Large retained original is missing"))?;
            let row = registered(&inner, name)?;
            let shadow = Shadow::open(root.path(), &inner, name, &row)?;
            let tx = shadow.db.read()?;
            let original = crate::core::storage::checkpoint_merge::original(
                &tx,
                version.device,
                version.seq,
                version.ordinal,
            )?;
            assert!(
                tx.get_raw_bounded(
                    Table::CheckpointMergedOriginals,
                    &original.key(),
                    1024 * 1024 + 128,
                )?
                .is_some()
            );
            assert_eq!(original.record_body, version.original_record_body);
            let IndexRecord::Version(retained) = original.record(
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(&tx),
            )?
            else {
                return Err(invalid("Merged large original is not a version"));
            };
            assert_eq!(
                *blake3::hash(retained.original_body().body()).as_bytes(),
                expected
            );
            drop(tx);
            drop(shadow);
            drop(primary);
            drop(inner);
            vault.fsck(true)?;
            for round in 0..4096 {
                if vault
                    .checkpoint_materialization_step(name)?
                    .causal_sources_ready
                {
                    break;
                }
                assert!(round < 4095);
            }
            vault.start_checkpoint_materialization(name)?;
            let mut partial_reset_scan = false;
            for round in 0..4096 {
                if round % 11 == 0 {
                    vault.close()?;
                    vault = Vault::open(root.path(), "pw")?;
                }
                #[cfg(feature = "work-metrics")]
                let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
                let progress = vault.checkpoint_materialization_step(name)?;
                #[cfg(feature = "work-metrics")]
                {
                    let work = measurement.finish();
                    assert!(work.metadata_commit_count <= 1);
                    assert!(
                        work.metadata_value_read_bytes <= 48 * 1024 * 1024,
                        "{work:?}"
                    );
                    assert!(
                        work.metadata_decrypted_bytes <= 48 * 1024 * 1024,
                        "{work:?}"
                    );
                }
                assert_eq!(vault.local_frontier()?, frontier);
                let inner = vault.lock_inner()?;
                let row = registered(&inner, name)?;
                let shadow = Shadow::open(root.path(), &inner, name, &row)?;
                let p = shadow
                    .db
                    .read()?
                    .get_sealed::<crate::core::storage::checkpoint_reset::Progress>(
                        Table::Settings,
                        crate::core::storage::checkpoint_reset::KEY,
                    )?
                    .ok_or_else(|| invalid("Missing large reset cursor"))?;
                partial_reset_scan |=
                    p.0.input_bytes
                        .as_ref()
                        .is_some_and(|raw| raw.next_page > 0 && !raw.complete);
                drop(shadow);
                drop(inner);
                if progress.shared_references_reset {
                    assert!(partial_reset_scan);
                    break;
                }
                assert!(round < 4095);
            }
            vault.fsck(true)?;
            vault.close()?;
            let status=std::process::Command::new(std::env::current_exe()?)
                .args(["--exact","core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child","--nocapture"])
                .env("CIPHERFS_TEST_SHADOW_PATH",root.path())
                .env("CIPHERFS_TEST_SHADOW_NAME",name.to_string())
                .env("CIPHERFS_TEST_SHADOW_EXIT","after-projection-page-cleared").status()?;
            assert_eq!(status.code(), Some(73));
            vault = Vault::open(root.path(), "pw")?;
            vault.fsck(true)?;
            let initial = vault.checkpoint_shadow_progress(name)?;
            assert!(initial.cleared_projection_page_count > 0);
            assert!(!initial.shared_projection_rows_cleared);
            let mut rows = initial.cleared_projection_row_count;
            let mut pages = initial.cleared_projection_page_count;
            for round in 0..4096 {
                if round % 11 == 0 {
                    vault.close()?;
                    vault = Vault::open(root.path(), "pw")?;
                }
                #[cfg(feature = "work-metrics")]
                let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
                let p = vault.checkpoint_materialization_step(name)?;
                #[cfg(feature = "work-metrics")]
                {
                    let work = measurement.finish();
                    assert!(work.metadata_commit_count <= 1);
                    assert!(
                        work.metadata_value_read_bytes <= 48 * 1024 * 1024,
                        "{work:?}"
                    );
                    assert!(
                        work.metadata_decrypted_bytes <= 48 * 1024 * 1024,
                        "{work:?}"
                    );
                }
                assert!(
                    p.cleared_projection_row_count >= rows
                        && p.cleared_projection_page_count >= pages
                );
                assert!(
                    p.cleared_projection_row_count - rows + p.cleared_projection_page_count - pages
                        <= 4
                );
                rows = p.cleared_projection_row_count;
                pages = p.cleared_projection_page_count;
                vault.fsck(true)?;
                assert_eq!(vault.local_frontier()?, frontier);
                assert_eq!(
                    vault.read_file("large-after-cut")?,
                    b"content survives the entire merge"
                );
                if p.shared_projection_rows_cleared {
                    break;
                }
                assert!(round < 4095);
            }
            vault.fsck(true)?;
            for round in 0..8192 {
                let progress = vault.checkpoint_materialization_step(name)?;
                assert_eq!(vault.local_frontier()?, frontier);
                assert_eq!(
                    vault.read_file("large-after-cut")?,
                    b"content survives the entire merge"
                );
                if progress.original_effects_applied {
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
            assert!(!vault.reclaim_checkpoint_shadow(name)?);
            assert!(vault.reclaim_checkpoint_shadow(name)?);
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
            assert_eq!(
                vault.read_file("large-after-cut")?,
                b"content survives the entire merge"
            );
            {
                let inner = vault.lock_inner()?;
                let tx = inner.db.read()?;
                let retained = tx.retained_version(&id)?.unwrap();
                let original = crate::core::storage::checkpoint_merge::original(
                    &tx,
                    retained.device,
                    retained.seq,
                    retained.ordinal,
                )?;
                assert_eq!(original.record_body, retained.original_record_body);
                assert_eq!(
                    *blake3::hash(retained.record.original_body().body()).as_bytes(),
                    expected
                );
            }
            vault.fsck(true)?;
            return Ok(());
        }
        assert!(round < 4095);
    }
    unreachable!()
}

#[test]
fn checkpoint_shadow_merge_retains_each_own_carrier_alias_of_one_version() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut vault, name) = admitted(root.path())?;
    vault.write_file("alias", b"same version body in two signed carriers")?;
    let id = vault.head("alias")?.version;
    let record = {
        let inner = vault.lock_inner()?;
        inner
            .db
            .read()?
            .version(&id)?
            .ok_or_else(|| invalid("Alias fixture version missing"))?
            .record
    };
    vault
        .lock_inner()?
        .commit_with_time(vec![IndexRecord::Version(record)], None)?;
    vault.start_checkpoint_shadow(name, options())?;
    let originals = {
        let inner = vault.lock_inner()?;
        crate::core::storage::unpublished::originals(&inner.db.read()?, inner.device_id)?
            .into_iter()
            .filter(|input| input.record.id == id)
            .collect::<Vec<_>>()
    };
    assert!(originals.len() >= 2);
    for round in 0..4096 {
        if round % 17 == 0 {
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
        }
        let progress = vault.checkpoint_shadow_step(name)?;
        if progress.originals_merged {
            let inner = vault.lock_inner()?;
            let row = registered(&inner, name)?;
            let shadow = Shadow::open(root.path(), &inner, name, &row)?;
            let tx = shadow.db.read()?;
            for input in &originals {
                let item = crate::core::storage::checkpoint_merge::original(
                    &tx,
                    input.device,
                    input.seq,
                    input.ordinal,
                )?;
                assert_eq!(item.record_body, input.original_record_body);
                assert_eq!(item.time_ms, input.time_ms);
                assert_eq!(item.epoch, input.epoch);
                assert!(item.eligible);
            }
            drop(tx);
            drop(shadow);
            drop(inner);
            vault.fsck(true)?;
            vault.abort_checkpoint_shadow(name)?;
            return Ok(());
        }
        assert!(round < 4095);
    }
    unreachable!()
}

#[test]
#[ignore = "Stage B: native checkpoint incomplete batch merge"]
fn checkpoint_shadow_merge_keeps_incomplete_ordinary_batches_inactive() -> Result<()> {
    use crate::core::index::{FileId, VersionBody, VersionRecord};
    let root = tempfile::tempdir()?;
    let (mut vault, name) = admitted(root.path())?;
    let pending = crate::core::vault::PendingDevice::new("incomplete ordinary author")?;
    let bundle = vault.enroll_device(&pending.request()?)?;
    let author = pending.complete(
        root.path().join("author"),
        "pw",
        &bundle,
        Default::default(),
    )?;
    let before = vault.local_frontier()?;
    let mut records = (0..512)
        .map(|n| {
            Ok(IndexRecord::Version(VersionRecord::new(
                FileId::random(),
                vec![],
                format!("incomplete-{n}"),
                VersionBody::FileTombstone,
            )?))
        })
        .collect::<Result<Vec<_>>>()?;
    let cancellation = crate::core::index::RetirementId([61; 32]);
    records.insert(0, IndexRecord::CancelRetire { id: cancellation });
    {
        let mut inner = author.lock_inner()?;
        let time = inner.clock.now_ms();
        let bytes = crate::core::vault::test_record_payload_bytes(&records, inner.device_id, time)?;
        inner.write_options.publisher.segment_target_bytes = bytes * 3 / 5;
        inner.commit_with_time(records, Some(time))?;
    }
    let positions = before.iter().map(|p| (p.device, p.seq)).collect::<Vec<_>>();
    let sources = author.export_segments_since(&positions)?;
    assert_eq!(sources.len(), 2);
    vault.import_segment(&sources[0].1)?;
    let device = author.device_id()?;
    let (first, frozen_frontier) = {
        let inner = vault.lock_inner()?;
        let header = crate::core::index::segment::verify_signature(&sources[0].1)?;
        let source = inner.decode_index_segment(
            &sources[0].1,
            inner
                .index_keys
                .get(&header.epoch)
                .ok_or_else(|| invalid("Fixture epoch absent"))?,
        )?;
        assert_eq!(
            source
                .batch
                .ok_or_else(|| invalid("Fixture batch absent"))?
                .part,
            1
        );
        let frontier = inner
            .db
            .read()?
            .frontier(&device)?
            .ok_or_else(|| invalid("Incomplete frontier absent"))?;
        assert!(frontier.applied_seq < source.seq);
        (source, frontier)
    };
    vault.start_checkpoint_shadow(
        name,
        CheckpointShadowOptions {
            step_max_count: 128,
            ..Default::default()
        },
    )?;
    let mut previous_merged_count = 0u64;
    for round in 0..8192 {
        if round % 101 == 0 {
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
        }
        let progress = vault.checkpoint_shadow_step(name)?;
        assert!(progress.merged_original_record_count >= previous_merged_count);
        assert!(progress.merged_original_record_count - previous_merged_count <= 128);
        previous_merged_count = progress.merged_original_record_count;
        if round % 97 == 0 {
            vault.fsck(true)?;
        }
        assert_eq!(
            vault.lock_inner()?.db.read()?.frontier(&device)?,
            Some(frozen_frontier)
        );
        if progress.originals_merged {
            let inner = vault.lock_inner()?;
            let row = registered(&inner, name)?;
            let shadow = Shadow::open(root.path(), &inner, name, &row)?;
            let tx = shadow.db.read()?;
            assert_eq!(tx.frontier(&device)?, Some(frozen_frontier));
            for ordinal in 0..first.records.len() {
                let item = crate::core::storage::checkpoint_merge::original(
                    &tx,
                    device,
                    first.seq,
                    ordinal as u32,
                )?;
                assert_eq!(&item.record_body, first.record_body(ordinal)?);
                assert!(!item.eligible);
            }
            {
                let ordinal = first
                    .records
                    .iter()
                    .position(|record| matches!(record, IndexRecord::Version(_)))
                    .ok_or_else(|| invalid("Incomplete version missing"))?
                    as u32;
                let original = crate::core::storage::checkpoint_merge::original(
                    &tx, device, first.seq, ordinal,
                )?;
                let IndexRecord::Version(record) = original.record(
                    tx.crypto().version_file(),
                    &crate::core::storage::manifest_pages::TxPages(&tx),
                )?
                else {
                    return Err(invalid("Incomplete original is not a version"));
                };
                let file = record.file;
                let id = record.id;
                let stored = crate::core::storage::metadata_store::StoredVersion {
                    record,
                    device,
                    seq: first.seq,
                    ordinal,
                    epoch: original.epoch,
                    time_ms: original.time_ms,
                    original_record_body: original.record_body,
                };
                assert!(inner.membership.is_authorized(&device, first.seq));
                let write = shadow.db.write()?;
                let mut effects = crate::core::index::apply::AcceptEffects::default();
                assert!(
                    crate::core::index::apply::apply_original_version(
                        &write,
                        stored,
                        &inner.membership,
                        &mut effects
                    )?
                    .is_none()
                );
                assert!(write.version(&id)?.is_none());
                assert!(write.retained_version(&id)?.is_some());
                assert!(write.file_state(&file)?.is_none());
                assert!(effects.changed_files.is_empty());
            }
            {
                let original =
                    crate::core::storage::checkpoint_merge::original(&tx, device, first.seq, 0)?;
                let event = crate::core::index::apply::IndexEvent {
                    device,
                    seq: first.seq,
                    ordinal: 0,
                    time_ms: original.time_ms,
                    record: original.record(
                        tx.crypto().version_file(),
                        &crate::core::storage::manifest_pages::TxPages(&tx),
                    )?,
                    record_body: original.record_body,
                };
                let write = shadow.db.write()?;
                let context =
                    crate::core::index::causal_source::CausalSource::read(&write, original.source)?;
                let mut membership = inner.membership.clone();
                let mut effects = crate::core::index::apply::AcceptEffects::default();
                crate::core::index::apply::apply_original_control(
                    &write,
                    &context,
                    &event,
                    &mut membership,
                    &mut effects,
                )?;
                assert!(
                    write
                        .get_sealed::<Vec<crate::core::index::retirement::Cancellation>>(
                            Table::RetirementCancels,
                            &cancellation.0
                        )?
                        .is_none()
                );
                assert!(
                    write
                        .get_sealed::<crate::core::index::apply::IndexEvent>(
                            Table::IndexEvents,
                            &event.key()
                        )?
                        .is_some()
                );
            }
            drop(tx);
            drop(shadow);
            drop(inner);
            vault.fsck(true)?;
            vault.abort_checkpoint_shadow(name)?;
            vault.import_segment(&sources[1].1)?;
            assert!(
                vault
                    .lock_inner()?
                    .db
                    .read()?
                    .frontier(&device)?
                    .is_some_and(|f| f.applied_seq == f.seq)
            );
            return Ok(());
        }
        assert!(round < 8191);
    }
    unreachable!()
}

#[test]
fn checkpoint_shadow_original_control_uses_native_causality_without_a_signed_container()
-> Result<()> {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = crate::core::vault::PendingDevice::new("native original control receiver")?;
    let bundle = source.enroll_device(&pending.request()?)?;
    let path = root.path().join("receiver");
    let receiver = pending.complete(&path, "pw", &bundle, Default::default())?;
    source.write_file(
        "native-original-version",
        b"checkpoint original version body",
    )?;
    source.flush_pending_records()?;
    let version_id = source.head("native-original-version")?.version;
    let version_input = source
        .lock_inner()?
        .db
        .read()?
        .retained_version(&version_id)?
        .ok_or_else(|| invalid("Native version fixture absent"))?;
    let author = source.device_id()?;
    let (proposal, target) = {
        let mut inner = source.lock_inner()?;
        let time = inner.clock.now_ms();
        let record = crate::core::index::retirement::retirement_record(
            author,
            time,
            &[version_id],
            crate::core::index::RetireReason::Explicit,
        )?;
        let IndexRecord::Retire { id, .. } = &record else {
            unreachable!()
        };
        let id = *id;
        inner.commit_with_time(vec![record], Some(time))?;
        let tx = inner.db.read()?;
        let seq = tx.frontier(&author)?.unwrap().applied_seq;
        (
            SegmentRef {
                device: author,
                seq,
                hash: tx.segment_hash(&author, seq)?.unwrap(),
            },
            id,
        )
    };
    source
        .lock_inner()?
        .commit(vec![IndexRecord::CancelRetire { id: target }])?;
    let author = source.device_id()?;
    let reference = source
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == author)
        .ok_or_else(|| invalid("Control fixture source absent"))?;
    let (publication, claim) = prepare(&source)?;
    receiver.receive_checkpoint_authority_proof(
        &source.checkpoint_authority_proof()?,
        Default::default(),
    )?;
    receiver.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..256 {
        if receiver
            .checkpoint_import_step(
                claim.name(),
                &mut |name| {
                    source
                        .prepared_checkpoint_data(publication, *name)
                        .map(Some)
                },
                &mut |_, _| panic!("Approved control must not replay its whole signed prefix"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 255);
    }
    receiver.start_checkpoint_shadow(claim.name(), Default::default())?;
    for round in 0..4096 {
        if receiver
            .checkpoint_shadow_step(claim.name())?
            .originals_merged
        {
            break;
        }
        assert!(round < 4095);
    }
    {
        let inner = receiver.lock_inner()?;
        let row = registered(&inner, claim.name())?;
        let shadow = Shadow::open(&path, &inner, claim.name(), &row)?;
        let read = shadow.db.read()?;
        let original = crate::core::storage::checkpoint_merge::original(
            &read,
            reference.device,
            reference.seq,
            0,
        )?;
        let key =
            crate::core::storage::metadata_store::segment_key(&reference.device, reference.seq);
        for table in [
            Table::Segments,
            Table::BootstrapSources,
            Table::AuthoritySegments,
        ] {
            assert!(read.get_plain::<Vec<u8>>(table, &key)?.is_none());
        }
        let event = crate::core::index::apply::IndexEvent {
            device: reference.device,
            seq: reference.seq,
            ordinal: original.ordinal,
            time_ms: original.time_ms,
            record: original.record(
                read.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(&read),
            )?,
            record_body: original.record_body.clone(),
        };
        let pooled_version = crate::core::storage::checkpoint_merge::original(
            &read,
            version_input.device,
            version_input.seq,
            version_input.ordinal,
        )?;
        let version_key = crate::core::storage::metadata_store::segment_key(
            &version_input.device,
            version_input.seq,
        );
        for table in [
            Table::Segments,
            Table::BootstrapSources,
            Table::AuthoritySegments,
        ] {
            assert!(read.get_plain::<Vec<u8>>(table, &version_key)?.is_none());
        }
        let IndexRecord::Version(record) = pooled_version.record(
            read.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(&read),
        )?
        else {
            return Err(invalid("Pooled input is not a version"));
        };
        let stored = crate::core::storage::metadata_store::StoredVersion {
            record,
            device: pooled_version.source.device,
            seq: pooled_version.source.seq,
            ordinal: pooled_version.ordinal,
            epoch: pooled_version.epoch,
            time_ms: pooled_version.time_ms,
            original_record_body: pooled_version.record_body.clone(),
        };
        let tx = shadow.db.write()?;
        let context = crate::core::index::causal_source::CausalSource::read(&tx, reference)?;
        let proposal_original = crate::core::storage::checkpoint_merge::original(
            &read,
            proposal.device,
            proposal.seq,
            0,
        )?;
        let proposal_context =
            crate::core::index::causal_source::CausalSource::read(&tx, proposal)?;
        crate::core::index::apply::apply_original_control(
            &tx,
            &proposal_context,
            &crate::core::index::apply::IndexEvent {
                device: proposal.device,
                seq: proposal.seq,
                ordinal: proposal_original.ordinal,
                time_ms: proposal_original.time_ms,
                record: proposal_original.record(
                    tx.crypto().version_file(),
                    &crate::core::storage::manifest_pages::TxPages(&tx),
                )?,
                record_body: proposal_original.record_body,
            },
            &mut inner.membership.clone(),
            &mut crate::core::index::apply::AcceptEffects::default(),
        )?;
        assert!(!context.frontier.is_empty());
        let mut membership = inner.membership.clone();
        let mut effects = crate::core::index::apply::AcceptEffects::default();
        crate::core::index::apply::apply_original_control(
            &tx,
            &context,
            &event,
            &mut membership,
            &mut effects,
        )?;
        let cancellations = tx
            .get_sealed::<Vec<crate::core::index::retirement::Cancellation>>(
                Table::RetirementCancels,
                &target.0,
            )?
            .ok_or_else(|| invalid("Native original control effect missing"))?;
        assert_eq!(cancellations.len(), 1);
        assert_eq!(cancellations[0].device, event.device);
        assert_eq!(cancellations[0].seq, event.seq);
        assert_eq!(cancellations[0].time_ms, event.time_ms);
        assert_eq!(
            tx.get_sealed::<crate::core::index::apply::IndexEvent>(
                Table::IndexEvents,
                &event.key()
            )?
            .ok_or_else(|| invalid("Retained native control missing"))?
            .record_body,
            original.record_body
        );
        assert!(
            inner
                .db
                .read()?
                .get_sealed::<Vec<crate::core::index::retirement::Cancellation>>(
                    Table::RetirementCancels,
                    &target.0
                )?
                .is_none()
        );
        assert_eq!(
            crate::core::index::apply::apply_original_version(
                &tx,
                stored,
                &membership,
                &mut effects
            )?,
            Some(version_id)
        );
        let selected = tx
            .version(&version_id)?
            .ok_or_else(|| invalid("Native version effect absent"))?;
        assert_eq!(selected.original_record_body, pooled_version.record_body);
        assert_eq!(selected.time_ms, version_input.time_ms);
        assert_eq!(
            tx.file_state(&selected.record.file)?
                .ok_or_else(|| invalid("Native current entry absent"))?
                .current,
            version_id
        );
        assert!(
            inner
                .db
                .read()?
                .file_state(&selected.record.file)?
                .is_none()
        );
        // This low-level effect probe rolls back; the later materializer owns its commit journal.
    }
    receiver.fsck(true)?;
    receiver.abort_checkpoint_shadow(claim.name())?;
    Ok(())
}

#[test]
fn checkpoint_materialization_schedules_exact_causal_sources_with_bounded_reopen_steps()
-> Result<()> {
    const TEST: &str = "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_materialization_schedules_exact_causal_sources_with_bounded_reopen_steps";
    if std::env::var_os("CIPHERFS_CAUSAL_SCHEDULE_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_CAUSAL_SCHEDULE_CHILD", "1")
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    use crate::core::storage::metadata_store::{SegmentMeta, decode_segment_key, segment_key};
    let root = tempfile::tempdir()?;
    let (a, b, mut c) = super::super::tests::three(root.path())?;
    let a_time = a.lock_inner()?.clock.now_ms().saturating_add(60_000);
    a.lock_inner()?.commit_with_time(
        vec![IndexRecord::CancelRetire {
            id: crate::core::index::RetirementId([25; 32]),
        }],
        Some(a_time),
    )?;
    for (_, bytes) in a.export_segments_since(&[])? {
        b.import_segment(&bytes)?;
    }
    b.lock_inner()?.commit_with_time(
        vec![IndexRecord::CancelRetire {
            id: crate::core::index::RetirementId([24; 32]),
        }],
        Some(1),
    )?;
    for (_, bytes) in b.export_segments_since(&[])? {
        a.import_segment(&bytes)?;
    }
    let (publication, claim) = prepare(&a)?;
    let originals = super::super::tests::originals(&a)?;
    let author = b.device_id()?;
    c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    c.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..512 {
        if c.checkpoint_import_step(
            claim.name(),
            &mut |name| a.prepared_checkpoint_data(publication, *name).map(Some),
            &mut |device, seq| {
                assert_eq!(device, author);
                Ok(originals.get(&(device, seq)).cloned())
            },
        )?
        .verified
        {
            break;
        }
        assert!(round < 511);
    }
    c.write_file("successful-suffix", b"retained receipt")?;
    c.flush_pending_records()?;
    let frontier = c.local_frontier()?;
    c.start_checkpoint_shadow(claim.name(), options())?;
    assert!(c.checkpoint_materialization_step(claim.name()).is_err());
    for round in 0..4096 {
        if c.checkpoint_shadow_step(claim.name())?.originals_merged {
            break;
        }
        assert!(round < 4095);
    }
    let path = root.path().join("c");
    let mut previous = 0;
    for round in 0..8192 {
        if round % 13 == 0 {
            c.close()?;
            c = Vault::open(&path, "pw")?;
        }
        #[cfg(feature = "work-metrics")]
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let progress = c.checkpoint_materialization_step(claim.name())?;
        #[cfg(feature = "work-metrics")]
        {
            let work = measurement.finish();
            assert!(work.metadata_commit_count <= 1);
            assert!(work.metadata_value_read_bytes <= 48 * 1024 * 1024);
            assert!(work.metadata_decrypted_bytes <= 48 * 1024 * 1024);
        }
        assert!(progress.scheduled_source_count >= previous);
        assert!(progress.scheduled_source_count - previous <= 1);
        previous = progress.scheduled_source_count;
        c.fsck(true)?;
        assert_eq!(c.local_frontier()?, frontier);
        assert!(!c.exists("publisher")?);
        assert!(!c.exists("other-author")?);
        assert_eq!(c.read_file("successful-suffix")?, b"retained receipt");
        if progress.causal_sources_ready {
            let inner = c.lock_inner()?;
            let row = registered(&inner, claim.name())?;
            let shadow = Shadow::open(&path, &inner, claim.name(), &row)?;
            let tx = shadow.db.read()?;
            let mut pending = tx
                .range_raw(Table::SegmentMeta, &[], None, usize::MAX)?
                .into_iter()
                .map(|(k, v)| Ok((decode_segment_key(&k)?, SegmentMeta::decode_wire(&v)?)))
                .collect::<Result<BTreeMap<_, _>>>()?;
            assert_eq!(progress.scheduled_source_count, pending.len() as u64);
            assert!(
                pending
                    .values()
                    .any(|child| child.deps.iter().any(|dep| pending
                        .get(&(dep.device, dep.seq))
                        .is_some_and(|parent| parent.time_ms > child.time_ms))),
                "The fixture must contain a real backdated source behind its causal parent"
            );
            let all_positions = pending
                .keys()
                .copied()
                .collect::<std::collections::BTreeSet<_>>();
            let mut through = BTreeMap::<DeviceId, u64>::new();
            for ordinal in 0..progress.scheduled_source_count {
                let ready = pending
                    .iter()
                    .filter(|((d, s), m)| {
                        *s == through.get(d).copied().unwrap_or(0) + 1
                            && m.deps.iter().all(|dep| {
                                through.get(&dep.device).copied().unwrap_or(0) >= dep.seq
                                    || (!all_positions.contains(&(dep.device, dep.seq))
                                        && tx
                                            .get_plain::<Vec<u8>>(
                                                Table::BootstrapSources,
                                                &segment_key(&dep.device, dep.seq),
                                            )
                                            .unwrap()
                                            .is_some_and(|b| {
                                                crate::core::index::segment::segment_hash(&b)
                                                    == dep.hash
                                            }))
                            })
                    })
                    .min_by_key(|((d, s), m)| (m.time_ms, *d, *s))
                    .map(|(p, m)| (*p, m.hash))
                    .ok_or_else(|| invalid("Reference causal schedule stalled"))?;
                let actual = schedule::ordered(&tx, ordinal)?;
                assert_eq!(
                    (actual.device, actual.seq, actual.hash),
                    (ready.0.0, ready.0.1, ready.1)
                );
                pending.remove(&ready.0);
                through.insert(actual.device, actual.seq);
            }
            assert!(pending.is_empty());
            drop(tx);
            drop(shadow);
            drop(inner);
            assert_eq!(c.checkpoint_materialization_step(claim.name())?, progress);
            c.abort_checkpoint_shadow(claim.name())?;
            return Ok(());
        }
        assert!(round < 8191);
    }
    unreachable!()
}

#[test]
fn checkpoint_materialization_resets_shared_references_preserving_local_owners() -> Result<()> {
    use crate::core::storage::{cas, reference_store};
    let root = tempfile::tempdir()?;
    let (mut vault, name) = admitted(root.path())?;
    vault.set_local_only_patterns(&["private".into()])?;
    vault.write_file("ordinary-suffix", b"identical content")?;
    vault.write_file("private", b"identical content")?;
    vault.flush_pending_records()?;
    let version = vault.head("ordinary-suffix")?.version;
    {
        let mut inner = vault.lock_inner()?;
        let read = inner.db.read()?;
        let body = read
            .version(&version)?
            .and_then(|v| v.record.content().cloned())
            .ok_or_else(|| invalid("Missing shared content fixture"))?;
        let local = crate::core::storage::local_entries::by_path(&read, "private")?
            .ok_or_else(|| invalid("Missing local content fixture"))?;
        drop(read);
        inner.local_replace_body(&local, body)?;
    }
    let before = vault.local_frontier()?;
    vault.start_checkpoint_shadow(name, options())?;
    assert!(vault.start_checkpoint_materialization(name).is_err());
    for round in 0..4096 {
        if vault.checkpoint_shadow_step(name)?.originals_merged {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if vault
            .checkpoint_materialization_step(name)?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 4095);
    }
    let started = vault.start_checkpoint_materialization(name)?;
    assert_eq!(started, vault.start_checkpoint_materialization(name)?);
    let mut released = 0;
    for round in 0..8192 {
        if round % 19 == 0 {
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
        }
        let progress = vault.checkpoint_materialization_step(name)?;
        assert!(progress.released_shared_reference_count >= released);
        assert!(progress.released_shared_reference_count - released <= 1);
        released = progress.released_shared_reference_count;
        vault.fsck(true)?;
        assert_eq!(vault.local_frontier()?, before);
        assert_eq!(vault.read_file("ordinary-suffix")?, b"identical content");
        assert_eq!(vault.read_file("private")?, b"identical content");
        if progress.shared_references_reset {
            let inner = vault.lock_inner()?;
            let row = registered(&inner, name)?;
            let shadow = Shadow::open(root.path(), &inner, name, &row)?;
            let tx = shadow.db.read()?;
            let source = inner.db.read()?;
            let mut local = 0;
            for (key, value) in
                crate::core::storage::reference_store::occurrence_page(&tx, &[], None, usize::MAX)?
            {
                let occurrence =
                    tx.open_sealed::<pb::LocalUnitReference>(Table::UnitRefs, &key, &value)?;
                let (hash, owner, _) = reference_store::decode(&key, &occurrence)?;
                assert!(matches!(owner, reference_store::Owner::Local(_)));
                assert_eq!(
                    crate::core::storage::reference_store::occurrence(&source, &key)?,
                    Some(occurrence)
                );
                assert!(
                    tx.native()
                        .open_table(cas::REF_COUNTS_TABLE)
                        .map_err(db_error)?
                        .get(hash.as_slice())
                        .map_err(db_error)?
                        .is_some()
                );
                let protected = source
                    .native()
                    .open_table(cas::PROTECT_COUNTS_TABLE)
                    .map_err(db_error)?;
                let floor = crate::core::wire::decode_message::<pb::LocalProtectionCount>(
                    protected
                        .get(hash.as_slice())
                        .map_err(db_error)?
                        .ok_or_else(|| invalid("Missing local protection floor"))?
                        .value(),
                )?
                .local_only_count;
                let copied = tx
                    .native()
                    .open_table(cas::REF_COUNTS_TABLE)
                    .map_err(db_error)?;
                let next = <crate::core::storage::unit_index::UnitRow as crate::core::wire::WireValue>::decode_wire(
                    copied
                        .get(hash.as_slice())
                        .map_err(db_error)?
                        .unwrap()
                        .value(),
                )?
                .reference_count;
                let original = source
                    .native()
                    .open_table(cas::REF_COUNTS_TABLE)
                    .map_err(db_error)?;
                let previous = <crate::core::storage::unit_index::UnitRow as crate::core::wire::WireValue>::decode_wire(
                    original
                        .get(hash.as_slice())
                        .map_err(db_error)?
                        .unwrap()
                        .value(),
                )?
                .reference_count;
                assert_eq!(next, floor);
                assert!(
                    previous > floor,
                    "The same hash must have both shared and local owners before reset"
                );
                local += 1;
            }
            assert!(local > 0);
            assert!(released > 0);
            crate::core::storage::entry_store::visit_locations(&tx, |_, _, row, _| {
                assert!(!row.shared_references_held);
                assert!(row.shared_release_next_ordinal.is_none());
                Ok(())
            })?;
            drop(tx);
            drop(source);
            drop(shadow);
            drop(inner);
            let original_count = progress.merged_original_record_count;
            for pass in 0..4096 {
                if pass % 17 == 0 {
                    vault.close()?;
                    vault = Vault::open(root.path(), "pw")?;
                }
                let next = vault.checkpoint_materialization_step(name)?;
                vault.fsck(true)?;
                assert_eq!(vault.local_frontier()?, before);
                assert_eq!(vault.read_file("private")?, b"identical content");
                assert_eq!(vault.read_file("ordinary-suffix")?, b"identical content");
                if next.shared_projection_rows_cleared {
                    assert!(next.cleared_projection_row_count > 0);
                    let inner = vault.lock_inner()?;
                    let row = registered(&inner, name)?;
                    let shadow = Shadow::open(root.path(), &inner, name, &row)?;
                    let tx = shadow.db.read()?;
                    for table in crate::core::storage::checkpoint_views::TABLES {
                        assert_eq!(tx.row_count(table)?, 0);
                    }
                    assert_eq!(
                        crate::core::storage::checkpoint_merge::count(&tx)?,
                        original_count
                    );
                    assert!(
                        crate::core::storage::local_entries::by_path(&tx, "private")?.is_some()
                    );
                    drop(tx);
                    drop(shadow);
                    drop(inner);
                    break;
                }
                assert!(pass < 4095);
            }
            vault.abort_checkpoint_shadow(name)?;
            vault.fsck(true)?;
            return Ok(());
        }
        assert!(round < 8191);
    }
    unreachable!()
}

#[cfg(test)]
mod reset_integrity_tests {
    use super::*;
    use crate::core::storage::cas;
    use crate::core::storage::checkpoint_reset::{Progress, step};

    #[test]
    fn checkpoint_reference_reset_rejects_late_bad_counts_and_unexplained_owners_before_release()
    -> Result<()> {
        for orphan in [false, true] {
            let root = tempfile::tempdir()?;
            let vault = crate::core::Vault::create(root.path(), "pw")?;
            vault.write_file("held", b"a real held content occurrence")?;
            vault.flush_pending_records()?;
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            let mut p = Progress::fresh(&tx)?;
            drop(tx);
            for round in 0..128 {
                let tx = inner.db.write()?;
                step(&tx, &mut p, 1, 64 * 1024)?;
                p = Progress::decode_wire(&p.encode_wire()?)?;
                tx.commit()?;
                if p.0.phase == 1 {
                    break;
                }
                assert!(round < 127);
            }
            let before = crate::core::storage::reference_store::occurrence_page(
                &inner.db.read()?,
                &[],
                None,
                usize::MAX,
            )?;
            let tx = inner.db.write()?;
            let (hash, mut current) = {
                let counts = tx
                    .coordinated_transaction()?
                    .open_table(cas::REF_COUNTS_TABLE)
                    .map_err(db_error)?;
                let (hash, value) = counts
                    .iter()
                    .map_err(db_error)?
                    .next()
                    .transpose()
                    .map_err(db_error)?
                    .ok_or_else(|| invalid("Fixture has no held count"))?;
                let hash = hash.value().to_vec();
                let current = <crate::core::storage::unit_index::UnitRow as crate::core::wire::WireValue>::decode_wire(value.value())?;
                (hash, current)
            };
            if orphan {
                let key = [hash.as_slice(), &[1], &[199; 32], &999u32.to_be_bytes()].concat();
                tx.put_raw(Table::UnitRefs, &key, &[])?;
            }
            current.reference_count += 1;
            tx.coordinated_transaction()?
                .open_table(cas::REF_COUNTS_TABLE)
                .map_err(db_error)?
                .insert(
                    hash.as_slice(),
                    crate::core::wire::WireValue::encode_wire(&current)?.as_slice(),
                )
                .map_err(db_error)?;
            tx.commit()?;
            let injected = crate::core::storage::reference_store::occurrence_page(
                &inner.db.read()?,
                &[],
                None,
                usize::MAX,
            )?;
            let mut failed = false;
            for round in 0..128 {
                let tx = inner.db.write()?;
                if let Err(error) = step(&tx, &mut p, 1, 64 * 1024) {
                    assert!(matches!(error, Error::Corrupted(_)), "{error}");
                    // A caller handling the error may still commit unrelated work.
                    tx.commit()?;
                    failed = true;
                    break;
                }
                tx.commit()?;
                assert!(round < 127);
            }
            assert!(failed);
            assert_eq!(p.0.released_shared_reference_count, 0);
            assert_eq!(p.0.cleared_version_count, 0);
            assert_eq!(
                crate::core::storage::reference_store::occurrence_page(
                    &inner.db.read()?,
                    &[],
                    None,
                    usize::MAX
                )?,
                injected
            );
            assert_eq!(injected.len(), before.len() + usize::from(orphan));
        }
        Ok(())
    }
}

#[test]
fn checkpoint_replay_enforces_read_only_role() -> Result<()> {
    use crate::core::index::{
        AccessRole, ImportOutcome, ObjectIdentity, Segment, SegmentCausality, VersionBody,
        VersionRecord, apply, segment,
    };
    use crate::core::storage::metadata_store::StoredVersion;
    use crate::core::vault::PendingDevice;

    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let (vault, checkpoint) = admitted(&vault_path)?;
    let pending = PendingDevice::new("reader")?.with_access_role(AccessRole::ReadOnly);
    let bundle = vault.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        root.path().join("reader"),
        "pw",
        &bundle,
        Default::default(),
    )?;
    let (wire, stored) = {
        let inner = reader.lock_inner()?;
        let tx = inner.db.read()?;
        let own = tx.frontier(&inner.device_id)?;
        let identity =
            ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [42; 16]);
        let identity_key = crate::core::wire::required(
            tx.crypto().object_identity_key(),
            "checkpoint test object identity key",
        )?;
        let record = VersionRecord::new_with_identity(
            identity_key.file_id(&identity)?,
            vec![],
            "read-only-file".into(),
            VersionBody::FileTombstone,
            identity,
        )?;
        let mut source = Segment {
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            vault_id: inner.vault_id,
            device: inner.device_id,
            seq: own.map_or(1, |frontier| frontier.seq + 1),
            prev: own.map(|frontier| frontier.hash),
            epoch: inner.current_epoch,
            time_ms: inner.clock.now_ms(),
            causality: SegmentCausality::default(),
            batch: None,
            records: vec![IndexRecord::Version(record)],
            record_bodies: vec![],
            record_commits: vec![],
        };
        crate::core::storage::source_clocks::prepare(&tx, &mut source)?;
        source.prepare_record_bodies()?;
        let wire = segment::encode(&source, &inner.index_keys[&source.epoch], inner.device()?)?;
        let IndexRecord::Version(record) = source.records[0].clone() else {
            unreachable!()
        };
        let stored = StoredVersion {
            record,
            epoch: source.epoch,
            device: source.device,
            seq: source.seq,
            ordinal: 0,
            time_ms: source.record_commit(0)?.commit_time_ms,
            original_record_body: source.record_body(0)?.clone(),
        };
        (wire, stored)
    };

    assert!(matches!(
        vault.import_segment(&wire)?,
        ImportOutcome::Rejected(_)
    ));
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        assert!(inner.membership.is_authorized(&stored.device, stored.seq));
        assert!(!apply::checkpoint_version_selected(
            &tx,
            &stored,
            &inner.membership
        )?);
        assert!(tx.version(&stored.record.id)?.is_none());
        assert!(tx.retained_version(&stored.record.id)?.is_none());
    }

    vault.start_checkpoint_shadow(
        checkpoint,
        CheckpointShadowOptions {
            step_max_count: 128,
            ..Default::default()
        },
    )?;
    for _ in 0..512 {
        if vault.checkpoint_shadow_step(checkpoint)?.originals_merged {
            break;
        }
    }
    for _ in 0..512 {
        if vault
            .checkpoint_materialization_step(checkpoint)?
            .causal_sources_ready
        {
            break;
        }
    }
    vault.start_checkpoint_materialization(checkpoint)?;
    for _ in 0..1024 {
        if !vault
            .checkpoint_materialization_step(checkpoint)?
            .original_effects_applied
        {
            continue;
        }
        let inner = vault.lock_inner()?;
        let row = registered(&inner, checkpoint)?;
        let shadow = Shadow::open(&vault_path, &inner, checkpoint, &row)?;
        let tx = shadow.db.read()?;
        let original = crate::core::storage::checkpoint_merge::original(
            &tx,
            stored.device,
            stored.seq,
            stored.ordinal,
        )?;
        assert_eq!(original.record_body, stored.original_record_body);
        assert!(tx.version(&stored.record.id)?.is_none());
        assert!(tx.retained_version(&stored.record.id)?.is_none());
        return Ok(());
    }
    Err(invalid("Checkpoint replay did not finish"))
}
