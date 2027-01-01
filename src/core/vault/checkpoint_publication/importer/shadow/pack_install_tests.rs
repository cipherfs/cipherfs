// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::storage::{checkpoint_pack_installation as work, pack_slots};

#[test]
#[ignore = "Stage B: native checkpoint catalogue installation and commit recovery"]
fn checkpoint_pack_installation_materializes_cold_approved_catalogue_and_recovers_each_commit()
-> Result<()> {
    const TEST: &str = "checkpoint_pack_installation_materializes_cold_approved_catalogue_and_recovers_each_commit";
    if std::env::var("CIPHERFS_PACK_INSTALL_CHILD").as_deref() != Ok(TEST) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!(
                    "core::vault::checkpoint_publication::importer::shadow::pack_install_tests::{TEST}"
                ),
                "--nocapture",
                "--include-ignored",
                "--test-threads=1",
            ])
            .env("CIPHERFS_PACK_INSTALL_CHILD", TEST)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = crate::core::vault::PendingDevice::new("cold catalogue installation")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let path = root.path().join("receiver");
    let mut receiver = pending.complete(&path, "pw", &enrollment, Default::default())?;
    receiver.set_role(Role::Partial)?;
    source.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 128,
        },
        ..Default::default()
    })?;
    let mut content = vec![0; 41 * 128];
    blake3::Hasher::new_derive_key("CipherFS cold native catalogue fixture")
        .finalize_xof()
        .fill(&mut content);
    source.write_file("approved-catalogue", &content)?;
    let identity = super::pack_tests::publish_pack(&source, "approved-catalogue", 7)?;
    let second = super::pack_tests::publish_pack(&source, "approved-catalogue", 7)?;
    assert_eq!(identity.hash(), second.hash());
    assert_ne!(identity.slot(), second.slot());
    let identities = [identity, second];
    let expected = source
        .known_pack_locators()?
        .into_iter()
        .find(|v| v.pack.pack_id() == Some(identity))
        .unwrap();
    assert_eq!(expected.units().len(), 41);
    let (publication, claim) =
        crate::core::vault::checkpoint_publication::attestation::tests::prepare(&source)?;
    let name = claim.name();
    receiver.receive_checkpoint_authority_proof(
        &source.checkpoint_authority_proof()?,
        Default::default(),
    )?;
    receiver.start_checkpoint_import(name, claim.bytes(), Default::default())?;
    for round in 0..1024 {
        if receiver
            .checkpoint_import_step(
                name,
                &mut |name| {
                    source
                        .prepared_checkpoint_data(publication, *name)
                        .map(Some)
                },
                &mut |_, _| {
                    panic!("Approved owner catalogue must not fetch/replay its signed containers")
                },
            )?
            .verified
        {
            break;
        }
        assert!(round < 1023);
    }
    // A real signed mutable-name suffix is larger than one metadata page.
    // Restoration must preserve the prior role change and original admission.
    receiver.set_local_only_patterns(&["approved-catalogue".into(), "private-kept".into()])?;
    receiver.write_file(
        "approved-catalogue",
        b"local entry replaced only at publication",
    )?;
    receiver.write_file("private-kept", b"unrelated local entry remains")?;
    let restored_name = "n".repeat(1024 * 1024 + 333);
    receiver
        .lock_inner()?
        .commit(vec![crate::core::index::IndexRecord::MemberUpdate {
            name: Some(restored_name.clone()),
            role: None,
            max_format: None,
            readable_content_schemes: None,
        }])?;
    receiver.write_file("local-suffix", b"successful main receipt")?;
    receiver.flush_pending_records()?;
    let frontier = receiver.local_frontier()?;
    assert!(receiver.pack_slot_publication(identity)?.is_none());
    receiver.start_checkpoint_shadow(name, super::tests::options())?;
    for round in 0..8192 {
        if receiver.checkpoint_shadow_step(name)?.originals_merged {
            break;
        }
        assert!(round < 8191);
    }
    for round in 0..8192 {
        if receiver
            .checkpoint_materialization_step(name)?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 8191);
    }
    receiver.start_checkpoint_materialization(name)?;
    for round in 0..8192 {
        if receiver
            .checkpoint_materialization_step(name)?
            .pack_catalogues_prepared
        {
            break;
        }
        assert!(round < 8191);
    }
    receiver.fsck(true)?;
    for point in [
        "after-catalogue-intern-installed",
        "after-catalogue-range-installed",
        "after-catalogue-slot-activated",
        "after-catalogues-installed",
    ] {
        receiver.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", &path).env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
            .env("CIPHERFS_TEST_SHADOW_EXIT", point).status()?;
        assert_eq!(status.code(), Some(73), "{point}");
        receiver = Vault::open(&path, "pw")?;
        receiver.fsck(true)?;
        assert_eq!(receiver.local_frontier()?, frontier);
        assert_eq!(
            receiver.read_file("local-suffix")?,
            b"successful main receipt"
        );
        assert_eq!(
            receiver.read_file("approved-catalogue")?,
            b"local entry replaced only at publication"
        );
        for id in identities {
            assert!(receiver.pack_slot_publication(id)?.is_none());
        }
        let inner = receiver.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(&path, &inner, name, &row)?;
        let tx = shadow.db.read()?;
        let p = tx
            .get_sealed::<work::Progress>(Table::Settings, work::KEY)?
            .unwrap();
        let installed_count = if point == "after-catalogues-installed" {
            2
        } else {
            1
        };
        assert_eq!(p.0.allocated_intern_count, installed_count);
        assert!(p.0.source_row_counts.iter().all(|n| *n == 0));
        if point == "after-catalogue-intern-installed" {
            assert_eq!(p.0.visited_unit_count, 0);
            let mut candidate = work::Progress::decode_wire(&p.encode_wire()?)?;
            #[cfg(feature = "work-metrics")]
            let measured = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            {
                let write = shadow.db.write()?;
                work::step(&write, &mut candidate, 1, 64 * 1024)?;
                assert_eq!(candidate.0.visited_unit_count, 1);
                assert_eq!(candidate.0.installed_catalogue_count, 0);
                // Abort one successful bounded range operation before saving progress.
            }
            #[cfg(feature = "work-metrics")]
            {
                let observed = measured.finish();
                assert_eq!(observed.metadata_commit_count, 0);
                assert!(
                    observed.metadata_value_read_bytes < 64 * 1024,
                    "{observed:?}"
                );
                assert!(
                    observed.metadata_decrypted_bytes < 64 * 1024,
                    "{observed:?}"
                );
            }
            assert_eq!(
                crate::core::storage::unit_index::locator_count(&shadow.db.read()?)?,
                0
            );
            assert_eq!(
                shadow
                    .db
                    .read()?
                    .get_sealed::<work::Progress>(Table::Settings, work::KEY)?
                    .unwrap()
                    .0
                    .visited_unit_count,
                0
            );
        }
        if point == "after-catalogue-range-installed" {
            assert_eq!(p.0.visited_unit_count, 1);
        }
        if point.starts_with("after-catalogue-slot") || point == "after-catalogues-installed" {
            assert_eq!(p.0.installed_catalogue_count, installed_count);
            assert_eq!(p.0.created_slot_count, installed_count);
            assert_eq!(p.0.created_locator_count, 41 * installed_count);
            for identity in identities.iter().take(installed_count as usize).copied() {
                let admitted = pack_slots::publication(&tx, identity)?.unwrap();
                assert!(admitted.3);
                for table in [
                    Table::Segments,
                    Table::BootstrapSources,
                    Table::AuthoritySegments,
                ] {
                    assert!(
                        tx.get_raw(
                            table,
                            &crate::core::storage::metadata_store::segment_key(
                                &admitted.1.device,
                                admitted.1.seq
                            )
                        )?
                        .is_none()
                    );
                }
                for &(hash, offset_bytes, length_bytes) in &expected.units() {
                    let range =
                        crate::core::storage::unit_index::range(&tx, &hash, admitted.0.intern_id)?
                            .unwrap();
                    assert_eq!(range.offset_bytes, offset_bytes);
                    assert_eq!(range.length_bytes, length_bytes);
                    assert_eq!(range.pack_length_bytes, identity.length_bytes());
                }
            }
            assert_eq!(
                pack_slots::slot_highwater(&tx, identity.owner())?,
                identities[installed_count as usize - 1].slot()
            );
        } else {
            assert!(pack_slots::publication(&tx, identity)?.is_none());
        }
        if point == "after-catalogues-installed" {
            assert!(p.complete());
        }
    }
    assert!(
        receiver
            .checkpoint_shadow_progress(name)?
            .pack_catalogues_installed
    );
    {
        let inner = receiver.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(&path, &inner, name, &row)?;
        let pages_before = shadow.db.read()?.row_count(Table::LocalValuePages)?;
        {
            let tx = shadow.db.write()?;
            let mut p =
                crate::core::storage::checkpoint_members::Progress::fresh(&tx, &inner.membership)?;
            crate::core::storage::checkpoint_members::step(
                &tx,
                &inner.membership,
                &mut p,
                1,
                row.options()?.step_max_bytes,
            )?;
            assert_eq!(p.0.installed_member_count, 1);
            assert_eq!(tx.row_count(Table::Members)?, 1);
            // Abort a complete ordinary member write, including any new pages.
        }
        assert_eq!(shadow.db.read()?.row_count(Table::Members)?, 0);
        assert_eq!(
            shadow.db.read()?.row_count(Table::LocalValuePages)?,
            pages_before
        );
        assert!(
            shadow
                .db
                .read()?
                .get_raw(
                    Table::Settings,
                    crate::core::storage::checkpoint_members::KEY
                )?
                .is_none()
        );
    }
    for point in ["after-member-projected", "after-members-projected"] {
        receiver.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", &path).env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
            .env("CIPHERFS_TEST_SHADOW_EXIT", point).status()?;
        assert_eq!(status.code(), Some(73), "{point}");
        receiver = Vault::open(&path, "pw")?;
        receiver.fsck(true)?;
        assert_eq!(receiver.local_frontier()?, frontier);
        let inner = receiver.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(&path, &inner, name, &row)?;
        let tx = shadow.db.read()?;
        let p = super::members::read(&tx, &shadow.state(&row)?)?.unwrap();
        assert_eq!(p.complete(), point == "after-members-projected");
        assert_eq!(tx.row_count(Table::Members)?, p.0.installed_member_count);
        if p.complete() {
            let member = tx
                .get_sealed::<crate::core::storage::metadata_store::MemberState>(
                    Table::Members,
                    &inner.device_id.0,
                )?
                .unwrap();
            assert_eq!(member.member.name, restored_name);
            assert_eq!(member.member.role, Role::Partial);
            assert_eq!(
                Some(&member.admission_body),
                inner.membership.admission_body(&member.member.device)
            );
            // Identical content reuses physical page identities under fresh seals.
            let key = member.member.device.0;
            let source = inner.db.read()?;
            let source_pages = crate::core::storage::local_value_pages::deletion_page_keys(
                &source,
                Table::Members,
                &key,
                &source.get_raw(Table::Members, &key)?.unwrap(),
            )?;
            let target_pages = crate::core::storage::local_value_pages::deletion_page_keys(
                &tx,
                Table::Members,
                &key,
                &tx.get_raw(Table::Members, &key)?.unwrap(),
            )?;
            assert_eq!(source_pages.len(), 2);
            assert_eq!(target_pages, source_pages);
        }
    }
    assert!(receiver.checkpoint_shadow_progress(name)?.members_projected);
    for point in [
        "after-execution-base-pinned",
        "after-version-effects-applied",
        "after-source-effects-applied",
        "after-local-namespace-checked",
        "after-original-execution-complete",
    ] {
        receiver.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", &path).env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
            .env("CIPHERFS_TEST_SHADOW_EXIT", point).status()?;
        assert_eq!(status.code(), Some(73), "{point}");
        receiver = Vault::open(&path, "pw")?;
        receiver.fsck(true)?;
        assert_eq!(receiver.local_frontier()?, frontier);
        assert_eq!(
            receiver.read_file("local-suffix")?,
            b"successful main receipt"
        );
        assert_eq!(
            receiver.read_file("approved-catalogue")?,
            b"local entry replaced only at publication"
        );
        let inner = receiver.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(&path, &inner, name, &row)?;
        let tx = shadow.db.read()?;
        let p = super::execute::read(&tx, &shadow.state(&row)?)?.unwrap();
        if point == "after-execution-base-pinned" {
            assert_eq!(p.0.visited_original_count, 0);
            assert!(p.0.original_input.is_none());
            assert_eq!(tx.row_count(Table::Entries)?, 0);
        }
        if point == "after-local-namespace-checked" {
            assert_eq!(p.0.visited_local_entry_count, 1);
            let local_count = tx.row_count(Table::LocalEntries)?;
            let reference_count = crate::core::storage::reference_store::count(&tx)?;
            let original_progress = tx.get_raw(Table::Settings, super::execute::KEY)?;
            let mut candidate = super::execute::read(&tx, &shadow.state(&row)?)?.unwrap();
            {
                let writer = shadow.db.write()?;
                super::execute::run(
                    &tx,
                    &writer,
                    &inner.membership,
                    &shadow.archived_compacted,
                    CheckpointShadowOptions {
                        step_max_count: 4096,
                        ..row.options()?
                    },
                    &mut candidate,
                )?;
                assert!(candidate.complete());
                assert_eq!(writer.row_count(Table::LocalEntries)?, 1);
                assert_eq!(crate::core::storage::reference_store::count(&writer)?, 43);
                // Abort a successful complete local-entry/reference closure.
            }
            assert_eq!(
                shadow.db.read()?.row_count(Table::LocalEntries)?,
                local_count
            );
            assert_eq!(
                crate::core::storage::reference_store::count(&shadow.db.read()?)?,
                reference_count
            );
            assert_eq!(
                shadow
                    .db
                    .read()?
                    .get_raw(Table::Settings, super::execute::KEY)?,
                original_progress
            );
        }
        if point == "after-original-execution-complete" {
            assert!(p.complete());
            assert_eq!(p.0.visited_original_count, p.0.original_count);
            assert_eq!(p.0.next_source_index, p.0.source_count);
            assert_eq!(p.0.accepted_version_count, 2);
            let paths = tx.all_paths()?;
            assert_eq!(paths.len(), 2);
            assert!(
                paths
                    .iter()
                    .any(|(_, value)| value.path == "approved-catalogue")
            );
            assert!(paths.iter().any(|(_, value)| value.path == "local-suffix"));
            assert_eq!(crate::core::storage::reference_store::count(&tx)?, 43);
            assert_eq!(p.0.local_entry_count, 2);
            assert_eq!(p.0.visited_local_entry_count, 2);
            assert_eq!(p.0.removed_local_entry_count, 1);
            assert_eq!(tx.row_count(Table::LocalEntries)?, 1);
            assert!(tx.row_count(Table::UnpublishedProtection)? > 0);
        }
    }
    let complete = receiver.checkpoint_shadow_progress(name)?;
    assert!(complete.original_effects_applied);
    #[cfg(feature = "work-metrics")]
    let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    assert_eq!(receiver.checkpoint_materialization_step(name)?, complete);
    #[cfg(feature = "work-metrics")]
    assert_eq!(measure.finish().metadata_commit_count, 0);
    for point in [
        "after-native-generation-ready",
        "before-native-generation-published",
        "after-native-generation-published",
    ] {
        receiver.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", &path).env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
            .env("CIPHERFS_TEST_SHADOW_EXIT", point).status()?;
        assert_eq!(status.code(), Some(73), "{point}");
        receiver = Vault::open(&path, "pw")?;
        receiver.fsck(true)?;
        assert_eq!(
            receiver.read_file("local-suffix")?,
            b"successful main receipt"
        );
        if point == "after-native-generation-published" {
            assert!(receiver.checkpoint_shadow_progress(name)?.published);
            assert!(receiver.exists("approved-catalogue")?);
            for identity in identities {
                assert!(receiver.pack_slot_publication(identity)?.is_some());
            }
        } else {
            assert_eq!(
                receiver.read_file("approved-catalogue")?,
                b"local entry replaced only at publication"
            );
            assert_eq!(receiver.local_frontier()?, frontier);
            for identity in identities {
                assert!(receiver.pack_slot_publication(identity)?.is_none());
            }
        }
    }
    receiver.set_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(receiver.read_file("approved-catalogue")?, content);
    let published = receiver.checkpoint_activation_step(name)?;
    assert!(published.published);
    #[cfg(feature = "work-metrics")]
    let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    assert_eq!(receiver.checkpoint_activation_step(name)?, published);
    assert!(receiver.checkpoint_materialization_step(name)?.published);
    #[cfg(feature = "work-metrics")]
    assert_eq!(measure.finish().metadata_commit_count, 0);
    assert!(receiver.abort_checkpoint_shadow(name).is_err());
    receiver.write_file("after-activation", b"new primary generation accepts writes")?;
    receiver.close()?;
    receiver = Vault::open(&path, "pw")?;
    assert_eq!(
        receiver.read_file("after-activation")?,
        b"new primary generation accepts writes"
    );
    let approved_id = receiver.head("approved-catalogue")?.version;
    let info = receiver.version_info(&approved_id)?;
    let (original_source, original_ordinal) = {
        let inner = receiver.lock_inner()?;
        let tx = inner.db.read()?;
        let version = tx.version(&approved_id)?.unwrap();
        (
            crate::core::index::SegmentRef {
                device: version.device,
                seq: version.seq,
                hash: tx.segment_hash(&version.device, version.seq)?.unwrap(),
            },
            version.ordinal,
        )
    };
    assert!(
        receiver
            .checkpoint_version_contribution(original_source, original_ordinal)
            .is_ok()
    );
    receiver.lock_inner()?.refresh_authority(true)?;
    assert_eq!(receiver.read_file("approved-catalogue")?, content);
    assert_eq!(
        receiver.read_file("after-activation")?,
        b"new primary generation accepts writes"
    );
    let _ = info;
    for round in 0..8192 {
        if receiver.reclaim_checkpoint_generation(17)? {
            break;
        }
        assert!(round < 8191);
    }
    receiver.fsck(true)?;
    assert_eq!(
        receiver.read_file("private-kept")?,
        b"unrelated local entry remains"
    );
    assert_eq!(
        receiver
            .lock_inner()?
            .db
            .read()?
            .row_count(Table::LocalEntries)?,
        1
    );
    receiver = super::retained_tests::build_next_generation(
        receiver,
        &source,
        &claim,
        original_source,
        &path,
        &content,
    )?;
    receiver.fsck(true)?;
    Ok(())
}
