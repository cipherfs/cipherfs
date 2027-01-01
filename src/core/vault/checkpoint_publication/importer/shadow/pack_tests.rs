// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::storage::checkpoint_pack as work;

pub(super) fn publish_pack(
    vault: &Vault,
    path: &str,
    page_count: usize,
) -> Result<crate::core::index::PackId> {
    let reservation = vault.reserve_pack_slot()?;
    let mut pack = Vec::new();
    let mut ranges = Vec::new();
    for unit in vault.content_units(path)? {
        let bytes = vault
            .get_cached_ciphertext(&unit)?
            .ok_or_else(|| invalid("Fixture ciphertext is missing"))?;
        ranges.push((unit, pack.len() as u64, bytes.len() as u64));
        pack.extend_from_slice(&bytes);
    }
    let identity = crate::core::index::PackId::new(
        vault.device_id()?,
        reservation.slot(),
        *blake3::hash(&pack).as_bytes(),
        pack.len() as u64,
    )?;
    let root = crate::core::storage::checkpoint_pack::locator_root(
        identity,
        &crate::core::index::PackLocator::single(
            ObjectName::pack_slot(identity),
            crate::core::index::UnitEncryption::TEST,
            ranges.clone(),
        ),
    )?;
    let prepared =
        vault.prepare_pack_slot(reservation, identity.hash(), identity.length_bytes(), root)?;
    let mut pages: Vec<_> = ranges
        .chunks(page_count)
        .map(|units| {
            crate::core::index::PackLocator::single(
                ObjectName::pack_slot(identity),
                crate::core::index::UnitEncryption::TEST,
                units.iter().copied().rev().collect(),
            )
        })
        .collect();
    pages.reverse();
    // This checkpoint fixture deliberately retains a signed atomic source group.
    // Ordinary pack uploads now enter the pending publication log instead.
    let mut inner = vault.lock_inner()?;
    if let Some(records) =
        crate::core::vault::pack_slots::slot_publication_records(&inner, prepared, pages)?
    {
        let time = inner.clock.now_ms();
        let previous = inner.write_options.publisher.segment_target_bytes;
        if records.len() > 512 {
            inner.write_options.publisher.segment_target_bytes =
                crate::core::vault::test_record_payload_bytes(
                    &records[..512],
                    inner.device_id,
                    time,
                )?;
        }
        let result = inner.commit_with_time(records, Some(time));
        inner.write_options.publisher.segment_target_bytes = previous;
        result?;
    }
    Ok(identity)
}

#[test]
fn checkpoint_pack_preflight_closes_real_atomic_catalogue_and_later_locators_across_reopen()
-> Result<()> {
    const TEST: &str =
        "checkpoint_pack_preflight_closes_real_atomic_catalogue_and_later_locators_across_reopen";
    if std::env::var("CIPHERFS_PACK_PREFLIGHT_CHILD").as_deref() != Ok(TEST) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!(
                    "core::vault::checkpoint_publication::importer::shadow::pack_tests::{TEST}"
                ),
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_PACK_PREFLIGHT_CHILD", TEST)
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
    let (mut vault, name) = super::tests::admitted(root.path())?;
    vault.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 128,
        },
        ..Default::default()
    })?;
    let mut content = vec![0; 600 * 128];
    blake3::Hasher::new_derive_key("CipherFS native pack preflight fixture")
        .finalize_xof()
        .fill(&mut content);
    vault.write_file("catalogue", &content)?;
    let identity = publish_pack(&vault, "catalogue", 600)?;
    assert_eq!(vault.content_units("catalogue")?.len(), 600);
    // Format 1 forbids a second PackLocator for the same `(owner, slot)` pack.
    let later = vault
        .known_pack_locators()?
        .into_iter()
        .find(|p| p.pack.pack_id() == Some(identity))
        .ok_or_else(|| invalid("Missing fixture catalogue"))?;
    assert_eq!(later.units().len(), 600);
    vault.flush_pending_records()?;
    let frontier = vault.local_frontier()?;
    let mut options = super::tests::options();
    options.step_max_count = 17;
    vault.start_checkpoint_shadow(name, options)?;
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
    let mut reached = false;
    let mut previous = (0, 0, 0);
    for round in 0..8192 {
        if round % 11 == 0 {
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
        }
        #[cfg(feature = "work-metrics")]
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let progress = vault.checkpoint_materialization_step(name)?;
        #[cfg(feature = "work-metrics")]
        {
            let observed = measure.finish();
            assert!(observed.metadata_commit_count <= 1, "{observed:?}");
            assert!(
                observed.metadata_value_read_bytes <= 48 * 1024 * 1024,
                "{observed:?}"
            );
            assert!(
                observed.metadata_decrypted_bytes <= 48 * 1024 * 1024,
                "{observed:?}"
            );
        }
        if round % 7 == 0 {
            vault.fsck(true)?;
        }
        assert_eq!(vault.local_frontier()?, frontier);
        assert_eq!(vault.read_file("catalogue")?, content);
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let tx = shadow.db.read()?;
        if let Some(p) = tx.get_sealed::<work::Progress>(Table::Settings, work::KEY)? {
            reached = true;
            let now = (
                p.0.unit_count,
                p.0.verified_catalogue_count,
                p.0.checked_locator_unit_count,
            );
            assert!(now.0 - previous.0 + now.1 - previous.1 + now.2 - previous.2 <= 17);
            previous = now;
            assert_eq!(tx.row_count(Table::Entries)?, 0);
            assert!(
                !crate::core::storage::pack_slots::publication(&tx, identity)?
                    .unwrap()
                    .3
            );
            if progress.pack_catalogues_prepared {
                assert!(p.complete());
                assert_eq!(p.0.publication_count, 1);
                assert_eq!(p.0.unit_count, 600);
                assert_eq!(p.0.verified_catalogue_count, 1);
                assert_eq!(p.0.checked_locator_unit_count, 600);
                drop(tx);
                drop(shadow);
                drop(inner);
                vault.fsck(true)?;
                let mut installed = progress;
                for pass in 0..4096 {
                    installed = vault.checkpoint_materialization_step(name)?;
                    if pass % 7 == 0 {
                        vault.fsck(true)?;
                    }
                    if installed.members_projected {
                        break;
                    }
                    assert!(pass < 4095);
                }
                vault.fsck(true)?;
                for pass in 0..4096 {
                    installed = vault.checkpoint_materialization_step(name)?;
                    if installed.original_effects_applied {
                        break;
                    }
                    assert!(pass < 4095);
                }
                vault.fsck(true)?;
                assert_eq!(vault.checkpoint_materialization_step(name)?, installed);
                vault.abort_checkpoint_shadow(name)?;
                assert_eq!(vault.read_file("catalogue")?, content);
                return Ok(());
            }
        }
        assert!(round < 8191);
    }
    assert!(reached);
    unreachable!()
}
