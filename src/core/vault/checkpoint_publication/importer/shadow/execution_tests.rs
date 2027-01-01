// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::checkpoint::ContributionKind;
use crate::core::index::retirement::DAY_MS;
use crate::core::storage::metadata_store::ReadTx;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

struct Clock(AtomicU64);
impl crate::core::Clock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

type NativeRows = Vec<(Vec<u8>, Vec<u8>)>;

fn replay_inputs(tx: &ReadTx<'_>) -> Result<[NativeRows; 3]> {
    let rows = |definition: crate::core::storage::kv::TableDef<'static>,
                include: &dyn Fn(&[u8]) -> bool|
     -> Result<NativeRows> {
        let table = tx.native().open_table(definition).map_err(db_error)?;
        let mut result = Vec::new();
        for row in table.iter().map_err(db_error)? {
            let (key, value) = row.map_err(db_error)?;
            if include(key.value()) {
                result.push((key.value().to_vec(), value.value().to_vec()));
            }
        }
        Ok(result)
    };
    let mut merged = Vec::new();
    tx.visit_raw(Table::CheckpointMergedOriginals, &[], None, |key, value| {
        merged.push((key.to_vec(), value.to_vec()));
        Ok(())
    })?;
    let merged_pages = execute::verify::collect_merged_original_pages(tx)?;
    Ok([
        rows(
            crate::core::storage::kv::TableDef::new("checkpoint_schedule_order"),
            &|_| true,
        )?,
        merged,
        rows(Table::LocalValuePages.definition(), &|key| {
            <&[u8; 68]>::try_from(key).is_ok_and(|key| merged_pages.contains(key))
        })?,
    ])
}

#[test]
fn checkpoint_execution_restores_causal_policy_retirement_cancellation_and_shared_ownership()
-> Result<()> {
    const TEST: &str =
        "checkpoint_execution_restores_causal_policy_retirement_cancellation_and_shared_ownership";
    if std::env::var("CIPHERFS_EXECUTION_CHILD").as_deref() != Ok(TEST) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!(
                    "core::vault::checkpoint_publication::importer::shadow::execution_tests::{TEST}"
                ),
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_EXECUTION_CHILD", TEST)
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
    let clock = Arc::new(Clock(AtomicU64::new(DAY_MS)));
    let mut vault = Vault::create_with_clock(root.path(), "pw", clock.clone())?;
    vault.set_retention_policy(crate::core::index::RetentionPolicy {
        grace_ms: (1 as u64) * crate::core::index::retirement::DAY_MS,
        ..Default::default()
    })?;
    vault.write_file("history", b"old retired content")?;
    let retired = vault.head("history")?.version;
    vault.write_file("history", b"cancelled retirement content")?;
    let cancelled = vault.head("history")?.version;
    vault.write_file("history", b"current content")?;
    vault.flush_pending_records()?;
    let own = vault.device_id()?;
    let through = vault
        .local_frontier()?
        .into_iter()
        .find(|f| f.device == own)
        .unwrap()
        .seq;
    vault.mark_published(through)?;
    let retirement = vault.purge_version(&retired)?.unwrap();
    let cancellation = vault.purge_version(&cancelled)?.unwrap();
    vault.cancel_retirement(&cancellation)?;
    vault.set_retention_policy(crate::core::index::RetentionPolicy {
        grace_ms: (9 as u64) * crate::core::index::retirement::DAY_MS,
        ..Default::default()
    })?;
    clock.0.store(4 * DAY_MS, Ordering::SeqCst);
    #[cfg(feature = "sync")]
    crate::core::vault::tests::admit_retirement_with_directory(&vault, &root);
    vault.maintain_retirements()?;
    let expected_retired = vault.lock_inner()?.db.read()?.retired(&retired)?.unwrap();
    // Grace starts at the first anchor that confirms the proposal (height 1,
    // finalized at day 2) and keeps the proposal's own one-day grace, not
    // the nine-day policy set afterwards.
    #[cfg(feature = "sync")]
    assert_eq!(expected_retired.effect_epoch_ms, 2 * DAY_MS + DAY_MS);
    // Without anchors only the local view retires the version, from the
    // proposal's own time (day 1) plus the same one-day grace.
    #[cfg(not(feature = "sync"))]
    assert_eq!(expected_retired.effect_epoch_ms, DAY_MS + DAY_MS);
    let (publication, claim) =
        crate::core::vault::checkpoint_publication::attestation::tests::prepare(&vault)?;
    let name = claim.name();
    vault.start_checkpoint_import(name, claim.bytes(), Default::default())?;
    for round in 0..1024 {
        if vault
            .checkpoint_import_step(
                name,
                &mut |n| vault.prepared_checkpoint_data(publication, *n).map(Some),
                &mut |_, _| panic!("Approved retirement originals must not replay signed packets"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 1023);
    }
    vault.write_file("suffix", b"successful ordinary suffix")?;
    vault.start_checkpoint_shadow(name, super::tests::options())?;
    let frontier = vault.local_frontier()?;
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
    let mut prepared_inputs = None;
    let mut single_transaction = None;
    for round in 0..8192 {
        let p = vault.checkpoint_materialization_step(name)?;
        if p.phase == CheckpointShadowPhase::ExecutingOriginals {
            vault.fsck(true)?;
            {
                let inner = vault.lock_inner()?;
                let row = registered(&inner, name)?;
                let shadow = Shadow::open(root.path(), &inner, name, &row)?;
                let sources = shadow.db.read()?;
                let state = shadow.state(&row)?;
                let mut candidate = super::execute::read(&sources, &state)?.unwrap();
                assert_eq!(candidate.0.visited_original_count, 0);
                assert!(candidate.0.original_input.is_none());
                let initial_cursor = candidate.encode_wire()?;
                prepared_inputs = Some(replay_inputs(&sources)?);
                {
                    let tx = shadow.db.write()?;
                    super::execute::run(
                        &sources,
                        &tx,
                        &inner.membership,
                        &shadow.archived_compacted,
                        CheckpointShadowOptions {
                            step_max_count: 4096,
                            ..row.options()?
                        },
                        &mut candidate,
                    )?;
                    assert!(candidate.complete());
                    assert_eq!(tx.row_count(Table::Entries)?, 2);
                    assert_eq!(crate::core::storage::reference_store::count(&tx)?, 4);
                    assert_eq!(tx.retired(&retired)?, Some(expected_retired));
                    tx.flush_reference_source_generation()?;
                    let generation = tx
                        .get_sealed::<crate::core::storage::reference_repair::Generation>(
                            Table::Settings,
                            crate::core::storage::reference_repair::SOURCE_GENERATION_KEY,
                        )?
                        .map(|generation| generation.0);
                    candidate.0.base_savepoint_id = 0;
                    single_transaction = Some((candidate.encode_wire()?, generation));
                    // Abort all successful file/policy/retirement/reference effects.
                }
                assert_eq!(shadow.db.read()?.row_count(Table::Entries)?, 0);
                assert_eq!(
                    crate::core::storage::reference_store::count(&shadow.db.read()?)?,
                    0
                );
                assert_eq!(
                    super::execute::read(&shadow.db.read()?, &state)?
                        .unwrap()
                        .encode_wire()?,
                    initial_cursor
                );
            }
            vault.fsck(true)?;
            vault.close()?;
            vault = Vault::open_with_clock(root.path(), "pw", clock.clone())?;
            break;
        }
        assert!(round < 8191);
    }
    let mut done = false;
    for round in 0..8192 {
        if vault
            .checkpoint_materialization_step(name)?
            .original_effects_applied
        {
            done = true;
            break;
        }
        assert!(round < 8191);
    }
    assert!(done);
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let tx = shadow.db.read()?;
        let state = shadow.state(&row)?;
        let completed = super::execute::read(&tx, &state)?.unwrap();
        let generation = tx
            .get_sealed::<crate::core::storage::reference_repair::Generation>(
                Table::Settings,
                crate::core::storage::reference_repair::SOURCE_GENERATION_KEY,
            )?
            .map(|generation| generation.0);
        assert_eq!(
            single_transaction,
            Some((completed.encode_wire()?, generation))
        );
        let after = replay_inputs(&tx)?;
        let before = prepared_inputs.expect("Execution start must expose prepared inputs");
        for ((before, after), table) in before.into_iter().zip(after).zip([
            "checkpoint_schedule_order",
            "checkpoint_original_pool",
            "merged-original local_value_pages",
        ]) {
            assert_eq!(before, after, "Execution changed replay inputs in {table}");
        }
    }
    vault.fsck(true)?;
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let tx = shadow.db.read()?;
        assert_eq!(
            crate::core::index::retirement::policy(&tx)?.grace_ms,
            9 * crate::core::index::retirement::DAY_MS
        );
        let proposal = tx
            .get_sealed::<crate::core::index::retirement::Retirement>(
                Table::Retirements,
                &retirement.0,
            )?
            .unwrap();
        assert_eq!(
            proposal.grace_ms,
            1 * crate::core::index::retirement::DAY_MS
        );
        assert_eq!(tx.retired(&retired)?, Some(expected_retired));
        assert!(tx.retired(&cancelled)?.is_none());
        assert!(crate::core::index::retirement::cancelled_at(
            &tx,
            &cancellation,
            2 * DAY_MS
        )?);
        assert_eq!(crate::core::storage::reference_store::count(&tx)?, 4);
        assert!(tx.row_count(Table::UnpublishedProtection)? > 0);
        assert_eq!(tx.all_frontiers()?, inner.db.read()?.all_frontiers()?);
        let location = crate::core::storage::entry_store::location(&tx, &retired)?.unwrap();
        assert!(location.active);
        assert!(location.shared_references_held);
    }
    assert_eq!(vault.local_frontier()?, frontier);
    assert_eq!(vault.read_file("history")?, b"current content");
    assert_eq!(vault.read_file("suffix")?, b"successful ordinary suffix");
    let staged = vault.checkpoint_activation_step(name)?;
    assert!(!staged.published);
    vault.fsck(true)?;
    vault.abort_checkpoint_shadow(name)?;
    for round in 0..1024 {
        if vault.reclaim_checkpoint_generation(7)? {
            break;
        }
        assert!(round < 1023);
    }
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_execution_reclaims_cow_pages_without_persistent_savepoints() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = crate::core::vault::PendingDevice::new("partial-shadow-space")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let receiver_path = root.path().join("receiver");
    let receiver = pending.complete(&receiver_path, "pw", &enrollment, Default::default())?;
    receiver.set_role(Role::Partial)?;
    for index in 0..32 {
        source.write_file(
            &format!("dataset/item-{index:03}"),
            format!("payload-body-{index:03}-{}", "x".repeat(256)).as_bytes(),
        )?;
    }
    source.flush_pending_records()?;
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
                &mut |object| {
                    source
                        .prepared_checkpoint_data(publication, *object)
                        .map(Some)
                },
                &mut |_, _| panic!("Approved prefix must not replay signed containers"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 1023);
    }
    receiver.set_local_only_patterns(&["local-note".into()])?;
    receiver.write_file("local-note", b"device-local content")?;
    receiver.write_file("ordinary-suffix", b"ordinary suffix content")?;
    receiver.flush_pending_records()?;

    // Force 1-op steps so execution commits hundreds of small transactions.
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
    let mut saw_executing = false;
    for round in 0..16384 {
        let progress = receiver.checkpoint_materialization_step(name)?;
        if progress.phase == CheckpointShadowPhase::ExecutingOriginals && !saw_executing {
            saw_executing = true;
            let inner = receiver.lock_inner()?;
            let row = registered(&inner, name)?;
            let shadow = Shadow::open(&receiver_path, &inner, name, &row)?;
            let write = shadow
                .db
                .db
                .as_redb()
                .unwrap()
                .begin_write()
                .map_err(db_error)?;
            let savepoints: Vec<u64> = write
                .list_persistent_savepoints()
                .map_err(db_error)?
                .collect();
            assert!(
                savepoints.is_empty(),
                "Shadow execution must not pin a persistent savepoint: {savepoints:?}"
            );
        }
        if progress.original_effects_applied {
            break;
        }
        assert!(round < 16383);
    }
    assert!(saw_executing);
    {
        let inner = receiver.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(&receiver_path, &inner, name, &row)?;
        let write = shadow
            .db
            .db
            .as_redb()
            .unwrap()
            .begin_write()
            .map_err(db_error)?;
        let savepoints: Vec<u64> = write
            .list_persistent_savepoints()
            .map_err(db_error)?
            .collect();
        assert!(savepoints.is_empty());
        let stats = write.stats().map_err(db_error)?;
        let live_pages = stats.leaf_pages() + stats.branch_pages();
        let allocated_pages = stats.allocated_pages();
        assert!(
            allocated_pages <= live_pages * 2 + 64,
            "Shadow allocated_pages ({allocated_pages}) leaked far beyond live_pages ({live_pages})"
        );
    }
    receiver.fsck(true)?;
    for round in 0..4096 {
        if receiver.checkpoint_activation_step(name)?.published {
            break;
        }
        assert!(round < 4095);
    }
    receiver.add_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(
        receiver.read_file("dataset/item-000")?,
        format!("payload-body-000-{}", "x".repeat(256)).as_bytes()
    );
    assert_eq!(receiver.read_file("local-note")?, b"device-local content");
    assert_eq!(
        receiver.read_file("ordinary-suffix")?,
        b"ordinary suffix content"
    );
    receiver.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_execution_verifier_rejects_tampered_projection_and_prepared_rows() -> Result<()> {
    use super::activate::CheckpointActivationPhase;

    let root = tempfile::tempdir()?;
    let (vault, name) = super::tests::admitted(root.path())?;
    vault.set_local_only_patterns(&["private-local".into()])?;
    vault.write_file("private-local", b"kept local")?;
    vault.write_file("ordinary-extra", b"extra shared")?;
    vault.flush_pending_records()?;

    vault.start_checkpoint_shadow(name, Default::default())?;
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
    vault.start_checkpoint_materialization(name)?;
    for round in 0..4096 {
        if vault
            .checkpoint_materialization_step(name)?
            .original_effects_applied
        {
            break;
        }
        assert!(round < 4095);
    }
    vault.fsck(true)?;

    for round in 0..4096 {
        let progress = vault.checkpoint_activation_step(name)?;
        assert!(!progress.published);
        if progress.phase == CheckpointActivationPhase::Ready {
            break;
        }
        assert!(round < 4095);
    }

    // 1. Tamper with an executed VersionIndex projection row (validly sealed under LocalCrypto).
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let (version_key, saved_raw, mut location) = {
            let read = shadow.db.read()?;
            let all = read.range_raw(Table::VersionIndex, &[0; 32], None, 1)?;
            let (k, raw) = all.into_iter().next().unwrap();
            let id = VersionId(crate::core::helpers::try_bytes_into(&k)?);
            let decoded =
                crate::core::storage::entry_store::location(&read, &id)?.ok_or(Error::Aborted)?;
            (k, raw, decoded)
        };
        location.unpublished_source_count = location.unpublished_source_count ^ 1;
        let tx = shadow.db.write()?;
        tx.put_sealed(Table::VersionIndex, &version_key, &location)?;
        tx.commit()?;
        drop(shadow);
        drop(inner);

        assert!(matches!(vault.fsck(true), Err(Error::Corrupted(_))));
        assert!(matches!(
            vault.checkpoint_activation_step(name),
            Err(Error::Corrupted(_))
        ));
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        assert!(!row.0.published);
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let tx = shadow.db.write()?;
        tx.put_raw(Table::VersionIndex, &version_key, &saved_raw)?;
        tx.commit()?;
    }
    vault.fsck(true)?;

    // 2. Tamper with a LocalEntries row (validly sealed under LocalCrypto).
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let (local_key, saved_raw, mut local_entry) = {
            let read = shadow.db.read()?;
            let all = read.range_raw(Table::LocalEntries, &[], None, 1)?;
            let (k, raw) = all.into_iter().next().unwrap();
            let decoded = read.open_sealed::<crate::core::storage::local_entries::LocalEntry>(
                Table::LocalEntries,
                &k,
                &raw,
            )?;
            (k, raw, decoded)
        };
        local_entry.revision = local_entry.revision.wrapping_add(1);
        let tx = shadow.db.write()?;
        tx.put_sealed(Table::LocalEntries, &local_key, &local_entry)?;
        tx.commit()?;
        drop(shadow);
        drop(inner);

        assert!(matches!(vault.fsck(true), Err(Error::Corrupted(_))));

        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let tx = shadow.db.write()?;
        tx.put_raw(Table::LocalEntries, &local_key, &saved_raw)?;
        tx.commit()?;
    }
    vault.fsck(true)?;

    // 3. Tamper with a prepared CheckpointContributions row (validly resealed).
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let (contrib_key, saved_raw) = {
            let read = shadow.db.read()?;
            let all = read.range_raw(Table::CheckpointContributions, &[], None, 1)?;
            all.into_iter().next().unwrap()
        };
        let tx = shadow.db.write()?;
        use crate::core::wire::generated as shared;
        let bytes = tx.crypto().open(
            Table::CheckpointContributions.name(),
            &contrib_key,
            &saved_raw,
        )?;
        let bytes = if contrib_key[40] == ContributionKind::SegmentDescriptors as u8 {
            use crate::core::storage::checkpoint_contributions::ADMITTED_DESCRIPTOR;
            let mut admission = bytes
                .strip_prefix(ADMITTED_DESCRIPTOR)
                .map(crate::core::wire::decode_message::<pb::LocalCheckpointStagedSource>)
                .transpose()?;
            let stored = admission
                .as_ref()
                .map_or(bytes.as_slice(), |row| row.contribution.as_slice());
            let mut descriptor: shared::CheckpointSegmentInput =
                crate::core::wire::decode_message(stored)?;
            descriptor.source_length_bytes = descriptor.source_length_bytes.wrapping_add(1);
            let body = prost::Message::encode_to_vec(&descriptor);
            if let Some(row) = &mut admission {
                row.contribution = body;
                [ADMITTED_DESCRIPTOR, &prost::Message::encode_to_vec(row)].concat()
            } else {
                body
            }
        } else {
            let mut original: shared::IndexRecord = crate::core::wire::decode_message(&bytes)?;
            original.committed_epoch_ms = original.committed_epoch_ms.wrapping_add(1);
            prost::Message::encode_to_vec(&original)
        };
        let resealed =
            tx.crypto()
                .seal(Table::CheckpointContributions.name(), &contrib_key, &bytes)?;
        tx.put_raw(Table::CheckpointContributions, &contrib_key, &resealed)?;
        tx.commit()?;
        drop(shadow);
        drop(inner);

        assert!(matches!(vault.fsck(true), Err(Error::Corrupted(_))));

        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let tx = shadow.db.write()?;
        tx.put_raw(Table::CheckpointContributions, &contrib_key, &saved_raw)?;
        tx.commit()?;
    }
    vault.fsck(true)?;
    assert!(vault.checkpoint_activation_step(name)?.published);
    vault.fsck(true)?;
    Ok(())
}
