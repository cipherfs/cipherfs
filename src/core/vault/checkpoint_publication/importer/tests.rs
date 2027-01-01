use super::*;
use crate::core::vault::PendingDevice;
use crate::core::vault::checkpoint_publication::attestation::tests::prepare;
use crate::core::{Result, Vault};

fn exchange(from: &Vault, to: &Vault) -> Result<()> {
    let mut pending = from
        .export_segments_since(&[])?
        .into_iter()
        .map(|(_, b)| b)
        .collect::<Vec<_>>();
    for _ in 0..32 {
        let mut next = Vec::new();
        for bytes in pending {
            match to.import_segment(&bytes)? {
                crate::core::index::ImportOutcome::Deferred { .. } => next.push(bytes),
                crate::core::index::ImportOutcome::Rejected(reason) => {
                    return Err(invalid(&reason));
                }
                _ => {}
            }
        }
        if next.is_empty() {
            return Ok(());
        }
        pending = next;
    }
    Err(invalid("Import fixture exchange did not converge"))
}
pub(super) fn three(root: &std::path::Path) -> Result<(Vault, Vault, Vault)> {
    let a = Vault::create(root.join("a"), "pw")?;
    let pending = PendingDevice::new("source author")?;
    let request = pending.request()?;
    let enrollment = a.enroll_device(&request)?;
    let b = pending.complete(root.join("b"), "pw", &enrollment, Default::default())?;
    b.set_role(Role::Partial)?;
    let pending = PendingDevice::new("cold receiver")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let c = pending.complete(root.join("c"), "pw", &enrollment, Default::default())?;
    c.set_role(Role::Partial)?;
    a.write_file("publisher", b"publisher original")?;
    b.write_file("other-author", b"other original")?;
    a.flush_pending_records()?;
    b.flush_pending_records()?;
    exchange(&a, &b)?;
    exchange(&b, &a)?;
    Ok((a, b, c))
}
pub(super) fn originals(vault: &Vault) -> Result<BTreeMap<(DeviceId, u64), Vec<u8>>> {
    vault
        .export_segments_since(&[])?
        .into_iter()
        .map(|(name, bytes)| match name {
            ObjectName::Segment { device, seq, .. } => Ok(((device, seq), bytes)),
            _ => Err(invalid("Unexpected original object")),
        })
        .collect()
}
fn attest(
    a: &Vault,
    b: &Vault,
    p: CheckpointPublicationReservation,
    claim: &PreparedCheckpointManifest,
    c: &Vault,
) -> Result<()> {
    b.start_checkpoint_attestation(claim.name(), claim.bytes())?;
    for round in 0..512 {
        if b.checkpoint_attestation_step(claim.name(), &mut |name| {
            a.prepared_checkpoint_data(p, *name).map(Some)
        })?
        .verified
        {
            break;
        }
        assert!(round < 511);
    }
    b.publish_checkpoint_attestation(claim.name())?;
    c.receive_checkpoint_attestation_proof(
        claim.name(),
        b.device_id()?,
        &b.checkpoint_attestation_proof(claim.name(), b.device_id()?, Default::default())?,
        Default::default(),
    )?;
    Ok(())
}

#[test]
fn checkpoint_authority_view_is_reused_until_cut_or_originals_change() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (publisher, _, receiver) = three(root.path())?;
    let (_, prepared) = prepare(&publisher)?;
    receiver.receive_checkpoint_authority_proof(
        &publisher.checkpoint_authority_proof()?,
        Default::default(),
    )?;
    receiver.start_checkpoint_import(prepared.name(), prepared.bytes(), Default::default())?;
    let inner = receiver.lock_inner()?;
    let name = prepared.name();
    let manifest = claim(&inner, name, &registration(&inner, name)?)?;
    let first = verify::authority_view(&inner, name, &manifest)?;
    let repeated = verify::authority_view(&inner, name, &manifest)?;
    assert!(Arc::ptr_eq(&first, &repeated));

    let mut different_cut = manifest.clone();
    different_cut.frontier[0].hash = [0; 32];
    let called = std::cell::Cell::new(false);
    assert!(
        cached_authority(
            &inner,
            |cache| &mut cache.view,
            name,
            &different_cut,
            || {
                called.set(true);
                Err(invalid("A changed cut must be reverified"))
            }
        )
        .is_err()
    );
    assert!(called.get());

    let tx = inner.db.write()?;
    tx.put_raw(
        Table::AuthoritySegments,
        &[0; 40],
        b"invalid authority original",
    )?;
    tx.commit()?;
    assert!(verify::authority_view(&inner, name, &manifest).is_err());
    Ok(())
}

#[test]
fn checkpoint_import_reconstructs_unapproved_author_before_exposing_unified_inputs() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (a, b, mut c) = three(root.path())?;
    let (p, claim) = prepare(&a)?;
    let source = originals(&a)?;
    let author = b.device_id()?;
    c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    let before = c.local_frontier()?;
    c.start_checkpoint_import(
        claim.name(),
        claim.bytes(),
        CheckpointImportOptions {
            step_max_count: 1,
            ..Default::default()
        },
    )?;
    let mut requests = Vec::new();
    let mut absent_checked = false;
    for round in 0..512 {
        if c.checkpoint_import_progress(claim.name())?.phase
            == CheckpointImportPhase::Reconstructing
            && !absent_checked
        {
            let revision = c.checkpoint_import_progress(claim.name())?.revision;
            assert!(
                c.checkpoint_import_step(
                    claim.name(),
                    &mut |name| a.prepared_checkpoint_data(p, *name).map(Some),
                    &mut |_, _| Ok(None)
                )
                .is_err()
            );
            assert_eq!(
                c.checkpoint_import_progress(claim.name())?.revision,
                revision
            );
            absent_checked = true;
        }
        let progress = c.checkpoint_import_step(
            claim.name(),
            &mut |name| {
                c.checkpoint_import_progress(claim.name())?;
                a.prepared_checkpoint_data(p, *name).map(Some)
            },
            &mut |device, seq| {
                assert_eq!(device, author);
                requests.push(seq);
                Ok(source.get(&(device, seq)).cloned())
            },
        )?;
        assert_eq!(c.local_frontier()?, before);
        assert!(!c.exists("publisher")?);
        assert!(!c.exists("other-author")?);
        c.fsck(true)?;
        if progress.verified {
            assert!(absent_checked);
            assert!(!requests.is_empty());
            assert_eq!(progress.reconstructed_source_count, requests.len() as u64);
            let mut cursor = None;
            let mut entries = 0;
            loop {
                let page = c.checkpoint_import_inputs(claim.name(), cursor.as_deref(), 1)?;
                entries += page
                    .inputs
                    .iter()
                    .filter(|i| i.kind == ContributionKind::Entries)
                    .count();
                cursor = page.continuation;
                if cursor.is_none() {
                    break;
                }
            }
            assert_eq!(entries, 2);
            return Ok(());
        }
        assert!(c.checkpoint_import_inputs(claim.name(), None, 1).is_err());
        if round % 3 == 0 {
            c.close()?;
            c = Vault::open(root.path().join("c"), "pw")?;
        }
        assert!(round < 511);
    }
    unreachable!()
}

#[test]
fn checkpoint_import_withdrawn_approval_requires_independent_reconstruction() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (a, b, c) = three(root.path())?;
    let (p, claim) = prepare(&a)?;
    attest(&a, &b, p, &claim, &c)?;
    c.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..512 {
        if c.checkpoint_import_step(
            claim.name(),
            &mut |name| a.prepared_checkpoint_data(p, *name).map(Some),
            &mut |_, _| panic!("Approved authors must not replay"),
        )?
        .verified
        {
            break;
        }
        assert!(round < 511);
    }
    let cursor = c
        .checkpoint_import_inputs(claim.name(), None, 1)?
        .continuation
        .unwrap();
    a.revoke_device(b.device_id()?)?;
    c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    assert!(c.checkpoint_import_inputs(claim.name(), None, 16).is_err());
    let progress = c.checkpoint_import_step(
        claim.name(),
        &mut |_| panic!("Physical set is already retained"),
        &mut |_, _| panic!("First downgrade only journals its new selection"),
    )?;
    assert_eq!(progress.phase, CheckpointImportPhase::Reconstructing);
    assert!(!progress.verified);
    let sources = originals(&a)?;
    let mut requested = 0;
    for round in 0..512 {
        let report = c.checkpoint_import_step(
            claim.name(),
            &mut |_| panic!("A downgrade must not refetch physical objects"),
            &mut |device, seq| {
                assert_eq!(device, b.device_id()?);
                requested += 1;
                Ok(sources.get(&(device, seq)).cloned())
            },
        )?;
        if report.verified {
            assert!(requested > 0);
            assert!(
                c.checkpoint_import_inputs(claim.name(), Some(&cursor), 1)
                    .is_err()
            );
            c.fsck(true)?;
            assert!(!c.exists("other-author")?);
            return Ok(());
        }
        assert!(round < 511);
    }
    unreachable!()
}

#[test]
fn checkpoint_import_ignores_unapproved_claimed_root_and_uses_signed_originals() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (a, b, c) = three(root.path())?;
    let (p, claim) = prepare(&a)?;
    let mut manifest = a
        .inspect_checkpoint_manifest_claim(claim.name(), claim.bytes(), Default::default())?
        .unwrap()
        .manifest;
    manifest
        .author_roots
        .iter_mut()
        .find(|r| r.author == b.device_id().unwrap())
        .unwrap()
        .root = [91; 32];
    let (name, bytes) = {
        let inner = a.lock_inner()?;
        let bytes = crate::core::index::checkpoint_manifest::seal_manifest(
            &manifest,
            inner.current_epoch,
            &inner.index_keys[&inner.current_epoch],
            inner.device.as_ref().unwrap(),
            Default::default(),
            inner.membership.write_format()?,
        )?;
        (
            ObjectName::checkpoint(manifest.publisher, manifest.publication_seq, &bytes)?,
            bytes,
        )
    };
    c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    c.start_checkpoint_import(name, &bytes, Default::default())?;
    let sources = originals(&a)?;
    for round in 0..512 {
        let report = c.checkpoint_import_step(
            name,
            &mut |name| a.prepared_checkpoint_data(p, *name).map(Some),
            &mut |device, seq| {
                assert_eq!(device, b.device_id()?);
                Ok(sources.get(&(device, seq)).cloned())
            },
        )?;
        if report.verified {
            assert!(report.reconstructed_source_count > 0);
            c.fsck(true)?;
            return Ok(());
        }
        assert!(round < 511);
    }
    unreachable!()
}

#[test]
fn checkpoint_import_rejects_signed_size_claims_that_differ_from_verified_inputs() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (a, _, c) = three(root.path())?;
    let (publication, claim) = prepare(&a)?;
    let manifest = a
        .inspect_checkpoint_manifest_claim(claim.name(), claim.bytes(), Default::default())?
        .ok_or_else(|| invalid("Fixture manifest is unavailable"))?
        .manifest;
    assert!(manifest.index_size_summary.catalogue_and_shard_length_bytes > 0);
    assert!(manifest.index_size_summary.archive_length_bytes > 0);
    assert!(manifest.index_size_summary.original_record_count > 0);
    assert!(manifest.index_size_summary.unit_reference_count > 0);
    c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    let sources = originals(&a)?;
    for (alter_graph, expected) in [
        (
            true,
            "Checkpoint object graph differs from the index size summary",
        ),
        (
            false,
            "Checkpoint physical originals differ from the index size summary",
        ),
    ] {
        let mut modified = manifest.clone();
        if alter_graph {
            modified.index_size_summary.catalogue_and_shard_length_bytes += 1;
        } else {
            modified
                .index_size_summary
                .original_record_body_length_bytes += 1;
        }
        let bytes = {
            let inner = a.lock_inner()?;
            crate::core::index::checkpoint_manifest::seal_manifest(
                &modified,
                inner.current_epoch,
                &inner.index_keys[&inner.current_epoch],
                inner.device.as_ref().unwrap(),
                Default::default(),
                inner.membership.write_format()?,
            )?
        };
        let name = ObjectName::checkpoint(modified.publisher, modified.publication_seq, &bytes)?;
        c.start_checkpoint_import(name, &bytes, Default::default())?;
        let mut rejected = false;
        for _ in 0..512 {
            match c.checkpoint_import_step(
                name,
                &mut |name| a.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |device, seq| Ok(sources.get(&(device, seq)).cloned()),
            ) {
                Ok(progress) => assert!(!progress.verified),
                Err(Error::Corrupted(message)) if message == expected => {
                    rejected = true;
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        assert!(rejected, "{expected}");
    }
    assert!(!c.exists("other-author")?);
    Ok(())
}

#[test]
fn checkpoint_import_reentrant_stale_fetch_cannot_overwrite_new_progress() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (a, _, c) = three(root.path())?;
    let (p, claim) = prepare(&a)?;
    c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    c.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    fetch_archive_before_shard(&a, &c, p, &claim)?;
    let mut advanced = false;
    let result = c.checkpoint_import_step(
        claim.name(),
        &mut |name| {
            if !advanced {
                advanced = true;
                c.checkpoint_import_step(
                    claim.name(),
                    &mut |name| a.prepared_checkpoint_data(p, *name).map(Some),
                    &mut |_, _| panic!("Only physical fetch was requested"),
                )?;
            }
            a.prepared_checkpoint_data(p, *name).map(Some)
        },
        &mut |_, _| panic!("Only physical fetch was requested"),
    );
    assert!(matches!(result, Err(Error::Locked(_))));
    let before = c.checkpoint_import_progress(claim.name())?;
    let next = c.checkpoint_import_step(
        claim.name(),
        &mut |_| panic!("Current retained shard must be reused"),
        &mut |_, _| panic!("Current retained shard must be reused"),
    )?;
    assert!(next.revision > before.revision);
    assert!(next.physical_input_count > 0);
    c.fsck(true)?;
    Ok(())
}

fn fetch_archive_before_shard(
    source: &Vault,
    receiver: &Vault,
    publication: CheckpointPublicationReservation,
    claim: &PreparedCheckpointManifest,
) -> Result<()> {
    let manifest = source
        .inspect_checkpoint_manifest_claim(claim.name(), claim.bytes(), Default::default())?
        .ok_or(Error::ContentUnavailable)?
        .manifest;
    let pages: BTreeSet<_> = {
        let inner = source.lock_inner()?;
        super::super::manifest::local_archives(&inner, &source.path, &manifest, false)?
    };
    let mut missing = 0;
    for object in &pages {
        missing += usize::from(!super::super::bootstrap::has(&receiver.path, *object)?);
    }
    for _ in 0..missing {
        receiver.checkpoint_import_step(
            claim.name(),
            &mut |name| {
                assert!(pages.contains(name));
                source
                    .prepared_checkpoint_data(publication, *name)
                    .map(Some)
            },
            &mut |_, _| Err(invalid("Archive prefetch requested an ordinary original")),
        )?;
    }
    for object in pages {
        assert!(super::super::bootstrap::has(&receiver.path, object)?);
    }
    Ok(())
}

#[test]
fn checkpoint_import_admits_complete_locator_original_across_small_steps() -> Result<()> {
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let pending = PendingDevice::new("receiver")?;
    let e = a.enroll_device(&pending.request()?)?;
    let c = pending.complete(root.path().join("c"), "pw", &e, Default::default())?;
    let mut payload = Vec::new();
    let mut units = Vec::new();
    for n in 0..9u32 {
        a.write_file(&format!("file-{n}"), &n.to_le_bytes())?;
        for hash in a.content_units(&format!("file-{n}"))? {
            let bytes = a.get_cached_ciphertext(&hash)?.unwrap();
            units.push((hash, payload.len() as u64, bytes.len() as u64));
            payload.extend_from_slice(&bytes);
        }
    }
    let reservation = a.reserve_pack_slot()?;
    let id = crate::core::index::PackId::new(
        a.device_id()?,
        reservation.slot(),
        *blake3::hash(&payload).as_bytes(),
        payload.len() as u64,
    )?;
    let locator = crate::core::index::PackLocator::single(
        ObjectName::pack_slot(id),
        crate::core::index::UnitEncryption::TEST,
        units,
    );
    let prepared = a.prepare_pack_slot(
        reservation,
        id.hash(),
        id.length_bytes(),
        crate::core::storage::checkpoint_pack::locator_root(id, &locator)?,
    )?;
    a.publish_pack_slot(prepared, vec![locator])?;
    let (p, claim) = prepare(&a)?;
    c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    c.start_checkpoint_import(
        claim.name(),
        claim.bytes(),
        CheckpointImportOptions {
            step_max_count: 1,
            ..Default::default()
        },
    )?;
    for round in 0..1024 {
        let report = c.checkpoint_import_step(
            claim.name(),
            &mut |name| a.prepared_checkpoint_data(p, *name).map(Some),
            &mut |_, _| panic!("Publisher prefix must not replay"),
        )?;
        c.fsck(true)?;
        if report.verified {
            assert!(!c.exists("file-0")?);
            c.start_checkpoint_shadow(
                claim.name(),
                crate::core::vault::CheckpointShadowOptions {
                    step_max_count: 1,
                    ..Default::default()
                },
            )?;
            for step in 0..4096 {
                let retained = c.checkpoint_shadow_step(claim.name())?;
                c.fsck(true)?;
                assert!(!c.exists("file-0")?);
                if retained.originals_merged {
                    assert_eq!(
                        retained.retained_original_record_count,
                        report.checked_record_count
                    );
                    c.abort_checkpoint_shadow(claim.name())?;
                    return Ok(());
                }
                assert!(step < 4095);
            }
            unreachable!();
        }
        assert!(round < 1023);
    }
    unreachable!()
}

/// Make the importer exit at `phase` in this process, without touching the
/// environment other threads may read.
fn set_exit_phase(phase: &'static str) {
    *super::EXIT_PHASE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(phase);
}

#[test]
fn checkpoint_import_process_exit_child() -> Result<()> {
    let Some(root) = std::env::var_os("CIPHERFS_CHECKPOINT_IMPORT_CHILD_ROOT") else {
        return Ok(());
    };
    let root = std::path::PathBuf::from(root);
    let boundary = std::env::var("CIPHERFS_CHECKPOINT_IMPORT_CHILD_BOUNDARY").unwrap();
    let a = Vault::open(root.join("a"), "pw")?;
    let c = Vault::open(root.join("c"), "pw")?;
    let p = a.checkpoint_publication_reservation(1)?;
    let claim = a.prepared_checkpoint_manifest(p)?;
    let options = CheckpointImportOptions {
        step_max_count: 1,
        ..Default::default()
    };
    let early = match boundary.as_str() {
        "registration" => Some("after-registration"),
        "scratch" => Some("after-initial-scratch"),
        "ready" => Some("after-ready-registration"),
        _ => None,
    };
    if let Some(phase) = early {
        set_exit_phase(phase);
    }
    c.start_checkpoint_import(claim.name(), claim.bytes(), options)?;
    if early.is_some() {
        return Err(invalid("Import initialization exit was not reached"));
    }
    if boundary == "cached-shard" {
        fetch_archive_before_shard(&a, &c, p, &claim)?;
    }
    let source = originals(&a)?;
    for _ in 0..1024 {
        let before = c.checkpoint_import_progress(claim.name())?;
        if boundary == "cached-shard" {
            set_exit_phase("after-fetched-object");
        }
        let report = c.checkpoint_import_step(
            claim.name(),
            &mut |name| a.prepared_checkpoint_data(p, *name).map(Some),
            &mut |device, seq| Ok(source.get(&(device, seq)).cloned()),
        )?;
        let reached = match boundary.as_str() {
            "physical" => report.physical_input_count > 0,
            "replay" => {
                before.phase == CheckpointImportPhase::Reconstructing
                    && report.retained_input_count > before.retained_input_count
            }
            "sources" => report.checked_source_count > 0,
            "originals" => report.checked_record_count > 0,
            _ => false,
        };
        if reached {
            std::process::exit(71);
        }
        if report.verified {
            break;
        }
    }
    Err(invalid("Import process exit boundary was not reached"))
}

#[test]
fn checkpoint_import_process_exits_resume_exact_staging_without_exposing_partial_state()
-> Result<()> {
    for boundary in [
        "registration",
        "scratch",
        "ready",
        "cached-shard",
        "physical",
        "replay",
        "sources",
        "originals",
    ] {
        let root = tempfile::tempdir()?;
        let (a, b, c) = three(root.path())?;
        let (p, claim) = prepare(&a)?;
        c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
        let before = c.local_frontier()?;
        a.close()?;
        b.close()?;
        c.close()?;
        let status=std::process::Command::new(std::env::current_exe()?).args(["--exact","core::vault::checkpoint_publication::importer::tests::checkpoint_import_process_exit_child","--nocapture"])
            .env("CIPHERFS_CHECKPOINT_IMPORT_CHILD_ROOT",root.path()).env("CIPHERFS_CHECKPOINT_IMPORT_CHILD_BOUNDARY",boundary).status()?;
        assert_eq!(status.code(), Some(71), "{boundary}");
        let a = Vault::open(root.path().join("a"), "pw")?;
        let c = Vault::open(root.path().join("c"), "pw")?;
        assert_eq!(c.local_frontier()?, before);
        assert!(!c.exists("other-author")?);
        c.fsck(true)?;
        let options = CheckpointImportOptions {
            step_max_count: 1,
            ..Default::default()
        };
        let restored = c.start_checkpoint_import(claim.name(), claim.bytes(), options)?;
        let detail = {
            let inner = c.lock_inner()?;
            let row = registration(&inner, claim.name())?;
            let scratch = Scratch::open(&c.path, claim.name(), options, false)?;
            let tx = inner.db.read()?;
            let write = scratch.db.begin_write().map_err(db_error)?;
            checked_state(&scratch, &write, tx.crypto(), claim.name(), &row)?
        };
        match boundary {
            "physical" => assert!(restored.physical_input_count > 0),
            "replay" => {
                assert!(detail.current_source.is_some());
                assert!(!detail.projection_cursor.is_empty());
            }
            "cached-shard" => assert!(detail.pending_shard.is_some()),
            "sources" => assert!(restored.checked_source_count > 0),
            "originals" => assert!(restored.checked_record_count > 0),
            _ => {}
        }
        let source = originals(&a)?;
        for round in 0..1024 {
            let report = c.checkpoint_import_step(
                claim.name(),
                &mut |name| a.prepared_checkpoint_data(p, *name).map(Some),
                &mut |device, seq| Ok(source.get(&(device, seq)).cloned()),
            )?;
            assert_eq!(c.local_frontier()?, before);
            if report.verified {
                c.fsck(true)?;
                break;
            }
            assert!(round < 1023, "{boundary}");
        }
        assert!(c.checkpoint_import_progress(claim.name())?.verified);
        assert!(!c.exists("publisher")?);
        assert!(!c.exists("other-author")?);
    }
    Ok(())
}

#[test]
fn checkpoint_import_missing_retained_shard_fails_without_refetch_or_cursor_advance() -> Result<()>
{
    let root = tempfile::tempdir()?;
    let (a, _, c) = three(root.path())?;
    let (p, claim) = prepare(&a)?;
    c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    let options = CheckpointImportOptions::default();
    c.start_checkpoint_import(claim.name(), claim.bytes(), options)?;
    fetch_archive_before_shard(&a, &c, p, &claim)?;
    c.checkpoint_import_step(
        claim.name(),
        &mut |name| a.prepared_checkpoint_data(p, *name).map(Some),
        &mut |_, _| panic!("No original requested"),
    )?;
    let revision = c.checkpoint_import_progress(claim.name())?.revision;
    let retained = {
        let inner = c.lock_inner()?;
        let scratch = Scratch::open(&c.path, claim.name(), options, false)?;
        let write = scratch.db.begin_write().map_err(db_error)?;
        let bytes = write
            .open_table(CURRENT)
            .map_err(db_error)?
            .get(b"shard".as_slice())
            .map_err(db_error)?
            .unwrap()
            .value()
            .to_vec();
        remove(&write, CURRENT, b"shard")?;
        write.commit().map_err(db_error)?;
        drop(inner);
        bytes
    };
    assert!(c.fsck(true).is_err());
    assert!(
        c.checkpoint_import_step(
            claim.name(),
            &mut |_| panic!("A missing committed cache object must not be silently replaced"),
            &mut |_, _| panic!("No original requested")
        )
        .is_err()
    );
    {
        let inner = c.lock_inner()?;
        let scratch = Scratch::open(&c.path, claim.name(), options, false)?;
        let write = scratch.db.begin_write().map_err(db_error)?;
        write
            .open_table(CURRENT)
            .map_err(db_error)?
            .insert(b"shard".as_slice(), retained.as_slice())
            .map_err(db_error)?;
        write.commit().map_err(db_error)?;
        drop(inner);
    }
    assert_eq!(
        c.checkpoint_import_progress(claim.name())?.revision,
        revision
    );
    c.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_import_stages_approved_inputs_without_ordinary_replay_or_active_files() -> Result<()>
{
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let pending = PendingDevice::new("cold partial")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let path = root.path().join("b");
    let mut b = pending.complete(&path, "pw", &enrollment, Default::default())?;
    b.set_role(crate::core::index::Role::Partial)?;
    a.write_file("admitted-later", b"body remains absent before activation")?;
    let (publication, claim) = prepare(&a)?;
    b.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    let before = b.local_frontier()?;
    b.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    assert!(b.checkpoint_import_inputs(claim.name(), None, 16).is_err());
    for round in 0..128 {
        b.close()?;
        b = Vault::open(&path, "pw")?;
        let progress = b.checkpoint_import_step(
            claim.name(),
            &mut |name| Ok(Some(a.prepared_checkpoint_data(publication, *name)?)),
            &mut |_, _| panic!("An independently approved publisher prefix must not be replayed"),
        )?;
        assert_eq!(b.local_frontier()?, before);
        assert!(!b.exists("admitted-later")?);
        if progress.verified {
            let page = b.checkpoint_import_inputs(claim.name(), None, 128)?;
            assert!(
                page.inputs
                    .iter()
                    .any(|v| v.kind == crate::core::index::checkpoint::ContributionKind::Entries)
            );
            assert_eq!(progress.reconstructed_source_count, 0);
            b.fsck(true)?;
            return Ok(());
        }
        assert!(round < 127);
    }
    unreachable!()
}

#[test]
fn checkpoint_shadow_copies_a_fenced_native_baseline_without_losing_successful_suffixes()
-> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let mut vault = Vault::create(&path, "pw")?;
    vault.write_file("checkpoint-prefix", b"prefix original")?;
    let (publication, claim) = prepare(&vault)?;
    vault.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..128 {
        if vault
            .checkpoint_import_step(
                claim.name(),
                &mut |object| {
                    vault
                        .prepared_checkpoint_data(publication, *object)
                        .map(Some)
                },
                &mut |_, _| panic!("Approved author must not replay"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 127);
    }
    vault.write_file("successful-suffix", b"successful write after F")?;
    vault.set_local_only_patterns(&["private-*".into()])?;
    vault.write_file("private-owner", b"private original")?;
    let before_flush = vault.local_frontier()?;
    let options = crate::core::vault::CheckpointShadowOptions {
        step_max_count: 1,
        ..Default::default()
    };
    let first = vault.start_checkpoint_shadow(claim.name(), options)?;
    let before = vault.local_frontier()?;
    for previous in &before_flush {
        assert!(
            before
                .iter()
                .any(|source| source.device == previous.device && source.seq >= previous.seq)
        );
    }
    assert!(!first.base_copied);
    assert!(vault.write_file("must-wait", b"not committed").is_err());
    assert_eq!(
        vault.read_file("successful-suffix")?,
        b"successful write after F"
    );
    assert_eq!(vault.read_file("private-owner")?, b"private original");
    let mut previous = 0;
    for round in 0..8192 {
        if round % 17 == 0 {
            vault.close()?;
            vault = Vault::open(&path, "pw")?;
        }
        let progress = vault.checkpoint_shadow_step(claim.name())?;
        assert!(progress.copied_row_count >= previous);
        assert!(progress.copied_row_count - previous <= 1);
        previous = progress.copied_row_count;
        assert_eq!(vault.local_frontier()?, before);
        assert!(vault.exists("successful-suffix")?);
        if round % 11 == 0 {
            vault.fsck(true)?;
        }
        if progress.originals_merged {
            assert!(progress.base_copied);
            assert!(previous > 0);
            assert!(vault.abort_checkpoint_shadow(claim.name())?.cancelled);
            vault.write_file("writes-resume", b"after explicit abort")?;
            vault.fsck(true)?;
            return Ok(());
        }
        assert!(round < 8191);
    }
    unreachable!()
}

#[cfg(feature = "sync")]
#[test]
fn reclaimed_shard_uses_its_original_frontier_after_a_second_import() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (a, b, c) = three(root.path())?;
    let path = root.path().join("c");
    let install = |receiver: &Vault| -> Result<_> {
        let (publication, claim) = prepare(&a)?;
        receiver.receive_checkpoint_authority_proof(
            &a.checkpoint_authority_proof()?,
            Default::default(),
        )?;
        attest(&a, &b, publication, &claim, receiver)?;
        let name = claim.name();
        receiver.start_checkpoint_import(name, claim.bytes(), Default::default())?;
        for round in 0..1024 {
            if receiver
                .checkpoint_import_step(
                    name,
                    &mut |object| a.prepared_checkpoint_data(publication, *object).map(Some),
                    &mut |_, _| {
                        Err(invalid(
                            "Approved shard fixture requested a signed original",
                        ))
                    },
                )?
                .verified
            {
                break;
            }
            assert!(round < 1023);
        }
        receiver.start_checkpoint_shadow(name, Default::default())?;
        for round in 0..1024 {
            if receiver.checkpoint_shadow_step(name)?.originals_merged {
                break;
            }
            assert!(round < 1023);
        }
        for round in 0..1024 {
            if receiver
                .checkpoint_materialization_step(name)?
                .causal_sources_ready
            {
                break;
            }
            assert!(round < 1023);
        }
        receiver.start_checkpoint_materialization(name)?;
        for round in 0..1024 {
            if receiver
                .checkpoint_materialization_step(name)?
                .original_effects_applied
            {
                break;
            }
            assert!(round < 1023);
        }
        for round in 0..1024 {
            if receiver
                .checkpoint_bootstrap_activation_step(name)?
                .published
            {
                break;
            }
            assert!(round < 1023);
        }
        Ok((publication, claim))
    };

    let (publication, first) = install(&c)?;
    c.close()?;
    let c = Vault::open(&path, "pw")?;
    let (earlier, later) = if a.device_id()? < b.device_id()? {
        (&a, &b)
    } else {
        (&b, &a)
    };
    earlier.write_file("added-after-first-cut", b"additional source position")?;
    earlier.flush_pending_records()?;
    let device = earlier.device_id()?;
    let extra = earlier
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == device)
        .ok_or_else(|| invalid("Fixture source position is absent"))?;
    let input = earlier.checkpoint_version_contribution(extra, 0)?;
    exchange(earlier, later)?;

    let (second_publication, second) = install(&c)?;
    c.close()?;
    let c = Vault::open(&path, "pw")?;
    let inner = c.lock_inner()?;
    let name = first.name();
    let manifest = claim(&inner, name, &registration(&inner, name)?)?;
    let next = claim(&inner, second.name(), &registration(&inner, second.name())?)?;
    assert!(
        manifest
            .frontier
            .iter()
            .any(|tip| tip.device == device && tip.seq < extra.seq)
    );
    assert!(
        next.frontier
            .iter()
            .any(|tip| tip.device == device && tip.seq >= extra.seq)
    );
    assert_eq!(
        crate::core::storage::checkpoint_contributions::get(
            &inner.db.read()?,
            ContributionKind::Entries,
            input.key(),
        )?
        .contribution,
        input,
    );

    let mut walker =
        CatalogueWalker::new(next.vault_id, next.catalog_root.clone(), Default::default())?;
    let mut fetch_second = |object: &ObjectName| {
        a.prepared_checkpoint_data(second_publication, *object)
            .map(Some)
    };
    let mut derived_shards = 0;
    while let Some(reference) = walker.next(&mut fetch_second, &inner.index_keys)? {
        assert!(read_shard_nonce(&inner.db.read()?, reference.name())?.is_none());
        assert!(!super::super::bootstrap::has(&path, reference.name())?);
        let expected = fetch_second(&reference.name())?
            .ok_or_else(|| invalid("Fixture second shard is absent"))?;
        let epoch = crate::core::format::page_frame::peek_header(&expected)?.key_epoch;
        let key = inner
            .index_keys
            .get(&epoch)
            .map(|key| **key)
            .ok_or_else(|| invalid("Fixture shard epoch is absent"))?;
        assert_eq!(
            retire::reconstruct_shard(&inner, epoch, second.name(), &next, &reference, &key)?,
            Some(expected),
        );
        derived_shards += 1;
    }
    assert!(derived_shards > 0);

    let mut walker = CatalogueWalker::new(
        manifest.vault_id,
        manifest.catalog_root.clone(),
        Default::default(),
    )?;
    let mut fetch =
        |object: &ObjectName| a.prepared_checkpoint_data(publication, *object).map(Some);
    while let Some(reference) = walker.next(&mut fetch, &inner.index_keys)? {
        let (first, last) = reference.input_bounds();
        if reference.kind() == ContributionKind::Entries
            && first < input.key()
            && input.key() < last
        {
            assert!(!super::super::bootstrap::has(&path, reference.name())?);
            let expected = fetch(&reference.name())?
                .ok_or_else(|| invalid("Fixture first shard is absent"))?;
            let epoch = crate::core::format::page_frame::peek_header(&expected)?.key_epoch;
            let key = inner
                .index_keys
                .get(&epoch)
                .map(|key| **key)
                .ok_or_else(|| invalid("Fixture shard epoch is absent"))?;
            assert_eq!(
                retire::reconstruct_shard(&inner, epoch, name, &manifest, &reference, &key)?,
                Some(expected),
            );
            return Ok(());
        }
    }
    Err(invalid(
        "The additional row must be inside an evicted shard's original partition and key range",
    ))
}

#[test]
fn checkpoint_spool_keeps_a_shard_with_reconstructed_authors() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (vault, author, _) = three(root.path())?;
    vault.set_content_source(author.cached_ciphertext_source()?)?;
    assert_eq!(vault.read_file("other-author")?, b"other original");

    let (publication, prepared) = prepare(&vault)?;
    let name = prepared.name();
    let originals = originals(&vault)?;
    let reconstructed = author.device_id()?;
    let mut retained = BTreeMap::new();
    {
        let inner = vault.lock_inner()?;
        let manifest = crate::core::index::checkpoint_manifest::open_manifest(
            prepared.bytes(),
            &inner.index_keys[&publication.epoch],
            Default::default(),
        )?
        .manifest;
        let mut walker = CatalogueWalker::new(
            manifest.vault_id,
            manifest.catalog_root.clone(),
            Default::default(),
        )?;
        let directory = super::super::spool(&vault.path, publication, false)?;
        while let Some(reference) = walker.next(
            &mut |object| super::super::read_file(&directory, *object).map(Some),
            &inner.index_keys,
        )? {
            let object = reference.name();
            let bytes = super::super::read_file(&directory, object)?;
            let (_, inputs) = crate::core::index::checkpoint::open_shard(
                manifest.vault_id,
                reference.kind(),
                &inner.index_keys,
                &bytes,
                Default::default(),
            )?;
            let mut authors = BTreeSet::new();
            for input in &inputs {
                authors.insert(source_position(input, &manifest)?.0);
            }
            if authors.contains(&reconstructed) && authors.contains(&manifest.publisher) {
                retained.insert(object, bytes);
            }
        }
    }
    assert!(!retained.is_empty());

    vault.start_checkpoint_import(name, prepared.bytes(), Default::default())?;
    while !vault
        .checkpoint_import_step(
            name,
            &mut |object| {
                vault
                    .prepared_checkpoint_data(publication, *object)
                    .map(Some)
            },
            &mut |device, sequence| Ok(originals.get(&(device, sequence)).cloned()),
        )?
        .verified
    {}
    assert!(
        vault
            .checkpoint_import_progress(name)?
            .reconstructed_source_count
            > 0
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
    while !vault.reclaim_checkpoint_import(name)? {}

    let directory = super::super::spool(&vault.path, publication, false)?;
    for (object, original) in retained {
        assert_eq!(super::super::read_file(&directory, object)?, original);
    }
    vault.fsck(true)?;
    Ok(())
}
