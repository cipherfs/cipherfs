// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::checkpoint::ContributionKind;
use crate::core::vault::checkpoint_publication::{
    CheckpointInputBuildOptions, PreparedCheckpointManifest, sources,
};

pub(super) fn build_next_generation(
    mut receiver: Vault,
    source: &Vault,
    previous: &PreparedCheckpointManifest,
    original: SegmentRef,
    path: &std::path::Path,
    content: &[u8],
) -> Result<Vault> {
    let first_name = previous.name();
    let initial_maintenance = receiver.checkpoint_maintenance_progress(first_name)?;
    let maintenance = receiver.checkpoint_maintenance_step(first_name)?;
    assert!(maintenance.complete);
    assert_eq!(maintenance, initial_maintenance);

    let first_progress = receiver.checkpoint_import_progress(first_name)?;
    let first_page = receiver.checkpoint_import_inputs(first_name, None, 4096)?;
    receiver.set_role(Role::Full)?;
    assert!(!receiver.reclaim_checkpoint_shadow(first_name)?);
    assert!(receiver.reclaim_checkpoint_shadow(first_name)?);
    assert!(
        receiver
            .checkpoint_shadow_progress(first_name)?
            .private_retired
    );
    receiver = super::super::retire_tests::retire_published(receiver, path, first_name, false)?;
    #[cfg(feature = "sync")]
    {
        receiver.close()?;
        for phase in [
            "before-bootstrap-shard-unlink",
            "after-bootstrap-shard-unlink",
        ] {
            let status = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child",
                    "--nocapture",
                ])
                .env("CIPHERFS_TEST_SHADOW_PATH", path)
                .env("CIPHERFS_TEST_SHADOW_NAME", first_name.to_string())
                .env("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE", phase)
                .status()?;
            assert_eq!(status.code(), Some(71), "{phase}");
        }
        receiver = Vault::open(path, "pw")?;
        receiver.set_content_source(source.cached_ciphertext_source()?)?;
        let inner = receiver.lock_inner()?;
        reclaim_checkpoint_shards(&inner, path, first_name)?;
    }
    let publication = receiver.reserve_checkpoint_publication()?;
    let cut = receiver.start_checkpoint_source_scan(publication)?;
    let author = source.device_id()?;
    let previous = source
        .inspect_checkpoint_manifest_claim(previous.name(), previous.bytes(), Default::default())?
        .unwrap();
    let expected = previous
        .manifest
        .author_roots
        .iter()
        .find(|r| r.author == author)
        .unwrap()
        .clone();
    let tip = cut.frontier.iter().find(|r| r.device == author).unwrap();
    let mut packetless_count = 0;
    let mut range_count = 0;
    // Every retained bookmark and point projection must equal the actual signed
    // carrier, including original range order and complete source-stamp bytes.
    for seq in 1..=tip.seq {
        let (retained, signed) = {
            let receiving = receiver.lock_inner()?;
            let sending = source.lock_inner()?;
            let tx = receiving.db.read()?;
            let reference = SegmentRef {
                device: author,
                seq,
                hash: tx.segment_hash(&author, seq)?.unwrap(),
            };
            let prev = if seq == 1 {
                None
            } else {
                tx.segment_hash(&author, seq - 1)?
            };
            (
                sources::original_at(&receiving, &tx, &cut, reference, prev)?,
                sources::original_at(&sending, &sending.db.read()?, &cut, reference, prev)?,
            )
        };
        if retained.original_bytes().is_some() {
            continue;
        }
        packetless_count += 1;
        assert!(retained.segment().is_none());
        assert_eq!(retained.record_count(), signed.record_count());
        let sealed = signed.segment().ok_or(Error::Aborted)?.time_ms;
        assert!(signed.commits_through(sealed)?);
        assert!(retained.commits_through(sealed)?);
        for ordinal in 0..retained.record_count() {
            // Manifest pages are carried by digest, never as originals.
            if signed.segment().is_some_and(|segment| {
                matches!(
                    segment.records[ordinal as usize],
                    crate::core::index::IndexRecord::Manifest(_)
                )
            }) {
                assert!(matches!(
                    retained.record_input(ordinal),
                    Err(Error::Corrupted(reason)) if reason == "Retained original ordinal is absent"
                ));
                if sealed > 0 {
                    assert!(!matches!(retained.commits_through(sealed - 1), Ok(true)));
                }
                continue;
            }
            assert_eq!(
                retained.original_record(ordinal)?,
                signed.original_record(ordinal)?
            );
            assert_eq!(
                retained.record_input(ordinal)?,
                signed.record_input(ordinal)?
            );
        }
        let mut actual = retained.contributions();
        let mut expected = signed.contributions();
        loop {
            let cursor = expected.save_cursor()?;
            assert_eq!(actual.save_cursor()?, cursor);
            let next = expected.next().transpose()?;
            let got = actual.next().transpose()?;
            assert_eq!(got, next);
            let Some(item) = got else {
                break;
            };
            assert_eq!(
                retained.contribution_at(item.kind, item.contribution.key())?,
                item
            );
            if item.kind == ContributionKind::Locators {
                let record: crate::core::wire::generated::IndexRecord =
                    crate::core::wire::decode_message(item.contribution.value())?;
                let raw: crate::core::wire::generated::IndexRecordBody =
                    crate::core::wire::decode_message(&record.body)?;
                let Some(crate::core::wire::generated::index_record_body::Kind::PackLocator(
                    locator,
                )) = raw.kind
                else {
                    panic!("expected complete locator");
                };
                range_count += locator
                    .groups
                    .iter()
                    .map(|group| group.units.len())
                    .sum::<usize>();
            }
            // Resume both carrier types from the same pre-delivery bookmark.
            assert_eq!(
                retained.resume_contributions(&cursor)?.next().transpose()?,
                Some(item)
            );
            actual = retained.resume_contributions(&actual.save_cursor()?)?;
        }
    }
    assert!(packetless_count >= 3);
    assert_eq!(range_count, 82);
    let delivery = {
        let inner = receiver.lock_inner()?;
        let tx = inner.db.read()?;
        let prev = if original.seq == 1 {
            None
        } else {
            tx.segment_hash(&original.device, original.seq - 1)?
        };
        sources::original_at(&inner, &tx, &cut, original, prev)?
    };
    let mut build = receiver.start_checkpoint_input_build(
        publication,
        CheckpointInputBuildOptions {
            step_max_count: 1,
            ..Default::default()
        },
    )?;
    let mut resumed = false;
    for round in 0..4096 {
        let progress = build.step()?;
        if !resumed && progress.contribution_count >= 17 {
            drop(build);
            receiver.close()?;
            // The returned source holds neither the old DB nor its keys alive.
            assert!(delivery.contributions().next().unwrap().is_err());
            receiver = Vault::open(path, "pw")?;
            receiver.set_content_source(source.cached_ciphertext_source()?)?;
            build = receiver.resume_checkpoint_input_build(publication)?;
            resumed = true;
        }
        if progress.complete {
            break;
        }
        assert!(round < 4095);
    }
    assert!(resumed);
    assert_eq!(
        build.author_roots()?.iter().find(|r| r.author == author),
        Some(&expected)
    );
    for round in 0..1024 {
        if build
            .build_shards_step(Default::default(), Default::default())?
            .root
            .is_some()
        {
            break;
        }
        assert!(round < 1023);
    }
    let next = build.prepare_manifest(Default::default())?;
    drop(build);
    receiver.fsck(true)?;
    // Obtain only the independent author approval. Original file packets must
    // remain absent during both admission and the next native publication.
    source.receive_checkpoint_authority_proof(
        &receiver.checkpoint_authority_proof()?,
        Default::default(),
    )?;
    let known: Vec<_> = source
        .local_frontier()?
        .into_iter()
        .map(|p| (p.device, p.seq))
        .collect();
    for (_, bytes) in receiver.export_segments_since(&known)? {
        assert!(!matches!(
            source.import_segment(&bytes)?,
            crate::core::index::ImportOutcome::Rejected(_)
                | crate::core::index::ImportOutcome::Deferred { .. }
        ));
    }
    source.start_checkpoint_attestation(next.name(), next.bytes())?;
    for round in 0..1024 {
        if source
            .checkpoint_attestation_step(next.name(), &mut |name| {
                receiver
                    .prepared_checkpoint_data(publication, *name)
                    .map(Some)
            })?
            .verified
        {
            break;
        }
        assert!(round < 1023);
    }
    source.publish_checkpoint_attestation(next.name())?;
    let proof = source.checkpoint_attestation_proof(next.name(), author, Default::default())?;
    receiver.receive_checkpoint_attestation_proof(
        next.name(),
        author,
        &proof,
        Default::default(),
    )?;
    receiver.start_checkpoint_import(next.name(), next.bytes(), Default::default())?;
    for round in 0..4096 {
        if receiver
            .checkpoint_import_step(
                next.name(),
                &mut |name| {
                    receiver
                        .prepared_checkpoint_data(publication, *name)
                        .map(Some)
                },
                &mut |_, _| panic!("Second approved generation must not fetch original packets"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 4095);
    }
    receiver.start_checkpoint_shadow(next.name(), Default::default())?;
    for round in 0..4096 {
        if receiver
            .checkpoint_shadow_step(next.name())?
            .originals_merged
        {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if receiver
            .checkpoint_materialization_step(next.name())?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 4095);
    }
    receiver.start_checkpoint_materialization(next.name())?;
    for round in 0..4096 {
        if receiver
            .checkpoint_materialization_step(next.name())?
            .original_effects_applied
        {
            break;
        }
        assert!(round < 4095);
    }
    let before = receiver.local_frontier()?;
    let second_generation = receiver.checkpoint_shadow_progress(next.name())?.generation;
    assert!(second_generation > receiver.checkpoint_shadow_progress(first_name)?.generation);
    for (point, published) in [
        ("before-native-generation-published", false),
        ("after-native-generation-published", true),
    ] {
        receiver.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child",
                "--nocapture",
            ])
            .env("CIPHERFS_TEST_SHADOW_PATH", path)
            .env("CIPHERFS_TEST_SHADOW_NAME", next.name().to_string())
            .env("CIPHERFS_TEST_SHADOW_EXIT", point)
            .env("CIPHERFS_TEST_SHADOW_BOOTSTRAP_ACTIVATION", "1")
            .status()?;
        assert_eq!(status.code(), Some(73), "{point}");
        // No store or peer content source is configured on either reopen.
        receiver = Vault::open(path, "pw")?;
        receiver.fsck(true)?;
        assert!(receiver.checkpoint_shadow_progress(first_name)?.published);
        let second = receiver.checkpoint_shadow_progress(next.name())?;
        assert_eq!(second.generation, second_generation);
        assert_eq!(second.published, published);
        assert_eq!(
            receiver.read_file("private-kept")?,
            b"unrelated local entry remains"
        );
        if !published {
            assert_eq!(receiver.local_frontier()?, before);
        }
        let inner = receiver.lock_inner()?;
        let owner = fences::current(&inner.db.read()?)?;
        if published {
            assert!(owner.is_none());
        } else {
            assert!(owner.as_ref() == Some(&registered(&inner, next.name())?.fence()?));
        }
    }
    #[cfg(feature = "sync")]
    {
        let receiving = receiver.lock_inner()?;
        let sending = source.lock_inner()?;
        let manifest = &previous.manifest;
        let mut walker = CatalogueWalker::new(
            manifest.vault_id,
            manifest.catalog_root.clone(),
            Default::default(),
        )?;
        let mut reconstructed = 0;
        while let Some(reference) = walker.next(
            &mut |name| publication_object(&sending, &source.path, manifest, *name),
            &receiving.index_keys,
        )? {
            if super::super::super::bootstrap::has(path, reference.name())? {
                continue;
            }
            let expected = publication_object(&sending, &source.path, manifest, reference.name())?
                .ok_or_else(|| invalid("Missing original test shard"))?;
            let epoch = crate::core::format::page_frame::peek_header(&expected)?.key_epoch;
            let key = receiving
                .index_keys
                .get(&epoch)
                .map(|key| **key)
                .ok_or_else(|| invalid("Missing test checkpoint epoch"))?;
            assert_eq!(
                super::super::retire::reconstruct_shard(
                    &receiving, epoch, first_name, manifest, &reference, &key,
                )?,
                Some(expected)
            );
            reconstructed += 1;
        }
        assert!(reconstructed > 0);
    }
    receiver.set_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(receiver.read_file("approved-catalogue")?, content);
    assert_eq!(
        receiver.read_file("private-kept")?,
        b"unrelated local entry remains"
    );
    assert_eq!(
        receiver.read_file("after-activation")?,
        b"new primary generation accepts writes"
    );
    assert!(
        // The version follows its manifest pages in the segment.
        (0..4).any(|ordinal| {
            receiver
                .checkpoint_version_contribution(original, ordinal)
                .is_ok()
        })
    );
    receiver.lock_inner()?.refresh_authority(true)?;
    receiver.fsck(true)?;
    for round in 0..8192 {
        if receiver.reclaim_checkpoint_generation(17)? {
            break;
        }
        assert!(round < 8191);
    }
    receiver.fsck(true)?;
    assert!(receiver.reclaim_checkpoint_shadow(first_name)?);
    #[cfg(feature = "sync")]
    {
        assert!(
            receiver
                .checkpoint_shadow_progress(next.name())?
                .private_retired
        );
        assert!(receiver.reclaim_checkpoint_import(next.name())?);
        let inner = receiver.lock_inner()?;
        let tx = inner.db.read()?;
        // The version follows its manifest pages in the segment.
        let mut found = None;
        for ordinal in 0..4u32 {
            let key = [
                original.device.0.as_slice(),
                &original.seq.to_be_bytes(),
                &ordinal.to_be_bytes(),
            ]
            .concat();
            if let Some(bytes) = tx.get_raw_bounded(Table::CheckpointMergedOriginals, &key, 256)? {
                found = Some((key, bytes));
                break;
            }
        }
        let (key, bytes) =
            found.ok_or_else(|| invalid("Retained carrier is missing after reopen"))?;
        let plaintext = tx
            .crypto()
            .open(Table::CheckpointMergedOriginals.name(), &key, &bytes)?;
        let carrier: pb::LocalCheckpointMergedOriginal = canonical(&plaintext)?;
        assert!(carrier.record_body.is_empty());
        assert_eq!(carrier.contribution_body_hash.len(), 32);
        drop(tx);
        drop(inner);
        assert!(!receiver.resume_checkpoint_local_cleanup()?);
    }
    #[cfg(not(feature = "sync"))]
    for name in [next.name()] {
        let before = receiver.checkpoint_shadow_progress(name)?;
        assert!(!before.private_retired);
        assert!(!receiver.reclaim_checkpoint_shadow(name)?);
        receiver.fsck(true)?;
        assert!(receiver.reclaim_checkpoint_shadow(name)?);
        assert!(receiver.checkpoint_shadow_progress(name)?.private_retired);
        assert!(receiver.checkpoint_activation_step(name)?.published);
        let initial_maintenance = receiver.checkpoint_maintenance_progress(name)?;
        let maintenance = receiver.checkpoint_maintenance_step(name)?;
        assert!(maintenance.complete);
        assert_eq!(maintenance, initial_maintenance);

        receiver = super::super::retire_tests::retire_published(receiver, path, name, false)?;
    }
    receiver.close()?;
    receiver = Vault::open(path, "pw")?;
    receiver.set_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(receiver.read_file("approved-catalogue")?, content);
    assert!(
        // The version follows its manifest pages in the segment.
        (0..4).any(|ordinal| {
            receiver
                .checkpoint_version_contribution(original, ordinal)
                .is_ok()
        })
    );
    receiver.fsck(true)?;
    assert_eq!(
        receiver.checkpoint_import_progress(first_name)?,
        first_progress
    );
    let old_page = receiver.checkpoint_import_inputs(first_name, None, 4096)?;
    assert_eq!(old_page.inputs, first_page.inputs);
    assert_eq!(old_page.continuation, first_page.continuation);
    Ok(receiver)
}

#[test]
fn checkpoint_retained_inputs_build_publish_and_reopen_next_generation_without_file_packets()
-> Result<()> {
    const NAME: &str = "core::vault::checkpoint_publication::importer::shadow::retained_tests::checkpoint_retained_inputs_build_publish_and_reopen_next_generation_without_file_packets";
    if std::env::var("CIPHERFS_RETAINED_INPUT_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_RETAINED_INPUT_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let source_path = root.path().join("source");
    let source = Vault::create(&source_path, "pw")?;
    let pending = crate::core::vault::PendingDevice::new("retained source rebuild")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let path = root.path().join("receiver");
    let receiver = pending.complete(&path, "pw", &enrollment, Default::default())?;
    let store = crate::core::storage::local_policy::StoreConfig::new(
        crate::core::StoreId([92; 16]),
        crate::core::storage::local_policy::StoreLocation::Directory {
            path: root.path().join("local-store"),
            cloud_folder: false,
        },
    );
    receiver.add_store(store.clone())?;
    receiver.set_store_reclaimer(
        &store.id,
        Some(crate::core::vault::StoreReclaimer::SameAccess),
    )?;
    receiver.set_role(Role::Partial)?;
    receiver.set_local_only_patterns(&["approved-catalogue".into(), "private-kept".into()])?;
    receiver.write_file("approved-catalogue", b"local replacement")?;
    receiver.write_file("private-kept", b"unrelated local entry remains")?;
    receiver.write_file("after-activation", b"new primary generation accepts writes")?;
    source.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 128,
        },
        ..Default::default()
    })?;
    let mut content = vec![0; 41 * 128];
    blake3::Hasher::new_derive_key("CipherFS retained source reconstruction")
        .finalize_xof()
        .fill(&mut content);
    source.write_file("approved-catalogue", &content)?;
    super::pack_tests::publish_pack(&source, "approved-catalogue", 7)?;
    super::pack_tests::publish_pack(&source, "approved-catalogue", 7)?;
    let small_paths = ["admitted-small-a", "admitted-small-b", "admitted-small-c"];
    for path in small_paths {
        source.write_file(path, b"")?;
    }
    source.flush_pending_records()?;
    let original = {
        let id = source.head("approved-catalogue")?.version;
        let inner = source.lock_inner()?;
        let tx = inner.db.read()?;
        let version = tx.version(&id)?.unwrap();
        SegmentRef {
            device: version.device,
            seq: version.seq,
            hash: tx.segment_hash(&version.device, version.seq)?.unwrap(),
        }
    };
    let (publication, claim) =
        crate::core::vault::checkpoint_publication::attestation::tests::prepare(&source)?;
    receiver.receive_checkpoint_authority_proof(
        &source.checkpoint_authority_proof()?,
        Default::default(),
    )?;
    receiver.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    receiver.close()?;
    source.close()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child",
            "--nocapture",
        ])
        .env("CIPHERFS_TEST_SHADOW_PATH", &path)
        .env("CIPHERFS_TEST_SHADOW_NAME", claim.name().to_string())
        .env("CIPHERFS_TEST_SHARD_IMPORT_SOURCE", &source_path)
        .env("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE", "after-bootstrap-shard-nonce")
        .status()?;
    assert_eq!(status.code(), Some(71));
    let receiver = Vault::open(&path, "pw")?;
    let source = Vault::open(&source_path, "pw")?;
    for round in 0..4096 {
        if receiver
            .checkpoint_import_step(
                claim.name(),
                &mut |name| {
                    source
                        .prepared_checkpoint_data(publication, *name)
                        .map(Some)
                },
                &mut |_, _| panic!("Approved retained fixture must not download old file packets"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 4095);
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
    for round in 0..4096 {
        if receiver
            .checkpoint_materialization_step(claim.name())?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 4095);
    }
    receiver.start_checkpoint_materialization(claim.name())?;
    for round in 0..4096 {
        if receiver
            .checkpoint_materialization_step(claim.name())?
            .original_effects_applied
        {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if receiver.checkpoint_activation_step(claim.name())?.published {
            break;
        }
        assert!(round < 4095);
    }
    receiver.set_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(
        receiver.store_reclaimer(&store.id)?,
        Some(crate::core::vault::StoreReclaimer::SameAccess)
    );
    let receiver = build_next_generation(receiver, &source, &claim, original, &path, &content)?;
    for path in small_paths {
        assert_eq!(receiver.head(path)?.version, source.head(path)?.version);
        assert!(receiver.read_file(path)?.is_empty());
    }
    assert_eq!(
        receiver.store_reclaimer(&store.id)?,
        Some(crate::core::vault::StoreReclaimer::SameAccess)
    );
    receiver.fsck(true)?;
    if let Some(destination) = std::env::var_os("CIPHERFS_RETAINED_CONTRIBUTION_FIXTURE_PATH") {
        let count = {
            let inner = receiver.lock_inner()?;
            inner
                .db
                .read()?
                .range_raw(
                    crate::core::storage::metadata_store::Table::CheckpointContributions,
                    &[],
                    None,
                    usize::MAX,
                )?
                .len()
        };
        assert!(count > 0, "retained contribution fixture must be nonempty");
        receiver.close()?;
        fn copy(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
            std::fs::create_dir_all(to)?;
            for entry in std::fs::read_dir(from)? {
                let entry = entry?;
                let target = to.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    copy(&entry.path(), &target)?;
                } else {
                    std::fs::copy(entry.path(), target)?;
                }
            }
            Ok(())
        }
        let destination = std::path::PathBuf::from(destination);
        std::fs::create_dir(&destination)?;
        copy(&path, &destination.join("vault"))?;
        std::fs::write(
            destination.join("expected.json"),
            serde_json::to_vec(
                &serde_json::json!({"source":original,"minimum_contributions":count}),
            )
            .map_err(|error| Error::Other(error.to_string()))?,
        )?;
    }
    Ok(())
}
