// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;

// This helper also runs in the two-device no-file-packet regression before a
// subsequent checkpoint is built, so neither private file remains a dependency.
pub(super) fn retire_published(
    mut vault: Vault,
    path: &std::path::Path,
    name: ObjectName,
    crashes: bool,
) -> Result<Vault> {
    let before = vault.checkpoint_import_progress(name)?;
    let mut cursor = None;
    let mut expected = Vec::new();
    let mut bookmarks = Vec::new();
    loop {
        bookmarks.push(cursor.clone());
        let page = vault.checkpoint_import_inputs(name, cursor.as_deref(), 1)?;
        expected.extend(page.inputs);
        cursor = page.continuation;
        if cursor.is_none() {
            break;
        }
    }
    assert!(!expected.is_empty());
    assert!(expected.iter().all(|item| {
        item.kind != ContributionKind::Locators || item.contribution.key().len() == 44
    }));
    let file = path
        .join("checkpoint-imports")
        .join(hex::encode(digest(name)?))
        .join("inputs.redb");
    assert!(file.exists());
    if crashes {
        for point in [
            "after-input-author-receipt",
            "after-input-authors-complete",
            "after-input-pool-comparison",
            "after-input-retirement-intent",
            "after-input-database-unlinked",
            "after-input-retirement-complete",
        ] {
            vault.close()?;
            let status = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
                .env("CIPHERFS_TEST_SHADOW_PATH", path)
                .env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
                .env("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE", point).status()?;
            assert_eq!(status.code(), Some(71), "{point}");
            vault = Vault::open(path, "pw")?;
            vault.fsck(true)?;
            assert_eq!(vault.checkpoint_import_progress(name)?, before);
            assert_eq!(
                vault.checkpoint_import_inputs(name, None, 1)?.inputs,
                expected[..1]
            );
        }
    } else {
        for round in 0..4096 {
            if vault.reclaim_checkpoint_import(name)? {
                break;
            }
            assert!(round < 4095);
        }
    }
    assert!(!file.exists());
    #[cfg(feature = "work-metrics")]
    let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    assert!(vault.reclaim_checkpoint_import(name)?);
    #[cfg(feature = "work-metrics")]
    assert_eq!(measure.finish().metadata_commit_count, 0);
    assert_eq!(vault.checkpoint_import_progress(name)?, before);
    assert_eq!(
        vault.checkpoint_import_step(
            name,
            &mut |_| panic!("Retired admission must not fetch"),
            &mut |_, _| panic!("Retired admission must not reconstruct")
        )?,
        before
    );
    // Every pre-retirement bookmark preserves its exact next logical row. This
    // also catches extra post-cut main rows and origin-byte ordering changes.
    for (index, cursor) in bookmarks.iter().enumerate() {
        let page = vault.checkpoint_import_inputs(name, cursor.as_deref(), 1)?;
        assert_eq!(
            page.inputs.as_slice(),
            &expected[index..expected.len().min(index + 1)]
        );
    }
    vault.fsck(true)?;
    Ok(vault)
}

#[test]
fn checkpoint_import_retirement_preserves_progress_bookmarks_and_recovers_actual_exits()
-> Result<()> {
    const NAME: &str = "core::vault::checkpoint_publication::importer::retire_tests::checkpoint_import_retirement_preserves_progress_bookmarks_and_recovers_actual_exits";
    if std::env::var("CIPHERFS_INPUT_RETIRE_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_INPUT_RETIRE_CHILD", NAME)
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
    let vault = Vault::create(root.path(), "pw")?;
    vault.write_file("prefix", b"published admission backing")?;
    let (publication, claim) = super::super::attestation::tests::prepare(&vault)?;
    let options = CheckpointImportOptions {
        step_max_count: 1,
        ..Default::default()
    };
    vault.start_checkpoint_import(claim.name(), claim.bytes(), options)?;
    assert!(vault.reclaim_checkpoint_import(claim.name()).is_err());
    for round in 0..4096 {
        if vault
            .checkpoint_import_step(
                claim.name(),
                &mut |name| vault.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |_, _| panic!("Approved author must not reconstruct"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 4095);
    }
    for entry in std::fs::read_dir(root.path().join("checkpoint-bootstrap"))? {
        assert!(
            !crate::core::format::page_frame::peek_header(&std::fs::read(entry?.path())?)
                .is_ok_and(|h| h.kind == crate::core::format::page_frame::PageKind::Shard),
            "Self-import duplicated a publication shard"
        );
    }
    vault.start_checkpoint_shadow(claim.name(), Default::default())?;
    assert!(vault.reclaim_checkpoint_import(claim.name()).is_err());
    for round in 0..4096 {
        if vault.checkpoint_shadow_step(claim.name())?.originals_merged {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if vault
            .checkpoint_materialization_step(claim.name())?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 4095);
    }
    vault.start_checkpoint_materialization(claim.name())?;
    for round in 0..4096 {
        if vault
            .checkpoint_materialization_step(claim.name())?
            .original_effects_applied
        {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if vault.checkpoint_activation_step(claim.name())?.published {
            break;
        }
        assert!(round < 4095);
    }
    vault.write_file("after-cut", b"main pool must not extend old input pages")?;
    let vault = retire_published(vault, root.path(), claim.name(), true)?;
    assert_eq!(
        vault.start_checkpoint_import(claim.name(), claim.bytes(), options)?,
        vault.checkpoint_import_progress(claim.name())?
    );
    assert_eq!(vault.read_file("prefix")?, b"published admission backing");
    assert_eq!(
        vault.read_file("after-cut")?,
        b"main pool must not extend old input pages"
    );
    assert!(!vault.reclaim_checkpoint_shadow(claim.name())?);
    assert!(vault.reclaim_checkpoint_shadow(claim.name())?);
    vault.close()?;
    let vault = Vault::open(root.path(), "pw")?;
    assert!(vault.reclaim_checkpoint_import(claim.name())?);
    assert!(vault.checkpoint_activation_step(claim.name())?.published);
    vault.fsck(true)?;
    {
        let inner = vault.lock_inner()?;
        let (verified, _, _) = finality_claim(&inner, root.path(), claim.name())?;
        assert_eq!(verified.publisher, inner.device_id);
    }
    // A reconstructed author retains origin1 and its independently computed
    // aggregate, while the publisher still selects endorsed physical origin0.
    let mixed = tempfile::tempdir()?;
    let (a, b, c) = super::tests::three(mixed.path())?;
    let (publication, claim) = super::super::attestation::tests::prepare(&a)?;
    let originals = super::tests::originals(&a)?;
    c.receive_checkpoint_authority_proof(&a.checkpoint_authority_proof()?, Default::default())?;
    c.start_checkpoint_import(claim.name(), claim.bytes(), options)?;
    for round in 0..4096 {
        if c.checkpoint_import_step(
            claim.name(),
            &mut |name| a.prepared_checkpoint_data(publication, *name).map(Some),
            &mut |device, seq| Ok(originals.get(&(device, seq)).cloned()),
        )?
        .verified
        {
            break;
        }
        assert!(round < 4095);
    }
    assert!(
        c.checkpoint_import_progress(claim.name())?
            .reconstructed_source_count
            > 0
    );
    c.start_checkpoint_shadow(claim.name(), Default::default())?;
    for round in 0..4096 {
        if c.checkpoint_shadow_step(claim.name())?.originals_merged {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if c.checkpoint_materialization_step(claim.name())?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 4095);
    }
    c.start_checkpoint_materialization(claim.name())?;
    for round in 0..4096 {
        if c.checkpoint_materialization_step(claim.name())?
            .original_effects_applied
        {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        #[cfg(feature = "sync")]
        let activation = c.checkpoint_bootstrap_activation_step(claim.name())?;
        #[cfg(not(feature = "sync"))]
        let activation = c.checkpoint_activation_step(claim.name())?;
        if activation.published {
            break;
        }
        assert!(round < 4095);
    }
    c.fsck(true)?;
    let path = mixed.path().join("c");
    #[cfg(not(feature = "sync"))]
    let c = retire_published(c, &path, claim.name(), false)?;
    #[cfg(feature = "sync")]
    let c = {
        let name = claim.name();
        let file = directory(&path, name, false)?.path().join("inputs.redb");
        assert!(file.exists());
        super::super::bootstrap::retain(&path, name, claim.bytes())?;
        c.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", &path)
            .env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
            .env("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE", "after-input-database-unlinked")
            .status()?;
        assert_eq!(status.code(), Some(71));
        assert!(!file.exists());

        let vault = Vault::open(&path, "pw")?;
        assert!(!vault.resume_checkpoint_local_cleanup()?);
        assert!(vault.checkpoint_shadow_progress(name)?.private_retired);
        assert!(vault.reclaim_checkpoint_import(name)?);
        assert!(!super::super::bootstrap::has(&path, name)?);
        {
            let inner = vault.lock_inner()?;
            assert_eq!(
                super::super::bootstrap::read_manifest(&inner, &path, name)?.as_deref(),
                Some(claim.bytes()),
            );
        }
        vault.fsck(true)?;
        vault
    };
    assert!(
        c.checkpoint_import_inputs(claim.name(), None, 4096)?
            .inputs
            .iter()
            .any(|item| item
                .contribution
                .key()
                .starts_with(&b.device_id().unwrap().0))
    );
    let inner = c.lock_inner()?;
    let name = claim.name();
    let manifest = super::claim(&inner, name, &registration(&inner, name)?)?;
    let mut walker = CatalogueWalker::new(
        manifest.vault_id,
        manifest.catalog_root.clone(),
        Default::default(),
    )?;
    let mut fetch = |name: &ObjectName| a.prepared_checkpoint_data(publication, *name).map(Some);
    let reconstructed_author = b.device_id()?;
    let mut mixed_pages = 0;
    while let Some(reference) = walker.next(&mut fetch, &inner.index_keys)? {
        let bytes = a.prepared_checkpoint_data(publication, reference.name())?;
        let (_, inputs) = crate::core::index::checkpoint::open_shard(
            manifest.vault_id,
            reference.kind(),
            &inner.index_keys,
            &bytes,
            Default::default(),
        )?;
        let mut has_reconstructed = false;
        let mut has_publisher = false;
        for input in &inputs {
            let (author, _) = source_position(input, &manifest)?;
            has_reconstructed |= author == reconstructed_author;
            has_publisher |= author == manifest.publisher;
        }
        if has_reconstructed {
            assert_eq!(
                super::super::bootstrap::read(&path, reference.name())?,
                Some(bytes)
            );
            mixed_pages += usize::from(has_publisher);
        }
    }
    assert!(mixed_pages > 0, "Fixture needs a mixed-author shard");
    Ok(())
}
