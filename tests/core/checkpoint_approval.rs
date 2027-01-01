//! Sparse approvals authenticate authors without importing ordinary file history.

use cipherfs::core::index::{ImportOutcome, Role};
use cipherfs::core::vault::{CheckpointInputBuildOptions, PendingDevice};
use cipherfs::core::{LogicalArtifactLimits, Result, Vault};

fn exchange(from: &Vault, to: &Vault) -> Result<()> {
    let mut pending: Vec<_> = from
        .export_segments_since(&[])?
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    for _ in 0..32 {
        let mut next = Vec::new();
        for bytes in pending {
            match to.import_segment(&bytes)? {
                ImportOutcome::Deferred { .. } => next.push(bytes),
                ImportOutcome::Rejected(reason) => {
                    return Err(cipherfs::core::Error::Corrupted(reason));
                }
                _ => {}
            }
        }
        if next.is_empty() {
            return Ok(());
        }
        pending = next;
    }
    Err(cipherfs::core::Error::Corrupted(
        "Unresolved sparse approval fixture".into(),
    ))
}

#[test]
fn checkpoint_approval_bootstraps_partial_peer_without_ordinary_prefix_or_files() -> Result<()> {
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let pending = PendingDevice::new("approving author")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    let pending = PendingDevice::new("empty partial receiver")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let c_path = root.path().join("c");
    let mut c = pending.complete(&c_path, "pw", &enrollment, Default::default())?;
    c.set_role(Role::Partial)?;
    a.write_file("publisher-file", b"not imported by approval")?;
    b.write_file("author-file", b"not imported by approval")?;
    exchange(&b, &a)?;
    exchange(&a, &b)?;
    let p = a.reserve_checkpoint_publication()?;
    let mut build = a.start_checkpoint_input_build(p, CheckpointInputBuildOptions::default())?;
    for round in 0..128 {
        if build.step()?.complete {
            break;
        }
        assert!(round < 127);
    }
    for round in 0..128 {
        if build
            .build_shards_step(Default::default(), Default::default())?
            .root
            .is_some()
        {
            break;
        }
        assert!(round < 127);
    }
    let claim = build.prepare_manifest(Default::default())?;
    let manifest = a
        .inspect_checkpoint_manifest_claim(claim.name(), claim.bytes(), Default::default())?
        .unwrap()
        .manifest;
    let author = b.device_id()?;
    let tip = *manifest
        .frontier
        .iter()
        .find(|r| r.device == author)
        .unwrap();
    b.start_checkpoint_attestation(claim.name(), claim.bytes())?;
    for round in 0..128 {
        if b.checkpoint_attestation_step(claim.name(), &mut |name| {
            Ok(Some(a.prepared_checkpoint_data(p, *name)?))
        })?
        .verified
        {
            break;
        }
        assert!(round < 127);
    }
    let signed = b.publish_checkpoint_attestation(claim.name())?;
    let limits = LogicalArtifactLimits::default();
    let proof = b.checkpoint_attestation_proof(claim.name(), author, limits)?;
    let before = c.local_frontier()?;
    assert!(c.checkpoint_source_base(tip).is_err());
    assert!(c.checkpoint_approval(claim.name(), author)?.is_none());
    let approved = c.receive_checkpoint_attestation_proof(claim.name(), author, &proof, limits)?;
    assert_eq!(approved.manifest_name(), claim.name());
    assert_eq!(approved.signed_source(), signed);
    assert_eq!(
        approved.author_root(),
        *manifest
            .author_roots
            .iter()
            .find(|r| r.author == author)
            .unwrap()
    );
    assert_eq!(c.local_frontier()?, before);
    assert_eq!(
        c.checkpoint_attestation_proof(claim.name(), author, limits)?,
        proof
    );
    assert!(c.checkpoint_source_base(tip).is_err());
    assert!(c.read_file("author-file").is_err());
    assert!(c.read_file("publisher-file").is_err());
    assert!(!c.exists("author-file")?);
    assert!(!c.exists("publisher-file")?);
    assert!(
        c.receive_checkpoint_attestation_proof(claim.name(), a.device_id()?, &proof, limits)
            .is_err()
    );
    assert!(
        c.receive_checkpoint_attestation_proof(
            claim.name(),
            author,
            &proof,
            LogicalArtifactLimits::new(64)?
        )
        .is_err()
    );
    c.close()?;
    c = Vault::open(&c_path, "pw")?;
    assert_eq!(
        c.checkpoint_approval(claim.name(), author)?
            .unwrap()
            .signed_source(),
        signed
    );
    assert_eq!(
        c.receive_checkpoint_attestation_proof(claim.name(), author, &proof, limits)?
            .signed_source(),
        signed
    );
    assert_eq!(c.local_frontier()?, before);
    c.fsck(true)?;
    // Permission history has an ordinary file-log gap. Learning it for admission
    // must withdraw an unfinalized approval without importing that file prefix.
    let new_epoch = a.revoke_device(author)?;
    assert!(!c.has_epoch_key(new_epoch)?);
    let authority = a.checkpoint_authority_proof()?;
    c.receive_checkpoint_authority_proof(&authority, limits)?;
    assert!(c.checkpoint_approval(claim.name(), author)?.is_none());
    assert!(
        c.receive_checkpoint_attestation_proof(claim.name(), author, &proof, limits)
            .is_err()
    );
    assert_eq!(c.local_frontier()?, before);
    assert!(c.is_authorized(&author, u64::MAX)?);
    assert!(!c.has_epoch_key(new_epoch)?);
    assert!(c.read_file("publisher-file").is_err());
    assert!(!c.exists("publisher-file")?);
    c.fsck(true)?;
    Ok(())
}
