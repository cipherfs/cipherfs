//! Same-operation enrollment authority reuse keeps authentication and persistence.
use super::*;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn owner(root: &std::path::Path) -> TestResult<Vault> {
    let owner = Vault::create(root.join("owner"), "synthetic-password")?;
    let removed = PendingDevice::new("removed-before-enrollment")?;
    owner.enroll_device(&removed.request()?)?;
    owner.revoke_device(removed.device.device_id())?;
    owner.write_file("unapplied-index-file", b"authenticated real content")?;
    Ok(owner)
}

fn compare_membership(actual: &MembershipView, expected: &MembershipView) -> Result<()> {
    assert_eq!(actual.recovery_pk, expected.recovery_pk);
    assert_eq!(actual.recovery_verify_pk, expected.recovery_verify_pk);
    assert_eq!(actual.current_epoch(), expected.current_epoch());
    assert_eq!(
        actual.members().collect::<Vec<_>>(),
        expected.members().collect::<Vec<_>>()
    );
    for member in expected.members() {
        assert_eq!(
            actual.admission_body(&member.device),
            expected.admission_body(&member.device)
        );
        assert_eq!(
            actual.accepted_through(&member.device),
            expected.accepted_through(&member.device)
        );
        assert_eq!(
            actual.is_authorized(&member.device, u64::MAX),
            expected.is_authorized(&member.device, u64::MAX)
        );
        assert_eq!(
            actual.can_manage_devices(&member.device),
            expected.can_manage_devices(&member.device)
        );
    }
    Ok(())
}

#[test]
fn enrollment_reuse_matches_full_refresh_after_rotation_duplicates_and_reopen() -> TestResult {
    let root = tempfile::tempdir()?;
    let owner = owner(root.path())?;
    let pending = PendingDevice::new("joining-after-rotation")?;
    let mut bundle = owner.enroll_device(&pending.request()?)?;
    let original = bundle.authority_segments.clone();
    bundle.authority_segments.extend_from_slice(&original);
    bundle.authority_segments.reverse();
    let input = bundle.authority_segments.clone();
    let path = root.path().join("joined");
    let limits = LogicalArtifactLimits::new(64 * 1024 * 1024)?;
    let joined = pending.complete(&path, "own-password", &bundle, limits)?;
    // A borrowed proof is not deduplicated or reordered by the reused result.
    assert_eq!(bundle.authority_segments, input);
    assert!(joined.local_frontier()?.is_empty());
    assert!(joined.head("unapplied-index-file").is_err());
    let (events, membership, key_epochs, persisted) = {
        let mut inner = joined.lock_inner()?;
        let events = verified_authority(&inner.trust_anchor, &input, &inner.epoch_keys)?;
        let membership = MembershipView::rebuild(&inner.trust_anchor, &events)?;
        compare_membership(&inner.membership, &membership)?;
        assert_eq!(inner.authority_events()?, events);
        let keys = super::copy_epoch_keys(&inner.epoch_keys);
        let current_epoch = inner.current_epoch;
        let recovery_wrap = inner
            .db
            .get_vault_config()?
            .ok_or("missing config")?
            .recovery_wrap;
        // Exercise the unchanged full authentication path independently, then
        // require every installed semantic value and every key to stay equal.
        inner.refresh_authority(false)?;
        assert_eq!(inner.authority_events()?, events);
        compare_membership(&inner.membership, &membership)?;
        assert_eq!(inner.current_epoch, current_epoch);
        assert!(
            inner.epoch_keys.len() == keys.len()
                && keys.iter().all(|(epoch, key)| inner
                    .epoch_keys
                    .get(epoch)
                    .is_some_and(|actual| **actual == **key))
        );
        assert_eq!(
            inner
                .db
                .get_vault_config()?
                .ok_or("missing config")?
                .recovery_wrap,
            recovery_wrap
        );
        let key_epochs = keys.keys().copied().collect::<Vec<_>>();
        let persisted = inner.authority_segments()?;
        (events, membership, key_epochs, persisted)
    };
    let mut canonical = BTreeMap::new();
    for bytes in &input {
        let header = segment::verify_signature(bytes)?;
        canonical.insert(segment_key(&header.device, header.seq), bytes.clone());
    }
    // Existing storage semantics keep one exact signed segment per position.
    assert_eq!(persisted, canonical.into_values().collect::<Vec<_>>());
    joined.close()?;
    let reopened = Vault::open(&path, "own-password")?;
    {
        let inner = reopened.lock_inner()?;
        assert_eq!(inner.authority_events()?, events);
        compare_membership(&inner.membership, &membership)?;
        assert_eq!(
            inner.epoch_keys.keys().copied().collect::<Vec<_>>(),
            key_epochs
        );
        assert_eq!(inner.authority_segments()?, persisted);
    }
    assert!(reopened.local_frontier()?.is_empty());
    assert!(reopened.head("unapplied-index-file").is_err());
    reopened.close()?;
    owner.close()?;
    Ok(())
}

#[test]
fn enrollment_reuse_rejects_tamper_fork_recipient_and_budget_before_creating_path() -> TestResult {
    let root = tempfile::tempdir()?;
    let owner = owner(root.path())?;
    for case in 0..6 {
        let pending = PendingDevice::new(format!("rejected-{case}"))?;
        let mut bundle = owner.enroll_device(&pending.request()?)?;
        let mut limits = LogicalArtifactLimits::new(64 * 1024 * 1024)?;
        match case {
            0 => {
                let bytes = bundle
                    .authority_segments
                    .last_mut()
                    .ok_or("missing proof")?;
                let byte = bytes.last_mut().ok_or("empty proof")?;
                *byte ^= 1;
            }
            1 => bundle.member.name.push_str("-forged-projection"),
            2 => {
                let inner = owner.lock_inner()?;
                let bytes = bundle
                    .authority_segments
                    .iter()
                    .rev()
                    .find(|bytes| {
                        segment::peek_header(bytes)
                            .is_ok_and(|header| header.device == inner.device_id)
                    })
                    .ok_or("missing owner proof")?;
                let header = segment::verify_signature(bytes)?;
                let index_key = inner.index_keys.get(&header.epoch).ok_or("missing epoch")?;
                let mut fork = inner.decode_index_segment(bytes, index_key)?;
                fork.time_ms = fork.time_ms.checked_add(1).ok_or("time overflow")?;
                let fork = segment::encode(&fork, index_key, inner.device()?)?;
                bundle.authority_segments.push(fork);
            }
            4 => limits = limits.with_max_entries_count(1)?,
            5 => {
                assert!(bundle.authority_segments.len() > 2);
                bundle.authority_segments.remove(1);
            }
            _ => {}
        }
        let pending = if case == 3 {
            PendingDevice::new("wrong-recipient")?
        } else {
            pending
        };
        let path = root.path().join(format!("rejected-{case}"));
        assert!(
            pending
                .complete(&path, "own-password", &bundle, limits)
                .is_err()
        );
        assert!(!path.exists());
    }
    owner.close()?;
    Ok(())
}

#[test]
fn reused_enrollment_install_still_rejects_a_conflicting_learned_key() -> TestResult {
    let root = tempfile::tempdir()?;
    let owner = owner(root.path())?;
    let epoch = owner.current_epoch()?;
    let pending = PendingDevice::new("key-conflict-tail")?;
    let bundle = owner.enroll_device(&pending.request()?)?;
    let joined = pending.complete(
        root.path().join("joined"),
        "own-password",
        &bundle,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    {
        let mut inner = joined.lock_inner()?;
        let events = inner.authority_events()?;
        let membership = MembershipView::rebuild(&inner.trust_anchor, &events)?;
        let original = inner
            .epoch_keys
            .get(&epoch)
            .ok_or("missing admission key")?
            .snapshot();
        let wrong = inner.epoch_key_pool.insert(&[0x45; 32])?;
        let _ = inner.epoch_keys.insert(epoch, wrong);
        let result = inner
            .install_verified_authority(VerifiedAuthorityMembership { events, membership }, false);
        let restored = inner.epoch_key_pool.insert(&original)?;
        let _ = inner.epoch_keys.insert(epoch, restored);
        assert!(
            matches!(result, Err(Error::Corrupted(message)) if message == "Epoch key identity mismatch" || message == "Historical key conflicts with a known epoch")
        );
    }
    joined.close()?;
    owner.close()?;
    Ok(())
}

#[test]
fn enrollment_omits_device_local_volume_groups() -> TestResult {
    use crate::core::StoreId;
    use crate::core::storage::{StoreConfig, StoreLocation, VolumeConfig};
    let root = tempfile::tempdir()?;
    let owner = Vault::create(root.path().join("owner"), "synthetic-password")?;
    let volumes = (0..2)
        .map(|number| {
            let path = root.path().join(format!("disk{number}"));
            std::fs::create_dir(&path)?;
            Ok(VolumeConfig::new(path))
        })
        .collect::<TestResult<Vec<_>>>()?;
    owner.add_store(StoreConfig::new(
        StoreId::random(),
        StoreLocation::Volumes { volumes, copies: 1 },
    ))?;
    let pending = PendingDevice::new("joining-beside-volume-group")?;
    let bundle = owner.enroll_device(&pending.request()?)?;
    assert!(bundle.init_info.stores.is_empty());
    Ok(())
}
