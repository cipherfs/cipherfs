//! Exact same-operation authority reuse preserves original bytes and rejection.
use super::*;
use crate::core::crypto::DeviceKey;
use crate::core::index::SegmentRef;
use crate::core::vault::devices::verified_authority;
use std::path::PathBuf;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
type RawRows = Vec<(Vec<u8>, Vec<u8>)>;

struct Fixture {
    owner: Vault,
    reader: Vault,
    reader_path: PathBuf,
    // Vault handles drop first, so Windows can remove the owned directory.
    _directory: tempfile::TempDir,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let owner = Vault::create(directory.path().join("owner"), "synthetic-password")?;
        let pending = PendingDevice::new("authority-reuse-reader")?;
        let enrollment = owner.enroll_device(&pending.request()?)?;
        let reader_path = directory.path().join("reader");
        let reader = pending.complete(
            &reader_path,
            "synthetic-password",
            &enrollment,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        for index in 0..4 {
            owner.write_file(
                &format!("real-file-{index}"),
                b"synthetic authenticated body",
            )?;
        }
        let spare = PendingDevice::new("removed-before-proof")
            .unwrap()
            .request()?;
        owner.enroll_device(&spare)?;
        owner.revoke_device(spare.device)?;
        owner.write_file("new-epoch", b"authenticated after rotation")?;
        Ok(Self {
            _directory: directory,
            owner,
            reader,
            reader_path,
        })
    }

    fn proof(&self) -> TestResult<Vec<Vec<u8>>> {
        Ok(self.owner.export_authority_proof(limits()?)?)
    }
}

fn limits() -> crate::core::Result<LogicalArtifactLimits> {
    LogicalArtifactLimits::new(64 * 1024 * 1024)
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    database: Vec<(Table, RawRows)>,
    key_epochs: Vec<KeyEpoch>,
    current_epoch: KeyEpoch,
    membership: String,
    proof: Vec<Vec<u8>>,
    frontier: Vec<SegmentRef>,
}

fn snapshot(vault: &Vault) -> TestResult<Snapshot> {
    let inner = vault.lock_inner()?;
    let database = Table::ALL
        .into_iter()
        .map(|table| {
            Ok((
                table,
                inner.db.read()?.range_raw(table, &[], None, usize::MAX)?,
            ))
        })
        .collect::<crate::core::Result<Vec<_>>>()?;
    let key_epochs = inner.epoch_keys.keys().copied().collect();
    let current_epoch = inner.current_epoch;
    let membership = format!("{:?}", inner.membership);
    let proof = inner.authority_segments()?;
    drop(inner);
    Ok(Snapshot {
        database,
        key_epochs,
        current_epoch,
        membership,
        proof,
        frontier: vault.local_frontier()?,
    })
}

#[test]
fn reused_result_keeps_every_union_occurrence_and_matches_full_verification_then_reopens()
-> TestResult {
    let fixture = Fixture::new()?;
    let original = fixture.proof()?;
    let mut repeated = original.clone();
    repeated.extend_from_slice(&original);
    repeated.reverse();
    let identities = [fixture.owner.device_id()?, fixture.reader.device_id()?];
    {
        let inner = fixture.reader.lock_inner()?;
        let mut exact_union = inner.authority_segments()?;
        exact_union.extend_from_slice(&repeated);
        let checked = inner.verified_authority_state(&repeated, limits()?)?;
        // Byte-for-byte equality deliberately includes identical segments from
        // local state and both remote copies, in their original carrier order.
        assert_eq!(checked.proof, exact_union);
        let independent =
            verified_authority(&inner.trust_anchor, &exact_union, &checked.keys_secret)?;
        assert_eq!(checked.events, independent);
        let membership = MembershipView::rebuild(&inner.trust_anchor, &independent)?;
        for device in identities {
            assert_eq!(
                checked.membership.is_authorized(&device, u64::MAX),
                membership.is_authorized(&device, u64::MAX)
            );
            assert!(checked.membership.is_authorized(&device, u64::MAX));
        }
    }
    let frontier = fixture.reader.local_frontier()?;
    fixture
        .reader
        .admit_authority_proof(fixture.owner.device_id()?, &repeated, limits()?)?;
    assert_eq!(fixture.reader.local_frontier()?, frontier);
    assert!(fixture.reader.head("real-file-0").is_err());
    assert!(
        fixture
            .reader
            .has_epoch_key(fixture.owner.current_epoch()?)?
    );
    let admitted = snapshot(&fixture.reader)?;
    fixture
        .reader
        .admit_authority_proof(fixture.owner.device_id()?, &repeated, limits()?)?;
    assert_eq!(snapshot(&fixture.reader)?, admitted);
    let persisted = fixture.reader.export_authority_proof(limits()?)?;
    fixture.reader.close()?;
    let reopened = Vault::open(&fixture.reader_path, "synthetic-password")?;
    assert!(reopened.is_member(&fixture.owner.device_id()?)?);
    assert!(reopened.has_epoch_key(fixture.owner.current_epoch()?)?);
    assert_eq!(reopened.export_authority_proof(limits()?)?, persisted);
    assert_eq!(reopened.local_frontier()?, frontier);
    assert!(reopened.head("real-file-0").is_err());
    reopened.close()?;
    Ok(())
}

fn signed_fork(owner: &Vault, bytes: &[u8]) -> TestResult<Vec<u8>> {
    let header = segment::verify_signature(bytes)?;
    let inner = owner.lock_inner()?;
    let key = inner
        .index_keys
        .get(&header.epoch)
        .map(|key| key.snapshot())
        .ok_or("fixture epoch key missing")?;
    let mut entry = inner.decode_index_segment(bytes, &key)?;
    drop(inner);
    entry.time_ms = entry
        .time_ms
        .checked_add(1)
        .ok_or("fixture timestamp overflow")?;
    let signer = DeviceKey::from_seed(&*owner.device_secret_seed()?)?;
    let fork = segment::encode(&entry, &key, &signer)?;
    segment::verify_signature(&fork)?;
    owner.lock_inner()?.decode_index_segment(&fork, &key)?;
    assert_ne!(fork, bytes);
    Ok(fork)
}

#[test]
fn reused_authority_rejects_authentic_forks_tampering_gaps_and_other_peer_atomically() -> TestResult
{
    let fixture = Fixture::new()?;
    let proof = fixture.proof()?;
    let before = snapshot(&fixture.reader)?;
    let last = proof.last().ok_or("fixture proof empty")?;
    let mut forked = proof.clone();
    forked.push(signed_fork(&fixture.owner, last)?);
    let mut tampered = proof.clone();
    let signature = tampered
        .last_mut()
        .and_then(|bytes| bytes.last_mut())
        .ok_or("fixture signature missing")?;
    *signature ^= 1;
    let mut incomplete = proof.clone();
    if incomplete.len() < 4 {
        return Err("fixture chain unexpectedly short".into());
    }
    incomplete.remove(2);
    let peer = fixture.owner.device_id()?;
    for rejected in [forked, tampered, incomplete] {
        assert!(
            fixture
                .reader
                .admit_authority_proof(peer, &rejected, limits()?)
                .is_err()
        );
        assert_eq!(snapshot(&fixture.reader)?, before);
    }
    let outsider = DeviceKey::generate()?.device_id();
    assert!(
        fixture
            .reader
            .admit_authority_proof(outsider, &proof, limits()?)
            .is_err()
    );
    assert_eq!(snapshot(&fixture.reader)?, before);
    Ok(())
}

#[test]
fn original_duplicate_input_occurrences_still_consume_byte_and_entry_budgets() -> TestResult {
    let fixture = Fixture::new()?;
    let proof = fixture.proof()?;
    let mut repeated = proof.clone();
    repeated.extend_from_slice(&proof);
    let raw_size_bytes = proof
        .iter()
        .try_fold(0u64, |sum, bytes| -> TestResult<u64> {
            Ok(sum
                .checked_add(u64::try_from(bytes.len())?)
                .ok_or("fixture proof size overflow")?)
        })?;
    let byte_limit = LogicalArtifactLimits::new(raw_size_bytes)?;
    let entry_limit = limits()?.with_max_entries_count(u32::try_from(proof.len())?)?;
    let before = snapshot(&fixture.reader)?;
    for budget in [byte_limit, entry_limit] {
        assert!(
            fixture
                .reader
                .admit_authority_proof(fixture.owner.device_id()?, &repeated, budget,)
                .is_err()
        );
        assert_eq!(snapshot(&fixture.reader)?, before);
    }
    Ok(())
}
