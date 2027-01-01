//! Portable checkpoint primitives used before an authenticated manifest can be admitted.

use cipherfs::core::Result;
use cipherfs::core::index::checkpoint::{
    Contribution, ContributionKind, ShardLimits, ShardWriter, open_shard, seal_shard,
};
use cipherfs::core::index::checkpoint_inputs::AuthorCommitment;
use cipherfs::core::index::{DeviceId, KeyEpoch, VaultId};

use cipherfs::core::wire::generated::IndexRecord;
use prost::Message;

fn original(body: Vec<u8>, time_ms: u64) -> Vec<u8> {
    IndexRecord {
        body,
        committed_epoch_ms: time_ms,
    }
    .encode_to_vec()
}

fn contribution(n: u8, time: u64) -> Result<Contribution> {
    Contribution::new(vec![n; 44], original(vec![n; 150], time), time)
}

#[test]
fn commitment_concurrent_cut_not_transaction_prefix() -> Result<()> {
    let vault = VaultId([1; 16]);
    let base = [2; 32];
    let author = DeviceId([7; 32]);
    let author_contribution = |seq: u64, time: u64| -> Result<Contribution> {
        let mut key = Vec::with_capacity(44);
        key.extend_from_slice(&author.0);
        key.extend_from_slice(&seq.to_be_bytes());
        key.extend_from_slice(&0u32.to_be_bytes());
        Contribution::new(key, original(vec![seq as u8; 150], time), time)
    };
    let a = author_contribution(1, 1_000)?;
    let b = author_contribution(2, 1_001)?;
    let mut first = AuthorCommitment::empty(vault, base, author)?;
    first.insert(ContributionKind::Entries, &a)?;
    first.insert(ContributionKind::Entries, &b)?;
    let mut second = AuthorCommitment::empty(vault, base, author)?;
    second.insert(ContributionKind::Entries, &b)?;
    second.insert(ContributionKind::Entries, &a)?;
    assert_eq!(first.author_root()?, second.author_root()?);
    assert_eq!(first.author_root()?.contribution_count, 2);
    let foreign = contribution(9, 1_002)?;
    assert!(first.insert(ContributionKind::Entries, &foreign).is_err());
    Ok(())
}

#[test]
fn checkpoint_shard_reuses_its_original_epoch_and_rejects_wrong_key_or_vault() -> Result<()> {
    let vault = VaultId([1; 16]);
    let epoch = KeyEpoch([9; 32]);
    let values = vec![contribution(1, 1_000)?, contribution(2, 1_001)?];
    let limits = ShardLimits::default();
    let key3 = [3; 32];
    let key4 = [4; 32];
    let bytes = seal_shard(
        vault,
        ContributionKind::Entries,
        epoch,
        &key3,
        &values,
        limits,
    )?;
    let (opened_epoch, opened) =
        open_shard(vault, ContributionKind::Entries, &key3, &bytes, limits)?;
    assert_eq!(opened_epoch, epoch);
    assert_eq!(opened, values);
    assert!(open_shard(vault, ContributionKind::Entries, &key4, &bytes, limits,).is_err());
    assert!(
        open_shard(
            VaultId([5; 16]),
            ContributionKind::Entries,
            &key3,
            &bytes,
            limits,
        )
        .is_err()
    );
    assert!(
        open_shard(
            vault,
            ContributionKind::SegmentDescriptors,
            &key3,
            &bytes,
            limits,
        )
        .is_err()
    );
    let mut wrong_page_kind = bytes.clone();
    wrong_page_kind[59] = 2;
    assert!(
        open_shard(
            vault,
            ContributionKind::Entries,
            &key3,
            &wrong_page_kind,
            limits
        )
        .is_err()
    );
    let rewritten = seal_shard(
        vault,
        ContributionKind::Entries,
        epoch,
        &key3,
        &values,
        limits,
    )?;
    assert_eq!(bytes, rewritten);
    let changed_body = [contribution(1, 1_000)?, contribution(2, 1_002)?];
    let changed_bytes = seal_shard(
        vault,
        ContributionKind::Entries,
        epoch,
        &key3,
        &changed_body,
        limits,
    )?;
    // CFSPAGE\n v1 has 16 B prefix + 44 B header = 60 B before the 24 B nonce.
    assert_ne!(&bytes[60..84], &changed_bytes[60..84]);
    Ok(())
}

#[test]
fn checkpoint_shard_checks_order_duplicates_and_byte_budget() -> Result<()> {
    let vault = VaultId([1; 16]);
    let epoch = KeyEpoch([9; 32]);
    let a = contribution(1, 1_000)?;
    let b = contribution(2, 1_001)?;
    let limits = ShardLimits::default();
    let keyring = [3; 32];
    assert!(
        seal_shard(
            vault,
            ContributionKind::Entries,
            epoch,
            &keyring,
            &[a.clone(), a.clone()],
            limits,
        )
        .is_err()
    );
    assert!(
        seal_shard(
            vault,
            ContributionKind::Entries,
            epoch,
            &keyring,
            &[b, a.clone()],
            limits,
        )
        .is_err()
    );
    let small = ShardLimits {
        shard_max_bytes: 256,
        ..ShardLimits::default()
    };
    assert!(
        seal_shard(
            vault,
            ContributionKind::Entries,
            epoch,
            &keyring,
            &[a.clone()],
            small,
        )
        .is_err()
    );
    let bytes = seal_shard(
        vault,
        ContributionKind::Entries,
        epoch,
        &keyring,
        &[a],
        limits,
    )?;
    assert!(open_shard(vault, ContributionKind::Entries, &keyring, &bytes, small).is_err());
    let mut truncated = bytes;
    truncated.pop();
    assert!(
        open_shard(
            vault,
            ContributionKind::Entries,
            &keyring,
            &truncated,
            limits
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn checkpoint_one_file_long_history_streams_into_bounded_pages() -> Result<()> {
    let limits = ShardLimits {
        shard_max_bytes: 2_048,
        ..ShardLimits::default()
    };
    let epoch = KeyEpoch([9; 32]);
    let keyring = [3; 32];
    let mut writer = ShardWriter::new(
        VaultId([1; 16]),
        ContributionKind::Entries,
        epoch,
        &keyring,
        limits,
    )?;
    let mut count = 0;
    let mut pages = 0;
    for ordinal in 0..1_000u32 {
        let mut key = vec![0; 44];
        key[40..44].copy_from_slice(&ordinal.to_be_bytes());
        let input = Contribution::new(key, original(vec![42; 150], 1_000), 1_000)?;
        for shard in writer.push(input)? {
            assert!(shard.bytes.len() <= limits.shard_max_bytes);
            assert_eq!(shard.epoch, epoch);
            count += open_shard(
                VaultId([1; 16]),
                ContributionKind::Entries,
                &keyring,
                &shard.bytes,
                limits,
            )?
            .1
            .len();
            pages += 1;
        }
    }
    let last = writer
        .finish()?
        .ok_or_else(|| cipherfs::core::Error::Other("Missing final page".into()))?;
    count += open_shard(
        VaultId([1; 16]),
        ContributionKind::Entries,
        &keyring,
        &last.bytes,
        limits,
    )?
    .1
    .len();
    assert_eq!(count, 1_000);
    assert!(pages > 100);
    Ok(())
}

#[test]
fn checkpoint_physical_names_have_independent_publication_order_and_exact_payload() -> Result<()> {
    use cipherfs::core::index::{DeviceId, ObjectName};
    let publisher = DeviceId([7; 32]);
    let epoch = KeyEpoch([9; 32]);
    let keyring = [3; 32];
    assert!(
        seal_shard(
            VaultId([1; 16]),
            ContributionKind::Entries,
            epoch,
            &keyring,
            &[],
            ShardLimits::default(),
        )
        .is_err()
    );
    let bytes = seal_shard(
        VaultId([1; 16]),
        ContributionKind::Entries,
        epoch,
        &keyring,
        &[contribution(1, 1_000)?],
        ShardLimits::default(),
    )?;
    let shard = ObjectName::checkpoint_data(&bytes)?;
    assert!(shard.to_string().starts_with("k/") && shard.to_string().contains("/b3-"));
    assert_eq!(ObjectName::parse_checked(&shard.to_string())?, shard);
    assert!(shard.matches_payload(&bytes));
    assert!(!shard.matches_payload(b"different"));
    let one = ObjectName::checkpoint(publisher, 1, b"manifest one")?;
    let two = ObjectName::checkpoint(publisher, 2, b"manifest two")?;
    assert!(one.to_string() < two.to_string());
    assert_eq!(ObjectName::parse_checked(&two.to_string())?, two);
    assert!(
        two.to_string()
            .starts_with(&format!("c/{publisher}/0000000000000/0000000000000002-"))
    );
    assert!(ObjectName::checkpoint(publisher, 0, b"manifest").is_err());
    assert!(ObjectName::checkpoint_data(b"").is_err());
    assert!(
        ObjectName::parse_checked(
            &two.to_string()
                .replace("0000000000000002", "0000000000000000")
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn checkpoint_contribution_uses_the_exact_signed_original_after_reopen() -> Result<()> {
    use cipherfs::core::Vault;
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "password")?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options)?;
    vault.write_file("/source", b"retained original")?;
    let device = vault.device_id()?;
    let reference = vault
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == device)
        .ok_or_else(|| cipherfs::core::Error::Other("Missing author frontier".into()))?;
    let original = vault.checkpoint_version_contribution(reference, 0)?;
    assert_eq!(original.key().len(), 44);
    assert_eq!(&original.key()[..32], &reference.device.0);
    assert_eq!(&original.key()[32..40], &reference.seq.to_be_bytes());
    assert_eq!(&original.key()[40..44], &0u32.to_be_bytes());
    assert!(
        original
            .value()
            .windows(b"source".len())
            .any(|part| part == b"source")
    );
    let mut wrong = reference;
    wrong.hash[0] ^= 1;
    assert!(vault.checkpoint_version_contribution(wrong, 0).is_err());
    assert!(
        vault
            .checkpoint_version_contribution(reference, u32::MAX)
            .is_err()
    );
    vault.write_file("/source", b"a later current body")?;
    vault.close()?;
    let vault = Vault::open(root.path(), "password")?;
    assert_eq!(
        vault.checkpoint_version_contribution(reference, 0)?,
        original
    );
    vault.fsck(false)?;
    Ok(())
}
