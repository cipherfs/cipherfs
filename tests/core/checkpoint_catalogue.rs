//! Bounded recursive checkpoint catalogue construction and complete traversal.

use cipherfs::core::index::checkpoint::{
    Contribution, ContributionKind, IndexKeyring, ShardLimits, seal_shard,
};
use cipherfs::core::index::checkpoint_catalogue::{
    CatalogueBuilder, CatalogueLimits, CatalogueWalker, ShardReference,
};
use cipherfs::core::index::{KeyEpoch, ObjectName, VaultId};
use cipherfs::core::{Error, Result};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

struct PanicKeys;
impl IndexKeyring for PanicKeys {
    fn index_key(&self, _: KeyEpoch) -> Option<Zeroizing<[u8; 32]>> {
        panic!("Completed traversal must not request keys")
    }
}

struct ExactKey(KeyEpoch, [u8; 32]);
impl IndexKeyring for ExactKey {
    fn index_key(&self, epoch: KeyEpoch) -> Option<Zeroizing<[u8; 32]>> {
        assert_eq!(epoch, self.0);
        Some(Zeroizing::new(self.1))
    }
}

use cipherfs::core::wire::generated::IndexRecord;
use prost::Message;

fn original(body: Vec<u8>, time_ms: u64) -> Vec<u8> {
    IndexRecord {
        body,
        committed_epoch_ms: time_ms,
    }
    .encode_to_vec()
}

fn shard(page: u64) -> Result<ShardReference> {
    let mut key = vec![0; 44];
    key[32..40].copy_from_slice(&(page + 1).to_be_bytes());
    let input = Contribution::new(key, original(vec![42; 32], 1_000), 1_000)?;
    let epoch = KeyEpoch([5; 32]);
    let keyring = ExactKey(epoch, [3; 32]);
    let bytes = seal_shard(
        VaultId([1; 16]),
        ContributionKind::Entries,
        epoch,
        &keyring,
        &[input],
        ShardLimits::default(),
    )?;
    ShardReference::from_shard(
        VaultId([1; 16]),
        ContributionKind::Entries,
        &keyring,
        &bytes,
        ShardLimits::default(),
    )
}

#[test]
fn checkpoint_catalogue_streams_multiple_levels_and_preserves_old_shard_epochs() -> Result<()> {
    let limits = CatalogueLimits {
        fanout_max_count: 3,
        ..Default::default()
    };
    let mut objects = BTreeMap::new();
    let mut sink = |name: ObjectName, bytes: &[u8]| -> Result<()> {
        assert!(bytes.len() <= limits.page_max_bytes);
        assert!(name.matches_payload(bytes));
        assert!(objects.insert(name, bytes.to_vec()).is_none());
        Ok(())
    };
    let mut builder = CatalogueBuilder::new(VaultId([1; 16]), KeyEpoch([9; 32]), &[4; 32], limits)?;
    let mut expected = Vec::new();
    for page in 0..70 {
        let reference = shard(page)?;
        expected.push(reference.clone());
        builder.push(reference, &mut sink)?;
    }
    let root = builder.finish(&mut sink)?;
    assert!(root.level() >= 3);
    let mut reader = CatalogueWalker::new(VaultId([1; 16]), root, limits)?;
    assert!(!reader.is_complete());
    let keyring = ExactKey(KeyEpoch([9; 32]), [4; 32]);
    let mut actual = Vec::new();
    while let Some(reference) = reader.next(&mut |name| Ok(objects.get(name).cloned()), &keyring)? {
        assert_eq!(reference.kind(), ContributionKind::Entries);
        actual.push(reference);
    }
    assert!(reader.is_complete());
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn checkpoint_catalogue_resumes_after_every_leaf_without_replaying_the_prefix() -> Result<()> {
    let vault = VaultId([1; 16]);
    let limits = CatalogueLimits {
        fanout_max_count: 3,
        ..Default::default()
    };
    let mut objects = BTreeMap::new();
    let mut sink = |name, bytes: &[u8]| {
        objects.insert(name, bytes.to_vec());
        Ok(())
    };
    let mut builder = CatalogueBuilder::new(vault, KeyEpoch([9; 32]), &[4; 32], limits)?;
    let expected = (0..70).map(shard).collect::<Result<Vec<_>>>()?;
    for reference in &expected {
        builder.push(reference.clone(), &mut sink)?;
    }
    let root = builder.finish(&mut sink)?;
    let mut reader = CatalogueWalker::new(vault, root.clone(), limits)?;
    let mut actual = Vec::new();
    let keyring = [4; 32];
    loop {
        let saved = reader.save_cursor()?;
        // Persist only the current path and last reference, never decrypted pages.
        assert!(saved.len() < 24 * 1024);
        let mut fetched = 0;
        reader = CatalogueWalker::resume(
            vault,
            root.clone(),
            limits,
            &saved,
            &mut |name| {
                fetched += 1;
                Ok(objects.get(name).cloned())
            },
            &keyring,
        )?;
        assert!(fetched <= root.level() + 1);
        let next = reader.next(&mut |name| Ok(objects.get(name).cloned()), &keyring)?;
        match next {
            Some(reference) => actual.push(reference),
            None => break,
        }
    }
    assert_eq!(actual, expected);
    let saved = reader.save_cursor()?;
    let complete = CatalogueWalker::resume(
        vault,
        root,
        limits,
        &saved,
        &mut |_| panic!("Completed traversal must not fetch pages"),
        &PanicKeys,
    )?;
    assert!(complete.is_complete());
    Ok(())
}

#[test]
fn checkpoint_catalogue_missing_child_does_not_complete_and_can_retry() -> Result<()> {
    let limits = CatalogueLimits {
        fanout_max_count: 2,
        ..Default::default()
    };
    let mut objects = BTreeMap::new();
    let mut sink = |name, bytes: &[u8]| {
        objects.insert(name, bytes.to_vec());
        Ok(())
    };
    let mut builder = CatalogueBuilder::new(VaultId([1; 16]), KeyEpoch([9; 32]), &[4; 32], limits)?;
    for page in 0..5 {
        builder.push(shard(page)?, &mut sink)?;
    }
    let root = builder.finish(&mut sink)?;
    let root_name = root.name();
    let mut reader = CatalogueWalker::new(VaultId([1; 16]), root, limits)?;
    let keyring = [4; 32];
    assert!(
        reader
            .next(
                &mut |name| Ok(if *name == root_name {
                    objects.get(name).cloned()
                } else {
                    None
                }),
                &keyring
            )
            .is_err()
    );
    assert!(!reader.is_complete());
    let mut count = 0;
    while reader
        .next(&mut |name| Ok(objects.get(name).cloned()), &keyring)?
        .is_some()
    {
        count += 1;
    }
    assert_eq!(count, 5);
    assert!(reader.is_complete());
    Ok(())
}

#[test]
fn checkpoint_catalogue_builder_resumes_without_rebuilding_completed_pages() -> Result<()> {
    let vault = VaultId([1; 16]);
    let epoch = KeyEpoch([9; 32]);
    let key = [4; 32];
    let limits = CatalogueLimits {
        fanout_max_count: 3,
        ..Default::default()
    };
    let mut objects = BTreeMap::new();
    let mut sink = |name: ObjectName, bytes: &[u8]| {
        assert!(name.matches_payload(bytes));
        assert!(objects.insert(name, bytes.to_vec()).is_none());
        Ok(())
    };
    let mut builder = CatalogueBuilder::new(vault, epoch, &key, limits)?;
    let expected = (0..70).map(shard).collect::<Result<Vec<_>>>()?;
    for (ordinal, reference) in expected.iter().enumerate() {
        builder.push(reference.clone(), &mut sink)?;
        let saved = builder.save_cursor()?;
        assert!(saved.len() < 24 * 1024);
        builder = CatalogueBuilder::resume(vault, epoch, &key, limits, &saved)?;
        assert_eq!(builder.processed_leaf_count(), ordinal as u64 + 1);
        assert_eq!(builder.last_shard(), Some(reference));
    }
    let root = builder.finish(&mut sink)?;
    let mut walker = CatalogueWalker::new(vault, root, limits)?;
    let keyring = key;
    let mut actual = Vec::new();
    while let Some(reference) = walker.next(&mut |name| Ok(objects.get(name).cloned()), &keyring)? {
        actual.push(reference);
    }
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn checkpoint_catalogue_failed_sink_cannot_publish_a_root() -> Result<()> {
    let limits = CatalogueLimits {
        fanout_max_count: 2,
        ..Default::default()
    };
    let mut builder = CatalogueBuilder::new(VaultId([1; 16]), KeyEpoch([9; 32]), &[4; 32], limits)?;
    builder.push(shard(0)?, &mut |_, _| Ok(()))?;
    builder.push(shard(1)?, &mut |_, _| Ok(()))?;
    assert!(
        builder
            .push(shard(2)?, &mut |_, _| Err(Error::Other(
                "Test sink failure".into()
            )))
            .is_err()
    );
    assert!(builder.save_cursor().is_err());
    assert!(builder.finish(&mut |_, _| Ok(())).is_err());
    Ok(())
}

#[test]
fn checkpoint_catalogue_empty_root_and_closed_reference_are_authenticated() -> Result<()> {
    use cipherfs::core::index::checkpoint_catalogue::CatalogueReference;
    let mut objects = BTreeMap::new();
    let limits = CatalogueLimits::default();
    let root = CatalogueBuilder::new(VaultId([1; 16]), KeyEpoch([9; 32]), &[4; 32], limits)?
        .finish(&mut |name, bytes| {
            objects.insert(name, bytes.to_vec());
            Ok(())
        })?;
    let wire = root.canonical_bytes()?;
    assert_eq!(CatalogueReference::from_canonical_bytes(&wire)?, root);
    let mut changed = wire;
    changed.extend_from_slice(&[48, 1]);
    assert!(CatalogueReference::from_canonical_bytes(&changed).is_err());
    let mut reader = CatalogueWalker::new(VaultId([1; 16]), root, limits)?;
    let wrong_key = [5; 32];
    let right_key = [4; 32];
    assert!(
        reader
            .next(&mut |name| Ok(objects.get(name).cloned()), &wrong_key)
            .is_err()
    );
    assert!(!reader.is_complete());
    assert!(
        reader
            .next(&mut |name| Ok(objects.get(name).cloned()), &right_key)?
            .is_none()
    );
    assert!(reader.is_complete());
    Ok(())
}

#[test]
fn checkpoint_catalogue_rejects_duplicate_keys_and_bad_complete_object_bytes() -> Result<()> {
    let limits = CatalogueLimits::default();
    let mut objects = BTreeMap::new();
    let mut sink = |name, bytes: &[u8]| {
        objects.insert(name, bytes.to_vec());
        Ok(())
    };
    let mut builder = CatalogueBuilder::new(VaultId([1; 16]), KeyEpoch([9; 32]), &[4; 32], limits)?;
    let first = shard(0)?;
    builder.push(first.clone(), &mut sink)?;
    assert!(builder.push(first, &mut sink).is_err());
    let root = builder.finish(&mut sink)?;
    let mut reader = CatalogueWalker::new(VaultId([1; 16]), root, limits)?;
    let keyring = [4; 32];
    assert!(
        reader
            .next(
                &mut |name| {
                    let mut bytes = objects
                        .get(name)
                        .cloned()
                        .ok_or_else(|| Error::not_found("Missing test page"))?;
                    let last = bytes
                        .last_mut()
                        .ok_or_else(|| Error::Other("Empty test page".into()))?;
                    *last ^= 1;
                    Ok(Some(bytes))
                },
                &keyring
            )
            .is_err()
    );
    assert!(!reader.is_complete());
    Ok(())
}

#[test]
fn checkpoint_catalogue_refuses_limits_above_the_format_values() -> Result<()> {
    let limits = CatalogueLimits::default();
    assert_eq!((limits.fanout_max_count, limits.depth_max_count), (128, 16));
    CatalogueBuilder::new(VaultId([1; 16]), KeyEpoch([9; 32]), &[4; 32], limits)?;
    let wide = CatalogueLimits {
        fanout_max_count: 129,
        ..limits
    };
    let deep = CatalogueLimits {
        depth_max_count: 17,
        ..limits
    };
    for refused in [wide, deep] {
        let built = CatalogueBuilder::new(VaultId([1; 16]), KeyEpoch([9; 32]), &[4; 32], refused);
        assert!(built.is_err());
    }
    Ok(())
}
