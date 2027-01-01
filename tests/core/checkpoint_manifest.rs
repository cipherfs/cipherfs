//! Signed immutable checkpoint roots; mathematical validity grants no membership authority.

use cipherfs::core::Result;
use cipherfs::core::crypto::DeviceKey;
use cipherfs::core::index::checkpoint_catalogue::{CatalogueBuilder, CatalogueLimits};
use cipherfs::core::index::checkpoint_manifest::{
    AuthorRoot, Manifest, ManifestLimits, open_manifest, seal_manifest, verify_manifest_signature,
};
use cipherfs::core::index::{KeyEpoch, ObjectName, SegmentRef, VaultId};

fn manifest(key: &DeviceKey) -> Result<Manifest> {
    let catalogue = CatalogueBuilder::new(
        VaultId([1; 16]),
        KeyEpoch([9; 32]),
        &[3; 32],
        CatalogueLimits::default(),
    )?
    .finish(&mut |_, _| Ok(()))?;
    let (_, catalogue_length) = catalogue
        .name()
        .expected_content()
        .ok_or_else(|| cipherfs::core::Error::Other("Catalogue has no content address".into()))?;
    Ok(Manifest {
        vault_id: VaultId([1; 16]),
        publisher: key.device_id(),
        publication_seq: 1,
        base_anchor: [2; 32],
        frontier: vec![SegmentRef {
            device: key.device_id(),
            seq: 1,
            hash: [7; 32],
        }],
        authority_tips: vec![],
        catalog_root: catalogue,
        author_roots: vec![AuthorRoot {
            author: key.device_id(),
            root: [8; 32],
            contribution_count: 0,
        }],
        authority_archive_pages: Default::default(),
        anchor_archive_pages: Default::default(),
        index_size_summary: cipherfs::core::index::checkpoint_manifest::IndexSizeSummary {
            catalogue_and_shard_length_bytes: catalogue_length,
            ..Default::default()
        },
    })
}

#[test]
fn checkpoint_manifest_binds_publisher_independent_sequence_and_original_catalogue() -> Result<()> {
    let key = DeviceKey::from_seed(&[7; 32])?;
    let first = manifest(&key)?;
    let limits = ManifestLimits::default();
    let bytes = seal_manifest(&first, KeyEpoch([9; 32]), &[3; 32], &key, limits, 1)?;
    assert!(seal_manifest(&first, KeyEpoch([9; 32]), &[3; 32], &key, limits, 2).is_err());
    let mut unknown = first.canonical_bytes(limits)?;
    unknown.extend_from_slice(&[0xa0, 0x06, 1]);
    assert!(
        Manifest::from_canonical_bytes(
            &unknown,
            verify_manifest_signature(&bytes, limits)?,
            limits
        )
        .is_err()
    );
    let opened = open_manifest(&bytes, &[3; 32], limits)?;
    assert_eq!(opened.manifest, first);
    assert_eq!(opened.key_epoch, KeyEpoch([9; 32]));
    assert_eq!(
        opened.name,
        ObjectName::checkpoint(key.device_id(), 1, &bytes)?
    );
    let mut second = first.clone();
    second.publication_seq = 2;
    let second_bytes = seal_manifest(&second, KeyEpoch([10; 32]), &[4; 32], &key, limits, 1)?;
    let opened_second = open_manifest(&second_bytes, &[4; 32], limits)?;
    assert_eq!(opened_second.manifest.catalog_root, first.catalog_root);
    assert_eq!(opened_second.manifest.frontier, first.frontier);
    assert_eq!(opened_second.manifest.publication_seq, 2);
    assert_ne!(opened.name, opened_second.name);
    Ok(())
}

#[test]
fn checkpoint_manifest_authenticates_ordered_archive_page_lists() -> Result<()> {
    use cipherfs::core::format::page_frame::{self, PageKind};
    use cipherfs::core::index::checkpoint_manifest::PageList;

    let key = DeviceKey::from_seed(&[7; 32])?;
    let mut claim = manifest(&key)?;
    let vault = claim.vault_id;
    let epoch = KeyEpoch([9; 32]);
    let index_key = [3; 32];
    let branch = |leaves: [&[u8]; 2]| -> Result<PageList> {
        let mut plaintext = Vec::new();
        plaintext.push(1);
        plaintext.extend_from_slice(&2u32.to_be_bytes());
        for leaf in leaves {
            let page = page_frame::seal_kind(
                vault,
                epoch,
                PageKind::AuthorityArchive,
                &index_key,
                leaf,
                None,
            )?;
            let name = ObjectName::checkpoint_data(&page)?;
            page_frame::encode_reference(&mut plaintext, &name)?;
        }
        let branch_page = page_frame::seal_kind(
            vault,
            epoch,
            PageKind::PageListBranch,
            &index_key,
            &plaintext,
            None,
        )?;
        Ok(PageList {
            count: 2,
            depth: 1,
            top: Some(ObjectName::checkpoint_data(&branch_page)?),
        })
    };
    let mut authority: [&[u8]; 2] = [b"authority first", b"authority next"];
    claim.authority_archive_pages = branch(authority)?;
    let anchor_page = page_frame::seal_kind(
        vault,
        epoch,
        PageKind::AnchorArchive,
        &index_key,
        b"anchor proof",
        None,
    )?;
    claim.anchor_archive_pages = PageList {
        count: 1,
        depth: 0,
        top: Some(ObjectName::checkpoint_data(&anchor_page)?),
    };
    let limits = ManifestLimits::default();
    let wire = seal_manifest(&claim, epoch, &index_key, &key, limits, 1)?;
    assert_eq!(open_manifest(&wire, &index_key, limits)?.manifest, claim);

    authority.reverse();
    claim.authority_archive_pages = branch(authority)?;
    let reordered = seal_manifest(&claim, epoch, &index_key, &key, limits, 1)?;
    assert_ne!(wire, reordered);
    assert_ne!(
        open_manifest(&wire, &index_key, limits)?
            .manifest
            .canonical_bytes(limits)?,
        claim.canonical_bytes(limits)?
    );
    claim.anchor_archive_pages.top = Some(ObjectName::checkpoint(
        key.device_id(),
        1,
        b"wrong object kind",
    )?);
    assert!(claim.canonical_bytes(limits).is_err());
    Ok(())
}

#[test]
fn checkpoint_manifest_signature_and_closed_maps_are_required() -> Result<()> {
    let key = DeviceKey::from_seed(&[7; 32])?;
    let first = manifest(&key)?;
    let limits = ManifestLimits::default();
    let bytes = seal_manifest(&first, KeyEpoch([9; 32]), &[3; 32], &key, limits, 1)?;
    let mut corrupt = bytes.clone();
    corrupt[130] ^= 1;
    assert!(open_manifest(&corrupt, &[3; 32], limits).is_err());
    assert!(open_manifest(&bytes, &[4; 32], limits).is_err());
    let other = DeviceKey::from_seed(&[8; 32])?;
    assert!(seal_manifest(&first, KeyEpoch([9; 32]), &[3; 32], &other, limits, 1).is_err());
    let mut duplicate = first.clone();
    duplicate.frontier.push(first.frontier[0]);
    assert!(seal_manifest(&duplicate, KeyEpoch([9; 32]), &[3; 32], &key, limits, 1).is_err());
    duplicate = first;
    duplicate.author_roots.clear();
    assert!(seal_manifest(&duplicate, KeyEpoch([9; 32]), &[3; 32], &key, limits, 1).is_err());
    Ok(())
}

#[test]
fn checkpoint_future_format_is_reported_after_signature_before_decryption() -> Result<()> {
    let key = DeviceKey::from_seed(&[7; 32])?;
    let claim = manifest(&key)?;
    let limits = ManifestLimits::default();
    let mut bytes = seal_manifest(&claim, KeyEpoch([9; 32]), &[3; 32], &key, limits, 1)?;
    bytes[8..12].copy_from_slice(&2u32.to_be_bytes());
    let signed_len = bytes.len() - 64;
    let signature = key.sign(&bytes[..signed_len]);
    bytes[signed_len..].copy_from_slice(&signature);
    assert!(matches!(
        open_manifest(&bytes, &[4; 32], limits),
        Err(cipherfs::core::Error::UnsupportedFormat { .. })
    ));
    bytes[signed_len] ^= 1;
    assert!(matches!(
        open_manifest(&bytes, &[4; 32], limits),
        Err(cipherfs::core::Error::Corrupted(_))
    ));
    Ok(())
}
