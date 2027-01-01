use super::*;

fn unit(seed: u32, plain_len: u32) -> UnitRef {
    let mut id = [0u8; 32];
    id[..4].copy_from_slice(&seed.to_le_bytes());
    UnitRef { id, plain_len }
}

fn units(count: usize) -> Vec<UnitRef> {
    (0..count).map(|i| unit(i as u32, 100)).collect()
}

fn resolved(units: &[UnitRef]) -> Result<Vec<UnitRef>> {
    let manifest = Manifest::build(units)?;
    let mut pages = PageMap::default();
    pages.extend(&manifest);
    resolve(&manifest.content, &pages)
}

#[test]
fn each_unit_count_has_one_branch() -> Result<()> {
    assert_eq!(Manifest::build(&[])?.content, ContentRef::Empty);
    assert_eq!(
        Manifest::build(&units(1))?.content,
        ContentRef::Unit(unit(0, 100))
    );
    let two = Manifest::build(&units(2))?;
    assert!(matches!(two.content, ContentRef::Root(_)));
    assert_eq!(two.pages.len(), 1);
    assert!(!two.pages[0].1.is_root());
    let full = Manifest::build(&units(MANIFEST_LEAF_MAX_UNITS))?;
    assert_eq!(full.pages.len(), 1);
    let over = Manifest::build(&units(MANIFEST_LEAF_MAX_UNITS + 1))?;
    assert_eq!(over.pages.len(), 3);
    assert!(over.pages[2].1.is_root());
    let ManifestPage::Leaf(last) = &over.pages[1].1 else {
        panic!("second page must be a leaf");
    };
    assert_eq!(last.len(), 1);
    Ok(())
}

#[test]
fn resolution_returns_the_units_in_order() -> Result<()> {
    for count in [
        0,
        1,
        2,
        MANIFEST_LEAF_MAX_UNITS,
        MANIFEST_LEAF_MAX_UNITS + 1,
        3 * MANIFEST_LEAF_MAX_UNITS - 7,
    ] {
        let list = units(count);
        assert_eq!(resolved(&list)?, list, "{count} units");
    }
    Ok(())
}

#[test]
fn the_root_depends_only_on_the_units() -> Result<()> {
    let list = units(MANIFEST_LEAF_MAX_UNITS + 3);
    assert_eq!(Manifest::build(&list)?, Manifest::build(&list.clone())?);
    let mut other = list.clone();
    other[5].plain_len = 101;
    assert_ne!(
        Manifest::build(&list)?.content,
        Manifest::build(&other)?.content
    );
    Ok(())
}

#[test]
fn a_repeated_unit_may_appear_at_several_positions() -> Result<()> {
    let list = vec![unit(1, 10), unit(1, 10), unit(1, 10)];
    assert_eq!(resolved(&list)?, list);
    Ok(())
}

#[test]
fn leaf_and_root_digests_use_different_domains() {
    let bytes = b"same bytes";
    assert_ne!(page_digest(false, bytes), page_digest(true, bytes));
}

#[test]
fn a_missing_page_is_not_found_and_never_empty() -> Result<()> {
    let manifest = Manifest::build(&units(3))?;
    let error = resolve(&manifest.content, &NoPages).unwrap_err();
    assert!(matches!(error, Error::NotFound(_)), "{error:?}");
    Ok(())
}

#[test]
fn pages_must_be_canonical() -> Result<()> {
    let page = ManifestPage::Leaf(units(2));
    let bytes = page.canonical_bytes()?;
    assert_eq!(ManifestPage::decode_leaf(&bytes)?, page);
    // An unknown field.
    let mut extra = bytes.clone();
    extra.extend_from_slice(&[0x10, 0x01]);
    assert!(ManifestPage::decode_leaf(&extra).is_err());
    // An empty unit entry.
    let mut padded = pb::ManifestLeaf {
        units: units(2).iter().map(values::unit_to_proto).collect(),
    }
    .encode_to_vec();
    padded.extend_from_slice(&[0x0a, 0x00]);
    assert!(ManifestPage::decode_leaf(&padded).is_err());
    // A root decoded as a leaf, and the reverse, are rejected.
    let root = ManifestPage::Root(vec![[1; 32], [2; 32]]);
    let root_bytes = root.canonical_bytes()?;
    assert_eq!(ManifestPage::decode_root(&root_bytes)?, root);
    assert!(ManifestPage::decode_leaf(&root_bytes).is_err());
    Ok(())
}

#[test]
fn page_bounds_are_enforced() {
    assert!(ManifestPage::Leaf(Vec::new()).canonical_bytes().is_err());
    assert!(
        ManifestPage::Leaf(units(MANIFEST_LEAF_MAX_UNITS + 1))
            .canonical_bytes()
            .is_err()
    );
    assert!(ManifestPage::Root(vec![[1; 32]]).canonical_bytes().is_err());
    assert!(
        ManifestPage::Root(vec![[1; 32]; MANIFEST_ROOT_MAX_LEAVES + 1])
            .canonical_bytes()
            .is_err()
    );
    assert!(
        ManifestPage::Leaf(vec![unit(1, 0)])
            .canonical_bytes()
            .is_err()
    );
}

#[test]
fn readers_reject_every_other_shape() -> Result<()> {
    let mut pages = PageMap::default();
    // A single unit placed in a manifest.
    let single = ManifestPage::Leaf(units(1));
    let single_digest = single.digest()?;
    pages.0.insert(single_digest, single);
    assert!(resolve(&ContentRef::Root(single_digest), &pages).is_err());
    // A root over one page.
    let leaf = ManifestPage::Leaf(units(MANIFEST_LEAF_MAX_UNITS));
    let leaf_digest = leaf.digest()?;
    pages.0.insert(leaf_digest, leaf);
    // A root whose first page is not full.
    let short = ManifestPage::Leaf(units(2));
    let short_digest = short.digest()?;
    pages.0.insert(short_digest, short);
    let bad = ManifestPage::Root(vec![short_digest, leaf_digest]);
    let bad_digest = bad.digest()?;
    pages.0.insert(bad_digest, bad);
    assert!(resolve(&ContentRef::Root(bad_digest), &pages).is_err());
    // A root listing a root.
    let good = ManifestPage::Root(vec![leaf_digest, short_digest]);
    let good_digest = good.digest()?;
    pages.0.insert(good_digest, good);
    assert_eq!(
        resolve(&ContentRef::Root(good_digest), &pages)?.len(),
        MANIFEST_LEAF_MAX_UNITS + 2
    );
    let nested = ManifestPage::Root(vec![leaf_digest, good_digest]);
    let nested_digest = nested.digest()?;
    pages.0.insert(nested_digest, nested);
    assert!(resolve(&ContentRef::Root(nested_digest), &pages).is_err());
    // A page stored under the wrong digest.
    pages.0.insert([9; 32], ManifestPage::Leaf(units(2)));
    assert!(resolve(&ContentRef::Root([9; 32]), &pages).is_err());
    Ok(())
}

#[test]
fn a_file_holds_at_most_n_times_m_units() {
    assert_eq!(MAX_FILE_UNITS, 1 << 28);
}
