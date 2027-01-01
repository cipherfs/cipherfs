use super::*;
use crate::core::{
    Role,
    vault::{PendingDevice, Vault},
};

/// The staging directory name `vault` gives a unit, under its own keys.
fn staged_name(vault: &Vault, hash: &[u8; 32]) -> Result<String> {
    let reader = vault.lock_inner()?.db.weak_reader()?;
    reader.with_crypto(|keys| Ok(name(keys, hash)))
}

/// Every name under `directory`, recursively.
fn names_under(directory: &std::path::Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        names.push(entry.file_name().to_string_lossy().into_owned());
        if entry.file_type()?.is_dir() {
            names.extend(names_under(&entry.path())?);
        }
    }
    Ok(names)
}

/// No staged name spells the unit in any of the encodings the format uses.
fn assert_unit_not_named(directory: &std::path::Path, hash: &[u8; 32]) -> Result<()> {
    let spellings = [
        encode_id_text(hash),
        hex::encode(hash),
        hex::encode_upper(hash),
    ];
    for name in names_under(directory)? {
        for spelling in &spellings {
            assert!(!name.contains(spelling.as_str()), "{name} names the unit");
        }
    }
    Ok(())
}

#[test]
fn fetched_before_seal_promotes_after_locator_import() -> Result<()> {
    let root = tempfile::tempdir()?;
    let author = Vault::create(root.path().join("author"), "pw")?;
    author.set_role(Role::Partial)?;
    let pending = PendingDevice::new("receiving device")?.with_role(Role::Partial);
    let enrollment = author.enroll_device(&pending.request()?)?;
    let reader_path = root.path().join("reader");
    let reader = pending.complete(&reader_path, "pw", &enrollment, Default::default())?;
    let body = b"body fetched before its writer seals a pack";
    author.write_file("body", body)?;
    author.flush_pending_records()?;
    let hash = author.content_units("body")?[0];
    assert!(
        !author
            .known_pack_locators()?
            .iter()
            .any(|catalogue| { catalogue.units().iter().any(|(unit, _, _)| *unit == hash) })
    );
    for (_, segment) in author.export_segments_since(&[])? {
        reader.import_segment(&segment)?;
    }
    reader.set_content_source(author.cached_ciphertext_source()?)?;
    assert_eq!(reader.read_file("body")?, body);
    let staging = reader_path.join("staging");
    let staged = staging.join(staged_name(&reader, &hash)?);
    assert_ne!(
        staged_name(&reader, &hash)?,
        staged_name(&author, &hash)?,
        "the name comes from the device's own storage key"
    );
    assert_unit_not_named(&staging, &hash)?;
    let held: Vec<_> = std::fs::read_dir(&staged)?
        .map(|entry| Ok(entry?.file_name().into_string().unwrap_or_default()))
        .filter(|name| !matches!(name, Ok(name) if name == IDENTITY_FILE))
        .collect::<Result<_>>()?;
    assert_eq!(held.len(), 1, "one copy, named by its encryption");
    let encryption = parse_copy_name(&held[0]).ok_or(Error::Aborted)?;
    reader.pack_locator_index()?.verify(
        &hash,
        encryption,
        &std::fs::read(staged.join(&held[0]))?,
    )?;
    let incoming_temp = staging.join(format!("{PENDING_PREFIX}abandoned"));
    std::fs::write(&incoming_temp, b"temporary ciphertext")?;
    assert!(!reader_path.join("storage/units").exists());
    reader.close()?;

    let reader = Vault::open(&reader_path, "pw")?;
    assert!(!incoming_temp.exists());
    assert_eq!(reader.read_file("body")?, body);
    assert!(staged.exists());
    let pack = author.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    assert_eq!(pack.locator.groups[0].encryption(), encryption);
    for (_, segment) in author.export_segments_since(&[])? {
        reader.import_segment(&segment)?;
    }
    assert!(!staged.exists(), "locator import moves the staged unit");
    assert!(
        reader_path
            .join("cache")
            .join(pack.locator.pack.to_string())
            .is_file()
    );
    assert_eq!(reader.read_file("body")?, body);
    Ok(())
}

/// Serves one ciphertext and states an encryption for it.
struct Stated(UnitEncryption, Vec<u8>);

impl crate::core::storage::CiphertextSource for Stated {
    fn fetch_ciphertext(&self, _: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(Some(self.1.clone()))
    }
    fn fetch_unit(
        &self,
        _: &[u8; 32],
    ) -> Result<Option<(crate::core::storage::StatedEncryption, Vec<u8>)>> {
        Ok(Some((Some(self.0), self.1.clone())))
    }
}

#[test]
fn a_copy_under_another_encryption_is_staged_and_never_fills_a_pack_range() -> Result<()> {
    let root = tempfile::tempdir()?;
    let author = Vault::create(root.path().join("author"), "pw")?;
    author.set_role(Role::Partial)?;
    let pending = PendingDevice::new("receiving device")?.with_role(Role::Partial);
    let enrollment = author.enroll_device(&pending.request()?)?;
    let reader_path = root.path().join("reader");
    let reader = pending.complete(&reader_path, "pw", &enrollment, Default::default())?;
    let body = b"one unit with two ciphertexts";
    author.write_file("body", body)?;
    let hash = author.content_units("body")?[0];
    let pack = author.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    let first = pack.locator.groups[0].encryption();
    for (_, segment) in author.export_segments_since(&[])? {
        reader.import_segment(&segment)?;
    }
    // The same unit sealed under another epoch the reader holds.
    let other_epoch = KeyEpoch([9; 32]);
    let (second, resealed) = {
        let mut inner = reader.lock_inner()?;
        inner.install_epoch_key(other_epoch, &[8; 32])?;
        let keys = inner.subtree_unit_keys(SubtreeId::ROOT)?;
        let (unit, encryption, bytes) = keys.seal(other_epoch, body.to_vec())?;
        assert_eq!(unit.id, hash, "a unit is named by its plaintext");
        (encryption, bytes)
    };
    assert_ne!(first, second);
    let staging = reader_path
        .join("staging")
        .join(staged_name(&reader, &hash)?);
    let cached = reader_path
        .join("cache")
        .join(pack.locator.pack.to_string());

    // Bytes stated as another encryption than they open under are refused.
    reader.set_content_source(Arc::new(Stated(first, resealed.clone())))?;
    assert!(reader.read_file("body").is_err());
    assert!(!staging.exists() && !cached.exists());

    // The copy opens under its stated encryption, but the only known pack
    // encrypts the unit under the first: the copy waits in staging.
    reader.set_content_source(Arc::new(Stated(second, resealed.clone())))?;
    assert_eq!(reader.read_file("body")?, body);
    assert!(!cached.exists(), "another encryption's range stays empty");
    assert_eq!(
        std::fs::read(staging.join(copy_name(second)))?,
        resealed,
        "staged under the encryption it opened with"
    );
    assert_unit_not_named(&reader_path.join("staging"), &hash)?;
    reader.close()?;
    author.close()
}

fn encryption(epoch: u8, subtree: u8) -> UnitEncryption {
    UnitEncryption {
        scheme: ContentScheme::CURRENT,
        epoch: KeyEpoch([epoch; 32]),
        subtree: SubtreeId([subtree; 16]),
    }
}

#[test]
fn a_copy_name_states_its_encryption_and_only_the_canonical_spelling_parses() {
    let named = encryption(7, 0);
    let text = copy_name(named);
    assert_eq!(parse_copy_name(&text), Some(named));
    assert_eq!(
        parse_copy_name(&copy_name(encryption(7, 1))),
        Some(encryption(7, 1))
    );
    for bad in [
        format!("+{text}"),
        format!("0{text}"),
        format!("{text}-x"),
        text.to_uppercase(),
        text.replacen('-', "--", 1),
        format!("99-{}", text.split_once('-').map_or("", |(_, rest)| rest)),
    ] {
        assert_eq!(parse_copy_name(&bad), None, "{bad}");
    }
}

#[test]
fn a_unit_directory_is_named_by_a_device_keyed_lookup_never_by_the_unit() -> Result<()> {
    let keys = LocalCrypto::derive(&[3; 32])?;
    let other_device = LocalCrypto::derive(&[4; 32])?;
    let unit = [0x5a; 32];
    let named = name(&keys, &unit);
    assert!(!named.contains(&encode_id_text(&unit)));
    assert!(!named.contains(&hex::encode(unit)));
    assert_eq!(
        named,
        format!(
            "received-{}",
            encode_id_text(&keys.lookup("cipherfs received unit lookup v1", &unit))
        )
    );
    assert_ne!(named, name(&keys, &[0x5b; 32]));
    assert_ne!(named, name(&other_device, &unit), "the key is device-local");
    assert_eq!(
        parse_name(&named),
        Some(lookup(&keys, &unit)),
        "the name carries only the lookup"
    );
    for bad in [
        named.to_uppercase(),
        format!("{named}0"),
        named.replacen("received-", "unit-b3-", 1),
        named.replacen("received-", "", 1),
    ] {
        assert_eq!(parse_name(&bad), None, "{bad}");
    }
    Ok(())
}

#[test]
fn copies_of_one_unit_under_different_encryptions_coexist() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let vault = Vault::create(temporary.path().join("vault"), "pw")?;
    let root = temporary.path().join("vault");
    let directory = PrivateDirectory::vault(&root)?;
    let space = StagingSpace::new(&root);
    let keys = LocalCrypto::derive(&[1; 32])?;
    let unit = [9; 32];
    let first = encryption(1, 0);
    let second = encryption(2, 0);
    let first_bytes = vec![1; PACKED_UNIT_OVERHEAD_BYTES as usize + 5];
    let second_bytes = vec![2; PACKED_UNIT_OVERHEAD_BYTES as usize + 5];
    write(&keys, &directory, &space, &unit, second, &second_bytes)?;
    write(&keys, &directory, &space, &unit, first, &first_bytes)?;
    // A copy already held under its encryption is kept as it is.
    write(&keys, &directory, &space, &unit, first, &second_bytes)?;
    let staging = directory.child("staging", false)?;
    assert_eq!(copies(&keys, &staging, &unit)?, vec![first, second]);
    assert_eq!(
        read_copy(&keys, &staging, &unit, first)?,
        Some(first_bytes.clone())
    );
    assert_eq!(
        read_copy(&keys, &staging, &unit, second)?,
        Some(second_bytes.clone())
    );
    assert_eq!(read_copy(&keys, &staging, &unit, encryption(3, 0))?, None);
    assert_eq!(read(&keys, &staging, &unit)?, Some((first, first_bytes)));
    assert_eq!(recovered(&keys, &staging)?, vec![unit]);

    assert!(remove_copy(&keys, &staging, &space, &unit, first)? > 0);
    assert_eq!(copies(&keys, &staging, &unit)?, vec![second]);
    assert_eq!(read(&keys, &staging, &unit)?, Some((second, second_bytes)));
    assert!(remove(&keys, &staging, &space, &unit)? > 0);
    assert!(!contains(&keys, &staging, &unit)?);
    assert!(
        !root.join("staging").join(name(&keys, &unit)).exists(),
        "the unit's directory and identity go with its last copy"
    );
    // A unit directory left empty by an interrupted removal is dropped.
    drop(staging.child(&name(&keys, &unit), true)?);
    assert!(recovered(&keys, &staging)?.is_empty());
    assert!(!root.join("staging").join(name(&keys, &unit)).exists());
    vault.close()
}

/// Plant private bytes in staging, as a damaged or swapped file would be.
#[cfg(unix)]
fn plant(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn recovery_learns_each_unit_only_from_its_sealed_identity() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let vault = Vault::create(temporary.path().join("vault"), "pw")?;
    let root = temporary.path().join("vault");
    let directory = PrivateDirectory::vault(&root)?;
    let space = StagingSpace::new(&root);
    let keys = LocalCrypto::derive(&[1; 32])?;
    let (one, two) = ([1; 32], [2; 32]);
    let copy = encryption(1, 0);
    let bytes = vec![7; PACKED_UNIT_OVERHEAD_BYTES as usize + 5];
    write(&keys, &directory, &space, &one, copy, &bytes)?;
    write(&keys, &directory, &space, &two, copy, &bytes)?;
    let staging = directory.child("staging", false)?;
    assert_eq!(recovered(&keys, &staging)?, vec![one, two]);
    let staged = |unit: &[u8; 32]| root.join("staging").join(name(&keys, unit));

    // The identity opens only under this device's storage key.
    let stranger = LocalCrypto::derive(&[2; 32])?;
    assert!(recovered(&stranger, &staging)?.is_empty());
    assert!(staged(&one).join(IDENTITY_FILE).is_file());

    // An identity copied from another unit's directory names nothing here,
    // and a damaged one neither; the copies are still read by their unit.
    let swapped = std::fs::read(staged(&two).join(IDENTITY_FILE))?;
    plant(&staged(&one).join(IDENTITY_FILE), &swapped)?;
    assert_eq!(recovered(&keys, &staging)?, vec![two]);
    plant(&staged(&one).join(IDENTITY_FILE), b"damaged")?;
    assert_eq!(recovered(&keys, &staging)?, vec![two]);
    assert_eq!(read(&keys, &staging, &one)?, Some((copy, bytes.clone())));

    // Another copy of the unit seals its identity again.
    write(&keys, &directory, &space, &one, encryption(2, 0), &bytes)?;
    assert_eq!(recovered(&keys, &staging)?, vec![one, two]);

    // A directory holding only its identity is removed.
    assert!(remove(&keys, &staging, &space, &one)? > 0);
    drop(staging.child(&name(&keys, &one), true)?);
    plant(&staged(&one).join(IDENTITY_FILE), &swapped)?;
    assert_eq!(recovered(&keys, &staging)?, vec![two]);
    assert!(!staged(&one).exists());
    vault.close()
}
