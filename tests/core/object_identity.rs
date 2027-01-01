//! Stable identity primitives; authenticated import also requires the version adapter.
use cipherfs::core::index::{EntryKind, NamespaceKind, ObjectIdentity, ObjectIdentityKey};

#[test]
fn object_identity_derivation_uses_exact_key_bytes() -> cipherfs::core::Result<()> {
    let master = [5; 32];
    let a = ObjectIdentityKey::from_master(&master)?;
    let b = ObjectIdentityKey::from_master(&master)?;
    let other = ObjectIdentityKey::from_master(&[6; 32])?;
    let mut files = std::collections::BTreeSet::new();
    for raw in [
        vec![0],
        vec![1; 160],
        vec![2; 1024],
        b"a/b\0c".to_vec(),
        "é".as_bytes().to_vec(),
        "e\u{301}".as_bytes().to_vec(),
    ] {
        let identity = ObjectIdentity::object(&raw)?;
        assert_eq!(identity.object_key, raw);
        let file = a.file_id(&identity)?;
        let identity_key = blake3::derive_key("cipherfs object identity v1", &master);
        let expected = blake3::keyed_hash(
            &identity_key,
            &[b"cipherfs file id v1\0".as_slice(), &[2, 1], &raw].concat(),
        );
        assert_eq!(file.0.as_slice(), &expected.as_bytes()[..16]);
        assert_eq!(file, b.file_id(&identity)?);
        assert_ne!(file, other.file_id(&identity)?);
        assert!(files.insert(file));
        a.verify(&identity, file)?;
        let mut changed = identity;
        changed.object_key[0] ^= 1;
        assert!(a.verify(&changed, file).is_err());
    }
    assert!(ObjectIdentity::object(&[]).is_err());
    assert!(ObjectIdentity::object(&[0; 1025]).is_err());
    Ok(())
}

#[test]
fn path_creation_tokens_and_namespace_separation_preserve_identity() -> cipherfs::core::Result<()> {
    let key = ObjectIdentityKey::from_master(&[5; 32])?;
    let path = ObjectIdentity::new_path(EntryKind::File)?;
    let another_path = ObjectIdentity::new_path(EntryKind::File)?;
    assert_ne!(key.file_id(&path)?, key.file_id(&another_path)?);
    assert_eq!(path.namespace_kind, NamespaceKind::Path);
    assert_eq!(path.object_key.len(), 16);
    let object = ObjectIdentity::object(&path.object_key)?;
    assert_ne!(key.file_id(&path)?, key.file_id(&object)?);
    assert!(key.verify(&object, key.file_id(&path)?).is_err());
    Ok(())
}

#[test]
fn version_preimages_require_explicit_immutable_identity() -> cipherfs::core::Result<()> {
    use cipherfs::core::index::{VersionBody, VersionId, VersionRecord};
    use cipherfs::core::wire::{HashedBytes, generated as pb};
    use prost::Message;
    let key = ObjectIdentityKey::from_master(&[5; 32])?;
    for (identity, path) in [
        (
            ObjectIdentity::path_from_token(EntryKind::File, [7; 16]),
            "canonical/path",
        ),
        (ObjectIdentity::object(b"arbitrary/\0key")?, ""),
    ] {
        let file = key.file_id(&identity)?;
        let version = VersionRecord::new_with_identity(
            file,
            vec![],
            path.into(),
            VersionBody::FileTombstone,
            identity.clone(),
        )?;
        key.verify(&version.identity, version.file)?;
        let projected = pb::VersionBody::decode(version.original_body().body())
            .map_err(|_| cipherfs::core::Error::Corrupted("Fixture version body".into()))?;
        let expected_key = if identity.namespace_kind == NamespaceKind::Path {
            &identity.object_key[identity.object_key.len() - 16..]
        } else {
            &identity.object_key
        };
        assert_eq!(projected.object_key, expected_key);
        assert_eq!(
            projected.namespace_kind,
            if identity.namespace_kind == NamespaceKind::Path {
                1
            } else {
                2
            }
        );
        assert_eq!(
            VersionRecord::from_protobuf(version.to_protobuf()?, &key)?,
            version
        );
        let mut changed = version.clone();
        changed.identity.object_key[0] ^= 1;
        assert!(changed.validate().is_err());
        for kind in [0, 3, 99] {
            let mut changed = projected.clone();
            changed.namespace_kind = kind;
            let body = HashedBytes::new(changed.encode_to_vec());
            let id = blake3::derive_key(cipherfs::core::format::labels::VERSION_ID, body.body());
            assert!(VersionRecord::from_original(VersionId(id), body, &key).is_err());
        }
        let mut changed = projected;
        changed.object_key.clear();
        let body = HashedBytes::new(changed.encode_to_vec());
        let id = blake3::derive_key(cipherfs::core::format::labels::VERSION_ID, body.body());
        assert!(VersionRecord::from_original(VersionId(id), body, &key).is_err());
    }
    let object = ObjectIdentity::object(b"object")?;
    let file = key.file_id(&object)?;
    assert!(
        VersionRecord::new_with_identity(
            file,
            vec![],
            "path".into(),
            VersionBody::FileTombstone,
            object.clone()
        )
        .is_err()
    );
    assert!(
        VersionRecord::new_with_identity(
            file,
            vec![],
            "".into(),
            VersionBody::Directory(Default::default()),
            object
        )
        .is_err()
    );
    Ok(())
}
