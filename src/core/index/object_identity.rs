//! Stable identities shared by the path adapter and the raw object namespace.
//!
//! `FileId` binds both `NamespaceKind` and `EntryKind` (`FORMAT.md §5.5`), so
//! every version cryptographically fixes whether an entry is a file or an
//! explicit directory without relying on ancestry inspection.

use super::FileId;
use crate::core::{Error, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Secret derivation context and keyed-hash domain for stable identities.
pub const OBJECT_IDENTITY_DOMAIN: &str = crate::core::format::labels::OBJECT_IDENTITY;
/// Exact length of an immutable PATH creation token in bytes.
pub const PATH_TOKEN_BYTES: usize = 16;
/// Maximum raw key length, independent of its presentation or namespace.
pub const MAX_OBJECT_KEY_BYTES: usize = 1024;

/// Presentation space, authenticated in every original version body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NamespaceKind {
    /// A mutable canonical path names an immutable creation token.
    Path,
    /// The caller supplies an uninterpreted binary key.
    Object,
}

/// Entry class bound into `FileId` (`FORMAT.md §5.5`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EntryKind {
    /// File entry (`VersionBody.content` or `VersionBody.file_tombstone`).
    File = 1,
    /// Explicit directory entry (`VersionBody.directory` or `VersionBody.directory_tombstone`).
    /// Forbidden in [`NamespaceKind::Object`].
    Directory = 2,
}

impl EntryKind {
    /// Single-byte discriminator framed in `FileId` derivation.
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// Original immutable identity attributes of every version, including tombstones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectIdentity {
    /// How the identity is presented to callers.
    pub namespace_kind: NamespaceKind,
    /// Whether this entry is a file or an explicit directory.
    pub entry_kind: EntryKind,
    /// Exact immutable bytes; never a normalized path or Unicode string.
    pub object_key: Vec<u8>,
}

impl ObjectIdentity {
    /// Preserve a caller's raw object key without normalization (`EntryKind::File` only).
    pub fn object(key: &[u8]) -> Result<Self> {
        validate_key_length(key)?;
        let identity = Self {
            namespace_kind: NamespaceKind::Object,
            entry_kind: EntryKind::File,
            object_key: key.to_vec(),
        };
        identity.validate()?;
        Ok(identity)
    }

    /// Create a path identity of `entry_kind`; moves retain it and copies allocate another one.
    pub fn new_path(entry_kind: EntryKind) -> Result<Self> {
        let mut token = [0; PATH_TOKEN_BYTES];
        crate::core::crypto::fill_random(&mut token)?;
        Ok(Self::path_from_token(entry_kind, token))
    }

    /// Wrap a 16-byte immutable PATH creation token directly (domain-separated by `u8(namespace)`).
    pub fn path_from_token(entry_kind: EntryKind, token: [u8; PATH_TOKEN_BYTES]) -> Self {
        Self {
            namespace_kind: NamespaceKind::Path,
            entry_kind,
            object_key: token.to_vec(),
        }
    }

    pub(in crate::core) fn from_wire_key(
        namespace_kind: NamespaceKind,
        entry_kind: EntryKind,
        key: Vec<u8>,
    ) -> Result<Self> {
        match namespace_kind {
            NamespaceKind::Path => Ok(Self::path_from_token(
                entry_kind,
                crate::core::helpers::try_bytes_into(&key)?,
            )),
            NamespaceKind::Object => {
                if entry_kind != EntryKind::File {
                    return Err(Error::Corrupted(
                        "Object namespace allows only file entries".into(),
                    ));
                }
                Self::object(&key)
            }
        }
    }

    pub(in crate::core) fn wire_key(&self) -> Result<&[u8]> {
        self.validate()?;
        Ok(&self.object_key)
    }

    /// Reject missing, oversized, disallowed-kind and malformed path identity keys.
    pub fn validate(&self) -> Result<()> {
        validate_key_length(&self.object_key)?;
        if self.namespace_kind == NamespaceKind::Object && self.entry_kind != EntryKind::File {
            return Err(Error::Corrupted(
                "Object namespace allows only file entries".into(),
            ));
        }
        if self.namespace_kind == NamespaceKind::Path && self.object_key.len() != PATH_TOKEN_BYTES {
            return Err(Error::Corrupted(
                "Invalid immutable path identity key".into(),
            ));
        }
        Ok(())
    }
}

fn validate_key_length(key: &[u8]) -> Result<()> {
    if key.is_empty() || key.len() > MAX_OBJECT_KEY_BYTES {
        return Err(Error::InvalidConfig(
            "Object key must contain 1–1024 bytes".into(),
        ));
    }
    Ok(())
}

/// Stable secret derived only from the independently authenticated genesis epoch key `K_0`.
/// It is independent of rotating epochs and local storage/lookup keys.
pub struct ObjectIdentityKey(crate::core::crypto::memory::LockedKey);

impl ObjectIdentityKey {
    /// Derive `K_obj` from the 32-byte genesis epoch key `K_0`.
    pub fn from_master(genesis_epoch_key: &[u8; 32]) -> Result<Self> {
        let key = Zeroizing::new(blake3::derive_key(
            OBJECT_IDENTITY_DOMAIN,
            genesis_epoch_key,
        ));
        Ok(Self(crate::core::crypto::memory::LockedKey::new(&key)?))
    }

    /// Bind the exact key, namespace and entry kind into a stable 16-byte `FileId`:
    /// `keyed_hash(K_obj, "cipherfs file id v1" ‖ 0x00 ‖ u8(namespace) ‖ u8(entry_kind) ‖ object_key)[0..16]`.
    pub fn file_id(&self, identity: &ObjectIdentity) -> Result<FileId> {
        identity.validate()?;
        let mut hash = blake3::Hasher::new_keyed(&self.0);
        hash.update(crate::core::format::labels::FILE_ID.as_bytes());
        hash.update(&[
            0,
            match identity.namespace_kind {
                NamespaceKind::Path => 1,
                NamespaceKind::Object => 2,
            },
            identity.entry_kind.code(),
        ]);
        hash.update(&identity.object_key);
        let mut file = [0; 16];
        file.copy_from_slice(&hash.finalize().as_bytes()[..16]);
        Ok(FileId(file))
    }

    /// Validate an authenticated input before it can affect any local projection.
    pub fn verify(&self, identity: &ObjectIdentity, file: FileId) -> Result<()> {
        if self.file_id(identity)? != file {
            return Err(Error::Corrupted("Object key and FileId differ".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_and_entry_kind_produce_distinct_file_ids() -> Result<()> {
        let key = ObjectIdentityKey::from_master(&[7; 32])?;
        let path_file = ObjectIdentity::path_from_token(EntryKind::File, [9; 16]);
        let path_dir = ObjectIdentity::path_from_token(EntryKind::Directory, [9; 16]);
        let object = ObjectIdentity::object(&[9; 16])?;
        assert_eq!(path_file.wire_key()?, &[9; 16]);
        assert_eq!(object.wire_key()?, &[9; 16]);
        assert_ne!(key.file_id(&path_file)?, key.file_id(&object)?);
        assert_ne!(key.file_id(&path_file)?, key.file_id(&path_dir)?);
        assert_ne!(key.file_id(&path_dir)?, key.file_id(&object)?);
        assert!(key.verify(&object, key.file_id(&path_file)?).is_err());
        assert!(key.verify(&path_dir, key.file_id(&path_file)?).is_err());
        assert!(
            ObjectIdentity::from_wire_key(NamespaceKind::Object, EntryKind::Directory, vec![1])
                .is_err()
        );
        Ok(())
    }
}
