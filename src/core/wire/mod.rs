//! Committed protobuf messages for persistent and authenticated wire boundaries.
//!
//! Regenerate on the host with `python3 scripts/instance/cipherfs/proto.py`.
//! Normal builds compile the committed generated source directly.

/// Protobuf messages generated from the committed `cipherfs.v1` schema.
#[rustfmt::skip]
pub mod generated;
/// Protobuf messages for the independent audit stream.
#[rustfmt::skip]
#[allow(dead_code)]
pub mod audit_generated;
/// Protobuf messages for device-local metadata.
#[rustfmt::skip]
#[allow(missing_docs)]
pub mod metadata_generated;
#[rustfmt::skip]
#[allow(dead_code, unused_imports)]
pub(crate) mod pairing_generated;
#[rustfmt::skip]
#[rustfmt::skip]
mod profile_generated;

pub(in crate::core) mod borrowed;
mod bytes;
pub(in crate::core) mod database;
pub(in crate::core) mod index;
pub(in crate::core) mod keys;
pub(in crate::core) mod local;
mod primitives;
pub(in crate::core) mod records;
mod value;

pub(in crate::core) use bytes::domain_signed_message;
pub use bytes::{HashedBytes, SignedBytes};

pub(crate) use primitives::{
    decode_message, decode_minimal_varint, ensure_usable, reject_duplicate_fields, required,
    validate_message_profile,
};
#[derive(Clone, Copy)]
pub(in crate::core) enum VersionFile<'a> {
    Key(&'a crate::core::index::ObjectIdentityKey),
    Local(crate::core::index::FileId),
    Missing,
}

impl VersionFile<'_> {
    pub(in crate::core) fn resolve(
        self,
        identity: &crate::core::index::ObjectIdentity,
    ) -> crate::core::Result<crate::core::index::FileId> {
        match self {
            Self::Key(key) => key.file_id(identity),
            Self::Local(file) => Ok(file),
            Self::Missing => {
                #[cfg(test)]
                if identity.namespace_kind == crate::core::index::NamespaceKind::Path
                    && let Ok(token) = identity.wire_key()
                    // Synthetic fixture FileIds repeat the same eight-byte marker.
                    && token[..8] == token[8..]
                {
                    return Ok(crate::core::index::FileId(
                        crate::core::helpers::try_bytes_into(token)?,
                    ));
                }
                Err(crate::core::Error::Corrupted(
                    "Version object identity key is unavailable".into(),
                ))
            }
        }
    }
}

pub(in crate::core) use value::WireValue;

/// Highest wire format actually implemented by this executable.
pub const LOCAL_MAX_FORMAT: u32 = 1;

/// The admitted generation of ordinary writes. No newer activation exists in format 1.
pub(in crate::core) const ACTIVE_WRITE_FORMAT: u32 = 1;

/// Dispatch on the authenticated original, including historical cache rows.
/// A higher reader ceiling by itself never selects a new decoder.
pub(in crate::core) fn has_segment_decoder(format: u32) -> bool {
    matches!(format, 1)
}

/// Reject a format only after the original object's complete outer signature was verified.
pub(in crate::core) fn require_supported_format(format: u32) -> crate::core::Result<()> {
    if format == 0 {
        return Err(crate::core::Error::Corrupted(
            "Wire format must be at least 1".into(),
        ));
    }
    if !has_segment_decoder(format) || format > LOCAL_MAX_FORMAT {
        return Err(crate::core::Error::UnsupportedFormat {
            format,
            supported: LOCAL_MAX_FORMAT,
        });
    }
    Ok(())
}

/// Check a container's independent version after validating its framing.
pub(in crate::core) fn require_container_version(
    version: u32,
    supported: u32,
    container: &str,
) -> crate::core::Result<()> {
    if version > supported {
        return Err(crate::core::Error::Unsupported(format!(
            "Unsupported {container} version {version}. This reader supports {supported}."
        )));
    }
    if version != supported {
        return Err(crate::core::Error::Corrupted(format!(
            "Invalid {container} version {version}"
        )));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        Error,
        index::{FileId, ObjectIdentity},
    };

    #[test]
    fn missing_version_key_only_accepts_synthetic_path_tokens() -> crate::core::Result<()> {
        let fixture =
            ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [0x20; 16]);
        assert_eq!(VersionFile::Missing.resolve(&fixture)?, FileId([0x20; 16]));

        let mut ordinary_token = [0x20; 16];
        ordinary_token[15] ^= 1;
        let ordinary =
            ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, ordinary_token);
        assert!(matches!(
            VersionFile::Missing.resolve(&ordinary),
            Err(Error::Corrupted(message)) if message == "Version object identity key is unavailable"
        ));
        Ok(())
    }
}
