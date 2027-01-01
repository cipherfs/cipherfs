//! Stable identities of the shared index.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, str::FromStr};

macro_rules! byte_id {
    ($(#[$meta:meta])* $name:ident, $len:expr_2021, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Raw hexadecimal utility; public text uses [`std::fmt::Display`].
            pub fn to_hex(&self) -> String {
                hex::encode(self.0)
            }

            /// Raw hexadecimal utility; authoritative public inputs use [`std::str::FromStr`].
            pub fn from_hex(text: &str) -> crate::core::Result<Self> {
                let bytes = hex::decode(text)
                    .map_err(|_| crate::core::Error::InvalidConfig(concat!("Invalid ", stringify!($name)).into()))?;
                let array: [u8; $len] = bytes
                    .try_into()
                    .map_err(|_| crate::core::Error::InvalidConfig(concat!("Invalid ", stringify!($name)).into()))?;
                Ok(Self(array))
            }

            /// Raw bytes.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}{}", $prefix, crate::core::crypto::encode_id_text(&self.0))
            }
        }

        impl FromStr for $name {
            type Err = crate::core::Error;

            fn from_str(text: &str) -> crate::core::Result<Self> {
                let value = text.strip_prefix($prefix).ok_or_else(|| {
                    crate::core::Error::Corrupted(concat!("Invalid ", stringify!($name), " algorithm prefix").into())
                })?;
                let bytes = crate::core::crypto::decode_id_text(value, $len)?;
                Ok(Self(crate::core::helpers::try_bytes_into(&bytes)?))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                if serializer.is_human_readable() {
                    serializer.collect_str(self)
                } else {
                    self.0.serialize(serializer)
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
                if deserializer.is_human_readable() {
                    String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
                } else {
                    <[u8; $len]>::deserialize(deserializer).map(Self)
                }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}({self})", stringify!($name))
            }
        }
    };
}

byte_id!(
    /// A device's permanent 32-byte identity (its initial Ed25519 public key in format 1).
    DeviceId,
    32,
    ""
);
byte_id!(
    /// A file's stable identity; its path is an attribute of each version.
    FileId,
    16,
    ""
);
byte_id!(
    /// BLAKE3 over a version record's complete original identity body.
    VersionId,
    32,
    "b3-"
);
byte_id!(
    /// A key-sharing subtree; all-zero is the vault root.
    SubtreeId,
    16,
    ""
);
byte_id!(
    /// A store's random identity, written once as `s/<id>`.
    StoreId,
    16,
    ""
);
byte_id!(
    /// Identity of a retirement record.
    RetirementId,
    32,
    "b3-"
);
byte_id!(
    /// A vault's random identity, shared by all of its devices.
    VaultId,
    16,
    ""
);

impl FileId {
    /// A new random file identity.
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        crate::core::crypto::fill_random_infallible(&mut bytes);
        Self(bytes)
    }
}

impl StoreId {
    /// A new random store identity.
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        crate::core::crypto::fill_random_infallible(&mut bytes);
        Self(bytes)
    }
}

impl VaultId {
    /// A new random vault identity.
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        crate::core::crypto::fill_random_infallible(&mut bytes);
        Self(bytes)
    }
}

impl SubtreeId {
    /// The vault root subtree; every file uses it until directory sharing exists.
    pub const ROOT: Self = Self([0; 16]);
}

byte_id!(
    /// Collision-free key epoch identity: BLAKE3 `derive_key("cipherfs epoch identity v1", key)`
    /// for every 32-byte epoch key, including genesis `K_0`.
    KeyEpoch,
    32,
    "b3-"
);

impl KeyEpoch {
    /// Derive the epoch identity of any 32-byte epoch key, including genesis `K_0`.
    pub fn for_key(key: &[u8; 32]) -> Self {
        Self(blake3::derive_key(
            crate::core::format::labels::EPOCH_IDENTITY,
            key,
        ))
    }
}

/// One segment in a device's log, named by its authenticated wire hash.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SegmentRef {
    /// Authoring device.
    pub device: DeviceId,
    /// Position in that device's log, starting at 1.
    pub seq: u64,
    /// BLAKE3 of the segment's complete wire bytes.
    #[serde(with = "crate::core::crypto::text::blake3")]
    pub hash: [u8; 32],
}

impl fmt::Debug for SegmentRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SegmentRef")
            .field("device", &self.device)
            .field("seq", &self.seq)
            .field(
                "hash",
                &format_args!("b3-{}", crate::core::crypto::encode_id_text(&self.hash)),
            )
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn canonical_identity_text_json_and_leading_zeros_are_strict()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        macro_rules! round_trip {
            ($kind:ty, $id:expr_2021) => {{
                let id = $id;
                let text = id.to_string();
                assert_eq!(text.parse::<$kind>()?, id);
                assert_eq!(serde_json::to_value(id)?, serde_json::Value::String(text));
                assert_eq!(
                    serde_json::from_value::<$kind>(serde_json::to_value(id)?)?,
                    id
                );
                assert!(serde_json::from_value::<$kind>(serde_json::to_value(id.0)?).is_err());
            }};
        }
        round_trip!(DeviceId, DeviceId([0; 32]));
        round_trip!(VersionId, VersionId([0; 32]));
        round_trip!(RetirementId, RetirementId([9; 32]));
        round_trip!(KeyEpoch, KeyEpoch::for_key(&[0; 32]));
        round_trip!(FileId, FileId([0; 16]));
        round_trip!(SubtreeId, SubtreeId::ROOT);
        round_trip!(StoreId, StoreId([2; 16]));
        round_trip!(VaultId, VaultId([3; 16]));
        assert_eq!(DeviceId([0; 32]).to_string(), "0".repeat(52));
        assert_eq!(
            VersionId([0; 32]).to_string(),
            format!("b3-{}", "0".repeat(52))
        );
        assert_eq!(FileId([0; 16]).to_string(), "0".repeat(26));
        assert_eq!(
            VaultId([0xff; 16]).to_string(),
            format!("{}w", "z".repeat(25))
        );
        let valid = DeviceId([5; 32]).to_string();
        for invalid in [
            DeviceId([5; 32]).to_hex(),
            valid.to_uppercase(),
            format!(" {valid}"),
            format!("{valid} "),
            format!("ed25519-{valid}"),
            format!("x-wing-{valid}"),
            format!("b3-{valid}"),
            "0OIl".into(),
            "0".repeat(53),
            // Base58 text of the all-zero key.
            "1".repeat(32),
        ] {
            assert!(invalid.parse::<DeviceId>().is_err());
        }
        assert!(
            format!("sha256-{}", "0".repeat(52))
                .parse::<VersionId>()
                .is_err()
        );
        assert!(FileId([5; 16]).to_hex().parse::<FileId>().is_err());
        assert!(format!("b3-{}", "0".repeat(26)).parse::<FileId>().is_err());
        assert!("1".repeat(16).parse::<FileId>().is_err());
        Ok(())
    }

    #[test]
    fn hex_round_trip_and_length_checks() {
        let id = FileId::random();
        assert_eq!(FileId::from_hex(&id.to_hex()).unwrap(), id);
        assert!(FileId::from_hex("00").is_err());
        assert!(DeviceId::from_hex("zz").is_err());
        assert_eq!(SubtreeId::ROOT.0, [0; 16]);
    }
}
