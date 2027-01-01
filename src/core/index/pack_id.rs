//! Store-independent identity of a frozen owner slot (`PackId80`, `FORMAT.md §5.5`).
//!
//! ```text
//! owner32 ‖ u64be(slot) ‖ u32be(hash_alg = 1) ‖ hash32 ‖ u32be(length)
//! ```

use super::DeviceId;
use crate::core::{Error, Result};

/// Exact binary width of a canonical pack identity (`PackId80`).
pub const PACK_ID_BYTES: usize = 80;
/// Hash algorithm identifier for BLAKE3 inside `PackId80`.
pub const PACK_HASH_ALGORITHM_BLAKE3: u32 = 1;
/// Shared format-1 limit for the complete pack ciphertext object (32 MiB).
/// `sync::MAX_OBJECT_SIZE_BYTES` has the same value and limits transport I/O.
pub const MAX_PACK_OBJECT_BYTES: u64 = 32 * 1024 * 1024;

/// Canonical 80-byte owner, slot, hash algorithm, ciphertext hash and exact length identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackId {
    owner: DeviceId,
    slot: u64,
    hash: [u8; 32],
    length_bytes: u64,
}

impl PackId {
    /// Bind one owner's nonzero slot to immutable ciphertext bytes.
    pub fn new(owner: DeviceId, slot: u64, hash: [u8; 32], length_bytes: u64) -> Result<Self> {
        if slot == 0 || length_bytes == 0 {
            return Err(Error::InvalidConfig(
                "Pack slots and ciphertext lengths must be nonzero".into(),
            ));
        }
        Self::check_size_limit(length_bytes)?;
        Ok(Self {
            owner,
            slot,
            hash,
            length_bytes,
        })
    }

    pub(in crate::core) fn check_size_limit(length_bytes: u64) -> Result<()> {
        if length_bytes > MAX_PACK_OBJECT_BYTES {
            return Err(Error::InvalidConfig(format!(
                "Pack ciphertext exceeds the {MAX_PACK_OBJECT_BYTES} byte format limit"
            )));
        }
        Ok(())
    }

    /// Read the canonical `owner32 ‖ u64be(slot) ‖ u32be(hash_alg) ‖ hash32 ‖ u32be(length)`
    /// (`PackId80`) representation.
    ///
    /// A `hash_alg > 1` returns [`Error::Unsupported`]; `hash_alg == 0`,
    /// wrong length, zero slot/length, or length above [`MAX_PACK_OBJECT_BYTES`]
    /// returns [`Error::Corrupted`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PACK_ID_BYTES {
            return Err(Error::Corrupted("Invalid pack identity length".into()));
        }
        let owner = DeviceId(crate::core::helpers::try_bytes_into(&bytes[..32])?);
        let slot = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[32..40])?);
        let hash_alg = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[40..44])?);
        match hash_alg {
            0 => return Err(Error::Corrupted("Zero pack hash algorithm".into())),
            PACK_HASH_ALGORITHM_BLAKE3 => {}
            other => {
                return Err(Error::Unsupported(format!(
                    "Unsupported pack hash algorithm {other}"
                )));
            }
        }
        let hash = crate::core::helpers::try_bytes_into(&bytes[44..76])?;
        let length_bytes = u64::from(u32::from_be_bytes(crate::core::helpers::try_bytes_into(
            &bytes[76..80],
        )?));
        Self::new(owner, slot, hash, length_bytes)
            .map_err(|error| Error::Corrupted(error.to_string()))
    }

    /// Canonical fixed-width `PackId80` bytes, independent of storage location.
    pub fn to_bytes(self) -> [u8; PACK_ID_BYTES] {
        let mut bytes = [0; PACK_ID_BYTES];
        bytes[..32].copy_from_slice(&self.owner.0);
        bytes[32..40].copy_from_slice(&self.slot.to_be_bytes());
        bytes[40..44].copy_from_slice(&PACK_HASH_ALGORITHM_BLAKE3.to_be_bytes());
        bytes[44..76].copy_from_slice(&self.hash);
        bytes[76..80].copy_from_slice(&(self.length_bytes as u32).to_be_bytes());
        bytes
    }

    /// The device that allocated the slot.
    pub fn owner(self) -> DeviceId {
        self.owner
    }

    /// The owner's durable allocation number, starting at 1.
    pub fn slot(self) -> u64 {
        self.slot
    }

    /// BLAKE3 of the complete frozen ciphertext object.
    pub fn hash(self) -> [u8; 32] {
        self.hash
    }

    /// Exact ciphertext object length.
    pub fn length_bytes(self) -> u64 {
        self.length_bytes
    }
}

impl serde::Serialize for PackId {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::ObjectName::pack_slot(*self).to_string())
    }
}

impl<'de> serde::Deserialize<'de> for PackId {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        super::ObjectName::parse_checked(&text)
            .map_err(serde::de::Error::custom)?
            .pack_id()
            .ok_or_else(|| serde::de::Error::custom("Expected a complete pack identity"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_id_80_round_trips_and_classifies_hash_algorithm_and_bounds() -> Result<()> {
        let id = PackId::new(DeviceId([7; 32]), 42, [9; 32], MAX_PACK_OBJECT_BYTES)?;
        let bytes = id.to_bytes();
        assert_eq!(bytes.len(), PACK_ID_BYTES);
        assert_eq!(&bytes[40..44], &PACK_HASH_ALGORITHM_BLAKE3.to_be_bytes());
        assert_eq!(
            &bytes[76..80],
            &(MAX_PACK_OBJECT_BYTES as u32).to_be_bytes()
        );
        assert_eq!(PackId::from_bytes(&bytes)?, id);

        let mut zero_alg = bytes;
        zero_alg[40..44].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            PackId::from_bytes(&zero_alg),
            Err(Error::Corrupted(_))
        ));

        let mut future_alg = bytes;
        future_alg[40..44].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            PackId::from_bytes(&future_alg),
            Err(Error::Unsupported(_))
        ));

        let mut over_limit = bytes;
        over_limit[76..80].copy_from_slice(&(MAX_PACK_OBJECT_BYTES as u32 + 1).to_be_bytes());
        assert!(matches!(
            PackId::from_bytes(&over_limit),
            Err(Error::Corrupted(_))
        ));

        let mut zero_len = bytes;
        zero_len[76..80].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            PackId::from_bytes(&zero_len),
            Err(Error::Corrupted(_))
        ));

        let mut zero_slot = bytes;
        zero_slot[32..40].copy_from_slice(&0u64.to_be_bytes());
        assert!(matches!(
            PackId::from_bytes(&zero_slot),
            Err(Error::Corrupted(_))
        ));

        assert!(matches!(
            PackId::from_bytes(&bytes[..79]),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }
}
