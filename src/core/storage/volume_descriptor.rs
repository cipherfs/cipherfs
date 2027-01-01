//! Device-local volume topology. Core store readers ignore this file.

use crate::core::{Error, Result, StoreId, index::VaultId};
use serde::{Deserialize, Serialize};

/// The only extra root file used by a directory volume group.
pub const VOLUME_DESCRIPTOR_NAME: &str = "cipherfs-volume.json";
/// Required descriptor family.
pub const VOLUME_DESCRIPTOR_FORMAT: &str = "cipherfs-volume";
/// Descriptor version understood by this implementation.
pub const VOLUME_DESCRIPTOR_VERSION: u32 = 1;
/// Bound descriptor parsing independently of disk contents.
pub const MAX_VOLUME_DESCRIPTOR_BYTES: u64 = 65536;

/// A random 16-byte identity using the same textual alphabet as store IDs.
pub type VolumeId = StoreId;

/// One member of the current volume topology; safely forgotten IDs are omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeMember {
    /// Random identity of this group member.
    pub volume_id: VolumeId,
    /// Whether a completed drain excluded the member from writes.
    pub detached: bool,
}

/// Public placement topology and active-ID allowlist; it contains no keys or local paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeDescriptor {
    /// Descriptor family.
    pub format: String,
    /// Descriptor version.
    pub version: u32,
    /// Vault identity, matching the frozen store descriptor and marker.
    pub vault_id: VaultId,
    /// Logical store identity shared by all volumes.
    pub store_id: StoreId,
    /// Identity of the disk holding this descriptor.
    pub volume_id: VolumeId,
    /// Complete group topology, including detached volumes.
    pub volumes: Vec<VolumeMember>,
    /// Required number of complete file copies.
    pub copies: u8,
    /// Unix time in milliseconds; newest topology wins across online volumes.
    #[serde(rename = "written_epoch_ms")]
    pub written_at_epoch_ms: u64,
}

impl VolumeDescriptor {
    /// Build a descriptor for one member of a volume group.
    pub fn new(
        vault_id: VaultId,
        store_id: StoreId,
        volume_id: VolumeId,
        volumes: Vec<VolumeMember>,
        copies: u8,
        written_at_epoch_ms: u64,
    ) -> Self {
        Self {
            format: VOLUME_DESCRIPTOR_FORMAT.into(),
            version: VOLUME_DESCRIPTOR_VERSION,
            vault_id,
            store_id,
            volume_id,
            volumes,
            copies,
            written_at_epoch_ms,
        }
    }

    /// Reject ambiguous topologies before any object operation.
    pub fn validate(&self) -> Result<()> {
        let invalid = || Error::InvalidConfig("Invalid volume descriptor topology".into());
        if self.format != VOLUME_DESCRIPTOR_FORMAT
            || self.version != VOLUME_DESCRIPTOR_VERSION
            || self.volumes.is_empty()
            || self.volumes.len() > 64
            || self.copies == 0
            || usize::from(self.copies)
                > self
                    .volumes
                    .iter()
                    .filter(|member| !member.detached)
                    .count()
            || !self
                .volumes
                .iter()
                .any(|member| member.volume_id == self.volume_id)
        {
            return Err(invalid());
        }
        let mut ids: Vec<_> = self.volumes.iter().map(|member| member.volume_id).collect();
        ids.sort();
        ids.dedup();
        if ids.len() != self.volumes.len() {
            return Err(invalid());
        }
        Ok(())
    }

    /// Compact JSON followed by a line feed, never including local paths.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = serde_json::to_vec(self)
            .map_err(|_| Error::InvalidConfig("Invalid volume descriptor".into()))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Parse bounded JSON and check all topology invariants.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() as u64 > MAX_VOLUME_DESCRIPTOR_BYTES {
            return Err(Error::Corrupted(
                "Volume descriptor exceeds 65536 bytes".into(),
            ));
        }
        crate::core::format::validate_unique_json(bytes).map_err(|_| {
            Error::Corrupted("Volume descriptor has invalid or duplicate JSON members".into())
        })?;
        #[derive(Deserialize)]
        struct Header {
            format: Option<String>,
            version: Option<u64>,
        }
        let header: Header = serde_json::from_slice(bytes)
            .map_err(|_| Error::Corrupted("Invalid volume descriptor JSON".into()))?;
        if header.format.as_deref() != Some(VOLUME_DESCRIPTOR_FORMAT) {
            return Err(Error::Corrupted(
                "Volume descriptor does not declare format cipherfs-volume".into(),
            ));
        }
        match header.version {
            None => {
                return Err(Error::Corrupted(
                    "Volume descriptor version is missing".into(),
                ));
            }
            Some(version) if version == u64::from(VOLUME_DESCRIPTOR_VERSION) => {}
            Some(_) => {
                return Err(Error::Unsupported(
                    "Volume descriptor version is not supported".into(),
                ));
            }
        }
        let descriptor: Self = serde_json::from_slice(bytes)
            .map_err(|_| Error::Corrupted("Invalid volume descriptor JSON".into()))?;
        descriptor.validate()?;
        Ok(descriptor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_round_trip_and_header_refusals() -> Result<()> {
        let volume_id = StoreId([3; 16]);
        let descriptor = VolumeDescriptor::new(
            VaultId([1; 16]),
            StoreId([2; 16]),
            volume_id,
            vec![VolumeMember {
                volume_id,
                detached: false,
            }],
            1,
            0,
        );
        let bytes = descriptor.to_bytes()?;
        assert!(bytes.starts_with(b"{\"format\":\"cipherfs-volume\",\"version\":1,"));
        assert_eq!(VolumeDescriptor::parse(&bytes)?, descriptor);
        let text = String::from_utf8(bytes).unwrap();
        for invalid in [
            text.replace("\"version\":1", "\"version\":true"),
            text.replace("\"version\":1", "\"version\":1.0"),
            text.replace("\"version\":1,", ""),
            text.replace("\"version\":1", "\"version\":1,\"extra\":0,\"extra\":1"),
            text.replace("\"detached\":false", "\"detached\":false,\"extra\":0"),
        ] {
            assert!(matches!(
                VolumeDescriptor::parse(invalid.as_bytes()),
                Err(Error::Corrupted(_))
            ));
        }
        assert!(matches!(
            VolumeDescriptor::parse(
                text.replace("\"format\":\"cipherfs-volume\",", "")
                    .as_bytes()
            ),
            Err(Error::Corrupted(_))
        ));
        assert!(matches!(
            VolumeDescriptor::parse(text.replace("\"version\":1", "\"version\":2").as_bytes()),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            VolumeDescriptor::parse(
                text.replace("\"version\":1", "\"version\":1,\"unknown\":true")
                    .as_bytes()
            ),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }

    #[test]
    fn volume_descriptor_stops_at_its_declared_bound() -> Result<()> {
        let id = StoreId([3; 16]);
        let descriptor = VolumeDescriptor::new(
            VaultId([1; 16]),
            StoreId([2; 16]),
            id,
            vec![VolumeMember {
                volume_id: id,
                detached: false,
            }],
            1,
            0,
        );
        let mut exact = descriptor.to_bytes()?;
        exact.extend(std::iter::repeat_n(
            b' ',
            MAX_VOLUME_DESCRIPTOR_BYTES as usize - exact.len(),
        ));
        assert_eq!(VolumeDescriptor::parse(&exact)?, descriptor);
        exact.push(b' ');
        assert!(matches!(
            VolumeDescriptor::parse(&exact),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }
}
