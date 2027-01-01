//! Author-signed complete checkpoint contribution approval (`FORMAT.md §7.6`).

use super::DeviceId;
use crate::core::Result;
use crate::core::wire::{generated as pb, index as values, required};
use serde::{Deserialize, Serialize};

/// Streamlined approval of one exact checkpoint manifest (`{ Digest manifest_hash = 1; }`).
/// Segment-level decoding checks only that `manifest_hash` is a valid 32-byte BLAKE3 digest;
/// manifest-paired acceptance checks carrier authority and causal coverage of the manifest cut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointAttestation {
    /// BLAKE3 hash of the complete original signed `CFSCMAN\n` manifest object.
    #[serde(with = "crate::core::crypto::text::blake3")]
    pub manifest_hash: [u8; 32],
}

impl CheckpointAttestation {
    pub(in crate::core) fn to_proto(&self, _author: DeviceId) -> Result<pb::CheckpointAttestation> {
        Ok(pb::CheckpointAttestation {
            manifest_hash: Some(values::digest_to_proto(&self.manifest_hash)),
        })
    }

    pub(in crate::core) fn from_proto(
        p: &pb::CheckpointAttestation,
        _author: DeviceId,
    ) -> Result<Self> {
        let result = Self {
            manifest_hash: values::digest_from_proto(required(
                p.manifest_hash.as_ref(),
                "attested manifest",
            )?)?,
        };
        Ok(result)
    }
}
