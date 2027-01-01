//! Independent format-1 anchor vote signatures.
use super::*;
use crate::core::crypto::DeviceKey;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct FormatVote {
    pub candidate: [u8; 32],
    pub previous_anchor: [u8; 32],
    pub signature: [u8; 64],
    /// The voter read and checked every survivor of every accepted plan.
    pub survivors_verified: bool,
}

impl FormatVote {
    fn preimage(
        vault: VaultId,
        previous: [u8; 32],
        candidate: [u8; 32],
        survivors_verified: bool,
    ) -> Vec<u8> {
        let hash_alg = crate::core::format::signed_header::HASH_ALG_BLAKE3.to_be_bytes();
        [
            crate::core::format::labels::ANCHOR_VOTE.as_bytes(),
            &[0],
            &vault.0,
            &hash_alg,
            &previous,
            &hash_alg,
            &candidate,
            &[u8::from(survivors_verified)],
        ]
        .concat()
    }

    // Call only after the vote lock and every corresponding fence are durable.
    pub fn sign(
        key: &DeviceKey,
        vault: VaultId,
        previous_anchor: [u8; 32],
        candidate: [u8; 32],
        survivors_verified: bool,
    ) -> Result<Self> {
        if previous_anchor == [0; 32] {
            return Err(invalid("Invalid anchor vote predecessor"));
        }
        Ok(Self {
            candidate,
            previous_anchor,
            signature: key.sign(&Self::preimage(
                vault,
                previous_anchor,
                candidate,
                survivors_verified,
            )),
            survivors_verified,
        })
    }

    pub fn verify(&self, vault: VaultId, author: DeviceId) -> Result<()> {
        if self.previous_anchor == [0; 32] {
            return Err(invalid("Invalid anchor vote predecessor"));
        }
        verify_device_signature(
            &author,
            &Self::preimage(
                vault,
                self.previous_anchor,
                self.candidate,
                self.survivors_verified,
            ),
            &self.signature,
        )
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if self.previous_anchor == [0; 32] {
            return Err(invalid("Invalid anchor vote predecessor"));
        }
        Ok(pb::AnchorVote {
            candidate: Some(values::digest_to_proto(&self.candidate)),
            previous_anchor: Some(values::digest_to_proto(&self.previous_anchor)),
            signature: Some(pb::Signature {
                algorithm: 1,
                value: self.signature.to_vec(),
            }),
            survivors_verified: self.survivors_verified,
        }
        .encode_to_vec())
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 1024 {
            return Err(invalid("Anchor vote exceeds its bound"));
        }
        let p: pb::AnchorVote = crate::core::wire::decode_message(bytes)?;
        let signature = required(p.signature.as_ref(), "anchor vote signature")?;
        if signature.algorithm != 1 {
            return Err(invalid("Unsupported anchor vote signature"));
        }
        let vote = Self {
            candidate: values::digest_from_proto(required(
                p.candidate.as_ref(),
                "anchor vote candidate",
            )?)?,
            previous_anchor: values::digest_from_proto(required(
                p.previous_anchor.as_ref(),
                "anchor vote previous anchor",
            )?)?,
            signature: crate::core::helpers::try_bytes_into(&signature.value)?,
            survivors_verified: p.survivors_verified,
        };
        if vote.canonical_bytes()? != bytes {
            return Err(invalid("Noncanonical anchor vote"));
        }
        Ok(vote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_anchor_vector_matches_native_codec_and_signature()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../../tests/core/anchor-vectors.json"))?;
        let get = |key: &str| {
            vector[key]
                .as_str()
                .ok_or_else(|| format!("missing vector {key}"))
        };
        let candidate_bytes = hex::decode(get("candidate_hex")?)?;
        let candidate = super::super::SignedCandidate::from_canonical_bytes(&candidate_bytes)?;
        assert_eq!(hex::encode(candidate.hash()?), get("candidate_id_hex")?);
        let vote_bytes = hex::decode(get("vote_hex")?)?;
        let vote = FormatVote::from_canonical_bytes(&vote_bytes)?;
        let author: [u8; 32] = hex::decode(get("voter_hex")?)?
            .try_into()
            .map_err(|_| "invalid voter length")?;
        vote.verify(candidate.vault_id, DeviceId(author))?;
        assert_eq!(vote.candidate, candidate.hash()?);
        assert_eq!(hex::encode(vote.signature), get("signature_hex")?);
        Ok(())
    }

    #[test]
    fn write_anchor_vector() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let Some(directory) = std::env::var_os("CIPHERFS_WRITE_EXTRA_VECTORS") else {
            return Ok(());
        };
        let key = DeviceKey::from_seed(&[21; 32])?;
        let device = key.device_id();
        let candidate = super::super::AnchorCandidate {
            vault_id: VaultId([1; 16]),
            previous_anchor: [2; 32],
            height: 1,
            checkpoint: crate::core::ObjectName::Checkpoint {
                publisher: device,
                publication_seq: 1,
                hash: [3; 32],
                len: 4,
            },
            frontier: vec![crate::core::index::SegmentRef {
                device,
                seq: 1,
                hash: [5; 32],
            }],
            authority_tips: Vec::new(),
            configuration_digest: [6; 32],
            finalized_epoch_ms: 10,
            compacted_versions: Vec::new(),
            head_bitmap_pages: super::super::retained_state::PageList::default(),
            retired_bitmap_pages: super::super::retained_state::PageList::default(),
            released_bitmap_pages: super::super::retained_state::PageList::default(),
            compacted_packs: Vec::new(),
            plans: Vec::new(),
            upgrade_to_format: 0,
            listed: Default::default(),
        };
        let id = candidate.hash()?;
        let vote = FormatVote::sign(
            &key,
            candidate.vault_id,
            candidate.previous_anchor,
            id,
            false,
        )?;
        #[derive(serde::Serialize)]
        struct Vector {
            candidate_hex: String,
            candidate_id_hex: String,
            voter_hex: String,
            vote_hex: String,
            signature_hex: String,
        }
        let vector = Vector {
            candidate_hex: hex::encode(candidate.canonical_bytes()?),
            candidate_id_hex: hex::encode(id),
            voter_hex: hex::encode(device.0),
            vote_hex: hex::encode(vote.canonical_bytes()?),
            signature_hex: hex::encode(vote.signature),
        };
        use std::io::Write;
        let path = std::path::PathBuf::from(directory).join("anchor-vectors.json");
        let mut file = std::fs::File::create_new(path)?;
        serde_json::to_writer_pretty(&mut file, &vector)?;
        writeln!(file)?;
        Ok(())
    }

    #[test]
    fn vote_binds_domain_vault_predecessor_candidate_and_author() -> Result<()> {
        let key = DeviceKey::from_seed(&[19; 32])?;
        let other = DeviceKey::from_seed(&[20; 32])?;
        let vault = VaultId([1; 16]);
        let vote = FormatVote::sign(&key, vault, [2; 32], [3; 32], false)?;
        vote.verify(vault, key.device_id())?;
        let declared = FormatVote::sign(&key, vault, [2; 32], [3; 32], true)?;
        declared.verify(vault, key.device_id())?;
        assert_ne!(declared.signature, vote.signature);
        let mut changed = declared.clone();
        changed.survivors_verified = false;
        assert!(changed.verify(vault, key.device_id()).is_err());
        let mut changed = vote.clone();
        changed.survivors_verified = true;
        assert!(changed.verify(vault, key.device_id()).is_err());
        assert_eq!(
            FormatVote::from_canonical_bytes(&declared.canonical_bytes()?)?,
            declared
        );
        assert!(vote.verify(VaultId([4; 16]), key.device_id()).is_err());
        assert!(vote.verify(vault, other.device_id()).is_err());
        let mut changed = vote.clone();
        changed.candidate[0] ^= 1;
        assert!(changed.verify(vault, key.device_id()).is_err());
        let mut changed = vote.clone();
        changed.previous_anchor[0] ^= 1;
        assert!(changed.verify(vault, key.device_id()).is_err());
        let bytes = vote.canonical_bytes()?;
        assert_eq!(FormatVote::from_canonical_bytes(&bytes)?, vote);
        let mut extra = bytes;
        extra.extend_from_slice(&[0x98, 0x06, 1]);
        assert!(FormatVote::from_canonical_bytes(&extra).is_err());
        Ok(())
    }
}
