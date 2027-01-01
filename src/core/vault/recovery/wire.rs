//! Format-1 `CFSRCVR\n` signed recovery object wire framing (`FORMAT.md §6.3`).
//!
//! Layout: `prefix80 ‖ canonical RecoveryPayload ‖ signature64`
//! (`format = 1`, `sequence = epoch_generation >= 1`, `h = 0`).

use super::*;
use crate::core::LogicalArtifactLimits;
use crate::core::format::signed_header;
use crate::core::wire::{generated as pb, index as value};
use prost::Message;

const RECOVERY_OBJECT_MAX_BYTES: usize =
    crate::core::index::MAX_MANIFEST_OR_RECOVERY_BYTES as usize;

impl RecoveryEnvelope {
    pub(super) fn sign_object(
        anchor: TrustAnchor,
        epoch: KeyEpoch,
        generation: u64,
        recovery_pk: crate::core::crypto::hybrid_kem::RecipientKey,
        sealed_keys: Vec<u8>,
        key: &DeviceKey,
        limits: LogicalArtifactLimits,
    ) -> Result<Self> {
        if generation == 0 {
            return Err(Error::Corrupted(
                "Recovery object epoch generation must be >= 1".into(),
            ));
        }
        let publisher = key.device_id();
        let prefix_vec = signed_header::write_recovery_prefix(
            signed_header::FORMAT_V1,
            anchor.vault_id,
            &publisher,
            generation,
        );
        let prefix: [u8; signed_header::PREFIX_BYTES] =
            crate::core::helpers::try_bytes_into(&prefix_vec)?;
        let payload = pb::RecoveryPayload {
            trust_anchor: Some(value::anchor_to_proto(&anchor)),
            key_epoch: Some(value::epoch_to_proto(epoch)),
            recovery_public_key: Some(value::recipient_key_to_proto(&recovery_pk)),
            sealed_keys: Some(value::sealed_box_to_proto(&sealed_keys)?),
        };
        let payload_bytes = payload.encode_to_vec();
        let mut raw = Vec::with_capacity(
            signed_header::PREFIX_BYTES
                + payload_bytes.len()
                + signed_header::SIGNATURE_BYTES_ED25519,
        );
        raw.extend_from_slice(&prefix);
        raw.extend_from_slice(&payload_bytes);
        let signature = key.sign(&raw);
        raw.extend_from_slice(&signature);
        if raw.len() > RECOVERY_OBJECT_MAX_BYTES.min(limits.max_wire_size_bytes()) {
            return Err(Error::Unsupported(
                "Recovery envelope exceeds the size limit".into(),
            ));
        }
        Self::decode_object(&raw, limits)
    }

    pub(super) fn encode_object(&self, limits: LogicalArtifactLimits) -> Result<Vec<u8>> {
        self.verify(&self.anchor, limits)?;
        if self.raw.len() > RECOVERY_OBJECT_MAX_BYTES.min(limits.max_wire_size_bytes()) {
            return Err(Error::Unsupported(
                "Recovery envelope exceeds the size limit".into(),
            ));
        }
        Ok(self.raw.clone())
    }

    pub(super) fn decode_object(bytes: &[u8], limits: LogicalArtifactLimits) -> Result<Self> {
        // Check a recognizable CFSRCVR\n prefix for higher format / unknown
        // algorithms before size bounds so Format 2+ always reports Unsupported.
        if bytes.len() >= signed_header::PREFIX_BYTES
            && bytes.starts_with(signed_header::RECOVERY_MAGIC)
        {
            signed_header::parse_prefix(bytes, signed_header::RECOVERY_MAGIC)?
                .ensure_format_one()?;
        }
        if bytes.len() > RECOVERY_OBJECT_MAX_BYTES.min(limits.max_wire_size_bytes()) {
            return Err(Error::Corrupted(
                "Recovery envelope exceeds the size limit".into(),
            ));
        }
        // Step 1: check framing and verify outer signature mathematically.
        let parsed = signed_header::parse_prefix(bytes, signed_header::RECOVERY_MAGIC)?;
        parsed.ensure_format_one()?;
        signed_header::check_rest_length_for(bytes, signed_header::RECOVERY_REST_BYTES)?;
        if bytes.len() < signed_header::PREFIX_BYTES + signed_header::SIGNATURE_BYTES_ED25519 {
            return Err(Error::Corrupted("Truncated recovery object".into()));
        }
        let sig_start = bytes.len() - signed_header::SIGNATURE_BYTES_ED25519;
        let signature: [u8; 64] = crate::core::helpers::try_bytes_into(&bytes[sig_start..])?;
        crate::core::crypto::verify_device_signature(
            &parsed.signer,
            &bytes[..sig_start],
            &signature,
        )?;
        let prefix: [u8; signed_header::PREFIX_BYTES] =
            crate::core::helpers::try_bytes_into(&bytes[..signed_header::PREFIX_BYTES])?;

        // Step 2: decode canonical RecoveryPayload (closed message in Format 1).
        let payload_bytes = &bytes[signed_header::PREFIX_BYTES..sig_start];
        crate::core::wire::validate_message_profile("RecoveryPayload", payload_bytes)?;
        let payload = pb::RecoveryPayload::decode(payload_bytes)
            .map_err(|_| Error::Corrupted("Invalid recovery payload".into()))?;
        if payload.encode_to_vec() != payload_bytes {
            return Err(Error::Corrupted("Noncanonical recovery payload".into()));
        }
        let anchor = value::anchor_from_proto(
            payload
                .trust_anchor
                .as_ref()
                .ok_or_else(|| Error::Corrupted("Recovery anchor missing".into()))?,
        )?;
        if parsed.vault_id != anchor.vault_id {
            return Err(Error::Corrupted(
                "Recovery prefix vault_id differs from trust anchor".into(),
            ));
        }
        Ok(Self {
            prefix,
            anchor,
            publisher: parsed.signer,
            epoch: value::epoch_from_proto(
                payload
                    .key_epoch
                    .as_ref()
                    .ok_or_else(|| Error::Corrupted("Recovery epoch missing".into()))?,
            )?,
            generation: parsed.sequence,
            recovery_pk: value::recipient_key_from_proto(
                payload
                    .recovery_public_key
                    .as_ref()
                    .ok_or_else(|| Error::Corrupted("Recovery recipient missing".into()))?,
            )?,
            sealed_keys: value::sealed_box_from_proto(
                payload
                    .sealed_keys
                    .as_ref()
                    .ok_or_else(|| Error::Corrupted("Recovery sealed keys missing".into()))?,
            )?,
            raw: bytes.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_authenticates_signed_prefix_and_canonical_payload() -> Result<()> {
        let device = DeviceKey::generate()?;
        let recovery = RecoveryKey::generate().unwrap();
        let anchor = TrustAnchor {
            vault_id: VaultId([1; 16]),
            genesis_device: device.device_id(),
            genesis_hash: [2; 32],
        };
        let epoch = KeyEpoch([9; 32]);
        let prefix = signed_header::write_recovery_prefix(
            signed_header::FORMAT_V1,
            anchor.vault_id,
            &device.device_id(),
            1,
        );
        let sealed = crate::core::crypto::seal::seal(
            &recovery.public_key(),
            b"synthetic encoded keys",
            crate::core::format::labels::RECOVERY_BUNDLE,
            &[prefix.as_slice(), &recovery_bundle_aad(epoch)].concat(),
        )?;
        let limits = LogicalArtifactLimits::default();
        let envelope = RecoveryEnvelope::sign_object(
            anchor,
            epoch,
            1,
            recovery.public_key(),
            sealed,
            &device,
            limits,
        )?;
        let encoded = envelope.encode_object(limits)?;
        let decoded = RecoveryEnvelope::decode_object(&encoded, limits)?;
        assert!(decoded == envelope);
        let mut wrong_anchor = anchor;
        wrong_anchor.genesis_hash[0] ^= 1;
        assert!(decoded.verify(&wrong_anchor, limits).is_err());
        let mut tampered = encoded.clone();
        tampered[signed_header::PREFIX_BYTES] ^= 1;
        assert!(RecoveryEnvelope::decode_object(&tampered, limits).is_err());
        Ok(())
    }

    #[test]
    fn newer_recovery_format_reports_unsupported() -> Result<()> {
        let device = DeviceKey::generate()?;
        let mut raw =
            signed_header::write_recovery_prefix(2, VaultId([1; 16]), &device.device_id(), 1);
        raw.extend_from_slice(&[0u8; 64]);
        let limits = LogicalArtifactLimits::default();
        assert!(matches!(
            RecoveryEnvelope::decode_object(&raw, limits),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }

    #[test]
    fn recovery_envelope_size_limit_is_independent_of_local_budget() -> Result<()> {
        let limits = LogicalArtifactLimits::new((RECOVERY_OBJECT_MAX_BYTES as u64) + 1)?;
        let oversized = vec![0; RECOVERY_OBJECT_MAX_BYTES + 1];
        assert!(matches!(
            RecoveryEnvelope::decode_object(&oversized, limits),
            Err(Error::Corrupted(reason)) if reason == "Recovery envelope exceeds the size limit"
        ));
        Ok(())
    }
}
