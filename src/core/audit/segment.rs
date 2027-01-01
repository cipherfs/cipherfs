//! Independent encrypted, signed audit containers. Never shared-index segments.
use super::{AuditEvent, AuditId};
use crate::core::crypto::{DeviceKey, verify_device_signature};
use crate::core::index::{DeviceId, KeyEpoch, ObjectName, VaultId};
use crate::core::wire::{WireValue, audit_generated as pb, index as values};
use crate::core::{Error, Result};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use prost::Message;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Domain-separated magic, authenticated as AAD and by the outer signature.
pub const AUDIT_MAGIC: &[u8; 8] = b"CFSAUDT\n";
/// Same fixed layout as CFSSEGM\n, with an independent magic and key.
pub const AUDIT_HEADER_BYTES: usize = crate::core::format::signed_header::HEADER_BYTES;
/// Maximum physical audit segment, including AEAD tag and signature.
pub const MAX_AUDIT_SEGMENT_BYTES: usize = 32 * 1024 * 1024;
const OVERHEAD: usize = AUDIT_HEADER_BYTES + 16 + 64;

/// Signed identities visible in the authenticated header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditSegmentHeader {
    /// Actual signer after signature verification.
    pub device: DeviceId,
    /// Per-device segment sequence, starting at one.
    pub seq: u64,
    /// Epoch whose key protects the payload.
    pub epoch: KeyEpoch,
}

/// One closed audit segment. Its events do not advance the index frontier.
#[derive(Clone)]
pub struct AuditSegment {
    /// Vault identity repeated inside the encrypted payload.
    pub vault_id: VaultId,
    /// Author, segment sequence and key epoch.
    pub header: AuditSegmentHeader,
    /// Complete preceding audit segment hash, absent only for sequence one.
    pub prev: Option<[u8; 32]>,
    /// Author's wall time at sealing; ordering comes from sequences.
    pub time_epoch_ms: u64,
    /// Events in increasing device-event order.
    pub events: Vec<AuditEvent>,
}
impl std::fmt::Debug for AuditSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditSegment")
            .field("header", &self.header)
            .field("event_count", &self.events.len())
            .finish_non_exhaustive()
    }
}

/// Every member with this epoch key can derive the author's independent audit key.
pub fn audit_key(epoch_key: &[u8; 32], device: DeviceId) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new([0; 64]);
    input[..32].copy_from_slice(epoch_key);
    input[32..].copy_from_slice(&device.0);
    Zeroizing::new(blake3::derive_key(
        crate::core::format::labels::AUDIT_KEY,
        &input[..],
    ))
}

impl AuditSegment {
    fn validate(&self) -> Result<()> {
        if self.header.seq == 0
            || (self.header.seq == 1) != self.prev.is_none()
            || self.events.is_empty()
        {
            return Err(Error::Corrupted(
                "Invalid audit segment sequence or framing".into(),
            ));
        }
        let mut last = None;
        let mut ids = BTreeSet::new();
        for event in &self.events {
            event.validate()?;
            event.encode_wire()?;
            if event.actor.device != self.header.device
                || last.is_some_and(|n: u64| n.checked_add(1) != Some(event.sequence))
                || !ids.insert(event.event_id)
            {
                return Err(Error::Corrupted(
                    "Audit events are not a unique ordered author stream".into(),
                ));
            }
            last = Some(event.sequence);
        }
        Ok(())
    }
    fn payload(&self) -> pb::AuditSegmentPayload {
        pb::AuditSegmentPayload {
            previous_hash: self.prev.as_ref().map(values::digest_to_proto),
            sealed_epoch_ms: self.time_epoch_ms,
            events: self.events.iter().map(AuditEvent::to_proto).collect(),
        }
    }
    /// Seal with a fresh nonce, then sign the original header and ciphertext.
    pub fn encode(&self, epoch_key: &[u8; 32], device: &DeviceKey) -> Result<Vec<u8>> {
        let mut nonce = [0; 24];
        crate::core::crypto::fill_random(&mut nonce)?;
        self.encode_with_nonce(epoch_key, device, nonce)
    }
    fn encode_with_nonce(
        &self,
        epoch_key: &[u8; 32],
        device: &DeviceKey,
        nonce: [u8; 24],
    ) -> Result<Vec<u8>> {
        self.validate()?;
        if device.device_id() != self.header.device {
            return Err(Error::InvalidConfig("Audit signing device mismatch".into()));
        }
        let payload = self.payload();
        if payload.encoded_len() > MAX_AUDIT_SEGMENT_BYTES - OVERHEAD {
            return Err(Error::Unsupported(
                "Audit segment exceeds its size limit".into(),
            ));
        }
        let plaintext = Zeroizing::new(payload.encode_to_vec());
        let key = audit_key(epoch_key, self.header.device);
        let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
            .map_err(|_| Error::EncryptionError("Invalid audit key".into()))?;
        let mut bytes = crate::core::format::signed_header::write(
            AUDIT_MAGIC,
            1,
            self.vault_id,
            &self.header.device,
            self.header.seq,
            &self.header.epoch,
            &nonce,
        );
        bytes.reserve(plaintext.len() + OVERHEAD - AUDIT_HEADER_BYTES);
        let ciphertext = cipher
            .encrypt(
                crate::core::crypto::aead_nonce(&nonce)?,
                Payload {
                    msg: &plaintext,
                    aad: &bytes[..crate::core::format::signed_header::AAD_BYTES],
                },
            )
            .map_err(|_| Error::EncryptionError("Audit encryption failed".into()))?;
        bytes.extend_from_slice(&ciphertext);
        bytes.extend_from_slice(&device.sign(&bytes));
        Ok(bytes)
    }
    /// Verify the original outer signature before inspecting algorithms or decrypting.
    pub fn verify_signature(bytes: &[u8]) -> Result<AuditSegmentHeader> {
        if bytes.len() > MAX_AUDIT_SEGMENT_BYTES {
            return Err(Error::Corrupted("Invalid audit container framing".into()));
        }
        let parsed = crate::core::format::signed_header::parse_epoch_header(bytes, AUDIT_MAGIC)?;
        let device = parsed.prefix.signer;
        let signature = crate::core::helpers::try_bytes_into(&bytes[bytes.len() - 64..])?;
        verify_device_signature(&device, &bytes[..bytes.len() - 64], &signature)?;
        Ok(AuditSegmentHeader {
            device,
            seq: parsed.prefix.sequence,
            epoch: parsed.key_epoch,
        })
    }
    /// Decrypt only after signature verification and enforce a closed canonical schema.
    pub fn decode(bytes: &[u8], epoch_key: &[u8; 32]) -> Result<Self> {
        let header = Self::verify_signature(bytes)?;
        let parsed = crate::core::format::signed_header::parse_epoch_header(bytes, AUDIT_MAGIC)?;
        let key = audit_key(epoch_key, header.device);
        let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
            .map_err(|_| Error::EncryptionError("Invalid audit key".into()))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    crate::core::crypto::aead_nonce(
                        &bytes[crate::core::format::signed_header::NONCE],
                    )?,
                    Payload {
                        msg: &bytes[AUDIT_HEADER_BYTES..bytes.len() - 64],
                        aad: &bytes[..crate::core::format::signed_header::AAD_BYTES],
                    },
                )
                .map_err(|_| Error::Corrupted("Audit payload authentication failed".into()))?,
        );
        let p: pb::AuditSegmentPayload = crate::core::wire::decode_message(&plaintext)?;
        if p.encode_to_vec() != *plaintext {
            return Err(Error::Corrupted("Noncanonical audit payload".into()));
        }
        let segment = Self {
            vault_id: parsed.prefix.vault_id,
            header,
            prev: p
                .previous_hash
                .as_ref()
                .map(values::digest_from_proto)
                .transpose()?,
            time_epoch_ms: p.sealed_epoch_ms,
            events: p
                .events
                .into_iter()
                .map(AuditEvent::from_proto)
                .collect::<Result<_>>()?,
        };
        segment.validate()?;
        Ok(segment)
    }
    /// Canonical object name committing to these complete signed bytes.
    pub fn object_name(bytes: &[u8]) -> Result<ObjectName> {
        let header = Self::verify_signature(bytes)?;
        Ok(ObjectName::AuditSegment {
            device: header.device,
            seq: header.seq,
            hash: *blake3::hash(bytes).as_bytes(),
            len: bytes.len() as u64,
        })
    }
}

/// Opaque proof of signature, payload authentication and domain validation.
/// Callers can inspect but cannot replace the authenticated payload or its hash.
#[derive(Clone)]
pub struct VerifiedAuditSegment {
    segment: AuditSegment,
    hash: [u8; 32],
    length_bytes: u64,
}
impl VerifiedAuditSegment {
    pub(in crate::core) fn new(segment: AuditSegment, bytes: &[u8]) -> Self {
        Self {
            segment,
            hash: *blake3::hash(bytes).as_bytes(),
            length_bytes: bytes.len() as u64,
        }
    }
    /// Exact immutable identity of the authenticated original bytes.
    pub fn object_name(&self) -> ObjectName {
        ObjectName::AuditSegment {
            device: self.segment.header.device,
            seq: self.segment.header.seq,
            hash: self.hash,
            len: self.length_bytes,
        }
    }
    /// Authenticated read-only payload.
    pub fn segment(&self) -> &AuditSegment {
        &self.segment
    }
}
/// Bounded chain verification for a query, including event replay detection.
pub struct AuditChain {
    vault: VaultId,
    device: DeviceId,
    next_segment: u64,
    prev: Option<[u8; 32]>,
    last_event: Option<u64>,
    event_ids: BTreeSet<AuditId>,
    max_events: usize,
}
impl AuditChain {
    /// Start at genesis. A missing retained prefix requires an explicit external anchor.
    pub fn new(vault: VaultId, device: DeviceId, max_events: usize) -> Result<Self> {
        if !(1..=1_000_000).contains(&max_events) {
            return Err(Error::InvalidConfig(
                "Invalid audit query event budget".into(),
            ));
        }
        Ok(Self {
            vault,
            device,
            next_segment: 1,
            prev: None,
            last_event: None,
            event_ids: BTreeSet::new(),
            max_events,
        })
    }
    /// Verify only the explicitly retained suffix, without claiming the missing
    /// prefix was complete or trusted. Query callers must report that boundary.
    pub fn retained_suffix(first: &VerifiedAuditSegment, max_events: usize) -> Result<Self> {
        let segment = first.segment();
        let mut chain = Self::new(segment.vault_id, segment.header.device, max_events)?;
        if segment.header.seq > 1 {
            chain.next_segment = segment.header.seq;
            chain.prev = segment.prev;
            chain.last_event = segment
                .events
                .first()
                .and_then(|e| e.sequence.checked_sub(1));
        }
        Ok(chain)
    }
    /// Admit one already decrypted segment in exact sequence, or reject without advancing.
    pub fn accept(&mut self, bytes: &[u8], epoch_key: &[u8; 32]) -> Result<AuditSegment> {
        self.accept_verified(VerifiedAuditSegment::new(
            AuditSegment::decode(bytes, epoch_key)?,
            bytes,
        ))
    }
    /// Consume a Core-authenticated witness without exposing an epoch key.
    pub fn accept_verified(&mut self, verified: VerifiedAuditSegment) -> Result<AuditSegment> {
        let VerifiedAuditSegment { segment, hash, .. } = verified;
        if segment.vault_id != self.vault
            || segment.header.device != self.device
            || segment.header.seq != self.next_segment
            || segment.prev != self.prev
            || self.event_ids.len().saturating_add(segment.events.len()) > self.max_events
        {
            return Err(Error::Corrupted(
                "Audit chain is missing, reordered, substituted or exceeds the query budget".into(),
            ));
        }
        let mut last = self.last_event;
        for event in &segment.events {
            if last.is_some_and(|n| n.checked_add(1) != Some(event.sequence))
                || (last.is_none() && event.sequence != 1)
                || self.event_ids.contains(&event.event_id)
            {
                return Err(Error::Corrupted(
                    "Audit event chain contains a gap or replay".into(),
                ));
            }
            last = Some(event.sequence);
        }
        self.next_segment = self
            .next_segment
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Audit segment sequence overflow".into()))?;
        self.prev = Some(hash);
        self.last_event = last;
        self.event_ids
            .extend(segment.events.iter().map(|e| e.event_id));
        Ok(segment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::audit::{AuditActor, AuditOperation};
    fn sample(device: &DeviceKey, sequence: u64) -> Result<AuditEvent> {
        let mut event = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Read,
            42,
        )?;
        event.sequence = sequence;
        event.event_id = AuditId([sequence as u8; 16]);
        event.operation_id = AuditId([7; 16]);
        Ok(event)
    }
    fn segment(
        device: &DeviceKey,
        seq: u64,
        prev: Option<[u8; 32]>,
        event_sequence: u64,
    ) -> Result<AuditSegment> {
        Ok(AuditSegment {
            vault_id: VaultId([3; 16]),
            header: AuditSegmentHeader {
                device: device.device_id(),
                seq,
                epoch: KeyEpoch([4; 32]),
            },
            prev,
            time_epoch_ms: 42,
            events: vec![sample(device, event_sequence)?],
        })
    }
    #[test]
    fn signed_audit_chain_rejects_tampering_reorder_replay_wrong_epoch_and_domain() -> Result<()> {
        let device = DeviceKey::from_seed(&[1; 32])?;
        let first = segment(&device, 1, None, 1)?.encode_with_nonce(&[2; 32], &device, [5; 24])?;
        assert_eq!(&first[..8], b"CFSAUDT\n");
        let name = AuditSegment::object_name(&first)?;
        assert!(name.to_string().starts_with("a/") && !name.to_string().starts_with("a/ed25519-"));
        assert_eq!(ObjectName::parse_checked(&name.to_string())?, name);
        let decoded = AuditSegment::decode(&first, &[2; 32])?;
        assert_eq!(decoded.events[0].event_id, AuditId([1; 16]));
        assert!(AuditSegment::decode(&first, &[9; 32]).is_err());
        assert_ne!(
            *audit_key(&[2; 32], device.device_id()),
            *crate::core::index::segment::index_key(&[2; 32])
        );
        assert_ne!(
            *audit_key(&[2; 32], device.device_id()),
            *audit_key(&[2; 32], DeviceId([9; 32]))
        );
        let mut substituted = first.clone();
        substituted[..8].copy_from_slice(b"CFSSEGM\n");
        assert!(crate::core::index::segment::decode(&substituted, &[2; 32]).is_err());
        for at in [
            8,
            12,
            16,
            48,
            56,
            60,
            64,
            68,
            100,
            104,
            128,
            first.len() - 1,
        ] {
            let mut bad = first.clone();
            bad[at] ^= 1;
            assert!(AuditSegment::decode(&bad, &[2; 32]).is_err());
        }
        let second = segment(&device, 2, Some(*blake3::hash(&first).as_bytes()), 2)?
            .encode(&[2; 32], &device)?;
        let mut chain = AuditChain::new(VaultId([3; 16]), device.device_id(), 8)?;
        assert!(chain.accept(&second, &[2; 32]).is_err());
        chain.accept(&first, &[2; 32])?;
        assert!(chain.accept(&first, &[2; 32]).is_err());
        chain.accept(&second, &[2; 32])?;
        let wrongprev = segment(&device, 3, Some([0; 32]), 3)?.encode(&[2; 32], &device)?;
        assert!(chain.accept(&wrongprev, &[2; 32]).is_err());
        let mut repeated = segment(&device, 3, Some(*blake3::hash(&second).as_bytes()), 3)?;
        repeated.events[0].event_id = AuditId([1; 16]);
        assert!(
            chain
                .accept(&repeated.encode(&[2; 32], &device)?, &[2; 32])
                .is_err()
        );
        let mut bounded = AuditChain::new(VaultId([3; 16]), device.device_id(), 1)?;
        bounded.accept(&first, &[2; 32])?;
        assert!(bounded.accept(&second, &[2; 32]).is_err());
        Ok(())
    }
    #[test]
    fn audit_payload_is_closed_bounded_and_actor_assurance_is_not_caller_text() -> Result<()> {
        let device = DeviceKey::from_seed(&[1; 32])?;
        let event = sample(&device, 1)?;
        let canonical = event.encode_wire()?;
        let mut unknown = canonical.clone();
        unknown.extend_from_slice(&[0xa0, 0x06, 1]);
        assert!(AuditEvent::decode_wire(&unknown).is_err());
        let mut p = event.to_proto();
        p.operation = 999;
        assert!(AuditEvent::decode_wire(&p.encode_to_vec()).is_err());
        let mut invalid = event.clone();
        invalid.actor.application_id = Some("secret/path?token=CANARY".into());
        assert!(invalid.encode_wire().is_err());
        invalid = event;
        invalid.actor.identity_assurance = super::super::AuditIdentityAssurance::Authenticated;
        assert!(invalid.encode_wire().is_err());
        assert!(!String::from_utf8_lossy(&canonical).contains("operation_id"));
        Ok(())
    }
}
