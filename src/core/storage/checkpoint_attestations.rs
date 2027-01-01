//! Permanent original signed approvals and their point index; no state admission.

use super::metadata_store::{Table, TxRead, WriteTx, segment_key};
use crate::core::index::{CheckpointAttestation, DeviceId, IndexRecord, SegmentRef, segment};
use crate::core::wire::{WireValue, index as values, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const PREFIX: &[u8] = b"checkpoint-attestation-proof/v1/";
pub(in crate::core) const ORIGINAL: &[u8] = b"checkpoint-attestation-original/v1/";
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn key(hash: [u8; 32], author: DeviceId) -> Vec<u8> {
    [PREFIX, &hash, &author.0].concat()
}
pub(in crate::core) struct Proof(pub pb::LocalCheckpointAttestationProof);
impl WireValue for Proof {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > segment::MAX_SEGMENT_BYTES {
            return Err(invalid("Attestation proof exceeds bound"));
        }
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical attestation proof"));
        }
        Ok(value)
    }
}
pub(in crate::core) fn record(
    tx: &WriteTx<'_>,
    source: &crate::core::index::causal_source::CausalSource<'_>,
    ordinal: u32,
    record_body: &crate::core::wire::HashedBytes,
    value: &CheckpointAttestation,
) -> Result<()> {
    value.to_proto(source.device)?;
    let source_key = segment_key(&source.device, source.seq);
    let meta = tx
        .segment_meta(&source.device, source.seq)?
        .ok_or_else(|| invalid("Attestation source metadata absent"))?;
    let bytes = tx
        .get_plain::<Vec<u8>>(Table::Segments, &source_key)?
        .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &source_key)?)
        .or(tx.get_sealed::<Vec<u8>>(Table::Settings, &[ORIGINAL, source_key.as_slice()].concat())?)
        .ok_or_else(|| invalid("Attestation signed original absent"))?;
    if segment::segment_hash(&bytes) != meta.hash {
        return Err(invalid("Attestation signed original hash differs"));
    }
    let archive_key = [ORIGINAL, source_key.as_slice()].concat();
    if let Some(old) = tx.get_sealed::<Vec<u8>>(Table::Settings, &archive_key)? {
        if old != bytes {
            return Err(invalid("Attestation original would change"));
        }
    } else {
        tx.put_sealed(Table::Settings, &archive_key, &bytes)?;
    }
    let index_key = key(value.manifest_hash, source.device);
    if tx
        .get_sealed::<Proof>(Table::Settings, &index_key)?
        .is_none()
    {
        tx.put_sealed(
            Table::Settings,
            &index_key,
            &Proof(pb::LocalCheckpointAttestationProof {
                source: values::segment_ref_to_proto(&SegmentRef {
                    device: source.device,
                    seq: source.seq,
                    hash: meta.hash,
                })
                .encode_to_vec(),
                ordinal,
                record_body: record_body.body().to_vec(),
            }),
        )?;
    }
    Ok(())
}
pub(in crate::core) fn read(
    tx: &impl TxRead,
    hash: [u8; 32],
    author: DeviceId,
) -> Result<Option<(SegmentRef, Proof, Vec<u8>)>> {
    let Some(proof) = tx.get_sealed::<Proof>(Table::Settings, &key(hash, author))? else {
        return Ok(None);
    };
    let p = crate::core::wire::decode_message(&proof.0.source)?;
    let reference = values::segment_ref_from_proto(&p)?;
    if values::segment_ref_to_proto(&reference).encode_to_vec() != proof.0.source {
        return Err(invalid("Noncanonical attestation carrier reference"));
    }
    let bytes = tx
        .get_sealed::<Vec<u8>>(
            Table::Settings,
            &[
                ORIGINAL,
                segment_key(&reference.device, reference.seq).as_slice(),
            ]
            .concat(),
        )?
        .ok_or_else(|| invalid("Permanent attestation original missing"))?;
    let header = segment::verify_signature(&bytes)?;
    if reference.device != author
        || reference.seq == 0
        || header.device != author
        || header.seq != reference.seq
        || segment::segment_hash(&bytes) != reference.hash
        || tx.segment_hash(&author, reference.seq)? != Some(reference.hash)
    {
        return Err(invalid(
            "Attestation index differs from permanent signed chain",
        ));
    }
    let body = crate::core::wire::HashedBytes::new(proof.0.record_body.clone());
    if !matches!(crate::core::index::decode_record_body(&body, author)?, IndexRecord::CheckpointAttestation(v) if v.manifest_hash == hash)
    {
        return Err(invalid("Attestation index names another record"));
    }
    Ok(Some((reference, proof, bytes)))
}
