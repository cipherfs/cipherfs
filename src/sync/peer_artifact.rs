//! Bounded transport fragments for original authenticated peer artifacts.
//! Fragment hashes establish transfer integrity only; Core grants authority.

use cipherfs::core::{Error, LogicalArtifactLimits, Result};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};

// Distinct transport framing, never a Core signed protobuf or an object name.
const MAGIC: &[u8; 8] = b"CFSFRAG\n";
// The 36-byte per-part descriptor counts against the physical frame cap.
const PART_SIZE_BYTES: usize = 1024 * 1024;
const PART_DESCRIPTOR_SIZE_BYTES: usize = 4 + 32;
const MAX_PARTS_COUNT: usize = 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(1);
const MIN_SEGMENT_SIZE_BYTES: usize =
    cipherfs::core::index::segment::SEGMENT_HEADER_BYTES + 16 + 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::sync) enum ArtifactKind {
    AuthorityProof = 1,
    PairApproval = 2,
}

#[derive(Clone, Copy)]
pub(in crate::sync) struct TransferLimits {
    pub(in crate::sync) logical: LogicalArtifactLimits,
    pub(in crate::sync) absolute_timeout: Duration,
}

impl TransferLimits {
    fn deadline(self) -> Result<Instant> {
        if self.absolute_timeout.is_zero()
            || !within_physical_limit(PART_SIZE_BYTES + PART_DESCRIPTOR_SIZE_BYTES)
        {
            return Err(Error::InvalidConfig("Invalid peer artifact limits".into()));
        }
        Instant::now()
            .checked_add(self.absolute_timeout)
            .ok_or_else(|| Error::InvalidConfig("Invalid peer artifact deadline".into()))
    }

    fn shape(self, size_bytes: u64, count: u32, part_size_bytes: u32) -> Result<usize> {
        let size_bytes = usize::try_from(size_bytes).map_err(|_| malformed())?;
        if size_bytes == 0
            || size_bytes > self.logical.max_wire_size_bytes()
            || part_size_bytes as usize != PART_SIZE_BYTES
        {
            return Err(malformed());
        }
        let expected_count = size_bytes
            .checked_add(PART_SIZE_BYTES - 1)
            .ok_or_else(malformed)?
            / PART_SIZE_BYTES;
        if expected_count > MAX_PARTS_COUNT || count as usize != expected_count {
            return Err(malformed());
        }
        Ok(size_bytes)
    }
}

fn malformed() -> Error {
    Error::Corrupted("Invalid peer artifact framing".into())
}
// Compare local allocation sizes with the physical cap in its original u64
// type. A non-representable host size fails closed rather than truncating.
fn within_physical_limit(size_bytes: usize) -> bool {
    u64::try_from(size_bytes)
        .is_ok_and(|size_bytes| size_bytes <= crate::sync::MAX_OBJECT_SIZE_BYTES)
}
fn allocation() -> Error {
    Error::Unsupported("Cannot reserve peer artifact memory".into())
}
fn deadline_error() -> Error {
    Error::NetworkError("Peer artifact absolute deadline expired".into())
}
fn idle_error() -> Error {
    Error::NetworkError("Peer artifact made no progress".into())
}

async fn read_exact<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> Result<()> {
    while !bytes.is_empty() {
        let count = timeout_at(deadline, timeout(IDLE_TIMEOUT, reader.read(bytes)))
            .await
            .map_err(|_| deadline_error())?
            .map_err(|_| idle_error())?
            .map_err(|_| Error::NetworkError("Peer artifact read failed".into()))?;
        if count == 0 {
            return Err(Error::NetworkError("Peer artifact is incomplete".into()));
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

async fn write_all<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut bytes: &[u8],
    deadline: Instant,
) -> Result<()> {
    while !bytes.is_empty() {
        let length_bytes = bytes.len().min(64 * 1024);
        let count = timeout_at(
            deadline,
            timeout(IDLE_TIMEOUT, writer.write(&bytes[..length_bytes])),
        )
        .await
        .map_err(|_| deadline_error())?
        .map_err(|_| idle_error())?
        .map_err(|_| Error::NetworkError("Peer artifact write failed".into()))?;
        if count == 0 {
            return Err(Error::NetworkError("Peer artifact made no progress".into()));
        }
        bytes = &bytes[count..];
    }
    Ok(())
}

/// Header budgets and canonical part count are checked before any reservation.
/// A remote digest is a checksum, never authenticated membership or coverage.
pub(in crate::sync) async fn receive<R: AsyncRead + Unpin>(
    reader: &mut R,
    kind: ArtifactKind,
    limits: TransferLimits,
) -> Result<Vec<u8>> {
    receive_inner(reader, kind, limits, false).await
}

/// Pairing approval preparation may precede the first byte after SAS consent.
/// That wait shares the original absolute deadline; the first byte activates
/// the unchanged idle bound for every remaining header, part and EOF read.
pub(in crate::sync) async fn receive_pair_approval<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: TransferLimits,
) -> Result<Vec<u8>> {
    receive_inner(reader, ArtifactKind::PairApproval, limits, true).await
}

async fn receive_inner<R: AsyncRead + Unpin>(
    reader: &mut R,
    kind: ArtifactKind,
    limits: TransferLimits,
    wait_for_preparation: bool,
) -> Result<Vec<u8>> {
    let deadline = limits.deadline()?;
    let mut header = [0u8; 57];
    if wait_for_preparation {
        let count = timeout_at(deadline, reader.read(&mut header[..1]))
            .await
            .map_err(|_| deadline_error())?
            .map_err(|_| Error::NetworkError("Peer artifact read failed".into()))?;
        if count == 0 {
            return Err(Error::NetworkError("Peer artifact is incomplete".into()));
        }
        read_exact(reader, &mut header[1..], deadline).await?;
    } else {
        read_exact(reader, &mut header, deadline).await?;
    }
    if &header[..8] != MAGIC || header[8] != kind as u8 {
        return Err(malformed());
    }
    let size_bytes = limits.shape(
        u64::from_be_bytes(header[9..17].try_into().map_err(|_| malformed())?),
        u32::from_be_bytes(header[17..21].try_into().map_err(|_| malformed())?),
        u32::from_be_bytes(header[21..25].try_into().map_err(|_| malformed())?),
    )?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(size_bytes)
        .map_err(|_| allocation())?;
    while output.len() < size_bytes {
        let mut descriptor = [0u8; PART_DESCRIPTOR_SIZE_BYTES];
        read_exact(reader, &mut descriptor, deadline).await?;
        let length_bytes =
            u32::from_be_bytes(descriptor[..4].try_into().map_err(|_| malformed())?) as usize;
        let expected_bytes = PART_SIZE_BYTES.min(size_bytes - output.len());
        if length_bytes != expected_bytes {
            return Err(malformed());
        }
        let start_bytes = output.len();
        let end_bytes = start_bytes
            .checked_add(length_bytes)
            .filter(|end| *end <= size_bytes)
            .ok_or_else(malformed)?;
        output.resize(end_bytes, 0);
        read_exact(reader, &mut output[start_bytes..end_bytes], deadline).await?;
        if blake3::hash(&output[start_bytes..end_bytes]).as_bytes() != &descriptor[4..] {
            return Err(malformed());
        }
    }
    if blake3::hash(&output).as_bytes() != &header[25..] {
        return Err(malformed());
    }
    let mut extra = [0u8; 1];
    let count = timeout_at(deadline, timeout(IDLE_TIMEOUT, reader.read(&mut extra)))
        .await
        .map_err(|_| deadline_error())?
        .map_err(|_| idle_error())?
        .map_err(|_| Error::NetworkError("Peer artifact read failed".into()))?;
    if count != 0 {
        return Err(malformed());
    }
    Ok(output)
}

/// No authenticated byte is normalized, projected, signed again or decrypted.
pub(in crate::sync) async fn send<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: ArtifactKind,
    bytes: &[u8],
    limits: TransferLimits,
) -> Result<()> {
    let deadline = limits.deadline()?;
    let count = bytes
        .len()
        .checked_add(PART_SIZE_BYTES - 1)
        .ok_or_else(malformed)?
        / PART_SIZE_BYTES;
    let count = u32::try_from(count).map_err(|_| malformed())?;
    limits.shape(bytes.len() as u64, count, PART_SIZE_BYTES as u32)?;
    let mut header = [0u8; 57];
    header[..8].copy_from_slice(MAGIC);
    header[8] = kind as u8;
    header[9..17].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
    header[17..21].copy_from_slice(&count.to_be_bytes());
    header[21..25].copy_from_slice(&(PART_SIZE_BYTES as u32).to_be_bytes());
    header[25..].copy_from_slice(blake3::hash(bytes).as_bytes());
    write_all(writer, &header, deadline).await?;
    for part in bytes.chunks(PART_SIZE_BYTES) {
        write_all(writer, &(part.len() as u32).to_be_bytes(), deadline).await?;
        write_all(writer, blake3::hash(part).as_bytes(), deadline).await?;
        write_all(writer, part, deadline).await?;
    }
    Ok(())
}

/// Preserve the original authority framing and original signed segment bytes.
pub(in crate::sync) fn encode_proof(
    proof: &[Vec<u8>],
    limits: LogicalArtifactLimits,
) -> Result<Vec<u8>> {
    let raw_size_bytes = proof.iter().try_fold(0usize, |size, bytes| {
        if bytes.len() < MIN_SEGMENT_SIZE_BYTES || !within_physical_limit(bytes.len()) {
            return Err(malformed());
        }
        size.checked_add(bytes.len()).ok_or_else(malformed)
    })?;
    if proof.is_empty()
        || proof.len() > limits.max_entries_count()
        || proof.len() > raw_size_bytes / MIN_SEGMENT_SIZE_BYTES
    {
        return Err(malformed());
    }
    let count = u32::try_from(proof.len()).map_err(|_| malformed())?;
    let size_bytes = proof
        .len()
        .checked_mul(4)
        .and_then(|n| n.checked_add(12))
        .and_then(|n| n.checked_add(raw_size_bytes))
        .ok_or_else(malformed)?;
    if size_bytes > limits.max_wire_size_bytes() {
        return Err(malformed());
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(size_bytes)
        .map_err(|_| allocation())?;
    output.extend_from_slice(&(raw_size_bytes as u64).to_be_bytes());
    output.extend_from_slice(&count.to_be_bytes());
    for bytes in proof {
        let length_bytes = u32::try_from(bytes.len()).map_err(|_| malformed())?;
        output.extend_from_slice(&length_bytes.to_be_bytes());
        output.extend_from_slice(bytes);
    }
    Ok(output)
}

/// Preflight every count/length before allocating or copying individual segments.
pub(in crate::sync) fn decode_proof(
    bytes: &[u8],
    limits: LogicalArtifactLimits,
) -> Result<Vec<Vec<u8>>> {
    if bytes.len() > limits.max_wire_size_bytes() || bytes.len() < 12 {
        return Err(malformed());
    }
    let raw_size_bytes = usize::try_from(u64::from_be_bytes(
        bytes[..8].try_into().map_err(|_| malformed())?,
    ))
    .map_err(|_| malformed())?;
    let count = u32::from_be_bytes(bytes[8..12].try_into().map_err(|_| malformed())?) as usize;
    let framed_size_bytes = count
        .checked_mul(4)
        .and_then(|n| n.checked_add(12))
        .and_then(|n| n.checked_add(raw_size_bytes))
        .ok_or_else(malformed)?;
    if count == 0
        || count > limits.max_entries_count()
        || count > raw_size_bytes / MIN_SEGMENT_SIZE_BYTES
        || framed_size_bytes != bytes.len()
    {
        return Err(malformed());
    }
    let mut cursor = &bytes[12..];
    for _ in 0..count {
        let header = cursor.get(..4).ok_or_else(malformed)?;
        let length_bytes = u32::from_be_bytes(header.try_into().map_err(|_| malformed())?) as usize;
        if length_bytes < MIN_SEGMENT_SIZE_BYTES || !within_physical_limit(length_bytes) {
            return Err(malformed());
        }
        cursor = cursor
            .get(4..)
            .and_then(|tail| tail.get(length_bytes..))
            .ok_or_else(malformed)?;
    }
    if !cursor.is_empty() {
        return Err(malformed());
    }
    let mut proof = Vec::new();
    proof.try_reserve_exact(count).map_err(|_| allocation())?;
    cursor = &bytes[12..];
    for _ in 0..count {
        let length_bytes =
            u32::from_be_bytes(cursor[..4].try_into().map_err(|_| malformed())?) as usize;
        cursor = &cursor[4..];
        let mut segment = Vec::new();
        segment
            .try_reserve_exact(length_bytes)
            .map_err(|_| allocation())?;
        segment.extend_from_slice(&cursor[..length_bytes]);
        proof.push(segment);
        cursor = &cursor[length_bytes..];
    }
    Ok(proof)
}

#[cfg(test)]
#[path = "peer_artifact_tests.rs"]
mod artifact_tests;
