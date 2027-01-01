//! Index segment containers (`CFSSCTR\n`): consecutive signed segments of one
//! author concatenated into one store object or one appendable tail file.
//!
//! Bytes: magic, `u32be(1)`, then repeated `u32be(length)` followed by one
//! complete `CFSSEGM\n` segment. The segments keep their own signatures, so a
//! container adds no authority and can be split or merged without re-signing.

use super::ids::DeviceId;
use super::segment::{self, MAX_SEGMENT_BYTES, SEGMENT_HEADER_BYTES};
use crate::core::crypto::SIGNATURE_BYTES;
use crate::core::{Error, Result};

/// Container magic.
pub const CONTAINER_MAGIC: &[u8; 8] = b"CFSSCTR\n";
/// Container magic plus format number.
pub const CONTAINER_HEADER_BYTES: usize = 12;
/// Largest container file.
pub const CONTAINER_MAX_BYTES: usize = 33_554_432;
/// Most segments of one container.
pub const CONTAINER_MAX_SEGMENTS_COUNT: usize = 4096;
const CONTAINER_FORMAT: u32 = 1;
const LENGTH_PREFIX_BYTES: usize = 4;
/// AEAD tag length of a segment.
const SEGMENT_TAG_BYTES: usize = 16;
const MIN_SEGMENT_BYTES: usize = SEGMENT_HEADER_BYTES + SEGMENT_TAG_BYTES + SIGNATURE_BYTES;

/// One verified segment inside a container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Author of the segment.
    pub device: DeviceId,
    /// Sequence number of the segment.
    pub seq: u64,
    /// Offset of the segment bytes in the container.
    pub offset: usize,
    /// Length of the segment bytes.
    pub len: usize,
    /// BLAKE3 of the segment bytes.
    pub hash: [u8; 32],
    /// Authenticated format number of the segment; judging it is left to import.
    pub format: u32,
    /// Authenticated payload AEAD identifier, retained without narrowing.
    pub aead_algorithm: u32,
    /// Authenticated epoch hash identifier, retained without narrowing.
    pub epoch_hash_algorithm: u32,
    /// The framing and outer signature are valid, but this build cannot interpret the payload.
    pub unsupported: bool,
}

/// What follows the last valid entry of a scanned file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Residue {
    /// The file ends exactly after the last valid entry.
    None,
    /// An unfinished write; everything after the valid entries may be cut.
    Torn,
    /// Bytes that no interrupted append can produce.
    Corrupt,
}

/// Result of [`scan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    /// Valid leading entries.
    pub entries: Vec<Entry>,
    /// Length of the file prefix made only of the header and valid entries.
    pub valid_len: usize,
    /// State of the bytes after `valid_len`.
    pub residue: Residue,
}

impl Scan {
    /// The segment bytes of `entry` inside the scanned `bytes`.
    pub fn segment<'a>(&self, bytes: &'a [u8], entry: &Entry) -> &'a [u8] {
        &bytes[entry.offset..entry.offset + entry.len]
    }
}

/// The 12 header bytes.
pub fn header() -> [u8; CONTAINER_HEADER_BYTES] {
    let mut out = [0u8; CONTAINER_HEADER_BYTES];
    out[..8].copy_from_slice(CONTAINER_MAGIC);
    out[8..].copy_from_slice(&CONTAINER_FORMAT.to_be_bytes());
    out
}

/// Append one length-prefixed segment.
pub fn append_entry(out: &mut Vec<u8>, segment: &[u8]) {
    out.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    out.extend_from_slice(segment);
}

/// Build a sealed container; the result satisfies [`decode_sealed`].
pub fn encode(segments: &[&[u8]]) -> Result<Vec<u8>> {
    let total = segments
        .iter()
        .map(|segment| LENGTH_PREFIX_BYTES + segment.len())
        .sum::<usize>();
    if segments.is_empty() || CONTAINER_HEADER_BYTES + total > CONTAINER_MAX_BYTES {
        return Err(Error::Corrupted("Invalid container size".into()));
    }
    // `encode` only handles segments this build imported, so it keeps the
    // format gate that the reader-side scan leaves to import.
    for segment in segments {
        segment::verify_signature(segment)?;
    }
    let mut out = Vec::with_capacity(CONTAINER_HEADER_BYTES + total);
    out.extend_from_slice(&header());
    for segment in segments {
        append_entry(&mut out, segment);
    }
    decode_sealed(&out)?;
    Ok(out)
}

fn is_header_prefix(bytes: &[u8]) -> bool {
    header().starts_with(bytes)
}

/// Scan a container or tail file. A file whose header is wrong is an error;
/// everything after the header is classified by [`Residue`].
pub fn scan(bytes: &[u8]) -> Result<Scan> {
    let mut entries: Vec<Entry> = Vec::new();
    if bytes.len() < CONTAINER_HEADER_BYTES {
        if !is_header_prefix(bytes) {
            return Err(Error::Corrupted("Invalid container header".into()));
        }
        return Ok(Scan {
            entries,
            valid_len: 0,
            residue: if bytes.is_empty() {
                Residue::None
            } else {
                Residue::Torn
            },
        });
    }
    if bytes[..8] != CONTAINER_MAGIC[..] {
        return Err(Error::Corrupted("Invalid container header".into()));
    }
    let format = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    crate::core::wire::require_container_version(format, CONTAINER_FORMAT, "index container")?;
    let mut pos = CONTAINER_HEADER_BYTES;
    let finish = |entries, valid_len, residue| {
        Ok(Scan {
            entries,
            valid_len,
            residue,
        })
    };
    loop {
        let rest = &bytes[pos..];
        if rest.is_empty() {
            return finish(entries, pos, Residue::None);
        }
        if rest.len() < LENGTH_PREFIX_BYTES {
            return finish(entries, pos, Residue::Torn);
        }
        let length = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let after = rest.len() - LENGTH_PREFIX_BYTES;
        if length > after {
            return finish(entries, pos, Residue::Torn);
        }
        if !(MIN_SEGMENT_BYTES..=MAX_SEGMENT_BYTES).contains(&length) {
            // Preallocated zeros are a torn write; any other out-of-range
            // length cannot come from an interrupted append.
            let residue = if rest.iter().all(|byte| *byte == 0) {
                Residue::Torn
            } else {
                Residue::Corrupt
            };
            return finish(entries, pos, residue);
        }
        let start = pos + LENGTH_PREFIX_BYTES;
        let segment_bytes = &bytes[start..start + length];
        let last = start + length == bytes.len();
        let raw_header = match segment::authenticated_raw_header(segment_bytes) {
            Ok(header) => header,
            Err(_) => {
                // Unknown outer signing schemes or format 0 cannot establish an
                // interrupted write: never make them repairable residue.
                if segment_bytes.len() >= crate::core::format::signed_header::PREFIX_BYTES
                    && &segment_bytes[..8] == crate::core::format::signed_header::SEGMENT_MAGIC
                {
                    let claimed_format = u32::from_be_bytes([
                        segment_bytes[8],
                        segment_bytes[9],
                        segment_bytes[10],
                        segment_bytes[11],
                    ]);
                    let claimed_signer_type = u32::from_be_bytes([
                        segment_bytes[28],
                        segment_bytes[29],
                        segment_bytes[30],
                        segment_bytes[31],
                    ]);
                    let claimed_sig_alg = u32::from_be_bytes([
                        segment_bytes[72],
                        segment_bytes[73],
                        segment_bytes[74],
                        segment_bytes[75],
                    ]);
                    if claimed_format == 0
                        || claimed_signer_type
                            != crate::core::crypto::PublicKeyAlgorithm::Ed25519.id()
                        || claimed_sig_alg != crate::core::crypto::SignatureAlgorithm::Ed25519.id()
                    {
                        return finish(entries, pos, Residue::Corrupt);
                    }
                }
                let residue = if last {
                    Residue::Torn
                } else {
                    Residue::Corrupt
                };
                return finish(entries, pos, residue);
            }
        };
        let unknown_payload_algorithm =
            crate::core::crypto::EncryptionAlgorithm::try_from(raw_header.aead_algorithm).is_err()
                || crate::core::crypto::HashAlgorithm::try_from(raw_header.epoch_hash_algorithm)
                    .is_err();
        if raw_header.format == 0
            || (crate::core::wire::has_segment_decoder(raw_header.format)
                && unknown_payload_algorithm)
        {
            return finish(entries, pos, Residue::Corrupt);
        }
        if let Some(previous) = entries.last() {
            if raw_header.device != previous.device
                || previous.seq.checked_add(1) != Some(raw_header.seq)
            {
                return finish(entries, pos, Residue::Corrupt);
            }
        }
        entries.push(Entry {
            device: raw_header.device,
            seq: raw_header.seq,
            offset: start,
            len: length,
            hash: segment::segment_hash(segment_bytes),
            format: raw_header.format,
            aead_algorithm: raw_header.aead_algorithm,
            epoch_hash_algorithm: raw_header.epoch_hash_algorithm,
            unsupported: !crate::core::wire::has_segment_decoder(raw_header.format)
                || crate::core::crypto::EncryptionAlgorithm::try_from(raw_header.aead_algorithm)
                    .is_err()
                || crate::core::crypto::HashAlgorithm::try_from(raw_header.epoch_hash_algorithm)
                    .is_err(),
        });
        pos = start + length;
    }
}

/// Entries of a complete sealed container; anything else is an error.
pub fn decode_sealed(bytes: &[u8]) -> Result<Vec<Entry>> {
    if bytes.len() > CONTAINER_MAX_BYTES {
        return Err(Error::Corrupted("Container is too large".into()));
    }
    let scanned = scan(bytes)?;
    if scanned.residue != Residue::None
        || scanned.entries.is_empty()
        || scanned.entries.len() > CONTAINER_MAX_SEGMENTS_COUNT
    {
        return Err(Error::Corrupted("Invalid sealed container".into()));
    }
    Ok(scanned.entries)
}

/// Extract the exact signed segment from an authenticated immutable container.
pub(crate) fn archived_original(
    name: super::ObjectName,
    bytes: &[u8],
    reference: super::SegmentRef,
) -> Result<Option<Vec<u8>>> {
    if !name.matches_payload(bytes) {
        return Ok(None);
    }
    for entry in decode_sealed(bytes)? {
        if entry.device == reference.device
            && entry.seq == reference.seq
            && entry.hash == reference.hash
        {
            return Ok(Some(bytes[entry.offset..entry.offset + entry.len].to_vec()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::super::ids::{KeyEpoch, VaultId};
    use super::super::segment::{Segment, SegmentCausality, encode as encode_segment, index_key};
    use super::super::{SourceBase, encode_record_bodies};
    use super::*;
    use crate::core::crypto::DeviceKey;

    fn segment_bytes(key: &DeviceKey, seq: u64) -> Vec<u8> {
        let records = vec![];
        let segment = Segment {
            causality: SegmentCausality {
                base: SourceBase::Anchor([7; 32]),
                ..Default::default()
            },
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            vault_id: VaultId([7; 16]),
            device: key.device_id(),
            seq,
            prev: None,
            epoch: KeyEpoch::for_key(&[3; 32]),
            time_ms: seq,
            batch: None,
            record_commits: Vec::new(),
            record_bodies: encode_record_bodies(&records, key.device_id()).unwrap(),
            records,
        };
        encode_segment(&segment, &index_key(&[3; 32]), key).unwrap()
    }

    fn key(seed: u8) -> DeviceKey {
        DeviceKey::from_seed(&[seed; 32]).unwrap()
    }

    fn chain(count: u64) -> Vec<Vec<u8>> {
        let key = key(1);
        (1..=count).map(|seq| segment_bytes(&key, seq)).collect()
    }

    fn container_of(segments: &[Vec<u8>]) -> Vec<u8> {
        let refs: Vec<&[u8]> = segments.iter().map(Vec::as_slice).collect();
        encode(&refs).unwrap()
    }

    #[test]
    fn empty_file_has_no_residue_and_a_header_prefix_is_torn() {
        let scanned = scan(&[]).unwrap();
        assert_eq!(
            (scanned.entries.len(), scanned.valid_len, scanned.residue),
            (0, 0, Residue::None)
        );
        for len in 1..CONTAINER_HEADER_BYTES {
            let scanned = scan(&header()[..len]).unwrap();
            assert_eq!(
                (scanned.entries.len(), scanned.valid_len, scanned.residue),
                (0, 0, Residue::Torn)
            );
        }
        let scanned = scan(&header()).unwrap();
        assert_eq!(
            (scanned.entries.len(), scanned.valid_len, scanned.residue),
            (0, CONTAINER_HEADER_BYTES, Residue::None)
        );
    }

    #[test]
    fn a_wrong_header_is_an_error() {
        assert!(scan(b"x").is_err());
        assert!(scan(&[0u8; 11]).is_err());
        let mut wrong = header().to_vec();
        wrong[11] = 2;
        assert!(scan(&wrong).is_err());
        let mut wrong = header().to_vec();
        wrong[0] = b'X';
        wrong.extend_from_slice(&[0; 40]);
        assert!(scan(&wrong).is_err());
    }

    #[test]
    fn container_format_zero_is_corrupt() {
        let mut wire = header().to_vec();
        wire[8..12].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(scan(&wire), Err(Error::Corrupted(_))));
    }

    #[test]
    fn a_short_or_overlong_tail_is_torn() {
        let segments = chain(2);
        let sealed = container_of(&segments);
        let first_end = CONTAINER_HEADER_BYTES + 4 + segments[0].len();
        for extra in 1..4 {
            let mut bytes = sealed.clone();
            bytes.extend(std::iter::repeat(9).take(extra));
            let scanned = scan(&bytes).unwrap();
            assert_eq!(scanned.entries.len(), 2);
            assert_eq!(scanned.valid_len, sealed.len());
            assert_eq!(scanned.residue, Residue::Torn);
        }
        let mut bytes = sealed[..first_end].to_vec();
        bytes.extend_from_slice(&(segments[1].len() as u32).to_be_bytes());
        bytes.extend_from_slice(&segments[1][..10]);
        let scanned = scan(&bytes).unwrap();
        assert_eq!(scanned.entries.len(), 1);
        assert_eq!(scanned.valid_len, first_end);
        assert_eq!(scanned.residue, Residue::Torn);
    }

    #[test]
    fn an_out_of_range_length_is_torn_over_zeros_and_corrupt_otherwise() {
        let segments = chain(1);
        let sealed = container_of(&segments);
        for length in [0u32, 5, (MIN_SEGMENT_BYTES - 1) as u32] {
            let mut zeros = sealed.clone();
            zeros.extend_from_slice(&length.to_be_bytes());
            zeros.extend(std::iter::repeat(0).take(MIN_SEGMENT_BYTES));
            if length == 0 {
                assert_eq!(scan(&zeros).unwrap().residue, Residue::Torn);
            }
            let mut other = sealed.clone();
            other.extend_from_slice(&length.to_be_bytes());
            other.extend(std::iter::repeat(7).take(MIN_SEGMENT_BYTES));
            let scanned = scan(&other).unwrap();
            assert_eq!(scanned.entries.len(), 1);
            assert_eq!(scanned.valid_len, sealed.len());
            assert_eq!(scanned.residue, Residue::Corrupt);
        }
    }

    #[test]
    fn a_failed_signature_is_torn_at_the_end_and_corrupt_in_the_middle() {
        let segments = chain(3);
        let sealed = container_of(&segments);
        let second = CONTAINER_HEADER_BYTES + 4 + segments[0].len() + 4;
        let third_end = sealed.len();
        let mut last_bad = sealed.clone();
        last_bad[third_end - 1] ^= 1;
        let scanned = scan(&last_bad).unwrap();
        assert_eq!(scanned.entries.len(), 2);
        assert_eq!(scanned.residue, Residue::Torn);
        let mut middle_bad = sealed;
        middle_bad[second + 60] ^= 1;
        let scanned = scan(&middle_bad).unwrap();
        assert_eq!(scanned.entries.len(), 1);
        assert_eq!(scanned.residue, Residue::Corrupt);
    }

    #[test]
    fn a_different_author_or_a_sequence_jump_is_corrupt() {
        let a = key(1);
        let b = key(2);
        for (second, _) in [
            (segment_bytes(&a, 3), "jump"),
            (segment_bytes(&a, 1), "repeat"),
            (segment_bytes(&b, 2), "author"),
        ] {
            let mut bytes = header().to_vec();
            append_entry(&mut bytes, &segment_bytes(&a, 1));
            append_entry(&mut bytes, &second);
            let scanned = scan(&bytes).unwrap();
            assert_eq!(scanned.entries.len(), 1);
            assert_eq!(scanned.residue, Residue::Corrupt);
        }
    }

    #[test]
    fn version_tests_newer_segment_wire_format_is_unsupported() {
        let signer = key(1);
        let mut wire = segment_bytes(&signer, 1);
        let supported = crate::core::wire::LOCAL_MAX_FORMAT;
        let format = supported + 1;
        wire[8..12].copy_from_slice(&format.to_be_bytes());
        let end = wire.len() - SIGNATURE_BYTES;
        let signature = signer.sign(&wire[..end]);
        wire[end..].copy_from_slice(&signature);
        assert!(matches!(
            segment::verify_signature(&wire),
            Err(Error::UnsupportedFormat { format: actual, supported: maximum })
                if actual == format && maximum == supported
        ));
    }

    #[test]
    fn a_segment_of_a_future_format_is_scanned_and_reports_its_format() {
        let signer = key(1);
        let mut future = segment_bytes(&signer, 1);
        future[8..12].copy_from_slice(&3u32.to_be_bytes());
        let signed_len = future.len() - SIGNATURE_BYTES;
        let signature = signer.sign(&future[..signed_len]);
        future[signed_len..].copy_from_slice(&signature);
        let mut bytes = header().to_vec();
        append_entry(&mut bytes, &future);
        let scanned = scan(&bytes).unwrap();
        assert_eq!(scanned.entries.len(), 1);
        assert_eq!(scanned.entries[0].format, 3);
        assert!(scanned.entries[0].unsupported);
        assert_eq!(scanned.entries[0].seq, 1);
        assert_eq!(scanned.residue, Residue::None);
        assert_eq!(decode_sealed(&bytes).unwrap().len(), 1);
        let current = scan(&container_of(&chain(1))).unwrap();
        assert_eq!(
            current.entries[0].format,
            crate::core::wire::LOCAL_MAX_FORMAT
        );
        assert!(!current.entries[0].unsupported);
    }

    #[test]
    fn authenticated_future_payload_algorithm_is_not_torn_tail() {
        for field_offset in [80, 116] {
            let signer = key(1);
            let mut segments = chain(2);
            {
                let future = &mut segments[1];
                future[8..12].copy_from_slice(&2u32.to_be_bytes());
                future[field_offset..field_offset + 4].copy_from_slice(&99u32.to_be_bytes());
                let signed_len = future.len() - SIGNATURE_BYTES;
                let signature = signer.sign(&future[..signed_len]);
                future[signed_len..].copy_from_slice(&signature);
            }
            let future = &segments[1];
            let mut bytes = header().to_vec();
            for segment in &segments {
                append_entry(&mut bytes, segment);
            }
            let scanned = scan(&bytes).unwrap();
            assert_eq!(scanned.residue, Residue::None);
            assert_eq!(scanned.entries.len(), 2);
            assert!(!scanned.entries[0].unsupported);
            assert_eq!(scanned.entries[1].format, 2);
            assert!(scanned.entries[1].unsupported);
            assert_eq!(decode_sealed(&bytes).unwrap().len(), 2);
            assert!(matches!(
                segment::verify_signature(future),
                Err(Error::UnsupportedFormat {
                    format: 2,
                    supported: 1
                })
            ));
        }
    }

    #[test]
    fn authenticated_invalid_current_algorithms_are_corrupt_not_future_barriers() {
        let signer = key(1);
        for field_offset in [80, 116] {
            let mut invalid = segment_bytes(&signer, 1);
            invalid[field_offset..field_offset + 4].copy_from_slice(&99u32.to_be_bytes());
            let signed_len = invalid.len() - SIGNATURE_BYTES;
            let signature = signer.sign(&invalid[..signed_len]);
            invalid[signed_len..].copy_from_slice(&signature);
            let mut bytes = header().to_vec();
            append_entry(&mut bytes, &invalid);
            let scanned = scan(&bytes).unwrap();
            assert!(scanned.entries.is_empty());
            assert_eq!(scanned.residue, Residue::Corrupt);
        }
        let mut format_zero = segment_bytes(&signer, 1);
        format_zero[8..12].copy_from_slice(&0u32.to_be_bytes());
        let signed_len = format_zero.len() - SIGNATURE_BYTES;
        let signature = signer.sign(&format_zero[..signed_len]);
        format_zero[signed_len..].copy_from_slice(&signature);
        let mut bytes = header().to_vec();
        append_entry(&mut bytes, &format_zero);
        let scanned = scan(&bytes).unwrap();
        assert!(scanned.entries.is_empty());
        assert_eq!(scanned.residue, Residue::Corrupt);
    }

    #[test]
    fn unsupported_outer_signing_scheme_is_never_repairable_tail_residue() {
        let signer = key(1);
        for (field_offset, algorithm) in [(28, 0u32), (28, 2), (28, 99), (72, 0), (72, 99)] {
            let mut entry = segment_bytes(&signer, 1);
            entry[field_offset..field_offset + 4].copy_from_slice(&algorithm.to_be_bytes());
            let signed_len = entry.len() - SIGNATURE_BYTES;
            let signature = signer.sign(&entry[..signed_len]);
            entry[signed_len..].copy_from_slice(&signature);
            let mut bytes = header().to_vec();
            append_entry(&mut bytes, &entry);
            let scanned = scan(&bytes).unwrap();
            assert!(scanned.entries.is_empty());
            assert_eq!(scanned.residue, Residue::Corrupt);
        }
    }

    #[test]
    fn encode_and_decode_sealed_round_trip() {
        let segments = chain(4);
        let sealed = container_of(&segments);
        let entries = decode_sealed(&sealed).unwrap();
        assert_eq!(entries.len(), 4);
        let scanned = scan(&sealed).unwrap();
        for (index, entry) in entries.iter().enumerate() {
            assert_eq!(entry.seq, index as u64 + 1);
            assert_eq!(scanned.segment(&sealed, entry), segments[index].as_slice());
            assert_eq!(entry.hash, segment::segment_hash(&segments[index]));
        }
    }

    #[test]
    fn encode_rejects_gaps_authors_and_too_many_entries() {
        let a = key(1);
        let b = key(2);
        let one = segment_bytes(&a, 1);
        let three = segment_bytes(&a, 3);
        let other = segment_bytes(&b, 2);
        assert!(encode(&[]).is_err());
        assert!(encode(&[&one, &three]).is_err());
        assert!(encode(&[&one, &other]).is_err());
        let many: Vec<Vec<u8>> = (1..=CONTAINER_MAX_SEGMENTS_COUNT as u64 + 1)
            .map(|seq| segment_bytes(&a, seq))
            .collect();
        let refs: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
        assert!(encode(&refs[..CONTAINER_MAX_SEGMENTS_COUNT]).is_ok());
        assert!(encode(&refs).is_err());
        assert!(decode_sealed(&header()).is_err());
        let mut torn = container_of(&chain(1));
        torn.push(0);
        assert!(decode_sealed(&torn).is_err());
    }

    #[test]
    fn truncation_at_every_byte_keeps_exactly_the_complete_entries() {
        let segments = chain(3);
        let sealed = container_of(&segments);
        let mut ends = Vec::new();
        let mut end = CONTAINER_HEADER_BYTES;
        for segment in &segments {
            end += 4 + segment.len();
            ends.push(end);
        }
        for cut in 0..=sealed.len() {
            let scanned = scan(&sealed[..cut]).unwrap();
            let complete = ends.iter().filter(|end| **end <= cut).count();
            assert_eq!(scanned.entries.len(), complete, "cut at {cut}");
            assert!(scanned.valid_len <= cut);
            assert_ne!(scanned.residue, Residue::Corrupt, "cut at {cut}");
            if cut == sealed.len() {
                assert_eq!(scanned.residue, Residue::None);
            }
        }
    }

    #[test]
    fn a_later_container_format_is_unsupported_and_other_headers_are_corrupt() {
        let sealed = container_of(&chain(2));
        let mut later = sealed.clone();
        later[11] = 2;
        assert!(matches!(scan(&later), Err(Error::Unsupported(_))));
        assert!(matches!(decode_sealed(&later), Err(Error::Unsupported(_))));
        let mut zero = sealed.clone();
        zero[8..12].fill(0);
        assert!(matches!(scan(&zero), Err(Error::Corrupted(_))));
        assert!(matches!(decode_sealed(&zero), Err(Error::Corrupted(_))));
        let mut magic = sealed;
        magic[0] ^= 0xff;
        assert!(matches!(scan(&magic), Err(Error::Corrupted(_))));
        assert!(matches!(decode_sealed(&magic), Err(Error::Corrupted(_))));
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn newer_index_container_version_is_unsupported() {
        let mut bytes = [0; CONTAINER_HEADER_BYTES];
        bytes[..8].copy_from_slice(CONTAINER_MAGIC);
        bytes[8..12].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(scan(&bytes), Err(Error::Unsupported(_))));
        bytes[8..12].fill(0);
        assert!(matches!(scan(&bytes), Err(Error::Corrupted(_))));
    }
}
