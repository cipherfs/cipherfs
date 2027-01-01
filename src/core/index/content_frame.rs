//! Content scheme 2: the AEAD protects one Zstandard frame of the unit's
//! plaintext (FORMAT 6.8).
//!
//! A reader checks the frame header itself before it allocates any output,
//! and accepts only a frame that declares its exact content size, is
//! shorter than that size, decodes in one bounded call to exactly that size
//! and is followed by nothing. A writer compresses a unit once at level 3
//! and keeps the frame only when it fits nine tenths of the plaintext.

use super::MAX_UNIT_PLAINTEXT_BYTES;
use crate::core::{Error, Result};
use zeroize::Zeroizing;

/// The Zstandard frame magic number, little-endian.
const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// The largest window a frame may declare: the largest unit.
const MAX_WINDOW_BYTES: u128 = MAX_UNIT_PLAINTEXT_BYTES as u128;

/// The decoder never accepts a window above 2^24 bytes.
const MAX_WINDOW_LOG: u32 = 24;

/// The compression level a writer uses.
pub(in crate::core) const LEVEL: i32 = 3;

/// Writer policy: the size of each window sampled before a large unit is
/// compressed whole.
const SAMPLE_BYTES: usize = 16 * 1024;

/// Writer policy: units from this size on are sampled first.
const SAMPLED_UNIT_MIN_BYTES: usize = 4 * SAMPLE_BYTES;

/// Writer policy: samples that keep at least this percentage of their bytes
/// leave the unit uncompressed. It sits above the 90 % capacity so that a
/// unit near the limit is still tried whole.
const SAMPLE_KEEP_PERCENT: usize = 95;

fn invalid(reason: &str) -> Error {
    Error::Corrupted(format!("Invalid compressed content unit: {reason}"))
}

/// What a frame header declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::core) struct FrameHeader {
    /// Frame content size: the plaintext length.
    pub content_size: u64,
    /// Window size the decoder needs.
    pub window: u64,
    /// Bytes of the header, where the first block starts.
    pub header_len: usize,
}

/// Parse one frame header (FORMAT 6.8). Every field is checked against the
/// input that remains before it is read; the content size is decoded as a
/// wide integer and bounded before it narrows.
pub(in crate::core) fn parse_header(frame: &[u8]) -> Result<FrameHeader> {
    if frame.get(..4) != Some(&MAGIC[..]) {
        return Err(invalid("not a Zstandard frame"));
    }
    let descriptor = *frame
        .get(4)
        .ok_or_else(|| invalid("truncated frame header"))?;
    // Dictionary identifier, checksum, reserved and unused bits.
    if descriptor & 0x1f != 0 {
        return Err(invalid(
            "a dictionary, checksum, reserved or unused bit is set",
        ));
    }
    let size_flag = descriptor >> 6;
    let single_segment = descriptor & 0x20 != 0;
    let mut position = 5usize;
    let window_descriptor = if single_segment {
        None
    } else {
        let byte = *frame
            .get(position)
            .ok_or_else(|| invalid("truncated window descriptor"))?;
        position += 1;
        Some(byte)
    };
    let size_bytes = match size_flag {
        0 if single_segment => 1,
        0 => return Err(invalid("the frame does not declare its content size")),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let field = frame
        .get(position..position + size_bytes)
        .ok_or_else(|| invalid("truncated content size"))?;
    let mut content_size = field
        .iter()
        .rev()
        .fold(0u128, |value, byte| (value << 8) | u128::from(*byte));
    if size_flag == 1 {
        content_size += 256;
    }
    let window = match window_descriptor {
        None => content_size,
        Some(byte) => {
            let base = 1u128 << (10 + u32::from(byte >> 3));
            base + (base >> 3) * u128::from(byte & 7)
        }
    };
    if window > MAX_WINDOW_BYTES {
        return Err(invalid("the frame window exceeds 16 MiB"));
    }
    if content_size > u128::from(MAX_UNIT_PLAINTEXT_BYTES) {
        return Err(invalid("the content size exceeds 16 MiB"));
    }
    Ok(FrameHeader {
        content_size: content_size as u64,
        window: window as u64,
        header_len: position + size_bytes,
    })
}

/// Every check made before output is allocated: a valid header, a content
/// size from 1 B to 16 MiB that equals `plain_len` when a unit reference
/// gives one, and a frame strictly shorter than its content.
pub(in crate::core) fn check_header(frame: &[u8], plain_len: Option<u32>) -> Result<FrameHeader> {
    let header = parse_header(frame)?;
    if header.content_size == 0 {
        return Err(invalid("the content size is zero"));
    }
    if plain_len.is_some_and(|length| u64::from(length) != header.content_size) {
        return Err(invalid("the content size differs from the unit"));
    }
    if frame.len() as u64 >= header.content_size {
        return Err(invalid("the frame is not shorter than its content"));
    }
    Ok(header)
}

/// Decode one frame to its plaintext after [`check_header`]: the input must
/// be exactly one frame and decode in one bounded call to exactly the
/// declared size.
pub(in crate::core) fn decode(frame: &[u8], plain_len: Option<u32>) -> Result<Zeroizing<Vec<u8>>> {
    let header = check_header(frame, plain_len)?;
    // Exactly one frame: no concatenation, trailing bytes or skippable frame.
    match zstd::zstd_safe::find_frame_compressed_size(frame) {
        Ok(length) if length == frame.len() => {}
        _ => return Err(invalid("the input is not exactly one frame")),
    }
    let capacity = usize::try_from(header.content_size).map_err(|_| invalid("the content size"))?;
    let mut decoder = zstd::bulk::Decompressor::new()
        .map_err(|_| Error::Other("Cannot create a Zstandard decoder".into()))?;
    decoder
        .set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(MAX_WINDOW_LOG))
        .map_err(|_| Error::Other("Cannot bound the Zstandard window".into()))?;
    let mut plaintext = Zeroizing::new(Vec::new());
    plaintext
        .try_reserve_exact(capacity)
        .map_err(|_| Error::Other("Cannot allocate a decompressed unit".into()))?;
    match decoder.decompress_to_buffer(frame, &mut *plaintext) {
        Ok(written) if written == capacity && plaintext.len() == capacity => Ok(plaintext),
        _ => Err(invalid("the frame does not decode to its content size")),
    }
}

/// A writer's compression context, reused across the units of one write and
/// dropped with it; it is never kept across vaults.
pub(in crate::core) struct FrameWriter {
    compressor: zstd::bulk::Compressor<'static>,
}

impl FrameWriter {
    /// A level-3 context that writes the content size and no checksum or
    /// dictionary identifier.
    pub(in crate::core) fn new() -> Result<Self> {
        Self::with_level(LEVEL)
    }

    pub(in crate::core) fn with_level(level: i32) -> Result<Self> {
        use zstd::zstd_safe::CParameter;
        let failed = |_| Error::Other("Cannot configure Zstandard compression".into());
        let mut compressor = zstd::bulk::Compressor::new(level).map_err(failed)?;
        for parameter in [
            CParameter::ChecksumFlag(false),
            CParameter::ContentSizeFlag(true),
            CParameter::DictIdFlag(false),
        ] {
            compressor.set_parameter(parameter).map_err(failed)?;
        }
        Ok(Self { compressor })
    }

    /// The capacity a frame of a `plain_len`-byte unit must fit:
    /// `floor(9 × plain_len / 10)`.
    pub(in crate::core) fn capacity(plain_len: usize) -> usize {
        (plain_len as u64 * 9 / 10) as usize
    }

    /// One frame of `plaintext` when it fits [`Self::capacity`] and a reader
    /// accepts it; `None` keeps the unit under scheme 1. A failed or
    /// oversized attempt leaves no plaintext-derived bytes behind.
    pub(in crate::core) fn compress(&mut self, plaintext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.compress_within(plaintext, Self::capacity(plaintext.len()))
    }

    /// Writer policy, not format: whether a large unit is left uncompressed
    /// without trying the whole of it. Three windows of [`SAMPLE_BYTES`] at
    /// the start, middle and end are compressed on their own; when their
    /// frames together keep at least [`SAMPLE_KEEP_PERCENT`] percent of the
    /// sampled bytes the unit is stored under scheme 1. This keeps the cost
    /// of already compressed media near that of no compression (T5, C6); it
    /// can miss redundancy that only spans more than one window.
    fn samples_do_not_compress(&mut self, plaintext: &[u8]) -> bool {
        if plaintext.len() < SAMPLED_UNIT_MIN_BYTES {
            return false;
        }
        let middle = plaintext.len() / 2 - SAMPLE_BYTES / 2;
        let end = plaintext.len() - SAMPLE_BYTES;
        let mut frame = Zeroizing::new(Vec::new());
        if frame
            .try_reserve_exact(zstd::zstd_safe::compress_bound(SAMPLE_BYTES))
            .is_err()
        {
            return false;
        }
        let mut kept = 0usize;
        for start in [0, middle, end] {
            frame.clear();
            match self
                .compressor
                .compress_to_buffer(&plaintext[start..start + SAMPLE_BYTES], &mut *frame)
            {
                Ok(written) => kept += written,
                Err(_) => return false,
            }
        }
        kept * 100 >= 3 * SAMPLE_BYTES * SAMPLE_KEEP_PERCENT
    }

    /// [`Self::compress`] against an explicit capacity.
    pub(in crate::core) fn compress_within(
        &mut self,
        plaintext: &[u8],
        capacity: usize,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if capacity == 0 || plaintext.is_empty() || self.samples_do_not_compress(plaintext) {
            return None;
        }
        let plain_len = u32::try_from(plaintext.len()).ok()?;
        // The encoder gets room for its whole output: given only the
        // capacity, it gives up on a block whose output would just fit, so
        // a frame at exactly the capacity would never be chosen. The
        // buffer is not shrunk afterwards, which would leave a copy behind.
        let mut frame = Zeroizing::new(Vec::new());
        frame
            .try_reserve_exact(zstd::zstd_safe::compress_bound(plaintext.len()))
            .ok()?;
        let written = self
            .compressor
            .compress_to_buffer(plaintext, &mut *frame)
            .ok()?;
        // A frame the readers would refuse is never written.
        (written <= capacity
            && frame.len() == written
            && check_header(&frame, Some(plain_len)).is_ok())
        .then_some(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(length: usize) -> Vec<u8> {
        (0..length).map(|index| (index % 7) as u8).collect()
    }

    #[test]
    fn a_frame_round_trips_and_declares_its_size() -> Result<()> {
        let plaintext = sample(64 * 1024);
        let mut writer = FrameWriter::new()?;
        let frame = writer.compress(&plaintext).ok_or(Error::Aborted)?;
        assert!(frame.len() <= FrameWriter::capacity(plaintext.len()));
        let header = parse_header(&frame)?;
        assert_eq!(header.content_size, plaintext.len() as u64);
        assert_eq!(&*decode(&frame, Some(plaintext.len() as u32))?, &plaintext);
        assert_eq!(&*decode(&frame, None)?, &plaintext);
        assert!(decode(&frame, Some(plaintext.len() as u32 + 1)).is_err());
        Ok(())
    }

    #[test]
    fn selection_holds_at_the_capacity_and_refuses_one_byte_less() -> Result<()> {
        let plaintext = sample(10_000);
        let mut writer = FrameWriter::new()?;
        let exact = writer.compress(&plaintext).ok_or(Error::Aborted)?.len();
        assert!(writer.compress_within(&plaintext, exact).is_some());
        assert!(writer.compress_within(&plaintext, exact + 1).is_some());
        assert!(writer.compress_within(&plaintext, exact - 1).is_none());
        assert!(writer.compress_within(&plaintext, 0).is_none());
        // Incompressible bytes stay under scheme 1.
        let random: Vec<u8> = (0..10_000u32)
            .flat_map(|index| *blake3::hash(&index.to_le_bytes()).as_bytes())
            .take(10_000)
            .collect();
        assert!(writer.compress(&random).is_none());
        // Integer capacity: floor(9 × P / 10).
        assert_eq!(FrameWriter::capacity(1), 0);
        assert_eq!(FrameWriter::capacity(10), 9);
        assert_eq!(FrameWriter::capacity(19), 17);
        assert_eq!(
            FrameWriter::capacity(MAX_UNIT_PLAINTEXT_BYTES as usize),
            15_099_494
        );
        Ok(())
    }

    #[test]
    fn oversized_declarations_fail_before_any_output_is_allocated() {
        // A content size of 2^64 − 1 would abort any allocation of it: the
        // header check refuses it first, with its own diagnostic.
        let mut frame = MAGIC.to_vec();
        frame.push(0xc0);
        frame.push(0x50);
        frame.extend_from_slice(&u64::MAX.to_le_bytes());
        frame.extend_from_slice(&[0; 8]);
        let error = decode(&frame, None).err().map(|error| error.to_string());
        assert!(
            error
                .as_deref()
                .is_some_and(|error| error.contains("content size exceeds 16 MiB")),
            "{error:?}"
        );
        // A window over 16 MiB is refused even with a small content size.
        let mut frame = MAGIC.to_vec();
        frame.extend_from_slice(&[0x40, 0x71, 0x00, 0x10]);
        frame.extend_from_slice(&[0; 8]);
        let error = decode(&frame, None).err().map(|error| error.to_string());
        assert!(
            error
                .as_deref()
                .is_some_and(|error| error.contains("window exceeds 16 MiB")),
            "{error:?}"
        );
    }

    fn noise(length: usize, seed: &str) -> Vec<u8> {
        let mut output = vec![0; length];
        blake3::Hasher::new_derive_key(seed)
            .finalize_xof()
            .fill(&mut output);
        output
    }

    #[test]
    fn sampling_skips_incompressible_units_and_still_compresses_the_rest() -> Result<()> {
        let mut writer = FrameWriter::new()?;
        // Incompressible throughout: left under scheme 1 from the samples.
        let random = noise(1024 * 1024, "cipherfs content frame sampling random");
        assert!(writer.samples_do_not_compress(&random));
        assert!(writer.compress(&random).is_none());
        // Compressible samples: the whole unit is tried and compresses.
        let repeating = sample(1024 * 1024);
        assert!(!writer.samples_do_not_compress(&repeating));
        assert!(writer.compress(&repeating).is_some());
        // Random windows around a compressible middle are tried whole when
        // the middle sample compresses.
        let mut mixed = noise(1024 * 1024, "cipherfs content frame sampling mixed");
        mixed[256 * 1024..768 * 1024].copy_from_slice(&sample(512 * 1024));
        assert!(!writer.samples_do_not_compress(&mixed));
        // Units below the sampled size are always tried whole.
        let small = noise(
            SAMPLED_UNIT_MIN_BYTES - 1,
            "cipherfs content frame sampling small",
        );
        assert!(!writer.samples_do_not_compress(&small));
        Ok(())
    }
}
