//! Automatic writer boundaries depend on detected bytes, never file names.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![allow(clippy::unwrap_used)]

use cipherfs::core::{
    ContentType, Publish, Vault, VaultWriteOptions,
    chunking::{ChunkingConfig, ChunkingStrategy},
};
use std::io::{self, Read};

const LENGTH_BYTES: u64 = 100 * 1024 * 1024;
const MP4_HEADER: &[u8] = b"\0\0\0\x18ftypmp42\0\0\0\0mp42isom";

struct Source {
    position_bytes: u64,
    media: bool,
}

impl Source {
    fn new(media: bool) -> Self {
        Self {
            position_bytes: 0,
            media,
        }
    }
}

impl Read for Source {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = output
            .len()
            .min((LENGTH_BYTES - self.position_bytes) as usize);
        let mut index = 0;
        while index < count {
            let position = self.position_bytes + index as u64;
            let mut word = (position / 8).wrapping_add(0x9e3779b97f4a7c15);
            word = (word ^ (word >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            word = (word ^ (word >> 27)).wrapping_mul(0x94d049bb133111eb);
            word ^= word >> 31;
            let bytes = word.to_le_bytes();
            let start = (position % 8) as usize;
            let length = (8 - start).min(count - index);
            for (offset, byte) in bytes[start..start + length].iter().enumerate() {
                let position = position + offset as u64;
                output[index + offset] = if self.media && position < MP4_HEADER.len() as u64 {
                    MP4_HEADER[position as usize]
                } else {
                    b' ' + (*byte % 95)
                };
            }
            index += length;
        }
        self.position_bytes += count as u64;
        Ok(count)
    }
}

fn reference_units(strategy: ChunkingStrategy, media: bool) -> usize {
    strategy
        .read_chunks(Source::new(media))
        .unwrap()
        .map(|chunk| {
            chunk.unwrap();
            1usize
        })
        .sum()
}

#[test]
fn automatic_mp4_uses_fixed_eight_mib_after_signature_analysis() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    let fixed_count = reference_units(
        ChunkingStrategy::Fixed {
            chunk_size_bytes: 8 * 1024 * 1024,
        },
        true,
    );
    let cdc_count = reference_units(ChunkingStrategy::FastCdc(ChunkingConfig::large()), true);
    assert_eq!(fixed_count, 13);
    assert!(
        cdc_count > fixed_count,
        "fixture must distinguish CDC: {cdc_count}"
    );
    // A misleading name and declared type cannot override the detected signature.
    let staged = vault
        .prepare_write_with(
            "media.txt",
            ContentType::Given("text/plain".into()),
            Publish::Rules,
        )
        .unwrap()
        .with_size_hint_bytes(Some(LENGTH_BYTES))
        .read_from_reader(Source::new(true))
        .unwrap();
    vault.commit_write(staged).unwrap();
    assert_eq!(vault.content_units("media.txt").unwrap().len(), fixed_count);
    assert_eq!(
        vault.get_file_info("media.txt").unwrap().content_type,
        "text/plain"
    );
    assert_eq!(
        vault.read_to_writer("media.txt", io::sink()).unwrap(),
        LENGTH_BYTES
    );
    println!(
        "media_size_bytes={LENGTH_BYTES} automatic_units_count={fixed_count} cdc_units_count={cdc_count}"
    );
}

#[test]
fn automatic_unknown_text_uses_large_cdc_and_explicit_overrides_win() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    let expected = reference_units(ChunkingStrategy::FastCdc(ChunkingConfig::large()), false);
    assert!((13..=100).contains(&expected));
    vault
        .write_from_reader("misleading.mp4", Source::new(false))
        .unwrap();
    assert_eq!(
        vault.content_units("misleading.mp4").unwrap().len(),
        expected
    );
    vault
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 2 * 1024 * 1024,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
    vault
        .write_from_reader("global.mp4", Source::new(true))
        .unwrap();
    assert_eq!(vault.content_units("global.mp4").unwrap().len(), 50);
    let staged = vault
        .prepare_write("per-call.mp4")
        .unwrap()
        .with_chunking(ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024 * 1024,
        })
        .unwrap()
        .read_from_reader(Source::new(true))
        .unwrap();
    vault.commit_write(staged).unwrap();
    assert_eq!(vault.content_units("per-call.mp4").unwrap().len(), 100);
    assert_eq!(vault.fsck(true).unwrap().staged_reference_count, 0);
    println!(
        "text_size_bytes={LENGTH_BYTES} automatic_units_count={expected} global_units_count=50 per_call_units_count=100"
    );
}
