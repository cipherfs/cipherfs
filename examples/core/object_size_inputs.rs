//! Content compression T5, load B: write the 100 input files of the
//! object-size run to a directory, for the CLI and mount entries. The bytes
//! match `object_size_input` in the S3 front-door test: every 4 KiB block
//! repeats its own 400 B fragment (about 1/10), and no two blocks match.
//!
//! Usage: core_object_size_inputs <output-dir>; prints one SHA-256 per file.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use sha2::{Digest, Sha256};
use std::path::Path;

const FILE_BYTES: usize = 5 * 1024 * 1024;
const BLOCK_BYTES: usize = 4096;
const FRAGMENT_BYTES: usize = 400;

fn input(file: u64) -> Vec<u8> {
    let mut body = vec![0; FILE_BYTES];
    for (block, chunk) in body.chunks_mut(BLOCK_BYTES).enumerate() {
        let mut hasher = blake3::Hasher::new_derive_key("cipherfs t5 object size v1");
        hasher.update(&file.to_le_bytes());
        hasher.update(&(block as u64).to_le_bytes());
        hasher.finalize_xof().fill(&mut chunk[..FRAGMENT_BYTES]);
        let mut position = FRAGMENT_BYTES;
        while position < BLOCK_BYTES {
            let take = FRAGMENT_BYTES.min(BLOCK_BYTES - position);
            chunk.copy_within(..take, position);
            position += take;
        }
    }
    body
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().collect();
    let [_, output] = arguments.as_slice() else {
        return Err("usage: core_object_size_inputs <output-dir>".into());
    };
    let output = Path::new(output);
    std::fs::create_dir_all(output)?;
    for file in 0..100u64 {
        let body = input(file);
        std::fs::write(output.join(format!("{file:03}")), &body)?;
        println!("{file:03} {}", hex::encode(Sha256::digest(&body)));
    }
    Ok(())
}
