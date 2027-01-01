//! Property Tests
//!
//! Using proptest for random input testing

// Test code uses expect/unwrap intentionally - these are test assertions
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use cipherfs::core::{Chunker, Vault, chunking::FastCDCChunker};
use proptest::prelude::*;
use std::sync::{Mutex, OnceLock};
use tempfile::TempDir;

// Test chunk reassembly
proptest! {
    #[test]
    fn test_chunk_reassembly(data: Vec<u8>) {
        prop_assume!(data.len() > 0);

        let chunker = FastCDCChunker::default();
        let chunks = chunker.chunk(&data).unwrap();
        let reassembled: Vec<u8> = chunks.into_iter().flatten().collect();

        prop_assert_eq!(data, reassembled);
    }

    #[test]
    fn test_chunk_deterministic(data: Vec<u8>) {
        prop_assume!(data.len() > 0);

        let chunker = FastCDCChunker::default();
        let chunks1 = chunker.chunk(&data).unwrap();
        let chunks2 = chunker.chunk(&data).unwrap();

        prop_assert_eq!(chunks1.len(), chunks2.len());
    }
}

// Test Vault file operations - using shared vault to avoid repeated creation overhead
// Using OnceLock to share a vault across all test cases
// Using Box::leak to let TempDir live permanently
fn get_shared_vault() -> &'static Mutex<Vault> {
    static SHARED_VAULT: OnceLock<Mutex<Vault>> = OnceLock::new();
    SHARED_VAULT.get_or_init(|| {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().to_path_buf();
        let vault = Vault::create(&vault_path, "password123").unwrap();

        // Leak the TempDir to keep it alive for the entire test run
        // The temporary directory will be cleaned up when the process exits
        Box::leak(Box::new(dir));

        Mutex::new(vault)
    })
}

proptest! {
    #[test]
    fn test_vault_write_read_any_data(
        data in any::<Vec<u8>>(),
        case_id in 0u32..10000u32,
    ) {
        prop_assume!(data.len() > 0 && data.len() < 1024 * 1024);

        let vault = get_shared_vault().lock().unwrap();

        // Each case uses a different file path
        let path = format!("test_case_{}.bin", case_id);
        vault.write_file(&path, &data).unwrap();
        let read_back = vault.read_file(&path).unwrap();

        prop_assert_eq!(data, read_back);
    }
}
