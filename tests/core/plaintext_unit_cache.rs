//! Range reads inside one unit decrypt it once, and sealing drops the plaintext.
#![allow(clippy::unwrap_used)]

use cipherfs::core::{
    PlaintextUnitCacheStats, Vault, VaultWriteOptions, chunking::ChunkingStrategy,
};

const UNIT_BYTES: usize = 64 * 1024;
const UNIT_COUNT: usize = 4;

fn content() -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    (0..UNIT_BYTES * UNIT_COUNT)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn vault_with(root: &std::path::Path, cache_max_bytes: usize) -> (Vault, Vec<u8>) {
    let vault = Vault::create(root, "password").unwrap();
    let mut options = VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: UNIT_BYTES,
        },
        ..VaultWriteOptions::default()
    };
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options.clone()).unwrap();
    let data = content();
    vault.write_file("file", &data).unwrap();
    assert_eq!(vault.head("file").unwrap().size, data.len() as u64);
    // Writing may have read units; start the measured phase from an empty cache.
    options.plaintext_unit_cache_max_bytes = 0;
    vault.set_write_options(options.clone()).unwrap();
    options.plaintext_unit_cache_max_bytes = cache_max_bytes;
    vault.set_write_options(options).unwrap();
    (vault, data)
}

fn delta(after: PlaintextUnitCacheStats, before: PlaintextUnitCacheStats) -> (u64, u64) {
    (
        after.hit_count - before.hit_count,
        after.miss_count - before.miss_count,
    )
}

#[test]
fn sub_unit_range_reads_decrypt_each_unit_once() {
    let root = tempfile::tempdir().unwrap();
    let (vault, data) = vault_with(root.path(), 64 * 1024 * 1024);
    let before = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!(before.entry_count, 0);

    // Sequential 8 KiB reads through unit 1, like FUSE requests inside a large unit.
    let slice_bytes = 8 * 1024;
    let unit_start = UNIT_BYTES;
    let slice_count = UNIT_BYTES / slice_bytes;
    for slice in 0..slice_count {
        let offset = unit_start + slice * slice_bytes;
        let bytes = vault
            .read_range("file", offset as u64, slice_bytes as u64)
            .unwrap();
        assert_eq!(bytes, data[offset..offset + slice_bytes]);
        let stats = vault.plaintext_unit_cache_stats().unwrap();
        assert_eq!(delta(stats, before), (slice as u64, 1));
        if slice + 1 < slice_count {
            assert_eq!(stats.entry_count, 1);
            assert_eq!(stats.used_bytes, UNIT_BYTES as u64);
        }
    }
    // The read that reached the unit end released it.
    let after = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!((after.entry_count, after.used_bytes), (0, 0));

    // A range stopping inside unit 2 keeps it for the next request.
    let offset = 2 * UNIT_BYTES - 100;
    let bytes = vault.read_range("file", offset as u64, 200).unwrap();
    assert_eq!(bytes, data[offset..offset + 200]);
    let spanning = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!(delta(spanning, after), (0, 2));
    assert_eq!(spanning.entry_count, 1);
    let offset = 2 * UNIT_BYTES + 100;
    let bytes = vault.read_range("file", offset as u64, 200).unwrap();
    assert_eq!(bytes, data[offset..offset + 200]);
    assert_eq!(
        delta(vault.plaintext_unit_cache_stats().unwrap(), spanning),
        (1, 0)
    );

    // A whole-file read is byte-identical, reuses unit 2 once and retains nothing.
    let before_full = vault.plaintext_unit_cache_stats().unwrap();
    let full = vault.read_file("file").unwrap();
    assert_eq!(full, data);
    let end = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!(delta(end, before_full), (1, 3));
    assert_eq!((end.entry_count, end.used_bytes), (0, 0));
    assert_eq!(vault.read_file("file").unwrap(), data);
    assert_eq!(vault.plaintext_unit_cache_stats().unwrap().entry_count, 0);
}

#[test]
fn default_budget_is_one_maximum_unit() {
    assert_eq!(
        VaultWriteOptions::default().plaintext_unit_cache_max_bytes,
        16 * 1024 * 1024
    );
}

#[test]
fn sealing_clears_cached_plaintext() {
    let root = tempfile::tempdir().unwrap();
    let (vault, data) = vault_with(root.path(), 64 * 1024 * 1024);
    assert_eq!(vault.read_range("file", 10, 10).unwrap(), data[10..20]);
    let cached = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!(cached.entry_count, 1);
    assert_eq!(cached.used_bytes, UNIT_BYTES as u64);

    assert!(vault.seal().unwrap());
    let sealed = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!(sealed.entry_count, 0);
    assert_eq!(sealed.used_bytes, 0);
    assert!(vault.read_range("file", 10, 10).is_err());

    assert!(vault.unseal_with_password("password").unwrap());
    let fresh = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!(
        (fresh.hit_count, fresh.miss_count, fresh.entry_count),
        (0, 0, 0)
    );
    assert_eq!(fresh.max_bytes, 64 * 1024 * 1024);
    assert_eq!(vault.read_range("file", 10, 10).unwrap(), data[10..20]);
    assert_eq!(vault.plaintext_unit_cache_stats().unwrap().miss_count, 1);
}

#[test]
fn byte_budget_evicts_least_recent_and_bypasses_oversized_units() {
    let root = tempfile::tempdir().unwrap();
    let (vault, data) = vault_with(root.path(), 2 * UNIT_BYTES);
    for unit in [0, 1, 2] {
        let offset = unit * UNIT_BYTES;
        assert_eq!(
            vault.read_range("file", offset as u64, 16).unwrap(),
            data[offset..offset + 16]
        );
    }
    let stats = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!(
        (stats.entry_count, stats.used_bytes),
        (2, 2 * UNIT_BYTES as u64)
    );
    // Unit 0 was least recently used and is gone; unit 2 is still held.
    vault.read_range("file", 0, 16).unwrap();
    vault
        .read_range("file", (2 * UNIT_BYTES) as u64, 16)
        .unwrap();
    let after = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!(delta(after, stats), (1, 1));

    let mut options = vault.write_options().unwrap();
    options.plaintext_unit_cache_max_bytes = UNIT_BYTES - 1;
    vault.set_write_options(options).unwrap();
    assert_eq!(vault.plaintext_unit_cache_stats().unwrap().entry_count, 0);
    let before = vault.plaintext_unit_cache_stats().unwrap();
    for _ in 0..3 {
        assert_eq!(vault.read_range("file", 5, 5).unwrap(), data[5..10]);
    }
    let bypassed = vault.plaintext_unit_cache_stats().unwrap();
    assert_eq!(delta(bypassed, before), (0, 3));
    assert_eq!(bypassed.entry_count, 0);
}
