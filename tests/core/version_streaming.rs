//! Immutable historical streams, including ranges, use one admitted version.
#![allow(clippy::unwrap_used)]

mod common;

use cipherfs::core::{
    Clock, Error, Vault, VaultWriteOptions, chunking::ChunkingStrategy, index::VersionId,
};
use common::{device, second_device};
use std::{
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const UNIT_SIZE_BYTES: usize = 64 * 1024;

fn body() -> Vec<u8> {
    (0..3 * UNIT_SIZE_BYTES)
        .map(|index| (index / UNIT_SIZE_BYTES + 1) as u8)
        .collect()
}

fn fixed_units(vault: &Vault) {
    vault
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: UNIT_SIZE_BYTES,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
}

fn read_selected<W: Write>(
    vault: &Vault,
    version: &VersionId,
    partial: bool,
    writer: W,
) -> cipherfs::core::Result<u64> {
    if partial {
        vault.read_version_range_to_writer(version, 17, 2 * UNIT_SIZE_BYTES as u64, writer)
    } else {
        vault.read_version_to_writer(version, writer)
    }
}

struct OnFirstWrite {
    bytes: Vec<u8>,
    action: Option<Box<dyn FnOnce()>>,
}

impl Write for OnFirstWrite {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        if let Some(action) = self.action.take() {
            action();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn historical_full_and_range_reads_survive_path_reuse_and_clip_at_eof() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "v");
    let original: Vec<u8> = (0..128).collect();
    vault.write_file("file", &original).unwrap();
    let version = vault.head("file").unwrap().version;
    vault.write_file("file", &vec![0x99; 4096]).unwrap();
    vault.move_file("file", "renamed").unwrap();
    vault.delete_file("renamed").unwrap();
    vault.write_file("file", b"replacement identity").unwrap();
    let mut full = Vec::new();
    assert_eq!(
        vault.read_version_to_writer(&version, &mut full).unwrap(),
        128
    );
    assert_eq!(full, original);
    let mut range = Vec::new();
    assert_eq!(
        vault
            .read_version_range_to_writer(&version, 117, 100, &mut range)
            .unwrap(),
        11
    );
    assert_eq!(range, original[117..]);
    assert_eq!(
        vault
            .read_version_range_to_writer(&version, 128, 1, io::sink())
            .unwrap(),
        0
    );
    assert!(matches!(
        vault.read_version_range_to_writer(&version, u64::MAX, 1, io::sink()),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
    ));
}

#[test]
fn historical_ranges_fetch_only_selected_units() {
    let root = tempfile::tempdir().unwrap();
    let source = device(root.path(), "source");
    let replica = second_device(root.path(), "replica", &source);
    fixed_units(&source);
    let original = body();
    source.write_file("file", &original).unwrap();
    let version = source.head("file").unwrap().version;
    let units = source.content_units("file").unwrap();
    assert_eq!(units.len(), 3);
    source.write_file("file", b"current version").unwrap();
    for (_, segment) in source.export_segments_since(&[]).unwrap() {
        replica.import_segment(&segment).unwrap();
    }
    let offset_bytes = UNIT_SIZE_BYTES as u64 + 17;
    assert!(matches!(
        replica.read_version_range_to_writer(&version, offset_bytes, 27, io::sink()),
        Err(Error::ContentUnavailable)
    ));
    replica
        .add_content_source(source.cached_ciphertext_source().unwrap())
        .unwrap();
    let mut range = Vec::new();
    assert_eq!(
        replica
            .read_version_range_to_writer(&version, offset_bytes, 27, &mut range)
            .unwrap(),
        27
    );
    assert_eq!(range, original[UNIT_SIZE_BYTES + 17..UNIT_SIZE_BYTES + 44]);
    assert!(replica.get_cached_ciphertext(&units[0]).unwrap().is_none());
    assert!(replica.get_cached_ciphertext(&units[1]).unwrap().is_some());
    assert!(replica.get_cached_ciphertext(&units[2]).unwrap().is_none());
}

#[test]
fn historical_streams_remain_pinned_during_writer_mutations() {
    for partial in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let vault = device(root.path(), "v");
        fixed_units(&vault);
        let original = body();
        vault.write_file("file", &original).unwrap();
        let version = vault.head("file").unwrap().version;
        let mut writer = OnFirstWrite {
            bytes: Vec::new(),
            action: Some(Box::new({
                let vault = vault.clone();
                move || {
                    vault.write_file("file", b"new version").unwrap();
                    vault.move_file("file", "renamed").unwrap();
                    vault.delete_file("renamed").unwrap();
                    vault.write_file("file", b"replacement identity").unwrap();
                }
            })),
        };
        let expected = if partial {
            &original[17..17 + 2 * UNIT_SIZE_BYTES]
        } else {
            &original
        };
        assert_eq!(
            read_selected(&vault, &version, partial, &mut writer).unwrap(),
            expected.len() as u64
        );
        assert_eq!(writer.bytes, expected);
    }
}

#[test]
fn closing_vault_revokes_full_and_range_streams_before_the_next_unit() {
    for partial in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let vault = device(root.path(), "v");
        fixed_units(&vault);
        let original = body();
        vault.write_file("file", &original).unwrap();
        let version = vault.head("file").unwrap().version;
        let mut writer = OnFirstWrite {
            bytes: Vec::new(),
            action: Some(Box::new({
                let vault = vault.clone();
                move || vault.close().unwrap()
            })),
        };
        assert!(matches!(
            read_selected(&vault, &version, partial, &mut writer),
            Err(Error::Locked(_))
        ));
        let first = if partial {
            &original[17..UNIT_SIZE_BYTES]
        } else {
            &original[..UNIT_SIZE_BYTES]
        };
        assert_eq!(writer.bytes, first);
        assert!(matches!(
            read_selected(&vault, &version, partial, io::sink()),
            Err(Error::Locked(_))
        ));
    }
}

struct FakeClock(AtomicU64);
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn retirement_keeps_admitted_streams_pinned_and_rejects_new_reads() {
    use cipherfs::core::index::retirement::DAY_MS;

    for partial in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let clock = Arc::new(FakeClock(AtomicU64::new(DAY_MS)));
        let vault = Vault::create_with_clock(root.path(), "password", clock.clone()).unwrap();
        fixed_units(&vault);
        let original = body();
        vault.write_file("file", &original).unwrap();
        let version = vault.head("file").unwrap().version;
        vault.write_file("file", b"new version").unwrap();
        vault.flush_pending_records().unwrap();
        let device = vault.device_id().unwrap();
        let sequence = vault
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|row| row.device == device)
            .unwrap()
            .seq;
        vault.mark_published(sequence).unwrap();
        let mut writer = OnFirstWrite {
            bytes: Vec::new(),
            action: Some(Box::new({
                let vault = vault.clone();
                move || {
                    vault.purge_version(&version).unwrap();
                    clock.0.store(33 * DAY_MS, Ordering::SeqCst);
                    vault.rebuild_content_references().unwrap();
                }
            })),
        };
        let expected = if partial {
            &original[17..17 + 2 * UNIT_SIZE_BYTES]
        } else {
            &original
        };
        assert_eq!(
            read_selected(&vault, &version, partial, &mut writer).unwrap(),
            expected.len() as u64
        );
        assert_eq!(writer.bytes, expected);
        assert!(matches!(
            read_selected(&vault, &version, partial, io::sink()),
            Err(Error::VersionNotFound(_))
        ));
    }
}

#[test]
fn missing_and_tombstone_versions_never_produce_a_successful_stream() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "v");
    vault.write_file("file", b"content").unwrap();
    vault.delete_file("file").unwrap();
    let tombstone = vault
        .file_history("file")
        .unwrap()
        .into_iter()
        .find(|version| version.is_current && version.is_tombstone)
        .unwrap()
        .version;
    for partial in [false, true] {
        let mut output = Vec::new();
        assert!(matches!(
            read_selected(&vault, &VersionId([0xff; 32]), partial, &mut output),
            Err(Error::VersionNotFound(_))
        ));
        assert!(matches!(
            read_selected(&vault, &tombstone, partial, &mut output),
            Err(Error::InvalidConfig(_))
        ));
        assert!(output.is_empty());
    }
}
