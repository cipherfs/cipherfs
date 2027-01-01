//! Writer limits reject files with too many units before consuming the complete source.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![allow(clippy::unwrap_used)]

use cipherfs::core::{Error, Vault, VaultWriteOptions, chunking::ChunkingStrategy};
use std::{
    cell::Cell,
    io::{self, Read},
    rc::Rc,
};

// The writer's unit limit for these tests; the format's own is 2^28.
const MAX_UNITS: usize = 1000;
const CROSSING_UNIT: u64 = MAX_UNITS as u64 + 1;

struct MeasuredSource {
    read_bytes: Rc<Cell<u64>>,
    length_bytes: u64,
}

impl Read for MeasuredSource {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        // Stop a broken writer before it encrypts the entire fixture.
        if self.read_bytes.get() >= (CROSSING_UNIT + 64) * 1024 {
            return Err(io::Error::other(
                "writer consumed beyond the manifest budget",
            ));
        }
        let count = output
            .len()
            .min((self.length_bytes - self.read_bytes.get()) as usize);
        output[..count].fill(0x91);
        self.read_bytes.set(self.read_bytes.get() + count as u64);
        Ok(count)
    }
}

fn oversized_stream(deferred: bool) {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    vault.write_file("file", b"previous content").unwrap();
    vault.flush_pending_records().unwrap();
    let version = vault.head("file").unwrap().version;
    let mut options = VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        content_max_units: MAX_UNITS,
        ..VaultWriteOptions::default()
    };
    if !deferred {
        options.publisher.publish_window_ms = 0;
    }
    vault.set_write_options(options).unwrap();
    let read_bytes = Rc::new(Cell::new(0));
    let result = vault
        .prepare_write("file")
        .unwrap()
        .read_from_reader(MeasuredSource {
            read_bytes: read_bytes.clone(),
            length_bytes: 4 * 1024 * 1024,
        })
        .and_then(|staged| {
            if deferred {
                vault.commit_write_deferred(staged).map(drop)
            } else {
                vault.commit_write(staged)
            }
        });
    let error = result.unwrap_err();
    assert!(matches!(error, Error::InvalidConfig(_)), "{error}");
    let message = error.to_string();
    assert!(
        message.contains("1000 units") && message.contains("larger unit size"),
        "{message}"
    );
    let units = read_bytes.get() / 1024;
    assert_eq!(units, CROSSING_UNIT, "first unit above the unit limit");
    assert_eq!(vault.head("file").unwrap().version, version);
    assert_eq!(vault.read_file("file").unwrap(), b"previous content");
    let report = vault.fsck(true).unwrap();
    assert_eq!(report.pending_record_count, 0);
    assert_eq!(report.staged_reference_count, 0);
    assert_eq!(report.unit_count, 1);
    println!("deferred={deferred} consumed_units={units} error={message}");
}

#[test]
fn synchronous_stream_rejects_a_file_at_the_first_unit_above_the_limit() {
    oversized_stream(false);
}

#[test]
fn deferred_stream_rejects_a_file_at_the_first_unit_above_the_limit() {
    oversized_stream(true);
}

#[test]
fn range_growth_limit_releases_new_units_and_keeps_the_previous_version() {
    for synchronous in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "password").unwrap();
        vault.write_file("file", b"previous content").unwrap();
        vault.flush_pending_records().unwrap();
        let version = vault.head("file").unwrap().version;
        let mut options = VaultWriteOptions {
            content_max_units: 381,
            ..VaultWriteOptions::default()
        };
        options.storage.mutation_unit_size_bytes = 1024;
        if synchronous {
            options.publisher.publish_window_ms = 0;
        }
        vault.set_write_options(options).unwrap();
        let error = vault.truncate_file("file", 1024 * 1024).unwrap_err();
        assert!(error.to_string().contains("units"), "{error}");
        assert_eq!(vault.head("file").unwrap().version, version);
        assert_eq!(vault.read_file("file").unwrap(), b"previous content");
        let report = vault.fsck(true).unwrap();
        assert_eq!(report.staged_reference_count, 0);
        assert_eq!(report.pending_record_count, 0);
        assert_eq!(report.unit_count, 1);
    }
}

#[test]
fn default_growth_compacts_a_fragmented_manifest_before_publication() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    vault
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 1024,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
    let original = vec![0x57; 128 * 1024];
    vault.write_file("file", &original).unwrap();
    vault.flush_pending_records().unwrap();
    assert!(vault.content_units("file").unwrap().len() >= 100);

    let mut options = VaultWriteOptions {
        content_max_units: 95,
        ..VaultWriteOptions::default()
    };
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options).unwrap();
    vault
        .truncate_file("file", original.len() as u64 + 1)
        .unwrap();
    let mut expected = original;
    expected.push(0);
    assert_eq!(vault.read_file("file").unwrap(), expected);
    assert_eq!(vault.content_units("file").unwrap().len(), 1);
    let report = vault.fsck(true).unwrap();
    assert_eq!(report.staged_reference_count, 0);
}

#[test]
fn immediate_and_deferred_publication_recheck_the_current_record_limit() {
    for deferred in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "password").unwrap();
        vault.write_file("file", b"previous content").unwrap();
        vault.flush_pending_records().unwrap();
        let version = vault.head("file").unwrap().version;
        vault
            .set_write_options(VaultWriteOptions {
                chunking: ChunkingStrategy::Fixed {
                    chunk_size_bytes: 1024,
                },
                ..VaultWriteOptions::default()
            })
            .unwrap();
        let staged = vault
            .prepare_write("file")
            .unwrap()
            .read_from_reader(io::repeat(0x93).take(1024 * 1024))
            .unwrap();
        let mut options = VaultWriteOptions {
            content_max_units: 381,
            ..VaultWriteOptions::default()
        };
        if !deferred {
            options.publisher.publish_window_ms = 0;
        }
        vault.set_write_options(options).unwrap();
        let result = if deferred {
            vault.commit_write_deferred(staged).map(drop)
        } else {
            vault.commit_write(staged)
        };
        let error = result.unwrap_err();
        assert!(error.to_string().contains("1024 units"), "{error}");
        assert_eq!(vault.head("file").unwrap().version, version);
        assert_eq!(vault.read_file("file").unwrap(), b"previous content");
        let report = vault.fsck(true).unwrap();
        assert_eq!(report.staged_reference_count, 0);
        assert_eq!(report.pending_record_count, 0);
        assert_eq!(report.unit_count, 1);
    }
}

struct VerifyRepeated;
impl io::Write for VerifyRepeated {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        assert!(bytes.iter().all(|byte| *byte == 0x91));
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn default_strategy_streams_four_gib_with_a_record_below_eight_mib() {
    const LENGTH_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    vault
        .write_from_reader("large", io::repeat(0x91).take(LENGTH_BYTES))
        .unwrap();
    vault.flush_pending_records().unwrap();
    let units = vault.content_units("large").unwrap();
    // Every unit holds the same plaintext, so all of them name one unit.
    let distinct = units
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let units = units.len();
    assert!((512..=4096).contains(&units), "unit_count={units}");
    assert_eq!(distinct, 1);
    let segments = vault.export_segments_since(&[]).unwrap();
    let max_segment_bytes = segments.iter().map(|(_, bytes)| bytes.len()).max().unwrap();
    assert!(
        max_segment_bytes < 8_388_608,
        "segment_bytes={max_segment_bytes}"
    );
    assert_eq!(
        vault.read_to_writer("large", VerifyRepeated).unwrap(),
        LENGTH_BYTES
    );
    let report = vault.fsck(true).unwrap();
    assert_eq!(report.staged_reference_count, 0);
    assert_eq!(report.unit_count, distinct as u64);
    println!(
        "plaintext_bytes={LENGTH_BYTES} unit_count={units} max_segment_bytes={max_segment_bytes}"
    );
}
