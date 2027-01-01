//! Built-in read observations preserve bytes, cache behavior and error receipts.
#![allow(clippy::unwrap_used)]

use cipherfs::core::{Vault, VaultWriteOptions, chunking::ChunkingStrategy, performance};
use std::io::{self, Write};

#[test]
fn real_reads_report_cache_hits_decrypt_work_and_partial_writer_failure() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "synthetic-password").unwrap();
    let options = VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: 64 * 1024,
        },
        ..VaultWriteOptions::default()
    };
    vault.set_write_options(options).unwrap();
    let data: Vec<_> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
    vault.write_file("PRIVATE_PATH_CANARY", &data).unwrap();
    let before = performance::snapshot();
    assert_eq!(
        vault.read_range("PRIVATE_PATH_CANARY", 0, 1024).unwrap(),
        data[..1024]
    );
    let first = performance::snapshot();
    assert_eq!(first.read.completed_count - before.read.completed_count, 1);
    assert_eq!(
        first.read.processed_length_bytes - before.read.processed_length_bytes,
        1024
    );
    assert_eq!(
        first.decrypt.completed_count - before.decrypt.completed_count,
        1
    );
    assert_eq!(
        vault.read_range("PRIVATE_PATH_CANARY", 1024, 1024).unwrap(),
        data[1024..2048]
    );
    let cached = performance::snapshot();
    assert_eq!(
        cached.decrypt.completed_count,
        first.decrypt.completed_count
    );
    assert_eq!(
        cached.plaintext_cache_hit_count - first.plaintext_cache_hit_count,
        1
    );

    struct PartialWriter {
        remaining: usize,
    }
    impl Write for PartialWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::other("synthetic output failure"));
            }
            let n = self.remaining.min(bytes.len());
            self.remaining -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert!(
        vault
            .read_range_to_writer(
                "PRIVATE_PATH_CANARY",
                0,
                1024,
                PartialWriter { remaining: 19 }
            )
            .is_err()
    );
    let failed = performance::snapshot();
    assert_eq!(failed.read.failed_count - cached.read.failed_count, 1);
    assert_eq!(
        failed.read.processed_length_bytes - cached.read.processed_length_bytes,
        19
    );
    assert_eq!(failed.read.in_flight_count, 0);
    assert_eq!(
        vault.read_range("PRIVATE_PATH_CANARY", 2048, 1024).unwrap(),
        data[2048..3072]
    );
    let text = serde_json::to_string(&performance::snapshot()).unwrap();
    assert!(!text.contains("CANARY"));
    assert!(!text.contains("synthetic-password"));

    struct PausedWriter {
        first: bool,
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl Write for PausedWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            if self.first {
                self.first = false;
                return Ok(19);
            }
            self.entered.send(()).unwrap();
            self.release.recv().unwrap();
            Err(io::Error::other("synthetic paused output"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let before = performance::snapshot();
    let (entered, waiting) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let (active, arrived, failed) = std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            vault.read_range_to_writer(
                "PRIVATE_PATH_CANARY",
                0,
                1024,
                PausedWriter {
                    first: true,
                    entered,
                    release: resume,
                },
            )
        });
        let arrived = waiting.recv_timeout(std::time::Duration::from_secs(2));
        let active = performance::snapshot();
        release.send(()).unwrap();
        (active, arrived, reader.join().unwrap().is_err())
    });
    // Release the blocked writer before assertions, including a red regression.
    assert!(arrived.is_ok());
    assert!(failed);
    assert_eq!(active.read.in_flight_count, 1);
    assert_eq!(active.read.completed_count, before.read.completed_count);
    assert_eq!(
        active.read.processed_length_bytes - before.read.processed_length_bytes,
        19
    );
    let finished = performance::snapshot();
    assert_eq!(
        finished.read.processed_length_bytes - before.read.processed_length_bytes,
        19
    );
    assert_eq!(finished.read.failed_count - before.read.failed_count, 1);
    vault.close().unwrap();
}
