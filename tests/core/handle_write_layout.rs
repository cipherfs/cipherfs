//! Sequential writes through an open description get the streaming writer's
//! unit layout and a bounded number of storage flushes.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![allow(clippy::unwrap_used)]

use cipherfs::core::Vault;

const LENGTH_BYTES: usize = 96 * 1024 * 1024;
const WRITE_BYTES: usize = 512 * 1024;
const MP4_HEADER: &[u8] = b"\0\0\0\x18ftypmp42\0\0\0\0mp42isom";

/// Deterministic incompressible-looking text, optionally behind an MP4 signature.
fn fill(output: &mut [u8], start_bytes: usize, media: bool) {
    for (index, byte) in output.iter_mut().enumerate() {
        let position = (start_bytes + index) as u64;
        let mut word = (position / 8).wrapping_add(0x9e37_79b9_7f4a_7c15);
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^= word >> 31;
        let value = word.to_le_bytes()[(position % 8) as usize];
        *byte = if media && position < MP4_HEADER.len() as u64 {
            MP4_HEADER[position as usize]
        } else {
            b' ' + value % 95
        };
    }
}

struct Source {
    position_bytes: usize,
    media: bool,
}

impl std::io::Read for Source {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let count = output.len().min(LENGTH_BYTES - self.position_bytes);
        fill(&mut output[..count], self.position_bytes, self.media);
        self.position_bytes += count;
        Ok(count)
    }
}

fn write_through_handle(vault: &Vault, path: &str, media: bool) {
    let file = vault
        .open_file_handle_with_options(path, true, true, true)
        .unwrap();
    let mut buffer = vec![0u8; WRITE_BYTES];
    // Like an NFS client with two writes in flight, neighbours arrive swapped.
    for pair_bytes in (0..LENGTH_BYTES).step_by(2 * WRITE_BYTES) {
        for start_bytes in [pair_bytes + WRITE_BYTES, pair_bytes] {
            fill(&mut buffer, start_bytes, media);
            file.write_range(start_bytes as u64, &buffer).unwrap();
        }
    }
    file.release().unwrap();
}

#[test]
fn sequential_handle_writes_match_the_streaming_unit_layout() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    for media in [false, true] {
        let put = format!("put-{media}");
        let handle = format!("handle-{media}");
        vault
            .write_from_reader(
                &put,
                Source {
                    position_bytes: 0,
                    media,
                },
            )
            .unwrap();
        #[cfg(feature = "work-metrics")]
        let measurement = cipherfs::core::work_metrics::WorkMeasurement::begin().unwrap();
        write_through_handle(&vault, &handle, media);
        #[cfg(feature = "work-metrics")]
        {
            let work = measurement.finish();
            let mib = (LENGTH_BYTES / (1024 * 1024)) as u64;
            println!(
                "media={media} length_mib={mib} chunk_fsync_count={} directory_fsync_count={}",
                work.chunk_fsync_count, work.directory_fsync_count
            );
            // Default 256 KiB mutation units took one unit fsync and two
            // directory fsyncs per 256 KiB (about 4 and 8 per MiB).
            assert!(
                work.chunk_fsync_count * 2 <= mib,
                "unit fsyncs per MiB did not drop: {work:?}"
            );
            assert!(
                work.directory_fsync_count * 2 <= mib,
                "directory fsyncs per MiB did not drop: {work:?}"
            );
        }
        let expected = vault.content_units(&put).unwrap().len();
        let actual = vault.content_units(&handle).unwrap().len();
        println!("media={media} put_units_count={expected} handle_units_count={actual}");
        assert_eq!(actual, expected);
        assert!(expected < LENGTH_BYTES / (4 * 1024 * 1024));
        assert_eq!(
            vault.get_file_info(&handle).unwrap().content_type,
            vault.get_file_info(&put).unwrap().content_type
        );
        let mut read = Vec::with_capacity(LENGTH_BYTES);
        vault.read_to_writer(&handle, &mut read).unwrap();
        let mut reference = vec![0u8; LENGTH_BYTES];
        fill(&mut reference, 0, media);
        assert!(read == reference);
    }
    assert_eq!(vault.fsck(true).unwrap().staged_reference_count, 0);
}
