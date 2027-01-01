//! Repeatable end-to-end small-file measurement, with full content/reopen checks.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use cipherfs::core::Vault;
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let counts = std::env::args()
        .skip(1)
        .map(|value| value.parse::<usize>())
        .collect::<Result<Vec<_>, _>>()?;
    let counts = if counts.is_empty() {
        vec![1000, 10_000]
    } else {
        counts
    };
    for count in counts {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("vault");
        let vault = Vault::create(&path, "benchmark-password")?;
        let start = Instant::now();
        for index in 0..count {
            let content = format!("small-file-{index:08}").repeat(32);
            vault.write_file(&format!("small/file-{index:08}"), content.as_bytes())?;
        }
        let write_duration = start.elapsed();
        let list_start = Instant::now();
        let entries = vault.list_directory("small")?;
        if entries.len() != count {
            return Err("small-file listing lost entries".into());
        }
        let list_duration = list_start.elapsed();
        drop(vault);
        let open_start = Instant::now();
        let vault = Vault::open(&path, "benchmark-password")?;
        let open_duration = open_start.elapsed();
        for index in 0..count {
            let expected = format!("small-file-{index:08}").repeat(32);
            if vault.read_file(&format!("small/file-{index:08}"))? != expected.as_bytes() {
                return Err("small-file content mismatch after reopen".into());
            }
        }
        println!(
            "{}",
            serde_json::json!({
                "files_count": count,
                "write_duration_ms": write_duration.as_millis(),
                "list_duration_ms": list_duration.as_millis(),
                "open_duration_ms": open_duration.as_millis(),
                "all_contents_verified": true,
            })
        );
    }
    Ok(())
}
