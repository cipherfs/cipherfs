//! Standalone measurements of the format-1 compacted identity tree.
use super::*;
use std::{fs, time::Instant};

fn entry(n: usize) -> CompactedVersion {
    let mut id = *blake3::hash(&n.to_be_bytes()).as_bytes();
    id[..8].copy_from_slice(&(n as u64).to_be_bytes());
    let mut file = [0u8; 16];
    file[..8].copy_from_slice(&(n as u64).to_be_bytes());
    CompactedVersion {
        id: VersionId(id),
        file: FileId(file),
        class: CompactedEntryClass::PathFile,
    }
}

fn peak_kib() -> Result<u64> {
    fs::read_to_string("/proc/self/status")?
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|row| row.split_whitespace().next()?.parse().ok())
        .ok_or(Error::Aborted)
}

#[test]
#[ignore = "run separately for each M1 scale on Linux"]
fn compacted_tree_scale() -> Result<()> {
    let count = std::env::var("M1_COMPACTED")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or(Error::Aborted)?;
    assert!(matches!(count, 1_000_000 | 10_000_000 | 100_000_000));
    let materialize = std::env::var_os("M1_MATERIALIZE").is_some();
    assert!(!materialize || count == 1_000_000);
    let directory = tempfile::tempdir()?;
    let path = |name: ObjectName| match name {
        ObjectName::CheckpointData { hash, .. } => Ok(directory.path().join(hex::encode(hash))),
        _ => Err(Error::Aborted),
    };
    let mut state = root();
    let vault = state.vault;
    let epoch = KeyEpoch([15; 32]);
    let key = [16; 32];
    let mut written = 0;
    let mut objects = 0;
    let mut write = |name, bytes: Vec<u8>| -> Result<()> {
        assert!(!path(name)?.exists());
        written += bytes.len();
        objects += 1;
        fs::write(path(name)?, bytes)?;
        Ok(())
    };
    let start = Instant::now();
    let mut leaves = Vec::new();
    if materialize {
        let mut entries = (0..count).map(entry).collect::<Vec<_>>();
        entries.sort_unstable_by_key(|e| e.id);
        leaves = build_compacted_pages(vault, epoch, &key, &entries, &mut write)?;
    } else {
        for first in (0..count).step_by(COMPACTED_PAGE_MAX_IDS) {
            let end = count.min(first + COMPACTED_PAGE_MAX_IDS);
            let entries = (first..end).map(entry).collect::<Vec<_>>();
            leaves.extend(build_compacted_pages(vault, epoch, &key, &entries, &mut write)?);
        }
    }
    state.compacted_pages = build_page_list(vault, epoch, &key, leaves, &mut write)?;
    let (name, bytes) = seal(vault, epoch, &key, &state.bytes()?)?;
    let digest = blake3::hash(&bytes);
    write(name, bytes)?;
    let build_ms = start.elapsed().as_millis();
    let build_kib = peak_kib()?;
    eprintln!(
        "count={count} materialized={materialize} bytes={written} objects={objects} root={digest} build_ms={build_ms} peak_kib={build_kib}"
    );
    for role in ["vote", "cold"] {
        let start = Instant::now();
        let mut read = 0;
        let mut fetch = |name: ObjectName| -> Result<Option<Vec<u8>>> {
            let bytes = fs::read(path(name)?)?;
            assert!(name.matches_payload(&bytes));
            read += bytes.len();
            Ok(Some(bytes))
        };
        let wire = fetch(name)?.ok_or(Error::Aborted)?;
        let decoded = Root::decode(&open(vault, epoch, &key, &wire)?)?;
        assert_eq!(decoded.bytes()?, state.bytes()?);
        if materialize {
            let ids = compacted_versions(&decoded, epoch, &key, &mut fetch)?;
            assert!(ids.into_iter().eq((0..count).map(|i| entry(i).id)));
        } else {
            let pages = page_list_pages(vault, epoch, &key, &decoded.compacted_pages, &mut fetch)?;
            let mut seen = 0;
            visit_compacted_pages(vault, &pages, epoch, &key, &mut fetch, |item| {
                assert_eq!(item, entry(seen));
                seen += 1;
                Ok(())
            })?;
            assert_eq!(seen, count);
        }
        assert_eq!(read, written);
        eprintln!(
            "role={role} read={read} ms={} peak_kib={}",
            start.elapsed().as_millis(),
            peak_kib()?
        );
    }
    directory.close()?;
    Ok(())
}
