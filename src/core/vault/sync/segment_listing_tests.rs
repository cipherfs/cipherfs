// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;

fn fixture(vault: &Vault, devices: &[DeviceId], sequences: &[u64]) -> Result<Vec<ObjectName>> {
    let inner = vault.lock_inner()?;
    let tx = inner.db.write()?;
    tx.clear(Table::SegmentMeta)?;
    let mut names = Vec::new();
    for device in devices {
        for seq in sequences {
            let hash = blake3::hash(&segment_key(device, *seq));
            let meta = SegmentMeta {
                epoch: inner.genesis_key_epoch,
                prev: None,
                hash: *hash.as_bytes(),
                len: 128,
                time_ms: 0,
                deps: Vec::new(),
                batch: None,
                format: crate::core::wire::LOCAL_MAX_FORMAT,
            };
            tx.put_plain(Table::SegmentMeta, &segment_key(device, *seq), &meta)?;
            names.push(ObjectName::Segment {
                device: *device,
                seq: *seq,
                hash: meta.hash,
                len: meta.len,
            });
        }
    }
    tx.commit()?;
    names.sort_by_key(ToString::to_string);
    Ok(names)
}

fn scanned_rows() -> u64 {
    crate::core::performance::metadata_scans::thread_rows(Table::SegmentMeta)
}

#[test]
fn pagination_work_is_bounded_by_requested_page() -> Result<()> {
    let mut measurements = Vec::new();
    for population in [64u64, 4096] {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        let names = fixture(
            &vault,
            &[DeviceId([1; 32])],
            &(1..=population).collect::<Vec<_>>(),
        )?;
        for offset in [
            None,
            Some(population as usize / 2),
            Some(population as usize - 1),
        ] {
            let cursor = offset.map(|index| names[index].to_string());
            let before = scanned_rows();
            let page = vault.list_segments(cursor.as_deref(), 7)?;
            let scanned = scanned_rows() - before;
            let expected: Vec<_> = names
                .iter()
                .filter(|name| cursor.as_ref().is_none_or(|c| name.to_string() > *c))
                .take(7)
                .copied()
                .collect();
            assert_eq!(page, expected);
            measurements.push(serde_json::json!({
                "population_count": population,
                "cursor_index": offset,
                "requested_entries_count": 7,
                "returned_entries_count": page.len(),
                "scanned_rows_count": scanned,
            }));
        }
        vault.close()?;
    }
    println!(
        "SEGMENT_LISTING_WORK_JSON {}",
        serde_json::json!(measurements)
    );
    assert!(
        measurements
            .iter()
            .all(|row| row["scanned_rows_count"].as_u64().is_some_and(|n| n <= 9)),
        "bounded segment page scanned unrelated history"
    );
    Ok(())
}

#[test]
fn arbitrary_cursors_preserve_canonical_order_across_device_and_shard_boundaries() -> Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    let devices = [0, 1, 15, 16, 127, 128, 255].map(|byte| DeviceId([byte; 32]));
    let sequences = [1, 2, 4095, 4096, 4097, u64::MAX - 1, u64::MAX];
    let expected = fixture(&vault, &devices, &sequences)?;
    let mut cursors = vec![
        String::new(),
        "h/".into(),
        "i/".into(),
        "i/ed25519-".into(),
        "j/".into(),
        "I/".into(),
        "\u{10000}".into(),
    ];
    for device in devices {
        let prefix = ObjectName::device_segment_prefix(&device);
        cursors.push(prefix.trim_end_matches('/').to_owned());
        cursors.push(prefix);
        for seq in sequences {
            cursors.push(ObjectName::segment_position_prefix(&device, seq));
            cursors.push(ObjectName::segment_cursor_after(&device, seq));
        }
    }
    for name in &expected {
        let text = name.to_string();
        cursors.extend([
            text.clone(),
            format!("{text}~"),
            text[..text.len() - 1].to_owned(),
        ]);
    }
    for cursor in cursors {
        let page = vault.list_segments(Some(&cursor), 7)?;
        let oracle: Vec<_> = expected
            .iter()
            .filter(|name| name.to_string() > cursor)
            .take(7)
            .copied()
            .collect();
        assert_eq!(page, oracle);
    }
    let mut actual = Vec::new();
    let mut cursor = None;
    loop {
        let page = vault.list_segments(cursor.as_deref(), 3)?;
        if page.is_empty() {
            break;
        }
        cursor = page.last().map(ToString::to_string);
        actual.extend(page);
    }
    assert_eq!(actual, expected);
    assert!(vault.list_segments(None, 0)?.is_empty());
    vault.close()
}
