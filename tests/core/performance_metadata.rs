//! Observe a public query without retaining its keys, names or signed bodies.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![allow(clippy::unwrap_used)]
use cipherfs::core::{Vault, performance};
#[test]
fn metadata_cursor_tables_are_attributed_without_business_values() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "PRIVATE_PASSWORD_CANARY").unwrap();
    for n in 0..8 {
        vault
            .write_file(&format!("PRIVATE_PATH_CANARY-{n}"), b"PRIVATE_BODY_CANARY")
            .unwrap();
        vault.flush_pending_records().unwrap();
    }
    let before = performance::metadata_scan_snapshot();
    let page = vault.list_segments(None, 1).unwrap();
    assert_eq!(page.len(), 1);
    let after = performance::metadata_scan_snapshot();
    let previous = before
        .tables
        .iter()
        .find(|row| row.table_name == "segment_meta")
        .map_or(0, |row| row.scan_rows_count);
    let current = after
        .tables
        .iter()
        .find(|row| row.table_name == "segment_meta")
        .unwrap();
    assert!(current.scan_rows_count > previous);
    assert!(current.scan_value_read_bytes > 0);
    println!(
        "METADATA_CURSOR_QUERY_JSON {}",
        serde_json::json!({
        "requested_entries_count":1,"returned_entries_count":page.len(),
        "scanned_rows_count":current.scan_rows_count-previous,
        "table_name":"segment_meta","production_cause_confirmed":false})
    );
    let json = serde_json::to_string(&after).unwrap();
    assert!(!json.contains("CANARY"));
    println!("METADATA_SCAN_JSON {json}");
    vault.close().unwrap();
}
