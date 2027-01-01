//! Inspect redb page/table statistics and compaction effect for M3 shadow analysis.
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::expect_used
)]

use cipherfs::core::index::checkpoint::ContributionKind;
use redb::{
    CompactionMode, Database, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition, TableError, TableHandle, UntypedTableHandle,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn file_sizes(path: &Path) -> Result<(u64, u64)> {
    let meta = fs::metadata(path)?;
    // Allocated bytes come from the block count where the platform has one.
    #[cfg(unix)]
    let allocated_bytes = std::os::unix::fs::MetadataExt::blocks(&meta) * 512;
    #[cfg(not(unix))]
    let allocated_bytes = meta.len();
    Ok((meta.len(), allocated_bytes))
}

fn db_stats_json(stats: &redb::DatabaseStats) -> Value {
    let page_size = stats.page_size() as u64;
    let allocated_bytes = stats.allocated_pages() * page_size;
    let live_tree_pages = stats.leaf_pages() + stats.branch_pages();
    let live_tree_bytes = live_tree_pages * page_size;
    let non_user_tree_allocated_pages = stats.allocated_pages().saturating_sub(live_tree_pages);
    json!({
        "page_size": page_size,
        "tree_height": stats.tree_height(),
        "allocated_pages": stats.allocated_pages(),
        "allocated_bytes": allocated_bytes,
        "leaf_pages": stats.leaf_pages(),
        "leaf_bytes": stats.leaf_pages() * page_size,
        "branch_pages": stats.branch_pages(),
        "branch_bytes": stats.branch_pages() * page_size,
        "live_tree_pages": live_tree_pages,
        "live_tree_bytes": live_tree_bytes,
        "non_user_tree_allocated_pages": non_user_tree_allocated_pages,
        "non_user_tree_allocated_bytes": non_user_tree_allocated_pages * page_size,
        "stored_bytes": stats.stored_bytes(),
        "metadata_bytes": stats.metadata_bytes(),
        "fragmented_bytes": stats.fragmented_bytes(),
    })
}

fn inspect_db(
    source_path: &Path,
    scratch_dir: &Path,
    role: &str,
    label: &str,
    test_compact: bool,
) -> Result<Value> {
    let (logical_bytes, physical_bytes) = file_sizes(source_path)?;
    let copy_path = scratch_dir.join(format!("{label}.copy.redb"));
    fs::copy(source_path, &copy_path)?;

    let mut db = Database::builder()
        .set_cache_size(64 * 1024 * 1024)
        .open(&copy_path)?;

    let (initial_stats, savepoints) = {
        let write = db.begin_write()?;
        let stats = write.stats()?;
        let sp: Vec<u64> = write.list_persistent_savepoints()?.collect();
        (db_stats_json(&stats), sp)
    };

    let mut tables_json = Vec::new();
    let mut total_rows = 0u64;
    let mut total_key_bytes = 0u64;
    let mut total_val_bytes = 0u64;
    {
        let read = db.begin_read()?;
        let mut handles: Vec<UntypedTableHandle> = read.list_tables()?.collect();
        handles.sort_by(|a, b| a.name().cmp(b.name()));
        for handle in handles {
            let name = handle.name().to_owned();
            let def: TableDefinition<&[u8], &[u8]> = TableDefinition::new(&name);
            match read.open_table(def) {
                Ok(table) => {
                    let row_count = table.len()?;
                    let tstats = table.stats()?;
                    let mut key_bytes = 0u64;
                    let mut val_bytes = 0u64;
                    let mut max_row = 0usize;
                    let mut kinds = [[0u64; 3]; 9];
                    for entry in table.iter()? {
                        let (k, v) = entry?;
                        let kl = k.value().len();
                        let vl = v.value().len();
                        key_bytes += kl as u64;
                        val_bytes += vl as u64;
                        max_row = max_row.max(kl + vl);
                        if name == "checkpoint_contributions" {
                            let kind =
                                usize::from(*k.value().get(40).ok_or("Short contribution key")?);
                            ContributionKind::try_from(kind as u32)?;
                            kinds[kind][0] += 1;
                            kinds[kind][1] += kl as u64;
                            kinds[kind][2] += vl as u64;
                        }
                    }
                    total_rows += row_count;
                    total_key_bytes += key_bytes;
                    total_val_bytes += val_bytes;
                    if row_count > 0 || tstats.leaf_pages() > 0 || tstats.branch_pages() > 0 {
                        let avg_row = if row_count > 0 {
                            (key_bytes + val_bytes) as f64 / row_count as f64
                        } else {
                            0.0
                        };
                        let mut report = json!({
                            "table": name,
                            "rows": row_count,
                            "key_bytes": key_bytes,
                            "val_bytes": val_bytes,
                            "kv_bytes": key_bytes + val_bytes,
                            "avg_row_bytes": avg_row,
                            "max_row_bytes": max_row,
                            "tree_height": tstats.tree_height(),
                            "leaf_pages": tstats.leaf_pages(),
                            "branch_pages": tstats.branch_pages(),
                            "stored_bytes": tstats.stored_bytes(),
                            "metadata_bytes": tstats.metadata_bytes(),
                            "fragmented_bytes": tstats.fragmented_bytes(),
                        });
                        if name == "checkpoint_contributions" {
                            let mut by_kind = Vec::new();
                            for (kind, &[rows, key_bytes, value_bytes]) in
                                kinds.iter().enumerate().skip(1)
                            {
                                by_kind.push(json!({
                                    "kind": format!("{:?}", ContributionKind::try_from(kind as u32)?),
                                    "rows": rows,
                                    "key_bytes": key_bytes,
                                    "value_bytes": value_bytes,
                                }));
                            }
                            report["by_kind"] = json!(by_kind);
                        }
                        tables_json.push(report);
                    }
                }
                Err(TableError::TableTypeMismatch { .. }) => {
                    let untyped = read.open_untyped_table(handle)?;
                    let row_count = untyped.len()?;
                    let tstats = untyped.stats()?;
                    total_rows += row_count;
                    total_val_bytes += tstats.stored_bytes();
                    if row_count > 0 || tstats.leaf_pages() > 0 || tstats.branch_pages() > 0 {
                        let avg_row = if row_count > 0 {
                            tstats.stored_bytes() as f64 / row_count as f64
                        } else {
                            0.0
                        };
                        tables_json.push(json!({
                            "table": name,
                            "rows": row_count,
                            "key_bytes": 0,
                            "val_bytes": tstats.stored_bytes(),
                            "kv_bytes": tstats.stored_bytes(),
                            "avg_row_bytes": avg_row,
                            "max_row_bytes": 0,
                            "tree_height": tstats.tree_height(),
                            "leaf_pages": tstats.leaf_pages(),
                            "branch_pages": tstats.branch_pages(),
                            "stored_bytes": tstats.stored_bytes(),
                            "metadata_bytes": tstats.metadata_bytes(),
                            "fragmented_bytes": tstats.fragmented_bytes(),
                        }));
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
    tables_json.sort_by(|a, b| {
        b["kv_bytes"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["kv_bytes"].as_u64().unwrap_or(0))
    });

    let mut compact_report = Value::Null;
    if test_compact {
        let direct_compact = match db.compact(CompactionMode::Balanced) {
            Ok(compacted) => format!("ok:{compacted}"),
            Err(err) => format!("err:{err}"),
        };
        if !savepoints.is_empty() {
            let write = db.begin_write()?;
            for sp in &savepoints {
                write.delete_persistent_savepoint(*sp)?;
            }
            write.commit()?;
            let write2 = db.begin_write()?;
            write2.commit()?;
        }
        let after_sp_delete_stats = {
            let write = db.begin_write()?;
            db_stats_json(&write.stats()?)
        };
        let (after_sp_logical, after_sp_physical) = file_sizes(&copy_path)?;
        let mut compact_rounds = 0u32;
        while db.compact(CompactionMode::Balanced)? {
            compact_rounds += 1;
            if compact_rounds >= 8 {
                break;
            }
        }
        let compacted_stats = {
            let write = db.begin_write()?;
            db_stats_json(&write.stats()?)
        };
        drop(db);
        let (compacted_logical, compacted_physical) = file_sizes(&copy_path)?;
        compact_report = json!({
            "direct_compact_with_savepoints": direct_compact,
            "after_delete_savepoints_logical_bytes": after_sp_logical,
            "after_delete_savepoints_physical_bytes": after_sp_physical,
            "after_delete_savepoints_stats": after_sp_delete_stats,
            "compact_rounds": compact_rounds,
            "compacted_logical_bytes": compacted_logical,
            "compacted_physical_bytes": compacted_physical,
            "compacted_stats": compacted_stats,
        });
    } else {
        drop(db);
    }

    fs::remove_file(&copy_path)?;
    Ok(json!({
        "role": role,
        "label": label,
        "path": source_path.display().to_string(),
        "logical_bytes": logical_bytes,
        "physical_bytes": physical_bytes,
        "persistent_savepoints": savepoints,
        "total_rows": total_rows,
        "total_key_bytes": total_key_bytes,
        "total_val_bytes": total_val_bytes,
        "total_kv_bytes": total_key_bytes + total_val_bytes,
        "stats": initial_stats,
        "compact": compact_report,
        "nonempty_tables": tables_json,
    }))
}

fn find_redb_files(root: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let path = entry.path();
        if ft.is_dir() {
            find_redb_files(&path, out)?;
        } else if ft.is_file() && path.extension().is_some_and(|e| e == "redb") {
            out.push(path);
        }
    }
    Ok(())
}

fn classify_role(rel: &str) -> &'static str {
    if rel == "full/metadata.redb" {
        "full_primary"
    } else if rel == "partial/metadata.redb" {
        "partial_primary"
    } else if rel.contains("shadow-") && rel.ends_with("metadata.redb") {
        "partial_shadow"
    } else if rel.starts_with("partial/") && rel.ends_with("inputs.redb") {
        "partial_inputs"
    } else if rel.starts_with("full/") && rel.ends_with("inputs.redb") {
        "full_inputs"
    } else if rel.ends_with("cache-index.redb") {
        "cache_index"
    } else {
        "other"
    }
}

fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let mode = args.get(2).and_then(|arg| arg.to_str());
    let full_before_publication = mode == Some("--full-before-publication");
    let partial_first_close = mode == Some("--partial-first-close");
    if args.len() != 2 && !(args.len() == 3 && (full_before_publication || partial_first_close)) {
        return Err(
            "Usage: m3_shadow_inspect ROOT SCRATCH_DIR [--full-before-publication|--partial-first-close]"
                .into(),
        );
    }
    let rehearsal_root = &args[0];
    let scratch_dir = &args[1];
    fs::create_dir_all(scratch_dir)?;

    let mut files = Vec::new();
    if partial_first_close {
        files.push(rehearsal_root.join("partial/metadata.redb"));
    } else {
        find_redb_files(rehearsal_root, &mut files)?;
        files.sort();
    }

    let mut reports = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(rehearsal_root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let role = if full_before_publication {
            if rel == "metadata.redb" {
                "full_primary"
            } else if rel.ends_with("/inputs.redb") {
                "full_inputs"
            } else {
                "other"
            }
        } else {
            classify_role(&rel)
        };
        let safe_label = rel.replace('/', "__");
        let do_compact = !full_before_publication
            && !partial_first_close
            && matches!(role, "partial_shadow" | "partial_primary" | "full_primary");
        reports.push(inspect_db(
            &path,
            scratch_dir,
            role,
            &safe_label,
            do_compact,
        )?);
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "rehearsal_root": rehearsal_root.display().to_string(),
            "databases": reports,
        }))?
    );
    Ok(())
}
