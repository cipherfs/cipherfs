//! Single-Full-vault rehearsal of one write per synthetic object key.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use cipherfs::core::{Vault, performance::metadata_scan_snapshot, work_metrics::WorkMeasurement};
use serde_json::json;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "public-object-scale-fixture-password";
const BODY_SIZES: [usize; 4] = [8_000, 16_000, 32_000, 128_000];
const REPORT_INTERVAL: u64 = 10_000;
const WORK_WINDOW_WRITES: u64 = 1_000;
const WORK_WINDOW_BOUNDARIES: [u64; 2] = [10_000, 50_000];
const SAMPLE_STRIDE: u64 = 104_729;

fn body_size(sizes: &[usize], index: u64) -> usize {
    sizes[(index * SAMPLE_STRIDE % sizes.len() as u64) as usize]
}

#[cfg(unix)]
fn allocated_bytes(metadata: &fs::Metadata) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(metadata.blocks() * 512)
}

#[cfg(not(unix))]
fn allocated_bytes(_metadata: &fs::Metadata) -> Result<u64> {
    Err("Allocated-block measurements require the Linux measurement container".into())
}

fn total_files(path: &Path, accepts: &impl Fn(&Path) -> bool) -> Result<(u64, u64, u64)> {
    let mut total = (0, 0, 0);
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            let child = total_files(&path, accepts)?;
            total.0 += child.0;
            total.1 += child.1;
            total.2 += child.2;
        } else if accepts(&path) {
            let metadata = entry.metadata()?;
            total.0 += 1;
            total.1 += metadata.len();
            total.2 += allocated_bytes(&metadata)?;
        }
    }
    Ok(total)
}

fn peak_rss_bytes() -> Result<u64> {
    let status = fs::read_to_string("/proc/self/status")?;
    let peak = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.split_whitespace().next())
        .ok_or("Missing VmHWM")?;
    Ok(peak.parse::<u64>()? * 1024)
}

fn measure(root: &Path, count: u64, sizes: &[usize]) -> Result<()> {
    let path = root.join("vault");
    let vault = Vault::create(&path, PASSWORD)?;
    let storage = path.join("storage");
    let mut buffer = Vec::new();
    let mut staging_peak_bytes = 0;
    let mut body_bytes = 0;
    let mut first_staging_sample = 0;
    let mut point_write = None;
    let mut write_window = None;
    let mut put_duration = Duration::ZERO;
    let started = Instant::now();

    for index in 0..count {
        let completed = index + 1;
        // End before the boundary so the final-write observation can stand alone.
        if count >= completed + WORK_WINDOW_WRITES
            && WORK_WINDOW_BOUNDARIES.contains(&(completed + WORK_WINDOW_WRITES))
        {
            write_window = Some((
                WorkMeasurement::begin()?,
                put_duration,
                metadata_scan_snapshot(),
            ));
        }
        let key = index.to_be_bytes();
        buffer.resize(body_size(sizes, index), 0);
        let body = &mut buffer[..];
        blake3::Hasher::new().update(&key).finalize_xof().fill(body);
        let observation = (index == count - 1)
            .then(WorkMeasurement::begin)
            .transpose()?;
        let put_started = Instant::now();
        vault.put_object(&key, body)?;
        put_duration += put_started.elapsed();
        if let Some(observation) = observation {
            point_write = Some(observation.finish());
        }
        body_bytes += body.len() as u64;
        if WORK_WINDOW_BOUNDARIES.contains(&(completed + 1))
            && let Some((window, put_before, scans_before)) = write_window.take()
        {
            let work = window.finish();
            eprintln!(
                "{}",
                json!({"kind":"progress","progress":{
                    "first_write_number":completed + 1 - WORK_WINDOW_WRITES, "completed_count":completed,
                    "window_writes_count":WORK_WINDOW_WRITES,
                    "put_calls_duration_s":(put_duration - put_before).as_secs_f64(),
                    "rows_read_count":work.rows_read_count(),
                    "rows_decrypted_count":work.metadata_decrypted_row_count,
                    "redb_commit_count":work.redb_commit_count() + work.redb_durability_barrier_commit_count,
                    "redb_commit_duration_ns":work.redb_commit_duration_ns,
                    "pack_fsync_count":work.pack_fsync_count,
                    "full_log_mirror_duration_ns":work.full_log_mirror_duration_ns,
                    "work_counters":work,
                    "metadata_scans_before":scans_before,
                    "metadata_scans_after":metadata_scan_snapshot()
                },"trace":{"duration_ms":started.elapsed().as_secs_f64() * 1000.0}})
            );
        }
        let report = completed % REPORT_INTERVAL == 0;
        if index == 0 || report || completed == count {
            let staged_bytes = vault.staged_bytes()?;
            if index == 0 {
                first_staging_sample = staged_bytes;
            }
            staging_peak_bytes = staging_peak_bytes.max(staged_bytes);
        }
        if report {
            eprintln!(
                "{}",
                json!({"kind":"progress","progress":{
                "completed_count":completed, "staging_sample_peak_bytes":staging_peak_bytes,
                "put_calls_duration_s":put_duration.as_secs_f64()
            },"trace":{"duration_ms":started.elapsed().as_secs_f64() * 1000.0}})
            );
        }
    }
    let write_seconds = started.elapsed().as_secs_f64();

    vault.flush_pending_records()?;
    let mut remaining = vault.staged_bytes()?;
    while remaining != 0 {
        vault.flush_remote_pack(true)?;
        let after = vault.staged_bytes()?;
        if after >= remaining {
            return Err("Full volume did not drain all staged bytes".into());
        }
        remaining = after;
    }
    let drain_seconds = started.elapsed().as_secs_f64();
    let mut cursor = None;
    let mut segments_count = 0;
    let mut signed_log_bytes = 0;
    loop {
        let page = vault.list_segments(cursor.as_deref(), 1024)?;
        for name in &page {
            if let cipherfs::core::ObjectName::Segment { len, .. } = name {
                signed_log_bytes += *len;
                segments_count += 1;
            }
        }
        let Some(last) = page.last() else { break };
        cursor = Some(last.to_string());
    }
    drop(vault);
    let (pack_count, pack_bytes, _) = total_files(&storage.join("p"), &|_| true)?;
    if pack_count == 0 || pack_bytes < body_bytes {
        return Err("Full volume pack bytes are below the fixture body bytes".into());
    }
    let (segment_container_count, segment_container_bytes, _) =
        total_files(&storage.join("i"), &|file| {
            file.strip_prefix(&storage)
                .ok()
                .and_then(Path::to_str)
                .and_then(cipherfs::core::ObjectName::parse)
                .is_some_and(|name| {
                    matches!(name, cipherfs::core::ObjectName::SegmentContainer { .. })
                })
        })?;

    let (redb_count, redb_logical_bytes, redb_allocated_bytes) = total_files(&path, &|file| {
        file.extension().is_some_and(|ext| ext == "redb")
    })?;
    eprintln!(
        "{}",
        json!({"kind":"progress","progress":{
            "message":"Confirmed all packs and closed the vault",
            "completed_count":count,"body_bytes":body_bytes,
            "signed_log_bytes":signed_log_bytes,"redb_allocated_bytes":redb_allocated_bytes
        },"trace":{"duration_ms":started.elapsed().as_secs_f64() * 1000.0}})
    );
    let reopen_observation = WorkMeasurement::begin()?;
    let reopen = Instant::now();
    let vault = Vault::open(&path, PASSWORD)?;
    let reopen_ms = reopen.elapsed().as_secs_f64() * 1000.0;
    let reopen_work = reopen_observation.finish();
    // Reopen schedules a Full metadata mirror. Settle it before measuring
    // an idle local publisher boundary on this vault without a store.
    vault.flush_remote_pack(false)?;
    let idle_observation = WorkMeasurement::begin()?;
    let idle = Instant::now();
    if vault.flush_remote_pack(false)?.is_some() || vault.flush_pending_records()? != 0 {
        return Err("Local publisher boundary was not idle after reopen".into());
    }
    let idle_local_publisher_duration_ms = idle.elapsed().as_secs_f64() * 1000.0;
    let idle_work = idle_observation.finish();
    for index in [0, count / 2, count - 1] {
        let key = index.to_be_bytes();
        let expected_size = body_size(sizes, index);
        let body = vault.get_object(&key)?;
        buffer.resize(expected_size, 0);
        let expected = &mut buffer[..];
        blake3::Hasher::new()
            .update(&key)
            .finalize_xof()
            .fill(expected);
        if body != expected {
            return Err("Reopened fixture body differs from the deterministic input".into());
        }
    }
    let work = point_write.ok_or("Missing point write observation")?;
    println!(
        "{}",
        json!({"kind":"result","result":{"code":"object_scale_measured","measurement":{
        "objects_count":count,"body_bytes":body_bytes,"size_sample_count":sizes.len(),"signed_segments_count":segments_count,
        "signed_log_bytes":signed_log_bytes,"log_bytes_per_object":signed_log_bytes as f64 / count as f64,
        "segment_container_files_count":segment_container_count,"segment_container_bytes":segment_container_bytes,

        "redb_files_count":redb_count,"redb_logical_bytes":redb_logical_bytes,"redb_allocated_bytes":redb_allocated_bytes,
        "index_bytes_per_object":redb_allocated_bytes as f64 / count as f64,
        "write_duration_s":write_seconds,"write_through_drain_duration_s":drain_seconds,
        "put_calls_duration_s":put_duration.as_secs_f64(),
        "write_objects_per_second":count as f64 / write_seconds,"write_bytes_per_second":body_bytes as f64 / write_seconds,
        "confirmed_packs_count":pack_count,"confirmed_pack_bytes":pack_bytes,
        "confirmed_packs_per_second":pack_count as f64 / drain_seconds,
        "confirmed_pack_bytes_per_second":pack_bytes as f64 / drain_seconds,
        "first_staging_sample_bytes":first_staging_sample,"staging_sample_peak_bytes":staging_peak_bytes,
        "process_rss_peak_bytes":peak_rss_bytes()?,"warm_reopen_ms":reopen_ms,
        "warm_reopen_rows_read_count":reopen_work.rows_read_count(),
        "warm_reopen_rows_decrypted_count":reopen_work.metadata_decrypted_row_count,
        "idle_local_publisher_duration_ms":idle_local_publisher_duration_ms,
        "idle_local_publisher_rows_read_count":idle_work.rows_read_count(),
        "idle_local_publisher_rows_decrypted_count":idle_work.metadata_decrypted_row_count,
        "idle_local_publisher_redb_commit_count":idle_work.redb_commit_count(),
        "last_write_pack_fsync_count":work.pack_fsync_count,"last_write_redb_commit_count":work.redb_commit_count()
    }},"trace":{}})
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let root = PathBuf::from(args.next().ok_or("Missing fixture path")?);
    let count = args
        .next()
        .ok_or("Missing object count")?
        .into_string()
        .map_err(|_| "Invalid object count")?
        .parse::<u64>()?;
    if !(1..10_000_000).contains(&count) {
        return Err("Object count must be between 1 and 9,999,999".into());
    }
    let sizes = if let Some(path) = args.next() {
        BufReader::new(fs::File::open(path)?)
            .lines()
            .map(|line| Ok(line?.parse::<usize>()?))
            .collect::<Result<Vec<_>>>()?
    } else {
        BODY_SIZES.to_vec()
    };
    if sizes.is_empty() || sizes.len() as u64 % SAMPLE_STRIDE == 0 {
        return Err("The size sample must be nonempty and coprime with the sampling stride".into());
    }
    measure(&root, count, &sizes)
}
