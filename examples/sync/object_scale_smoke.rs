//! Phase-A raw-object row-count smoke test; Stage-B latency/space budgets are separate.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]
use cipherfs::core::{Clock, Vault, work_metrics::WorkMeasurement};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStoreLimits, SyncReport, VaultSyncEngine,
    work_metrics::ObservedStore,
};
use serde_json::{Value, json};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Instant,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "public-object-scale-smoke-password";
const RSS_LIMIT_BYTES: u64 = 512 * 1024 * 1024;

struct FixedClock;
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        1_800_000_000_000
    }
}

fn key(index: usize) -> Vec<u8> {
    format!("scale\0/{index:016x}").into_bytes()
}
fn body(index: usize) -> [u8; 32] {
    *blake3::hash(&(index as u64).to_be_bytes()).as_bytes()
}
fn quiet(report: &SyncReport) -> bool {
    report.uploaded_segments == 0
        && report.applied_segments == 0
        && report.pending_segments == 0
        && report.waiting_for_content_segments == 0
        && report.uploaded_packs == 0
        && !report.position_published
        && !report.recovery_proof_deferred
        && report.gc.deleted_packs == 0
        && report.gc.deleted_segments == 0
        && report.gc.repacked_packs == 0
        && report.gc.repaired_locators == 0
}

#[cfg(target_os = "linux")]
fn peak_rss_bytes() -> Result<u64> {
    let status = fs::read_to_string("/proc/self/status")?;
    let kib = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("Linux peak RSS missing")?
        .parse::<u64>()?;
    Ok(kib.checked_mul(1024).ok_or("RSS overflow")?)
}
#[cfg(not(target_os = "linux"))]
fn peak_rss_bytes() -> Result<u64> {
    Err("Run this acceptance experiment in the pinned Linux container".into())
}

fn allocation(root: &Path, count: usize) -> Result<Value> {
    let mut pending = vec![root.to_owned()];
    let (mut files, mut logical, mut allocated, mut redb_allocated) = (0u64, 0u64, 0u64, 0u64);
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file() {
                #[cfg(unix)]
                let bytes = {
                    use std::os::unix::fs::MetadataExt;
                    metadata
                        .blocks()
                        .checked_mul(512)
                        .ok_or("Allocation overflow")?
                };
                #[cfg(not(unix))]
                let bytes = metadata.len();
                files += 1;
                logical = logical.checked_add(metadata.len()).ok_or("Size overflow")?;
                allocated = allocated.checked_add(bytes).ok_or("Size overflow")?;
                if entry.path().extension().is_some_and(|ext| ext == "redb") {
                    redb_allocated = redb_allocated.checked_add(bytes).ok_or("Size overflow")?;
                }
            } else {
                return Err(io::Error::other("Unexpected fixture file type").into());
            }
        }
    }
    Ok(
        json!({"files_count":files,"logical_bytes":logical,"allocated_bytes":allocated,
        "redb_allocated_bytes":redb_allocated,"allocated_per_object_bytes":allocated.div_ceil(count as u64),
        "redb_allocated_per_object_bytes":redb_allocated.div_ceil(count as u64),
        "method":"all closed-vault regular files; filesystem allocated blocks times 512; free pages included; no empty-vault subtraction"}),
    )
}

fn measure_tier(root: &Path, count: usize) -> Result {
    fs::create_dir(root)?;
    let vault_path = root.join("vault");
    let store_path = root.join("store");
    fs::create_dir(&store_path)?;
    let started = Instant::now();
    let vault = Vault::create_with_clock(&vault_path, PASSWORD, Arc::new(FixedClock))?;
    for index in 0..count {
        let receipt = vault.put_object(&key(index), &body(index))?;
        assert!(!receipt.local_only);
        if (index + 1) % 10_000 == 0 {
            eprintln!(
                "{}",
                json!({"objects_count":count,"completed_count":index+1,
                "elapsed_ms":started.elapsed().as_millis() as u64})
            );
        }
    }
    assert_eq!(vault.list_objects()?.len(), count);
    for index in [0, count / 2, count - 1] {
        assert_eq!(vault.get_object(&key(index))?, body(index));
    }
    let write_duration_ms = started.elapsed().as_millis() as u64;
    let store = ObservedStore::new(Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?));
    let setup_started = Instant::now();
    let mut settled = false;
    let mut rounds = 0;
    for _ in 0..8 {
        let report = VaultSyncEngine::new(&vault, &store).synchronize()?;
        rounds += 1;
        if quiet(&report) && vault.unpublished_count()? == 0 {
            settled = true;
            break;
        }
    }
    assert!(
        settled,
        "Fixture did not reach a quiescent metadata/body cut"
    );
    let setup_duration_ms = setup_started.elapsed().as_millis() as u64;
    vault.close()?;

    let observed = WorkMeasurement::begin()?;
    let started = Instant::now();
    let vault = Vault::open_with_clock(&vault_path, PASSWORD, Arc::new(FixedClock))?;
    let open_duration_ms = started.elapsed().as_millis() as u64;
    let open = observed.finish();
    assert_eq!(open.non_audit_redb_commit_count(), 0);
    store.reset_counters();
    let observed = WorkMeasurement::begin()?;
    let started = Instant::now();
    let idle_report = VaultSyncEngine::new(&vault, &store).synchronize()?;
    let idle_duration_ms = started.elapsed().as_millis() as u64;
    let idle = observed.finish();
    assert_eq!(idle.metadata_write_transaction_count, 0);
    assert_eq!(idle.metadata_commit_count, 0);
    let requests = store.counters();
    assert!(quiet(&idle_report), "Measured exchange was not idle");
    assert_eq!(requests.delete_count, 0);
    let observed = WorkMeasurement::begin()?;
    let started = Instant::now();
    let actual = vault.get_object(&key(count - 1))?;
    let point_duration_ms = started.elapsed().as_millis() as u64;
    let point = observed.finish();
    assert_eq!(actual, body(count - 1));
    vault.close()?;
    let allocation = allocation(&vault_path, count)?;
    let peak = peak_rss_bytes()?;
    assert!(peak <= RSS_LIMIT_BYTES, "Client peak RSS {peak} bytes");
    let result = json!({"objects_count":count,"body_size_bytes":32,"namespace":"raw_object",
        "profile":"default_production","cache_state":"warm OS cache; no cache drop attempted",
        "write_duration_ms":write_duration_ms,"setup_duration_ms":setup_duration_ms,"setup_rounds_count":rounds,
        "open":{"duration_ms":open_duration_ms,"rows_read_count":open.rows_read_count(),"work":open},
        "idle":{"duration_ms":idle_duration_ms,"rows_read_count":idle.rows_read_count(),"work":idle,"store":requests},
        "point":{"duration_ms":point_duration_ms,"rows_read_count":point.rows_read_count(),"work":point},
        "local_storage":allocation,"client_peak_rss_bytes":peak,"client_rss_limit_bytes":RSS_LIMIT_BYTES,
        "latency_and_per_object_space_budgets_enforced":false});
    fs::write(
        root.join("measurement.json"),
        serde_json::to_vec_pretty(&result)?,
    )?;
    println!("{}", result);
    Ok(())
}

fn run() -> Result {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "--tier") {
        if args.len() != 3 {
            return Err("Expected --tier NEW_DIRECTORY OBJECT_COUNT".into());
        }
        let count = args[2].parse::<usize>()?;
        if !(1..=100_000).contains(&count) {
            return Err("Tier must contain 1..=100000 objects".into());
        }
        return measure_tier(Path::new(&args[1]), count);
    }
    let root = PathBuf::from(args.first().ok_or("Expected a new output directory")?);
    let counts = if args.len() == 1 {
        vec![10_000, 100_000]
    } else {
        args[1..]
            .iter()
            .map(|arg| arg.parse::<usize>())
            .collect::<std::result::Result<Vec<_>, _>>()?
    };
    if counts.len() < 2
        || counts.windows(2).any(|pair| pair[0] >= pair[1])
        || counts.iter().any(|count| !(1..=100_000).contains(count))
    {
        return Err("Expected at least two increasing counts in 1..=100000".into());
    }
    fs::create_dir(&root)?;
    let mut tiers = Vec::<Value>::new();
    for count in counts {
        let path = root.join(format!("n-{count}"));
        let status = Command::new(std::env::current_exe()?)
            .arg("--tier")
            .arg(&path)
            .arg(count.to_string())
            .status()?;
        if !status.success() {
            return Err("Isolated scale tier failed".into());
        }
        tiers.push(serde_json::from_slice(&fs::read(
            path.join("measurement.json"),
        )?)?);
    }
    let mut violations = Vec::new();
    for phase in ["open", "idle", "point"] {
        for metric in [
            "metadata_scan_row_read_count",
            "metadata_decrypted_row_count",
        ] {
            if tiers
                .iter()
                .any(|tier| tier[phase]["work"][metric] != tiers[0][phase]["work"][metric])
            {
                violations.push(format!("{phase}.work.{metric}"));
            }
        }
        if tiers
            .iter()
            .any(|tier| tier[phase]["rows_read_count"] != tiers[0][phase]["rows_read_count"])
        {
            violations.push(format!("{phase}.rows_read_count"));
        }
    }
    let result = json!({"tiers":tiers,"constant_row_counts":violations.is_empty(),"violations":violations,
        "measurement_scope":"isolated process per tier; real raw-key writes; settled default-profile Directory sync; read-only reopen; idle store exchange; one full local object read",
        "phase_a_scale_tiers":tiers.len()==2 && tiers[0]["objects_count"]==10_000 && tiers[1]["objects_count"]==100_000});
    fs::write(root.join("smoke.json"), serde_json::to_vec_pretty(&result)?)?;
    println!("{}", result);
    if !violations.is_empty() {
        return Err("Open, idle or point-read row counts grew between tiers".into());
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Object scale smoke failed: {error}");
        std::process::exit(1);
    }
}
