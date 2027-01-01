//! Finite old-model scale diagnostics. No snapshot/GC policy is disabled.
//! The current implementation has no object namespace; this factory labels its
//! temporary path adapter explicitly. The object implementation must replace it.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]
use cipherfs::core::{Clock, ContentType, Publish, Vault, work_metrics::WorkMeasurement};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStoreLimits, SyncReport, VaultSyncEngine,
    work_metrics::ObservedStore,
};
use serde_json::{Value, json};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const BODY_BYTES: usize = 32;
const CLOCK_START_EPOCH_MS: u64 = 1_800_000_000_000;
const SETTLE_ROUNDS_MAX_COUNT: usize = 8;

struct FixtureClock(AtomicU64);
impl Clock for FixtureClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn key(index: usize) -> String {
    format!("objects/{index:040x}")
}
fn body(index: usize) -> [u8; BODY_BYTES] {
    *blake3::hash(&(index as u64).to_be_bytes()).as_bytes()
}

fn emit_progress(value: Value, started: Instant) {
    eprintln!(
        "{}",
        json!({"kind":"progress","progress":value,"trace":{"duration_ms":started.elapsed().as_secs_f64()*1000.0}})
    );
}

fn quiescent(report: &SyncReport) -> bool {
    report.uploaded_segments == 0
        && report.applied_segments == 0
        && report.pending_segments == 0
        && report.waiting_for_content_segments == 0
        && report.uploaded_packs == 0
        && !report.position_published
        && !report.recovery_proof_deferred
        && !report.gc.deferred
        && report.gc.deleted_packs == 0
        && report.gc.deleted_segments == 0
        && report.gc.repacked_packs == 0
        && report.gc.repaired_locators == 0
}

fn sync_report(report: &SyncReport) -> Value {
    json!({"uploaded_segments_count":report.uploaded_segments,"applied_segments_count":report.applied_segments,
        "pending_segments_count":report.pending_segments,"waiting_for_content_segments_count":report.waiting_for_content_segments,
        "uploaded_packs_count":report.uploaded_packs,
        "position_published":report.position_published,"gc_deferred":report.gc.deferred})
}

#[cfg(unix)]
fn allocated_bytes(path: &Path) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path)?
        .blocks()
        .checked_mul(512)
        .ok_or_else(|| io::Error::other("Allocation count overflow"))
}
#[cfg(not(unix))]
fn allocated_bytes(_path: &Path) -> io::Result<u64> {
    Err(io::Error::other(
        "This experiment requires actual Unix allocated-block measurements",
    ))
}

fn redb_allocation(path: &Path) -> Result<Value> {
    let mut pending = vec![path.to_path_buf()];
    let mut files_count = 0u64;
    let mut total_allocated_bytes = 0u64;
    let mut total_logical_bytes = 0u64;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(entry.path());
            }
            if kind.is_file()
                && entry
                    .path()
                    .extension()
                    .is_some_and(|extension| extension == "redb")
            {
                files_count += 1;
                total_allocated_bytes = total_allocated_bytes
                    .checked_add(allocated_bytes(&entry.path())?)
                    .ok_or("Allocation overflow")?;
                total_logical_bytes = total_logical_bytes
                    .checked_add(entry.metadata()?.len())
                    .ok_or("Length overflow")?;
            }
        }
    }
    Ok(
        json!({"database_files_count":files_count,"allocated_bytes":total_allocated_bytes,"logical_bytes":total_logical_bytes,
        "allocation_method":"filesystem allocated blocks times 512; includes all redb files and free pages; no empty-vault subtraction"}),
    )
}

fn measure_tier(root: &Path, count: usize) -> Result<Value> {
    let tier = root.join(format!("n-{count}"));
    fs::create_dir(&tier)?;
    let vault_path = tier.join("vault");
    let store_path = tier.join("store");
    fs::create_dir(&store_path)?;
    let clock = Arc::new(FixtureClock(AtomicU64::new(CLOCK_START_EPOCH_MS)));
    let generated = Instant::now();
    let vault =
        Vault::create_with_clock(&vault_path, "public-scale-fixture-password", clock.clone())?;
    let mut write_work = None;
    let mut write_duration_ms = 0.0;
    for index in 0..count {
        clock
            .0
            .store(CLOCK_START_EPOCH_MS + index as u64 + 1, Ordering::Relaxed);
        let observation = if index + 1 == count {
            Some(WorkMeasurement::begin()?)
        } else {
            None
        };
        let started = Instant::now();
        vault.write_file_with(
            &key(index),
            &body(index),
            ContentType::Given("application/octet-stream".into()),
            Publish::Force,
        )?;
        if let Some(observation) = observation {
            write_duration_ms = started.elapsed().as_secs_f64() * 1000.0;
            write_work = Some(observation.finish());
        }
        if (index + 1) % 10_000 == 0 || index + 1 == count {
            emit_progress(
                json!({"message":"Created single-unit fixture entries","objects_count":count,"completed_count":index+1}),
                generated,
            );
        }
    }
    if vault.list_file_entries("")?.len() != count {
        return Err("Fixture entry count mismatch".into());
    }
    for sample in 0..32.min(count) {
        let index = sample * count / 32.min(count);
        if vault.read_file(&key(index))? != body(index) {
            return Err("Fixture content sample mismatch".into());
        }
    }
    let fixture_creation_duration_ms = generated.elapsed().as_secs_f64() * 1000.0;
    let setup_started = Instant::now();
    let store = ObservedStore::new(Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?));
    let engine = VaultSyncEngine::new(&vault, &store);
    let mut setup = Vec::new();
    let mut settled = false;
    for _ in 0..SETTLE_ROUNDS_MAX_COUNT {
        match engine.synchronize() {
            Ok(report) => {
                let unpublished_count = vault.unpublished_count()?;
                settled = quiescent(&report) && unpublished_count == 0;
                setup.push(json!({"succeeded":true,"report":sync_report(&report),"quiescent":settled,"unpublished_count":unpublished_count}));
                if settled {
                    break;
                }
            }
            Err(error) => {
                setup.push(json!({"succeeded":false,"error":error.to_string(),"quiescent":false}));
                break;
            }
        }
    }
    let setup_duration_ms = setup_started.elapsed().as_secs_f64() * 1000.0;
    store.reset_counters();
    let observation = WorkMeasurement::begin()?;
    let idle_started = Instant::now();
    let idle_result = engine.synchronize();
    let idle_duration_ms = idle_started.elapsed().as_secs_f64() * 1000.0;
    let idle_work = observation.finish();
    if idle_result.is_ok() {
        assert_eq!(idle_work.metadata_write_transaction_count, 0);
        assert_eq!(idle_work.metadata_commit_count, 0);
    }
    let store_work = store.counters();
    let idle = match idle_result {
        Ok(report) => {
            json!({"succeeded":true,"report":sync_report(&report),"quiescent":quiescent(&report)})
        }
        Err(error) => json!({"succeeded":false,"error":error.to_string(),"quiescent":false}),
    };
    drop(vault);
    let observation = WorkMeasurement::begin()?;
    let open_started = Instant::now();
    let vault = Vault::open_with_clock(&vault_path, "public-scale-fixture-password", clock)?;
    let open_duration_ms = open_started.elapsed().as_secs_f64() * 1000.0;
    let open_work = observation.finish();
    if vault.read_file(&key(count - 1))? != body(count - 1) {
        return Err("Reopened fixture content mismatch".into());
    }
    drop(vault);
    let allocation = redb_allocation(&vault_path)?;
    let allocated = allocation["allocated_bytes"]
        .as_u64()
        .ok_or("Missing allocation")?;
    let write_work = write_work.ok_or("Missing write observation")?;
    let report = json!({"objects_count":count,"fixture_path":tier,"body_size_bytes":BODY_BYTES,
        "fixture_kind":"synthetic_single_unit_legacy_path_adapter","fixture_creation_duration_ms":fixture_creation_duration_ms,
        "audit_mode":"off_core_default","fixture_clock_start_epoch_ms":CLOCK_START_EPOCH_MS,
        "setup_duration_ms":setup_duration_ms,"setup":setup,"settled_before_idle":settled,
        "idle":{"duration_ms":idle_duration_ms,"outcome":idle,"work":idle_work,"rows_read_count":idle_work.rows_read_count(),"redb_commit_count":idle_work.redb_commit_count(),"store":store_work},
        "open":{"duration_ms":open_duration_ms,"work":open_work,"rows_read_count":open_work.rows_read_count()},
        "write":{"duration_ms":write_duration_ms,"work":write_work,"redb_commit_count":write_work.redb_commit_count()},
        "redb":allocation,"per_object_redb_upper_bound_bytes":allocated.div_ceil(count as u64),
        "cache_state":"warm OS cache; no cache drop attempted","whole_process_memory_acceptance_measured":false,
        "database_cache_configuration":"ordinary local databases use a 128 MiB page cache; this diagnostic does not accept client memory",
        "snapshot_gc_and_artifact_limits":"unchanged defaults; errors retained as failures, never bypassed"});
    fs::write(
        tier.join("measurement.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    Ok(report)
}

fn failures(tiers: &[Value]) -> Vec<Value> {
    let mut failures = Vec::new();
    for tier in tiers {
        let count = &tier["objects_count"];
        for (name, passed) in [
            (
                "idle_success_and_quiescence",
                tier["idle"]["outcome"]["quiescent"] == true && tier["settled_before_idle"] == true,
            ),
            (
                "idle_below_100_ms",
                tier["idle"]["duration_ms"]
                    .as_f64()
                    .is_some_and(|value| value < 100.0),
            ),
            (
                "open_below_1000_ms",
                tier["open"]["duration_ms"]
                    .as_f64()
                    .is_some_and(|value| value < 1000.0),
            ),
            (
                "redb_at_most_900_bytes_per_object",
                tier["per_object_redb_upper_bound_bytes"]
                    .as_u64()
                    .is_some_and(|value| value <= 900),
            ),
            (
                "one_pack_fsync_per_write",
                tier["write"]["work"]["pack_fsync_count"] == 1,
            ),
            (
                "one_redb_commit_per_write",
                tier["write"]["redb_commit_count"] == 1,
            ),
        ] {
            if !passed {
                failures.push(json!({"objects_count":count,"requirement":name}));
            }
        }
    }
    if let Some(first) = tiers.first() {
        for (phase, domain) in [("idle", "work"), ("idle", "store"), ("open", "work")] {
            if let Some(counters) = first[phase][domain].as_object() {
                for (name, reference) in counters {
                    if tiers
                        .iter()
                        .any(|tier| tier[phase][domain][name] != *reference)
                    {
                        failures.push(json!({"requirement":"work_count_independent_of_total_objects","metric":format!("{phase}.{domain}.{name}"),
                            "observations":tiers.iter().map(|tier|json!({"objects_count":tier["objects_count"],"value_count":tier[phase][domain][name]})).collect::<Vec<_>>()}));
                    }
                }
            }
        }
    }
    failures
}

fn run(started: Instant) -> Result<bool> {
    let mut arguments = std::env::args().skip(1);
    let root = PathBuf::from(
        arguments
            .next()
            .ok_or("Expected a new fixture output directory")?,
    );
    let mut counts = Vec::new();
    let mut assert_contract = false;
    for argument in arguments {
        if argument == "--assert-contract" {
            assert_contract = true;
        } else {
            counts.push(argument.parse::<usize>()?);
        }
    }
    if counts.is_empty() {
        counts = vec![10_000, 100_000, 1_000_000];
    }
    if counts.contains(&0) || counts.iter().any(|count| *count > 10_000_000) {
        return Err("Object count is outside the diagnostic bounds".into());
    }
    fs::create_dir(&root)?;
    let mut tiers = Vec::new();
    for count in counts {
        let tier = measure_tier(&root, count)?;
        emit_progress(
            json!({"message":"Completed scale tier","measurement":tier}),
            started,
        );
        tiers.push(tier);
    }
    let violations = failures(&tiers);
    let passed = violations.is_empty();
    let result = json!({"fixture_surface":"legacy path adapter pending the object API","tiers":tiers,"contract_passed":passed,
        "violations":violations,"real_key_acceptance_executed":false});
    fs::write(
        root.join("baseline.json"),
        serde_json::to_vec_pretty(&result)?,
    )?;
    if assert_contract && !passed {
        eprintln!(
            "{}",
            json!({"kind":"error","error":{"code":"object_scale_contract_failed","message":"The object-scale contract failed","retryable":false,"measurement":result},"trace":{"duration_ms":started.elapsed().as_secs_f64()*1000.0}})
        );
    } else {
        println!(
            "{}",
            json!({"kind":"result","result":{"code":"baseline_recorded","measurement":result},"trace":{"duration_ms":started.elapsed().as_secs_f64()*1000.0}})
        );
    }
    Ok(!assert_contract || passed)
}

fn main() {
    let started = Instant::now();
    match run(started) {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(error) => {
            eprintln!(
                "{}",
                json!({"kind":"error","error":{"code":"baseline_execution_failed","message":"Scale baseline execution failed","retryable":false,"detail":error.to_string()},"trace":{"duration_ms":started.elapsed().as_secs_f64()*1000.0}})
            );
            std::process::exit(1);
        }
    }
}
