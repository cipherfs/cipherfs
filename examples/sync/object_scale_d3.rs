//! Rehearse a receipt-verified D3 snapshot in two isolated vaults.
#![recursion_limit = "256"]
#![allow(clippy::print_stdout, clippy::print_stderr)]

#[cfg(target_os = "linux")]
mod anchor_disk;

use cipherfs::core::{Role, Vault, vault::PendingDevice, work_metrics::WorkMeasurement};
use cipherfs::sync::{
    DirectoryObjectStore, StoreMaintenanceOptions, VaultSyncEngine, register_store_content_source,
    work_metrics::ObservedStore,
};
use serde_json::{Value, json};
use std::{
    alloc::System,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tracking_allocator::{AllocationGroupId, AllocationRegistry, AllocationTracker, Allocator};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_ROUNDS: usize = 16_384;
const REPORT_INTERVAL: u64 = 10_000;
const SAMPLE_COUNT: u64 = 128;
const IDLE_SETTLE_MAX_ROUNDS: u64 = 128;

#[global_allocator]
static ALLOCATOR: Allocator<System> = Allocator::system();
static LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);

struct HeapCounter;

impl AllocationTracker for HeapCounter {
    fn allocated(&self, _: usize, _: usize, wrapped_size: usize, _: AllocationGroupId) {
        let live = LIVE_HEAP_BYTES.fetch_add(wrapped_size, Ordering::Relaxed) + wrapped_size;
        PEAK_HEAP_BYTES.fetch_max(live, Ordering::Relaxed);
    }

    fn deallocated(
        &self,
        _: usize,
        _: usize,
        wrapped_size: usize,
        _: AllocationGroupId,
        _: AllocationGroupId,
    ) {
        LIVE_HEAP_BYTES.fetch_sub(wrapped_size, Ordering::Relaxed);
    }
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

fn input_options() -> cipherfs::core::vault::CheckpointInputBuildOptions {
    let mut options = cipherfs::core::vault::CheckpointInputBuildOptions::default();
    if std::env::var_os("M1_SERVER").is_some() {
        options.database_cache_bytes = 64 * 1024 * 1024;
    }
    options
}

fn check_profile_peak(stage: &str) -> io::Result<()> {
    let client = std::env::var_os("M1_CLIENT").is_some();
    let server = std::env::var_os("M1_SERVER").is_some();
    if client && server {
        return Err(io::Error::other("Select one memory profile"));
    }
    if client || server {
        let heap = PEAK_HEAP_BYTES.load(Ordering::Relaxed);
        let rss = peak_rss_bytes().map_err(|err| io::Error::other(err.to_string()))?;
        let (profile, limit) = if server {
            ("Server", 2_u64 * 1024 * 1024 * 1024)
        } else {
            ("Client", 512_u64 * 1024 * 1024)
        };
        eprintln!("stage={stage} heap_peak={heap} rss_peak={rss} profile={profile} limit={limit}");
        if rss > limit || heap as u64 > limit {
            return Err(io::Error::other(format!(
                "{profile} memory exceeded at {stage}"
            )));
        }
    }
    Ok(())
}

static EVENTS: std::sync::OnceLock<std::sync::Mutex<File>> = std::sync::OnceLock::new();
static LOST_EVENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn log_event(line: std::fmt::Arguments<'_>) {
    use std::io::Write;
    if let Some(file) = EVENTS.get() {
        let mut output = file.lock().unwrap_or_else(|e| e.into_inner());
        if writeln!(output, "{line}").is_err() {
            LOST_EVENT.store(true, Ordering::Relaxed);
        }
    }
}

fn diagnostic_events(path: &Path) -> Result<()> {
    let file = File::create_new(path)?;
    EVENTS
        .set(std::sync::Mutex::new(file))
        .map_err(|_| "Duplicate event file")?;
    if !cipherfs::core::work_metrics::checkpoint::install(|event| {
        log_event(format_args!(
            "{} {} {} {} {} {}",
            event.action,
            event.class,
            hex::encode(event.hash),
            event.len,
            event.plain,
            event.rows
        ));
    }) {
        return Err("Checkpoint event sink already installed".into());
    }
    Ok(())
}

struct Bodies {
    directory: Option<PathBuf>,
    current_volume: Option<u64>,
    input: Option<BufReader<File>>,
}

impl Bodies {
    fn open(path: &Path) -> io::Result<Self> {
        if path.is_dir() {
            Ok(Self {
                directory: Some(path.to_owned()),
                current_volume: None,
                input: None,
            })
        } else {
            Ok(Self {
                directory: None,
                current_volume: None,
                input: Some(BufReader::new(File::open(path)?)),
            })
        }
    }

    fn read_body(&mut self, volume: u64, buffer: &mut [u8]) -> io::Result<()> {
        if self.directory.is_some() && self.current_volume != Some(volume) {
            self.finish()?;
            if let Some(directory) = &self.directory {
                let file = File::open(directory.join(format!("volume{volume}.bodies")))?;
                self.input = Some(BufReader::new(file));
            }
            self.current_volume = Some(volume);
        }
        self.input
            .as_mut()
            .ok_or_else(|| io::Error::other("D3 body input is unavailable"))?
            .read_exact(buffer)
    }

    fn finish(&mut self) -> io::Result<()> {
        if let Some(input) = &mut self.input
            && !input.fill_buf()?.is_empty()
        {
            return Err(io::Error::other(
                "D3 body input exceeds the manifest lengths",
            ));
        }
        Ok(())
    }
}

fn parse_row(line: &str) -> Result<(u64, &str, usize)> {
    let mut fields = line.split('\t');
    let volume = fields.next().ok_or("Missing volume")?.parse()?;
    let key = fields.next().ok_or("Missing object key")?;
    let length = fields.next().ok_or("Missing object length")?.parse()?;
    if fields.next().is_some()
        || volume == 0
        || key.len() != 40
        || !key.bytes().all(|byte| byte.is_ascii_hexdigit())
        || length == 0
    {
        return Err("Invalid D3 manifest row".into());
    }
    Ok((volume, key, length))
}

struct FixedClock(u64);

impl cipherfs::core::vault::Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn anchor_puts() -> Value {
    let counts = cipherfs::core::work_metrics::snapshot();
    json!({"compacted":counts.anchor_compacted_puts,
           "pages":counts.anchor_page_puts})
}

fn role_worker(root: &Path, role: &str) -> Result<()> {
    use std::io::Write;
    let start = Instant::now();
    let password = zeroize::Zeroizing::new(fs::read_to_string(root.join("fixture-password"))?);
    if role == "cold" {
        let init = serde_json::from_reader(io::stdin().lock())?;
        let text = zeroize::Zeroizing::new(fs::read_to_string(root.join("fixture-recovery"))?);
        let key = cipherfs::core::RecoveryKey::parse(&text)?;
        let cold = cipherfs::sync::stores::join_with_recovery_key(
            root.join("cold"),
            password.as_str(),
            "M1 reader",
            &init,
            &key,
        )?;
        let head = cold.finality_head()?.ok_or("No cold head")?;
        println!(
            "{}",
            json!({
                "role":role,"puts":anchor_puts(), "height":head.height, "hash":hex::encode(head.hash()?),
                "ms":start.elapsed().as_millis(),"rss":peak_rss_bytes()?,
                "heap":PEAK_HEAP_BYTES.load(Ordering::Relaxed)
            })
        );
        cold.close()?;
        return Ok(());
    }
    if !matches!(role, "full" | "partial") {
        return Err("Unknown measurement role".into());
    }
    let vault = Vault::open(root.join(role), password.as_str())?;
    let initial = vault.finality_head()?.ok_or("Missing worker head")?;
    if initial.height != 1 || hex::encode(initial.hash()?) != std::env::var("M1_EXPECTED_H1")? {
        return Err("Worker did not reopen the common H1".into());
    }
    let store = Arc::new(ObservedStore::new(Arc::new(DirectoryObjectStore::open(
        root.join("store"),
        Default::default(),
    )?)));
    register_store_content_source(&vault, store.clone())?;
    let now = initial.finalized_epoch_ms + 1000;
    vault.set_clock(Arc::new(FixedClock(now)))?;
    if role == "full" {
        vault.set_retention_policy(vault.retention_policy()?)?;
        vault.flush_pending_records()?;
    }
    vault.set_clock(Arc::new(FixedClock(now + 25 * 3_600_000)))?;
    let options = StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    let engine = VaultSyncEngine::new(&vault, store.as_ref()).with_maintenance_options(options);
    let open_ms = start.elapsed().as_millis();
    let mut elapsed = Duration::ZERO;
    for request in io::stdin().lock().lines() {
        if request? != "sync" {
            return Err("Unknown measurement command".into());
        }
        let started = Instant::now();
        engine.synchronize()?;
        elapsed += started.elapsed();
        let head = vault.finality_head()?.ok_or("No worker head")?;
        if head.height > 2 || (head.height == 2 && head.previous_anchor != initial.hash()?) {
            return Err("Unexpected worker predecessor".into());
        }
        println!(
            "{}",
            json!({
                "role":role,"puts":anchor_puts(), "height":head.height, "hash":hex::encode(head.hash()?),
                "open_ms":open_ms,"sync_ms":elapsed.as_millis(),"rss":peak_rss_bytes()?,
                "heap":PEAK_HEAP_BYTES.load(Ordering::Relaxed),"store":store.counters()
            })
        );
        io::stdout().flush()?;
    }
    vault.close()?;
    Ok(())
}

fn release_and_join(
    root: &Path,
    full: &Vault,
    partial: &Vault,
    store: &Arc<ObservedStore>,
    first: cipherfs::sync::ObjectName,
    password: &str,
) -> Result<(Vault, Value)> {
    use cipherfs::sync::{Fetch, ObjectStore};
    let options = StoreMaintenanceOptions {
        garbage_collection_enabled: true,
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    let publisher = VaultSyncEngine::new(full, store.as_ref()).with_maintenance_options(options);
    let voter = VaultSyncEngine::new(partial, store.as_ref()).with_maintenance_options(options);
    let mut receipts = Vec::new();
    for height in 3..=8 {
        phase(root, &format!("release_{height}"))?;
        let clock = Arc::new(FixedClock(full.clock_now_ms()? + 25 * 60 * 60 * 1000));
        full.set_clock(clock.clone())?;
        partial.set_clock(clock)?;
        full.set_retention_policy(full.retention_policy()?)?;
        full.flush_pending_records()?;
        for _ in 0..MAX_ROUNDS {
            publisher.synchronize()?;
            voter.synchronize()?;
            if let Some(head) = full.finality_head()?
                && head.height >= height
                && partial.finality_head()?.as_ref() == Some(&head)
            {
                break;
            }
        }
        let head = full.finality_head()?.ok_or("No release anchor")?;
        if head.height != height || partial.finality_head()?.as_ref() != Some(&head) {
            return Err("Release anchor not jointly admitted".into());
        }
        let plans = full.head_reclamation_plans()?;
        eprintln!("release H{height} plans={}", plans.len());
        for _ in 0..4 {
            let clock = Arc::new(FixedClock(full.clock_now_ms()? + 2 * 60 * 60 * 1000));
            full.set_clock(clock.clone())?;
            partial.set_clock(clock)?;
            publisher.synchronize()?;
            voter.synchronize()?;
        }
        for plan in plans.iter().filter(|p| p.accepted) {
            let names = full.reclamation_plan_names(&plan.plan)?;
            let receipt = full
                .reclamation_completion(&plan.plan)?
                .ok_or("Missing completion")?;
            if names.len() as u64 != plan.delete_count
                || receipt.deleted_count != plan.delete_count
                || receipt.deleted_bytes != plan.delete_bytes
            {
                return Err("Receipt differs from plan".into());
            }
            for name in names {
                if !matches!(store.get(&name)?, Fetch::NotArrived) {
                    return Err("Planned object still present".into());
                }
            }
            receipts.push(json!({"plan":hex::encode(plan.plan),"names":receipt.deleted_count,"bytes":receipt.deleted_bytes}));
        }
        if !receipts.is_empty() && matches!(store.get(&first)?, Fetch::NotArrived) {
            phase(root, "cold_join")?;
            let init = full.init_info()?;
            fs::write(
                root.join("fixture-init.json"),
                serde_json::to_vec(&json!({
                    "format":"cipherfs-init-info","version":1,
                    "trust_anchor":init.trust_anchor,"stores":[],
                }))?,
            )?;
            let started = Instant::now();
            let cold = if std::env::var_os("M1_ROLES").is_some() {
                use std::process::{Command, Stdio};
                let mut child = Command::new(std::env::current_exe()?)
                    .arg("--fixture-worker")
                    .arg(root)
                    .arg("cold")
                    .stdin(Stdio::piped())
                    .spawn()?;
                serde_json::to_writer(child.stdin.take().ok_or("Missing worker stdin")?, &init)?;
                if !child.wait()?.success() {
                    return Err("Cold worker failed".into());
                }
                let reopened = Vault::open(root.join("cold"), password)?;
                register_store_content_source(&reopened, store.clone())?;
                reopened
            } else {
                let text =
                    zeroize::Zeroizing::new(fs::read_to_string(root.join("fixture-recovery"))?);
                let key = cipherfs::core::RecoveryKey::parse(&text)?;
                cipherfs::sync::stores::join_with_recovery_key(
                    root.join("cold"),
                    password,
                    "M1 reader",
                    &init,
                    &key,
                )?
            };
            if cold.finality_head()?.as_ref() != Some(&head) {
                return Err("Cold anchor differs".into());
            }
            let report = json!({"height":height,"hash":hex::encode(head.hash()?),"receipts":receipts,"join_ms":started.elapsed().as_millis()});
            return Ok((cold, report));
        }
    }
    Err("No completed release of H1".into())
}

fn compare_installed(
    full: &Vault,
    partial: &Vault,
    cold: &Vault,
    report: &mut Value,
) -> Result<()> {
    let mut latest = None;
    let mut selected = None;
    for (role, vault) in [("full", full), ("partial", partial), ("cold", cold)] {
        let mut levels = Vec::new();
        for anchor in vault.finality_anchors()? {
            let hash = anchor.hash()?;
            levels.push(json!({"height":anchor.height, "hash":hex::encode(hash),
                               "rows":vault.installed_anchor_rows(hash)?}));
        }
        let current = levels.last().ok_or("No installed anchor")?.clone();
        if latest
            .replace(current.clone())
            .is_some_and(|other| other != current)
        {
            return Err(format!("Installed head differs for {role}: {levels:?}").into());
        }
        report[role] = json!(levels);
        let mut pairs = Vec::new();
        for proposal in vault.retirements()? {
            if let Some(targets) = vault.retirement_finalization_targets(&proposal.id)? {
                for id in targets {
                    pairs.push((proposal.id.to_hex(), id.to_hex()));
                }
            }
        }
        pairs.sort();
        if selected
            .replace(pairs.clone())
            .is_some_and(|other| other != pairs)
        {
            return Err("Finalized retirement sets differ".into());
        }
    }
    report["selected"] = json!(selected);
    Ok(())
}

fn compare_cold(
    root: &Path,
    manifest: &Path,
    paths: bool,
    branch: &str,
    full: &Vault,
    cold: &Vault,
    changed: Option<&(String, Vec<u8>)>,
) -> Result<()> {
    use std::io::Write;
    let mut rows = io::BufWriter::new(File::create_new(root.join("expected.tsv"))?);
    let mut compare = |key: &str, length: usize| -> Result<()> {
        let lookup = |vault: &Vault| -> Result<_> {
            if paths {
                let info = vault.head(key)?;
                if info.heads.len() != 1 || info.conflict_count() != 0 {
                    return Err("Unexpected PATH conflict".into());
                }
                Ok((info.version, vault.read_file(key)?))
            } else {
                let info = vault.head_object(key.as_bytes())?;
                if info.heads != [info.version] {
                    return Err("Unexpected OBJECT conflict".into());
                }
                Ok((info.version, vault.get_object(key.as_bytes())?))
            }
        };
        let expected = lookup(full)?;
        if expected.1.len() != length || lookup(cold)? != expected {
            return Err("Cold entry differs".into());
        }
        writeln!(
            rows,
            "{key}\t{}\t{}",
            expected.0.to_hex(),
            blake3::hash(&expected.1)
        )?;
        Ok(())
    };
    for (i, line) in BufReader::new(File::open(manifest)?).lines().enumerate() {
        let line = line?;
        let (_, key, len) = parse_row(&line)?;
        if i == 0 && branch == "delete" {
            if paths {
                if cold.list_files()?.iter().any(|f| f.path == key) {
                    return Err("Deleted path reappeared".into());
                }
            } else if cold.list_objects()?.iter().any(|o| o.key == key.as_bytes()) {
                return Err("Deleted object reappeared".into());
            }
        } else {
            compare(key, len)?;
        }
    }
    if branch == "insert" {
        let (key, body) = changed.ok_or("Missing insertion")?;
        compare(key, body.len())?;
    }
    rows.flush()?;
    Ok(())
}

fn history_load(
    full: &Vault,
    partial: &Vault,
    store: &ObservedStore,
    paths: bool,
    load: &str,
) -> Result<()> {
    let options = StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    let publisher = VaultSyncEngine::new(full, store).with_maintenance_options(options);
    let peer = VaultSyncEngine::new(partial, store).with_maintenance_options(options);
    let write = |vault: &Vault, key: &str, bytes: &[u8]| -> Result<_> {
        if paths {
            vault.write_file(key, bytes)?;
            Ok(vault.head(key)?.version)
        } else {
            vault.put_object(key.as_bytes(), bytes)?;
            Ok(vault.head_object(key.as_bytes())?.version)
        }
    };
    let read = |vault: &Vault, key: &str| -> Result<_> {
        Ok(if paths {
            vault.read_file(key)?
        } else {
            vault.get_object(key.as_bytes())?
        })
    };
    let mut last = full.finality_head()?.ok_or("Missing H1")?;
    let mut versions = Vec::new();
    let (cycles, days) = match load {
        "aging" => (12, 30),
        "fortnight" => (3, 14),
        "large" => (3, 2),
        _ => return Err("Unknown history workload".into()),
    };
    let mut now = last.finalized_epoch_ms;
    for cycle in 1u64..=cycles {
        store.reset_counters();
        let start = Instant::now();
        let body = cycle.to_be_bytes();
        if load == "fortnight" {
            for day in 1..=13 {
                full.set_clock(Arc::new(FixedClock(now + day * 86_400_000)))?;
                if day == 1 {
                    write(full, "daily", &body)?;
                    full.flush_pending_records()?;
                }
                publisher.synchronize()?;
            }
            if full.finality_head()?.as_ref() != Some(&last) {
                return Err("Anchor advanced without the returning signer".into());
            }
        }
        now += days * 86_400_000;
        for vault in [full, partial] {
            vault.set_clock(Arc::new(FixedClock(now)))?;
        }
        match load {
            "aging" => full.set_retention_policy(full.retention_policy()?)?,
            "fortnight" => {
                write(partial, "return", &body)?;
                partial.flush_pending_records()?;
            }
            "large" => {
                let mut data = vec![0; 16 * 1024 * 1024 + 1];
                blake3::Hasher::new_derive_key("cipherfs M1 history")
                    .update(&body)
                    .finalize_xof()
                    .fill(&mut data);
                versions.push((write(full, "large", &data)?, blake3::hash(&data)));
            }
            _ => return Err("Unknown history workload".into()),
        }
        full.flush_pending_records()?;
        let mut joined = false;
        for round in 1..=128 {
            peer.synchronize()?;
            publisher.synchronize()?;
            if let Some(head) = full.finality_head()?
                && head.height == last.height + 1
                && partial.finality_head()?.as_ref() == Some(&head)
            {
                if head.previous_anchor != last.hash()? {
                    return Err("History skipped a predecessor".into());
                }
                if load == "fortnight"
                    && (read(partial, "daily")? != body || read(full, "return")? != body)
                {
                    return Err("Offline edits differ".into());
                }
                for vault in [full, partial] {
                    for (version, digest) in &versions {
                        let mut hash = blake3::Hasher::new();
                        let bytes = vault.read_version_to_writer(version, &mut hash)?;
                        if bytes != 16 * 1024 * 1024 + 1 || hash.finalize() != *digest {
                            return Err("Large history differs".into());
                        }
                    }
                }
                println!(
                    "{}",
                    json!({
                        "history":load,"cycle":cycle,"days":cycle*days,"round":round,
                        "height":head.height,"hash":hex::encode(head.hash()?),
                        "elapsed_ms":start.elapsed().as_millis(),"store":store.counters(),
                        "heap":PEAK_HEAP_BYTES.load(Ordering::Relaxed),"rss":peak_rss_bytes()?,
                        "historical_reads":2*versions.len(),
                    })
                );
                last = head;
                joined = true;
                break;
            }
        }
        if !joined {
            return Err(format!("History did not advance in {load} cycle {cycle}").into());
        }
    }
    Ok(())
}

fn run_branch(
    root: &Path,
    manifest: &Path,
    paths: bool,
    branch: &str,
    expected: &str,
    count: u64,
) -> Result<()> {
    let password = zeroize::Zeroizing::new(fs::read_to_string(root.join("fixture-password"))?);
    let full = Vault::open(root.join("full"), password.as_str())?;
    let partial = Vault::open(root.join("partial"), password.as_str())?;
    let head = full.finality_head()?.ok_or("No H1")?;
    if head.height != 1
        || hex::encode(head.hash()?) != expected
        || partial.finality_head()?.as_ref() != Some(&head)
    {
        return Err("Branch does not start from the shared H1".into());
    }
    let store = Arc::new(ObservedStore::new(Arc::new(DirectoryObjectStore::open(
        root.join("store"),
        Default::default(),
    )?)));
    for vault in [&full, &partial] {
        register_store_content_source(vault, store.clone())?;
        vault.set_clock(Arc::new(FixedClock(head.finalized_epoch_ms + 1000)))?;
    }
    if let Some(load) = branch.strip_prefix("history-") {
        history_load(&full, &partial, &store, paths, load)?;
        partial.close()?;
        full.close()?;
        return Ok(());
    }
    let line = BufReader::new(File::open(manifest)?)
        .lines()
        .next()
        .ok_or("Missing first entry")??;
    let (_, key, length) = parse_row(&line)?;
    let write = |name: &str, body: &[u8]| -> Result<()> {
        if paths {
            full.write_file(name, body)?;
        } else {
            full.put_object(name.as_bytes(), body)?;
        }
        Ok(())
    };
    let epoch = full.current_epoch()?;
    let mut retirement = None;
    let mut changed = None;
    match branch {
        "control" => full.set_retention_policy(full.retention_policy()?)?,
        "overwrite" | "insert" => {
            let name = if branch == "insert" {
                let seed = blake3::hash(b"cipherfs M1 insertion v1");
                let count = BufReader::new(File::open(manifest)?)
                    .lines()
                    .try_fold(0u64, |n, line| line.map(|_| n + 1))?;
                let slot = u64::from_be_bytes(seed.as_bytes()[..8].try_into()?) % count;
                format!("{slot:016x}{}", &seed.to_hex()[..24])
            } else {
                key.to_owned()
            };
            let mut body = vec![0; length];
            blake3::Hasher::new_derive_key("cipherfs M1 changed content")
                .update(name.as_bytes())
                .finalize_xof()
                .fill(&mut body);
            write(&name, &body)?;
            changed = Some((name, body));
        }
        "delete" => {
            let old = if paths {
                let old = full.head(key)?.version;
                full.delete_file(key)?;
                old
            } else {
                let old = full.head_object(key.as_bytes())?.version;
                full.delete_object(key.as_bytes())?;
                old
            };
            full.flush_pending_records()?;
            let upload = VaultSyncEngine::new(&full, store.as_ref()).with_maintenance_options(
                StoreMaintenanceOptions {
                    checkpoint_publication_enabled: false,
                    ..Default::default()
                },
            );
            for _ in 0..MAX_ROUNDS {
                upload.synchronize()?;
                if full.unpublished_count()? == 0 {
                    break;
                }
            }
            if full.unpublished_count()? != 0 {
                return Err("Deletion was not published".into());
            }
            let id = full.purge_version(&old)?.ok_or("No retirement")?;
            let deadline = full
                .retirements()?
                .into_iter()
                .find(|p| p.id == id)
                .ok_or("Missing retirement")?
                .effect_epoch_ms;
            for vault in [&full, &partial] {
                vault.set_clock(Arc::new(FixedClock(deadline)))?;
            }
            retirement = Some((id, old));
        }
        "epoch" => {
            let mut policy = full.vault_policy()?;
            policy.key_epoch_rotation_ms = cipherfs::core::DAY_MS;
            full.set_vault_policy(policy)?;
            if !full.rotate_epoch_if_due()? || full.current_epoch()? == epoch {
                return Err("Epoch did not advance".into());
            }
        }
        _ => return Err("Unknown H1 branch".into()),
    }
    full.flush_pending_records()?;
    let mutation_work = store.counters();
    let chain = control_chain(
        root,
        &full,
        &partial,
        &store,
        Some(head.hash()?),
        false,
        count,
    )?;
    if full.current_epoch()? != partial.current_epoch()? {
        return Err("Epoch mismatch".into());
    }
    let mut readers = vec![&full, &partial];
    let mut report = Value::Null;
    let cold = if std::env::var_os("M1_RELEASE").is_some() {
        let (vault, result) =
            release_and_join(root, &full, &partial, &store, head.checkpoint, &password)?;
        report = result;
        Some(vault)
    } else {
        None
    };
    readers.extend(cold.as_ref());
    for vault in readers {
        if let Some((id, old)) = &retirement
            && vault.retirement_finalization_targets(id)? != Some(vec![*old])
        {
            return Err("H2 retirement differs".into());
        }
        if let Some((name, body)) = &changed {
            let found = if paths {
                vault.read_file(name)?
            } else {
                vault.get_object(name.as_bytes())?
            };
            if found != *body {
                return Err("Changed body differs".into());
            }
        }
    }
    if let Some(cold) = cold {
        compare_installed(&full, &partial, &cold, &mut report)?;
        compare_cold(
            root,
            manifest,
            paths,
            branch,
            &full,
            &cold,
            changed.as_ref(),
        )?;
        fs::write(root.join("release.json"), serde_json::to_vec(&report)?)?;
        if paths {
            cold.write_file("m1-after", b"continued")?;
            if cold.read_file("m1-after")? != b"continued" {
                return Err("PATH continuation differs".into());
            }
        } else {
            cold.put_object(b"m1-after", b"continued")?;
            if cold.get_object(b"m1-after")? != b"continued" {
                return Err("OBJECT continuation differs".into());
            }
        }
        cold.close()?;
    }
    partial.close()?;
    full.close()?;
    println!(
        "{}",
        json!({"branch":branch,"h1":expected,"mutation_store":mutation_work,"chain":chain,"release":report})
    );
    Ok(())
}

fn resume_c3(root: &Path) -> Result<()> {
    use cipherfs::sync::{Fetch, ObjectStore};
    let password = zeroize::Zeroizing::new(fs::read_to_string(root.join("fixture-password"))?);
    let full = Vault::open(root.join("full"), password.as_str())?;
    let partial = Vault::open(root.join("partial"), password.as_str())?;
    let head = full
        .finality_head()?
        .ok_or("Missing H2 after interruption")?;
    let saved: Value = serde_json::from_slice(&fs::read(root.join("interrupted.json"))?)?;
    if head.height != 2
        || saved["h2"] != hex::encode(head.hash()?)
        || partial.finality_head()?.as_ref() != Some(&head)
    {
        return Err("Anchor changed across interruption".into());
    }
    let reservation = full
        .latest_checkpoint_publication()?
        .ok_or("Lost publication reservation")?;
    let prepared = full.prepared_checkpoint_manifest(reservation)?;
    let claim = full
        .inspect_checkpoint_manifest_claim(prepared.name(), prepared.bytes(), Default::default())?
        .ok_or("Missing C3 claim after interruption")?;
    if saved["sequence"] != reservation.sequence()
        || saved["manifest"] != blake3::hash(prepared.bytes()).to_hex().as_str()
        || claim.manifest.base_anchor != head.hash()?
    {
        return Err("Prepared C3 changed across interruption".into());
    }
    let store = ObservedStore::new(Arc::new(DirectoryObjectStore::open(
        root.join("store"),
        Default::default(),
    )?));
    let publisher = VaultSyncEngine::new(&full, &store);
    for _ in 0..MAX_ROUNDS {
        if publisher
            .publish_checkpoint_step(reservation)?
            .progress
            .complete
        {
            let Fetch::Found(wire) = store.get(&prepared.name())? else {
                return Err("Resumed manifest unavailable".into());
            };
            if wire != prepared.bytes() {
                return Err("Resumed manifest differs".into());
            }
            let uploads = store.counters().put_count;
            if !publisher
                .publish_checkpoint_step(reservation)?
                .progress
                .complete
                || store.counters().put_count != uploads
            {
                return Err("Completed C3 retry was not idempotent".into());
            }
            println!(
                "{}",
                json!({"resumed":saved,"resume_puts":uploads,"retry_puts":0})
            );
            partial.close()?;
            full.close()?;
            return Ok(());
        }
    }
    Err("Interrupted publication did not finish".into())
}

fn control_chain(
    root: &Path,
    full: &Vault,
    partial: &Vault,
    store: &Arc<ObservedStore>,
    mut previous: Option<[u8; 32]>,
    snapshot: bool,
    count: u64,
) -> Result<Value> {
    let options = StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    let publisher = VaultSyncEngine::new(full, store.as_ref()).with_maintenance_options(options);
    let voter = VaultSyncEngine::new(partial, store.as_ref()).with_maintenance_options(options);
    let mut heights = Vec::new();
    let start_height = if previous.is_some() { 2 } else { 1 };
    for height in start_height..=2 {
        phase(root, &format!("anchor_{height}"))?;
        let clock = Arc::new(FixedClock(full.clock_now_ms()? + 25 * 60 * 60 * 1000));
        full.set_clock(clock.clone())?;
        partial.set_clock(clock)?;
        if height == 2 && start_height == 1 {
            // Finality traffic alone does not trigger a successor. Reissue the
            // same policy to add a control record without changing any file.
            full.set_retention_policy(full.retention_policy()?)?;
            full.flush_pending_records()?;
        }
        store.reset_counters();
        let started = Instant::now();
        for round in 1..=128 * count.div_ceil(100_000) {
            for (role, engine) in [("full", &publisher), ("partial", &voter)] {
                let before = store.counters();
                let start = Instant::now();
                engine.synchronize()?;
                let elapsed = start.elapsed().as_millis();
                let after = store.counters();
                eprintln!(
                    "H{height} round={round} {role} ms={elapsed} get={} list={} put={} heap_peak={} rss_peak={}",
                    after.get_count - before.get_count,
                    after.list_count - before.list_count,
                    after.put_count - before.put_count,
                    PEAK_HEAP_BYTES.load(Ordering::Relaxed),
                    peak_rss_bytes()?,
                );
                check_profile_peak(role)?;
            }
            if let Some(head) = full.finality_head()?
                && head.height == height
                && partial.finality_head()?.as_ref() == Some(&head)
            {
                if previous.is_some_and(|hash| head.previous_anchor != hash) {
                    return Err("Unexpected anchor predecessor".into());
                }
                let hash = head.hash()?;
                previous = Some(hash);
                eprintln!(
                    "admitted height={height} round={round} hash={}",
                    hex::encode(hash)
                );
                heights.push(json!({
                    "height":height,"hash":hex::encode(hash),"rounds":round,
                    "elapsed_ms":started.elapsed().as_millis(),"store":store.counters(),
                    "reads":store.read_classes()
                }));
                break;
            }
        }
        if heights.len() as u64 != height - start_height + 1 {
            return Err(format!("No joint admission at height {height}").into());
        }
        if snapshot {
            return Ok(json!({"anchors":heights}));
        }
    }
    phase(root, "c3")?;
    let reservation = full.reserve_checkpoint_publication()?;
    let mut build = full.start_checkpoint_input_build(reservation, input_options())?;
    while !build.step()?.complete {}
    while build
        .build_shards_step(Default::default(), Default::default())?
        .root
        .is_none()
    {}
    let prepared = build.prepare_manifest(Default::default())?;
    drop(build);
    let claim = full
        .inspect_checkpoint_manifest_claim(prepared.name(), prepared.bytes(), Default::default())?
        .ok_or("C3 unavailable")?;
    if Some(claim.manifest.base_anchor) != previous {
        return Err("C3 does not reference H2".into());
    }
    if std::env::var_os("M1_INTERRUPT").is_some() && start_height == 2 {
        for _ in 0..MAX_ROUNDS {
            let step = publisher.publish_checkpoint_step(reservation)?;
            if step.progress.complete {
                return Err("C3 completed before interruption".into());
            }
            if step.object.is_some() && !step.waiting_for_confirmation {
                fs::write(
                    root.join("interrupted.json"),
                    serde_json::to_vec(&json!({
                        "sequence":reservation.sequence(),
                        "manifest":blake3::hash(prepared.bytes()).to_hex().as_str(),
                        "h2":hex::encode(claim.manifest.base_anchor),
                    }))?,
                )?;
                // Exercise durable recovery without closing either database.
                std::process::exit(75);
            }
        }
        return Err("No C3 object acknowledged before interruption".into());
    }
    while !publisher
        .publish_checkpoint_step(reservation)?
        .progress
        .complete
    {}
    if std::env::var_os("M1_REBUILD").is_some() {
        use cipherfs::sync::{Fetch, ObjectStore};
        phase(root, "c3_retry")?;
        store.reset_counters();
        if !publisher
            .publish_checkpoint_step(reservation)?
            .progress
            .complete
            || store.counters().put_count != 0
        {
            return Err("C3 retry attempted to upload".into());
        }
        phase(root, "c3_rebuild")?;
        store.reset_counters();
        let next = full.reserve_checkpoint_publication()?;
        let mut build = full.start_checkpoint_input_build(next, input_options())?;
        while !build.step()?.complete {}
        while build
            .build_shards_step(Default::default(), Default::default())?
            .root
            .is_none()
        {}
        let rebuilt = build.prepare_manifest(Default::default())?;
        drop(build);
        let other = full
            .inspect_checkpoint_manifest_claim(rebuilt.name(), rebuilt.bytes(), Default::default())?
            .ok_or("Rebuilt C3 unavailable")?;
        if next.sequence() <= reservation.sequence()
            || other.manifest.base_anchor != claim.manifest.base_anchor
            || other.manifest.frontier != claim.manifest.frontier
            || other.manifest.author_roots != claim.manifest.author_roots
        {
            return Err("Rebuild changed the cut".into());
        }
        while !publisher.publish_checkpoint_step(next)?.progress.complete {}
        let Fetch::Found(bytes) = store.get(&rebuilt.name())? else {
            return Err("Rebuilt C3 missing from store".into());
        };
        if bytes != rebuilt.bytes() {
            return Err("Published rebuild differs".into());
        }
        eprintln!(
            "C3 retry_puts=0 rebuilt_sequence={} rebuilt_puts={} catalogue_equal={}",
            next.sequence(),
            store.counters().put_count,
            other.manifest.catalog_root == claim.manifest.catalog_root
        );
    }
    check_profile_peak("c3_published")?;
    Ok(json!({
        "explicit_database_cache_bytes":input_options().database_cache_bytes,
        "anchors":heights,"c3_base":hex::encode(claim.manifest.base_anchor),
        "process_peak_heap_bytes_through_c3": PEAK_HEAP_BYTES.load(Ordering::Relaxed),
        "process_peak_rss_bytes_through_c3": peak_rss_bytes()?
    }))
}

fn measure(
    root: &Path,
    manifest: &Path,
    data: Option<&Path>,
    count: u64,
    paths: bool,
) -> Result<()> {
    let full_path = root.join("full");
    let partial_path = root.join("partial");
    let volume_path = root.join("volume");
    let store_path = root.join("store");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(root)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(root)?;
    fs::create_dir(&volume_path)?;
    fs::create_dir(&store_path)?;
    let password = zeroize::Zeroizing::new(hex::encode(rand::random::<[u8; 32]>()));
    let release = std::env::var_os("M1_RELEASE").is_some();
    let mut full = if release {
        if data.is_some() || std::env::var_os("M1_SNAPSHOT").is_none() {
            return Err("Release requires a synthetic H1 snapshot".into());
        }
        let (full, recovery) = Vault::create_with_recovery_key(&full_path, password.as_str())?;
        fs::write(
            root.join("fixture-recovery"),
            recovery.to_text().expose_secret().as_bytes(),
        )?;
        full.set_retention_policy(cipherfs::core::index::RetentionPolicy {
            grace_ms: 3_600_000,
            local_drop_margin_ms: 3_600_000,
            store_gc_delay_ms: 3_600_000,
            ..Default::default()
        })?;
        full
    } else {
        Vault::create(&full_path, password.as_str())?
    };
    full.set_role(Role::Full)?;
    full.configure_full_storage(&[volume_path], 1)?;
    let pending = PendingDevice::new("D3 rehearsal Partial")?.with_role(Role::Partial);
    let enrollment = full.enroll_device(&pending.request()?)?;
    let partial = pending.complete(
        &partial_path,
        password.as_str(),
        &enrollment,
        Default::default(),
    )?;
    if !partial.list_objects()?.is_empty() || !partial.list_files()?.is_empty() {
        return Err("Rehearsal Partial already has an object index".into());
    }
    let directory = DirectoryObjectStore::open(&store_path, Default::default())?;
    let store = Arc::new(ObservedStore::new(Arc::new(directory)));
    use cipherfs::core::storage::{StoreConfig, StoreLocation};

    for vault in [&full, &partial] {
        let id = VaultSyncEngine::new(vault, store.as_ref()).store_id()?;
        vault.add_store(StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: store_path.clone(),
                cloud_folder: false,
            },
        ))?;
    }
    if release {
        let id = VaultSyncEngine::new(&full, store.as_ref()).store_id()?;
        full.set_store_reclaimer(&id, Some(cipherfs::core::vault::StoreReclaimer::SameAccess))?;
    }
    let options = StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: u64::MAX,
        checkpoint_bootstrap_enabled: true,
        ..Default::default()
    };
    let engine = VaultSyncEngine::new(&full, store.as_ref()).with_maintenance_options(options);

    let started = Instant::now();
    let mut input = data.map(Bodies::open).transpose()?;
    phase(root, "full_index")?;
    let mut entries = BufReader::new(File::open(manifest)?).lines();
    let mut previous: Option<(u64, String)> = None;
    let mut buffer = Vec::new();
    let mut samples = Vec::new();
    let mut body_bytes = 0u64;
    let mut put_elapsed = Duration::ZERO;
    let mut last_put_work = None;
    let sample_stride = count.div_ceil(SAMPLE_COUNT);
    for index in 0..count {
        let line = entries
            .next()
            .ok_or("D3 manifest ended before the declared count")??;
        let (volume, key, length) = parse_row(&line)?;
        if previous
            .as_ref()
            .is_some_and(|(id, earlier)| (volume, key) <= (*id, earlier.as_str()))
        {
            return Err("D3 manifest rows are not in ascending volume and key order".into());
        }
        previous = Some((volume, key.to_owned()));
        buffer.resize(length, 0);
        if let Some(input) = &mut input {
            input.read_body(volume, &mut buffer)?;
        } else {
            let mut generator = blake3::Hasher::new_derive_key("cipherfs D3 rehearsal body");
            generator.update(key.as_bytes());
            generator.finalize_xof().fill(&mut buffer);
        }
        let put_observation = (index + 1 == count)
            .then(WorkMeasurement::begin)
            .transpose()?;
        let put_started = Instant::now();
        if paths {
            full.write_file(key, &buffer)?;
        } else {
            full.put_object(key.as_bytes(), &buffer)?;
        }
        put_elapsed += put_started.elapsed();
        if let Some(observation) = put_observation {
            last_put_work = Some(observation.finish());
        }
        body_bytes = body_bytes
            .checked_add(length as u64)
            .ok_or("Body size overflow")?;
        if index % sample_stride == 0 || index + 1 == count {
            samples.push((key.to_owned(), blake3::hash(&buffer)));
        }
        if (index + 1) % REPORT_INTERVAL == 0 {
            check_profile_peak("index")?;
            eprintln!(
                "{}",
                json!({"kind":"progress","progress":{"completed_count":index+1},"trace":{}})
            );
        }
    }
    if entries.next().is_some() {
        return Err("D3 manifest exceeds the declared object count".into());
    }
    if let Some(input) = &mut input
        && std::env::var_os("M3_SEALED_PREFIX").is_none()
    {
        input.finish()?;
    }
    let full_index_elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    phase(root, "full_flush")?;
    full.flush_pending_records()?;
    phase(root, "full_sync")?;
    let rounds_max_count = MAX_ROUNDS.max(count.div_ceil(128) as usize);
    for round in 0..rounds_max_count {
        let report = engine
            .synchronize()
            .map_err(|error| format!("Full sync round {round}: {error:?}"))?;
        if report.waiting_for_content_segments == 0 && full.unpublished_count()? == 0 {
            break;
        }
    }
    if full.unpublished_count()? != 0 || engine.synchronize()?.waiting_for_content_segments != 0 {
        return Err("Full-to-Directory sync did not settle".into());
    }

    phase(root, "full_checkpoint_build")?;
    let publication = full.reserve_checkpoint_publication()?;
    let mut build = full.start_checkpoint_input_build(publication, input_options())?;
    while !build.step()?.complete {}
    while build
        .build_shards_step(Default::default(), Default::default())?
        .root
        .is_none()
    {}
    let checkpoint = build.prepare_manifest(Default::default())?.name();
    drop(build);
    let full_before_publication = allocation(&full_path)?;
    phase(root, "full_before_publication")?;
    if let Some(inspector) = std::env::var_os("M3_INSPECTOR") {
        full.close()?;
        let output = std::process::Command::new(inspector)
            .arg(&full_path)
            .arg(root.join("inspection-scratch"))
            .arg("--full-before-publication")
            .output()?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
        }
        fs::write(root.join("full-before-publication.json"), output.stdout)?;
        full = Vault::open(&full_path, password.as_str())?;
    }
    let engine = VaultSyncEngine::new(&full, store.as_ref()).with_maintenance_options(options);
    phase(root, "full_publication")?;
    while !engine
        .publish_checkpoint_step(publication)?
        .progress
        .complete
    {}

    let full_after_publication = allocation(&full_path)?;
    let checkpoint_shard_length_bytes = published_shard_length(&store_path)?;
    let full_after_spool_cleanup = if std::env::var_os("M3_FULL_SPOOL_RECLAMATION").is_some() {
        phase(root, "full_checkpoint_activation")?;
        let prepared = full.prepared_checkpoint_manifest(publication)?;
        full.start_checkpoint_import(checkpoint, prepared.bytes(), Default::default())?;
        let mut verified = false;
        for _ in 0..MAX_ROUNDS {
            if full
                .checkpoint_import_step(
                    checkpoint,
                    &mut |name| full.prepared_checkpoint_data(publication, *name).map(Some),
                    &mut |_, _| Ok(None),
                )?
                .verified
            {
                verified = true;
                break;
            }
        }
        if !verified {
            return Err("Full did not verify its own publication".into());
        }
        full.start_checkpoint_shadow(checkpoint, Default::default())?;
        while !full.checkpoint_shadow_step(checkpoint)?.originals_merged {}
        while !full
            .checkpoint_materialization_step(checkpoint)?
            .causal_sources_ready
        {}
        full.start_checkpoint_materialization(checkpoint)?;
        while !full
            .checkpoint_materialization_step(checkpoint)?
            .original_effects_applied
        {}
        while !full.checkpoint_activation_step(checkpoint)?.published {}
        while !full.reclaim_checkpoint_import(checkpoint)? {}
        while !full.reclaim_checkpoint_shadow(checkpoint)? {}
        while !full.reclaim_checkpoint_generation(4096)? {}
        full.close()?;
        full = Vault::open(&full_path, password.as_str())?;
        Some(allocation(&full_path)?)
    } else {
        None
    };
    let partial_before_join = allocation(&partial_path)?;
    #[cfg(unix)]
    let filesystem_used_before_join_bytes = {
        let blocks = rustix::fs::statvfs(root)?;
        Some((blocks.f_blocks - blocks.f_bfree) * blocks.f_frsize)
    };
    #[cfg(not(unix))]
    let filesystem_used_before_join_bytes: Option<u64> = None;
    phase(root, "partial_join")?;
    store.reset_counters();
    let partial_engine =
        VaultSyncEngine::new(&partial, store.as_ref()).with_maintenance_options(options);
    let started = Instant::now();
    let store_id = partial_engine.store_id()?;
    let mut loaded = partial_engine.synchronize()?.checkpoint_loaded;
    if !loaded {
        partial.start_store_checkpoint_bootstrap(store_id, checkpoint)?;
        for _ in 0..rounds_max_count {
            if partial_engine.synchronize()?.checkpoint_loaded {
                loaded = true;
                break;
            }
        }
    }
    if !loaded || !partial.checkpoint_shadow_progress(checkpoint)?.published {
        return Err("Partial did not activate the D3 checkpoint".into());
    }
    let checkpoint_bootstrap_elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let join_payload_length_bytes = store.counters().get_payload_length_bytes;
    phase(root, "partial_settle")?;
    register_store_content_source(&partial, store.clone())?;
    let mut idle_measurement = None;
    for settle_rounds_count in 0..=IDLE_SETTLE_MAX_ROUNDS {
        store.reset_counters();
        let work = WorkMeasurement::begin()?;
        let idle_started = Instant::now();
        let round = partial_engine.synchronize()?;
        let elapsed_ms = idle_started.elapsed().as_secs_f64() * 1000.0;
        let work = work.finish();
        if round.uploaded_packs == 0
            && round.uploaded_segments == 0
            && round.applied_segments == 0
            && round.pending_segments == 0
            && round.waiting_for_content_segments == 0
            && !round.position_published
            && work.metadata_commit_count == 0
        {
            idle_measurement = Some((settle_rounds_count, elapsed_ms, work, store.counters()));
            break;
        }
        if settle_rounds_count == 0 || settle_rounds_count == IDLE_SETTLE_MAX_ROUNDS {
            eprintln!(
                "{}",
                json!({"kind":"progress","progress":{
                    "settle_rounds_count":settle_rounds_count + 1,
                    "uploaded_packs_count":round.uploaded_packs,
                    "uploaded_segments_count":round.uploaded_segments,
                    "applied_segments_count":round.applied_segments,
                    "pending_segments_count":round.pending_segments,
                    "waiting_for_content_segments_count":round.waiting_for_content_segments,
                    "position_published":round.position_published,
                    "metadata_commit_count":work.metadata_commit_count
                },"trace":{}})
            );
        }
    }
    let (settle_rounds_count, idle_elapsed_ms, idle_work, idle_store) = idle_measurement
        .ok_or("Partial did not reach an idle round after checkpoint activation")?;

    let partial_after_settle = allocation(&partial_path)?;
    let mut hit_ms = Vec::new();
    let mut miss_ms = Vec::new();
    for (key, digest) in &samples {
        for _ in 0..2 {
            let before = store.counters().get_count;
            let started = Instant::now();
            let bytes = if paths {
                partial.read_file(key)?
            } else {
                partial.get_object(key.as_bytes())?
            };
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            if store.counters().get_count == before {
                hit_ms.push(elapsed_ms);
            } else {
                miss_ms.push(elapsed_ms);
            }
            if blake3::hash(&bytes) != *digest {
                return Err("Object readback differs from the D3 body".into());
            }
        }
    }
    for entry in BufReader::new(File::open(manifest)?).lines() {
        let entry = entry?;
        let (_, key, length) = parse_row(&entry)?;
        let size = if paths {
            partial.head(key)?.size
        } else {
            partial.head_object(key.as_bytes())?.size_bytes
        };
        if size != length as u64 {
            return Err("Checkpoint object length differs from the D3 manifest".into());
        }
    }
    let snapshot = std::env::var_os("M1_SNAPSHOT").is_some();
    let chain = if std::env::var_os("M1_CONTROL_CHAIN").is_some() {
        register_store_content_source(&full, store.clone())?;
        control_chain(root, &full, &partial, &store, None, snapshot, count)?
    } else {
        Value::Null
    };
    let full_anchors = full.finality_anchors()?.len();
    let partial_anchors = partial.finality_anchors()?.len();
    let percentile = |values: &mut Vec<f64>| -> Result<f64> {
        if values.is_empty() {
            return Err("D3 read probes did not include both a cache hit and a miss".into());
        }
        values.sort_by(f64::total_cmp);
        Ok(values[(values.len() * 99).div_ceil(100) - 1])
    };
    partial.close()?;
    full.close()?;
    if snapshot {
        fs::write(root.join("fixture-password"), password.as_bytes())?;
        println!("{}", chain);
        return Ok(());
    }
    let full_closed = allocation(&full_path)?;
    let partial_closed = allocation(&partial_path)?;
    if std::env::var_os("M3_INSPECT_PARTIAL_FIRST_CLOSE").is_some_and(|value| !value.is_empty()) {
        let inspector = std::env::var_os("M3_INSPECTOR")
            .ok_or("First-close inspection requires M3_INSPECTOR")?;
        phase(root, "partial_first_close_inspection")?;
        let output = std::process::Command::new(inspector)
            .arg(root)
            .arg(root.join("inspection-scratch"))
            .arg("--partial-first-close")
            .output()?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
        }
        fs::write(root.join("partial-first-close.json"), output.stdout)?;
        phase(root, "partial_reopen")?;
    }
    let full = Vault::open(&full_path, password.as_str())?;
    let partial = Vault::open(&partial_path, password.as_str())?;
    let full_reopened = allocation(&full_path)?;
    let partial_reopened = allocation(&partial_path)?;
    let native_original_pool = if std::env::var_os("M3_NATIVE_VERSION_WITNESSES").is_some() {
        json!({
            "full": full.measure_version_witnesses()?,
            "partial": partial.measure_version_witnesses()?,
        })
    } else {
        Value::Null
    };
    partial.close()?;
    full.close()?;
    let full_reclosed = allocation(&full_path)?;
    let partial_reclosed = allocation(&partial_path)?;
    let full_put_duration_ms = put_elapsed.as_secs_f64() * 1000.0;
    let last_put_work = last_put_work.ok_or("Last object write was not measured")?;
    println!(
        "{}",
        json!({
            "kind":"result","result":{
                "control_chain":chain,"namespace":if paths { "PATH" } else { "OBJECT" },
                "full_admitted_anchors":full_anchors,"partial_admitted_anchors":partial_anchors,
                "objects_count":count,"body_bytes":body_bytes,"synthetic_bodies":data.is_none(),
                "full_index_elapsed_ms":full_index_elapsed_ms,
                "full_put_duration_ms":full_put_duration_ms,
                "full_put_mean_duration_ms":full_put_duration_ms / count as f64,
                "last_put_pack_fsync_count":last_put_work.pack_fsync_count,
                "last_put_redb_commit_count":last_put_work.redb_commit_count(),
                "last_put_durability_barrier_commit_count":last_put_work.redb_durability_barrier_commit_count,
                "checkpoint_bootstrap_elapsed_ms":checkpoint_bootstrap_elapsed_ms,
                "checkpoint_shard_length_bytes":checkpoint_shard_length_bytes,
                "join_payload_length_bytes":join_payload_length_bytes,
                "settle_rounds_count":settle_rounds_count,
                "native_original_pool":native_original_pool,
                "idle_elapsed_ms":idle_elapsed_ms,"idle_work":idle_work,"idle_store":idle_store,
                "sampled_objects_count":samples.len(),
            "cache_hit_p99_ms":percentile(&mut hit_ms)?,
            "cache_miss_p99_ms":percentile(&mut miss_ms)?,
            "cache_hits_count":hit_ms.len(),"cache_misses_count":miss_ms.len(),
                "full_index_allocated_bytes":full_reclosed["index_allocated_bytes"],
                "partial_index_allocated_bytes":partial_reclosed["index_allocated_bytes"],
                "allocation":{
                    "full_before_publication":full_before_publication,
                    "full_after_publication":full_after_publication,
                    "full_after_spool_cleanup":full_after_spool_cleanup,
                    "partial_before_join":partial_before_join,
                    "filesystem_used_before_join_bytes":filesystem_used_before_join_bytes,
                    "partial_after_settle":partial_after_settle,
                    "full_closed":full_closed,"partial_closed":partial_closed,
                    "full_reopened":full_reopened,"partial_reopened":partial_reopened,
                    "full_reclosed":full_reclosed,"partial_reclosed":partial_reclosed,
                }
            },"trace":{}
        })
    );
    Ok(())
}

fn published_shard_length(store: &Path) -> io::Result<u64> {
    use cipherfs::core::format::page_frame::{self, PageKind};

    let mut length_bytes = 0u64;
    let mut directories = vec![store.join("k")];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                directories.push(entry.path());
            } else if metadata.is_file() && metadata.len() >= page_frame::OVERHEAD_BYTES as u64 {
                let mut prefix = [0; page_frame::AAD_PREFIX_BYTES];
                File::open(entry.path())?.read_exact(&mut prefix)?;
                if &prefix[..8] == page_frame::PAGE_MAGIC
                    && u32::from_be_bytes([prefix[52], prefix[53], prefix[54], prefix[55]])
                        == PageKind::Shard.code()
                {
                    length_bytes = length_bytes.checked_add(metadata.len()).ok_or_else(|| {
                        io::Error::other("Published checkpoint shard lengths exceed u64")
                    })?;
                }
            }
        }
    }
    Ok(length_bytes)
}

fn phase(root: &Path, name: &str) -> io::Result<()> {
    log_event(format_args!("stage {name}"));
    check_profile_peak(name)?;
    // A rename lets the sampler read either complete phase name.
    fs::write(root.join("phase-next"), name)?;
    fs::rename(root.join("phase-next"), root.join("phase"))
}

#[cfg(unix)]
fn allocation(vault: &Path) -> Result<Value> {
    use std::{
        collections::{BTreeMap, HashSet},
        os::unix::fs::MetadataExt,
    };

    let mut directories = vec![vault.to_owned()];
    let mut inodes = HashSet::new();
    let mut files = BTreeMap::new();
    let mut filesystem_bytes = BTreeMap::new();
    let mut bootstrap_container_bytes = BTreeMap::new();
    let mut spool_container_bytes = BTreeMap::new();
    let mut index_allocated_bytes = 0;
    while let Some(path) = directories.pop() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.is_dir() {
                directories.push(entry.path());
            } else {
                let allocated_bytes = metadata.blocks() * 512;
                let path = entry.path();
                let relative = path.strip_prefix(vault)?;
                // The default cache directory holds payloads read by the probes.
                let content_cache = relative.starts_with("cache");
                if inodes.insert((metadata.dev(), metadata.ino())) {
                    let container_bytes = if relative.starts_with("checkpoint-bootstrap") {
                        Some(&mut bootstrap_container_bytes)
                    } else if relative.starts_with("checkpoint-publications")
                        && path.extension().is_some_and(|ext| ext == "k" || ext == "c")
                    {
                        Some(&mut spool_container_bytes)
                    } else {
                        None
                    };
                    if let Some(container_bytes) = container_bytes.filter(|_| metadata.is_file()) {
                        let mut header = [0; 8];
                        let container = match File::open(&path)?.read_exact(&mut header) {
                            Ok(()) => String::from_utf8_lossy(&header).into_owned(),
                            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                                String::from("short")
                            }
                            Err(error) => return Err(error.into()),
                        };
                        *container_bytes.entry(container).or_insert(0u64) += allocated_bytes;
                    }
                    *filesystem_bytes.entry(metadata.dev()).or_insert(0u64) += allocated_bytes;
                    if !content_cache {
                        index_allocated_bytes += allocated_bytes;
                    }
                }
                files.insert(
                    relative.display().to_string(),
                    json!({
                        "filesystem_device": metadata.dev(),
                        "allocated_bytes": allocated_bytes,
                        "logical_bytes": metadata.len(),
                    }),
                );
            }
        }
    }
    Ok(json!({
        "allocated_bytes": filesystem_bytes.values().sum::<u64>(),
        "index_allocated_bytes": index_allocated_bytes,
        "filesystem_bytes": filesystem_bytes,
        "bootstrap_container_bytes": bootstrap_container_bytes,
        "spool_container_bytes": spool_container_bytes,
        "files": files,
    }))
}

#[cfg(not(unix))]
fn allocation(_vault: &Path) -> Result<Value> {
    Err("Allocated index measurement requires Unix".into())
}

#[cfg(unix)]
fn allocation_fixture(root: &Path) -> Result<()> {
    use std::{io::Write, os::unix::fs::MetadataExt, thread, time::Duration};

    fs::create_dir(root)?;
    let vault_path = root.join("partial");
    let password = zeroize::Zeroizing::new(hex::encode(rand::random::<[u8; 32]>()));
    let vault = Vault::create(&vault_path, password.as_str())?;
    let write_file = |name: &str, bytes: usize| -> io::Result<File> {
        let mut file = File::create(vault_path.join(name))?;
        file.write_all(&vec![23; bytes])?;
        file.sync_all()?;
        Ok(file)
    };
    phase(root, "fixture_empty")?;
    thread::sleep(Duration::from_millis(100));
    write_file("extra", 1024 * 1024)?;
    phase(root, "fixture_extra")?;
    thread::sleep(Duration::from_millis(100));
    let unlinked = write_file("unlinked", 2 * 1024 * 1024)?;
    fs::remove_file(vault_path.join("unlinked"))?;
    let metadata = unlinked.metadata()?;
    if metadata.nlink() != 0 {
        return Err("Allocation fixture file still has a directory entry".into());
    }
    let unlinked_allocated_bytes = metadata.blocks() * 512;
    phase(root, "fixture_unlinked")?;
    thread::sleep(Duration::from_millis(100));
    write_file("short-lived.sidecar", 4 * 1024 * 1024)?;
    phase(root, "fixture_short_lived")?;
    thread::sleep(Duration::from_millis(25));
    fs::remove_file(vault_path.join("short-lived.sidecar"))?;
    drop(unlinked);
    vault.close()?;
    phase(root, "fixture_closed")?;
    println!(
        "{}",
        json!({"kind":"result","result":{
            "closed":allocation(&vault_path)?,
            "unlinked_allocated_bytes":unlinked_allocated_bytes,
        },"trace":{}})
    );
    Ok(())
}

fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(root) = std::env::var_os("M1_DISK_ROOT") {
        anchor_disk::measure(Path::new(&root), run)?;
    } else {
        run()?;
    }
    #[cfg(not(target_os = "linux"))]
    run()?;
    if LOST_EVENT.load(Ordering::Relaxed) {
        return Err("Checkpoint event log incomplete".into());
    }
    Ok(())
}

fn run() -> Result<()> {
    if std::env::var_os("M1_CONTROL_CHAIN").is_some() {
        AllocationRegistry::set_global_tracker(HeapCounter)
            .map_err(|_| "Could not install the heap tracker")?;
        AllocationRegistry::enable_tracking();
    }
    if let Ok(filter) = tracing_subscriber::EnvFilter::try_from_default_env() {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(io::stderr)
            .init();
    }
    #[cfg(unix)]
    if let [flag, root] = std::env::args_os().skip(1).collect::<Vec<_>>().as_slice()
        && flag == "--allocation-fixture"
    {
        return allocation_fixture(Path::new(root));
    }
    if let [flag, root, role] = std::env::args_os().skip(1).collect::<Vec<_>>().as_slice()
        && flag == "--fixture-worker"
        && std::env::var_os("M1_ROLES").is_some()
        && std::env::var_os("M1_CONTROL_CHAIN").is_some()
    {
        return role_worker(Path::new(root), role.to_str().ok_or("Invalid role")?);
    }
    let mut args = std::env::args_os().skip(1).peekable();
    let paths = args.next_if(|arg| arg == "--path").is_some();
    let [root, manifest, bodies, count]: [PathBuf; 4] = args
        .map(PathBuf::from)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| {
            "Expected [--path] ROOT MANIFEST_TSV BODY_FILE_OR_VOLUME_DIRECTORY|--synthetic OBJECTS_COUNT"
        })?;
    let count: u64 = count
        .to_str()
        .ok_or("Object count must be ASCII")?
        .parse()?;
    if count == 0 {
        return Err("Object count must be positive".into());
    }
    let data = (bodies.as_os_str() != "--synthetic").then_some(bodies.as_path());
    if std::env::var_os("M1_SNAPSHOT").is_some()
        && (data.is_some() || std::env::var_os("M1_CONTROL_CHAIN").is_none())
    {
        return Err("H1 snapshots require the synthetic chain fixture".into());
    }
    if std::env::var_os("M1_CLASSES").is_some() {
        if data.is_some() || std::env::var_os("M1_CONTROL_CHAIN").is_none() {
            return Err("Object diagnostics require a synthetic control chain".into());
        }
        diagnostic_events(&root.with_extension("events"))?;
    }
    if let Ok(branch) = std::env::var("M1_BRANCH") {
        if data.is_some() || std::env::var_os("M1_CONTROL_CHAIN").is_none() {
            return Err("Branches require the synthetic chain fixture".into());
        }
        if branch == "resume" {
            return resume_c3(&root);
        }
        return run_branch(
            &root,
            &manifest,
            paths,
            &branch,
            &std::env::var("M1_EXPECTED_H1")?,
            count,
        );
    }
    measure(&root, &manifest, data, count, paths)
}
