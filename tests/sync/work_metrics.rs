//! Check that observation preserves real immutable-store requests and capabilities.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "work-metrics")]

use cipherfs::core::DeviceId;
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreLimits, PutResult,
    work_metrics::{ObservedStore, StoreWorkCounters},
};
use std::{io::Cursor, sync::Arc};

#[path = "support/index_segments.rs"]
mod index_segments;

#[test]
fn observed_store_delegates_streams_ranges_and_resets() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let original = Arc::new(DirectoryObjectStore::open(
        directory.path(),
        ObjectStoreLimits::default(),
    )?);
    let observed = ObservedStore::new(original.clone());
    assert_eq!(observed.supports_range(), original.supports_range());
    let body = b"immutable test bytes";
    let name = ObjectName::Segment {
        device: DeviceId([7; 32]),
        seq: 1,
        hash: *blake3::hash(body).as_bytes(),
        len: body.len() as u64,
    };
    assert_eq!(
        observed.put(&name, &mut Cursor::new(body))?,
        PutResult::Created
    );
    assert_eq!(observed.get(&name)?, Fetch::Found(body.to_vec()));
    assert_eq!(
        observed.get_range(&name, 2, 4)?,
        Fetch::Found(body[2..6].to_vec())
    );
    let mut output = Vec::new();
    assert!(observed.get_to_writer(&name, &mut output)?);
    assert_eq!(output, body);
    assert!(observed.read_descriptor()?.is_none());
    assert_eq!(observed.list("i/", None, 1000)?.entries.len(), 1);
    observed.delete(&name)?;
    let counts = observed.counters();
    assert_eq!(counts.list_count, 1);
    assert_eq!(counts.get_count, 4);
    assert_eq!(counts.put_count, 1);
    assert_eq!(counts.delete_count, 1);
    assert_eq!(counts.range_get_count, 1);
    assert_eq!(counts.stream_get_count, 1);
    assert_eq!(counts.descriptor_get_count, 1);
    observed.reset_counters();
    assert_eq!(observed.counters(), StoreWorkCounters::default());
    Ok(())
}

#[test]
fn latency_store_delays_and_counts_each_request() -> Result<(), Box<dyn std::error::Error>> {
    use cipherfs::sync::work_metrics::LatencyObjectStore;
    use std::time::{Duration, Instant};
    let directory = tempfile::tempdir()?;
    let original = Arc::new(DirectoryObjectStore::open(
        directory.path(),
        ObjectStoreLimits::default(),
    )?);
    let store = LatencyObjectStore::with_latency(original, Duration::from_millis(20));
    let start = Instant::now();
    store.list("i/", None, 1000)?;
    assert!(start.elapsed() >= Duration::from_millis(20));
    assert_eq!(store.counters().list_count, 1);
    Ok(())
}

#[test]
fn object_statistics_report_empty_namespaces_and_exact_sizes()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store = DirectoryObjectStore::open(directory.path(), ObjectStoreLimits::default())?;
    for seq in 1..=10 {
        let body = vec![0; seq as usize];
        let name = ObjectName::Segment {
            device: DeviceId([7; 32]),
            seq,
            hash: *blake3::hash(&body).as_bytes(),
            len: seq,
        };
        store.put(&name, &mut Cursor::new(body))?;
    }
    let stats = cipherfs::sync::object_statistics::store_objects(&store)?;
    assert_eq!(stats["i/"].object_count, 10);
    assert_eq!(stats["i/"].total_bytes, 55);
    assert_eq!(stats["i/"].p50_bytes, Some(5));
    assert_eq!(stats["i/"].p90_bytes, Some(9));
    assert_eq!(stats["i/"].added_last_hour_count, Some(10));
    assert_eq!(stats["a/"].object_count, 0);
    assert_eq!(stats["a/"].p50_bytes, None);
    assert_eq!(stats["i_open"].object_count, 0);
    Ok(())
}

#[test]
fn open_index_tails_are_counted_apart_from_sealed_index_objects()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store = DirectoryObjectStore::open(directory.path(), ObjectStoreLimits::default())?;
    let key = index_segments::key();
    let report = store.append_index(&key.device_id(), 6, None, &mut |seq| {
        Ok(Some(index_segments::segment_bytes(&key, seq)))
    })?;
    assert!(report.sealed.is_empty());
    let tail = store.list_index_tails()?.remove(0);
    let stats = cipherfs::sync::object_statistics::store_objects(&store)?;
    assert_eq!(stats["i/"].object_count, 0);
    assert_eq!(stats["i_open"].object_count, 1);
    assert_eq!(stats["i_open"].total_bytes, tail.size_bytes);
    assert_eq!(stats["i_open"].max_bytes, Some(tail.size_bytes));
    assert_eq!(stats["i_open"].added_last_hour_count, None);
    Ok(())
}

#[test]
#[ignore = "scale baseline: 285 MiB plaintext and real per-request latency"]
fn continuous_import_object_budget() -> Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::Vault;
    use cipherfs::sync::{VaultSyncEngine, work_metrics::LatencyObjectStore};
    use std::time::{Duration, Instant};
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "test password")?;
    let directory = root.path().join("store");
    std::fs::create_dir(&directory)?;
    let store = LatencyObjectStore::with_latency(
        Arc::new(DirectoryObjectStore::open(
            &directory,
            ObjectStoreLimits::default(),
        )?),
        Duration::from_millis(200),
    );
    let mut audit = cipherfs::core::audit::AuditConfig::default();
    audit.mode_overrides.insert(
        cipherfs::core::audit::AuditEntryPoint::Core,
        cipherfs::core::audit::AuditMode::BestEffort,
    );
    vault.set_audit_config(audit)?;
    let measurement = cipherfs::core::work_metrics::WorkMeasurement::begin()?;
    let synchronize = || {
        VaultSyncEngine::new(&vault, &store)
            .with_maintenance_options(cipherfs::sync::StoreMaintenanceOptions {
                audit_publication_enabled: true,
                ..Default::default()
            })
            .synchronize()
    };
    let started = Instant::now();
    for index in 0..2020usize {
        let length = if index < 2000 {
            64 * 1024
        } else {
            8 * 1024 * 1024
        };
        let mut body = vec![0; length];
        // Distinct deterministic bytes prevent cross-file deduplication.
        let mut generator = blake3::Hasher::new();
        generator.update(&index.to_le_bytes());
        generator.finalize_xof().fill(&mut body);
        vault.write_file(&format!("file-{index:04}"), &body)?;
        if index % 100 == 99 {
            synchronize()?;
        }
    }
    vault.flush_pending_records()?;
    vault.flush_audit()?;
    synchronize()?;
    let objects = cipherfs::sync::object_statistics::store_objects(&store)?;
    let seal_work = measurement.finish();
    println!(
        "{}",
        serde_json::json!({"store_objects":objects,"requests":store.counters(),"seal_work":seal_work,"elapsed_ms":started.elapsed().as_millis()})
    );
    assert_eq!(seal_work.segment_seal_round, 0);
    assert_eq!(seal_work.segment_seal_commit, 0);
    assert!(objects["i/"].object_count <= objects["p/"].object_count / 10 + 2);
    assert!(objects["a/"].object_count <= 2);
    let page = store.list("i/", None, 1000)?;
    assert!(page.next_after.is_none());
    let names = page
        .entries
        .iter()
        .filter_map(|entry| ObjectName::parse(&entry.name))
        .collect::<Vec<_>>();
    let mut bounds = std::collections::BTreeMap::new();
    for name in &names {
        if let ObjectName::Segment { device, seq, .. } = name {
            bounds
                .entry(*device)
                .and_modify(|(first, last): &mut (u64, u64)| {
                    *first = (*first).min(*seq);
                    *last = (*last).max(*seq);
                })
                .or_insert((*seq, *seq));
        }
    }
    // The size floor binds only segments sealed by size. Idle, wait, max-age and
    // shutdown seals may be smaller, so the number of undersized intermediate
    // segments is bounded by the number of those seals; the genesis and tail
    // segments are exempt, and round and commit seals stay at zero (asserted above).
    let floor = vault.write_options()?.publisher.segment_target_bytes / 4;
    let exempt_seals = seal_work.segment_seal_wait
        + seal_work.segment_seal_idle
        + seal_work.segment_seal_max_age
        + seal_work.segment_seal_shutdown;
    let mut undersized_intermediate = 0u64;
    for name in names {
        if let ObjectName::Segment {
            device, seq, len, ..
        } = name
        {
            let (first, last) = bounds[&device];
            if seq != first && seq != last && len < floor {
                undersized_intermediate += 1;
            }
        }
    }
    assert!(
        undersized_intermediate <= exempt_seals,
        "{undersized_intermediate} intermediate index segments are under {floor} bytes \
         but only {exempt_seals} were sealed by wait, idle, max age or shutdown"
    );
    Ok(())
}

#[test]
fn latency_store_defaults_to_two_hundred_milliseconds() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store = cipherfs::sync::work_metrics::LatencyObjectStore::new(Arc::new(
        DirectoryObjectStore::open(directory.path(), ObjectStoreLimits::default())?,
    ));
    let start = std::time::Instant::now();
    store.list("i/", None, 1000)?;
    assert!(start.elapsed() >= std::time::Duration::from_millis(200));
    assert_eq!(store.counters().list_count, 1);
    Ok(())
}

#[test]
fn object_statistics_follow_listing_continuations() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store = ObservedStore::new(Arc::new(DirectoryObjectStore::open(
        directory.path(),
        ObjectStoreLimits::default(),
    )?));
    for seq in 1..=1001 {
        let name = ObjectName::Segment {
            device: DeviceId([7; 32]),
            seq,
            hash: *blake3::hash(b"x").as_bytes(),
            len: 1,
        };
        store.put(&name, &mut Cursor::new(b"x"))?;
    }
    store.reset_counters();
    let statistics = cipherfs::sync::object_statistics::store_objects(&store)?;
    assert_eq!(statistics["i/"].object_count, 1001);
    assert_eq!(statistics["i/"].total_bytes, 1001);
    assert_eq!(statistics["i/"].p90_bytes, Some(1));
    assert_eq!(store.counters().list_count, 6);
    assert_eq!(store.counters().get_count, 0);
    Ok(())
}
