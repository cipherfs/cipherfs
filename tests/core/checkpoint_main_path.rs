//! End-to-end checkpoint scale regression, using the existing path adapter
//! until signed object identities are implemented. This does not replace the
//! complete store/space/object-API acceptance in object_scale_baseline.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "work-metrics")]

use cipherfs::core::{
    Clock, ContentType, ExportOptions, ImportOutcome, Publish, Role, Vault,
    vault::{
        CheckpointImportOptions, CheckpointInputBuildOptions, CheckpointShadowOptions,
        PendingDevice,
    },
    work_metrics::{WorkCounters, WorkMeasurement},
};
use std::{path::Path, sync::Arc, time::Instant};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct FixedClock;
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        1_800_000_000_000
    }
}

fn path(index: usize) -> String {
    format!("items/{index:040x}")
}

fn body(index: usize) -> [u8; 32] {
    *blake3::hash(&(index as u64).to_be_bytes()).as_bytes()
}

fn drive(stage: &str, count: usize, mut step: impl FnMut() -> TestResult<bool>) -> TestResult {
    let started = Instant::now();
    for index in 0..count * 64 + 16_384 {
        if step()? {
            println!(
                "{}",
                serde_json::json!({"stage":stage,"objects_count":count,
                    "step_count":index+1,"duration_ms":started.elapsed().as_secs_f64()*1000.0})
            );
            return Ok(());
        }
    }
    Err(format!("Checkpoint stage {stage} did not finish").into())
}

fn measure_open(path: &Path) -> TestResult<(Vault, WorkCounters)> {
    let measured = WorkMeasurement::begin()?;
    let vault = Vault::open_with_clock(path, "pw", Arc::new(FixedClock))?;
    Ok((vault, measured.finish()))
}

fn main_path(root: &Path, count: usize) -> TestResult<(WorkCounters, WorkCounters)> {
    let source = Vault::create_with_clock(root.join("source"), "pw", Arc::new(FixedClock))?;
    let pending = PendingDevice::new("cold checkpoint scale receiver")?.with_role(Role::Partial);
    let bundle = source.enroll_device(&pending.request()?)?;
    let receiver_path = root.join("partial");
    let receiver = pending.complete(&receiver_path, "pw", &bundle, Default::default())?;
    receiver.set_clock(Arc::new(FixedClock))?;
    assert!(receiver.list_file_entries("")?.is_empty());
    let started = Instant::now();
    for index in 0..count {
        source.write_file_with(
            &path(index),
            &body(index),
            ContentType::Given("application/octet-stream".into()),
            Publish::Force,
        )?;
        if (index + 1) % 10_000 == 0 {
            println!(
                "{}",
                serde_json::json!({"stage":"writing","objects_count":count,
                    "completed_count":index+1,"duration_ms":started.elapsed().as_secs_f64()*1000.0})
            );
        }
    }
    source.flush_pending_records()?;
    assert_eq!(source.pending_record_count()?, 0);
    println!(
        "{}",
        serde_json::json!({"stage":"write_and_publish","objects_count":count,
            "duration_ms":started.elapsed().as_secs_f64()*1000.0})
    );
    let frontier = source.local_frontier()?;
    let publication = source.reserve_checkpoint_publication()?;
    let mut build = source.start_checkpoint_input_build(
        publication,
        CheckpointInputBuildOptions {
            step_max_count: 4096,
            ..Default::default()
        },
    )?;
    drive("build_inputs", count, || Ok(build.step()?.complete))?;
    drive("build_shards", count, || {
        Ok(build
            .build_shards_step(Default::default(), Default::default())?
            .root
            .is_some())
    })?;
    let claim = build.prepare_manifest(Default::default())?;
    drop(build);
    receiver.receive_checkpoint_authority_proof(
        &source.checkpoint_authority_proof()?,
        Default::default(),
    )?;
    receiver.start_checkpoint_import(
        claim.name(),
        claim.bytes(),
        CheckpointImportOptions {
            step_max_count: 4096,
            ..Default::default()
        },
    )?;
    drive("admit", count, || {
        Ok(receiver
            .checkpoint_import_step(
                claim.name(),
                &mut |name| {
                    source
                        .prepared_checkpoint_data(publication, *name)
                        .map(Some)
                },
                &mut |_, _| {
                    Err(cipherfs::core::Error::Corrupted(
                        "An approved checkpoint must not fetch old file segments".into(),
                    ))
                },
            )?
            .verified)
    })?;
    assert!(receiver.list_file_entries("")?.is_empty());
    receiver.start_checkpoint_shadow(
        claim.name(),
        CheckpointShadowOptions {
            step_max_count: 4096,
            ..Default::default()
        },
    )?;
    drive("retain_originals", count, || {
        Ok(receiver
            .checkpoint_shadow_step(claim.name())?
            .originals_merged)
    })?;
    drive("schedule", count, || {
        Ok(receiver
            .checkpoint_materialization_step(claim.name())?
            .causal_sources_ready)
    })?;
    receiver.start_checkpoint_materialization(claim.name())?;
    drive("materialize", count, || {
        Ok(receiver
            .checkpoint_materialization_step(claim.name())?
            .original_effects_applied)
    })?;
    assert!(receiver.list_file_entries("")?.is_empty());
    drive("activate", count, || {
        Ok(receiver.checkpoint_activation_step(claim.name())?.published)
    })?;
    assert_eq!(receiver.role()?, Role::Partial);
    assert_eq!(receiver.local_frontier()?, frontier);
    let expected = source.list_file_entries("")?;
    assert_eq!(expected.len(), count);
    assert_eq!(receiver.list_file_entries("")?, expected);
    receiver.set_content_source(source.cached_ciphertext_source()?)?;
    let samples = (0..32).map(|i| i * (count - 1) / 31).collect::<Vec<_>>();
    for &index in &samples {
        assert_eq!(
            receiver.head(&path(index))?.version,
            source.head(&path(index))?.version
        );
        assert_eq!(receiver.read_file(&path(index))?, body(index));
    }

    // Only the post-checkpoint suffix is supplied as ordinary signed segments.
    source.write_file("suffix", b"written after the checkpoint")?;
    source.flush_pending_records()?;
    let known = frontier
        .iter()
        .map(|v| (v.device, v.seq))
        .collect::<Vec<_>>();
    let suffix = source.export_segments_since(&known)?;
    assert_eq!(suffix.len(), 1);
    assert_eq!(
        receiver.import_segment(&suffix[0].1)?,
        ImportOutcome::Imported
    );
    assert_eq!(
        receiver.read_file("suffix")?,
        b"written after the checkpoint"
    );
    receiver.close()?;
    let (receiver, open) = measure_open(&receiver_path)?;
    for &index in &samples {
        assert_eq!(receiver.read_file(&path(index))?, body(index));
    }
    assert_eq!(
        receiver.read_file("suffix")?,
        b"written after the checkpoint"
    );
    let measured = WorkMeasurement::begin()?;
    receiver.maintain_retirements()?;
    let idle_maintenance = measured.finish();
    assert_eq!(open.non_audit_redb_commit_count(), 0);
    assert_eq!(open.pack_fsync_count, 0);
    assert_eq!(idle_maintenance.non_audit_redb_commit_count(), 0);
    assert_eq!(idle_maintenance.metadata_scan_row_read_count, 0);
    println!(
        "{}",
        serde_json::json!({"stage":"complete","objects_count":count,
            "namespace":"path_adapter","open":open,"idle_maintenance":idle_maintenance,
            "complete_store_scale_acceptance":false})
    );
    let reference = std::env::var_os("CIPHERFS_CHECKPOINT_REFERENCE_DIRECTORY_PATH");
    if let Some(destination) = &reference {
        let destination = Path::new(destination);
        std::fs::create_dir_all(destination)?;
        receiver.export_plaintext(destination.join("plaintext"), ExportOptions::default())?;
    }
    receiver.close()?;
    source.close()?;
    if let Some(destination) = reference {
        copy_reference_vault(&receiver_path, &Path::new(&destination).join("vault"))?;
    }
    Ok((open, idle_maintenance))
}

/// Copy only a closed synthetic fixture; process ownership files are ephemeral.
fn copy_reference_vault(source: &Path, destination: &Path) -> TestResult {
    std::fs::create_dir(destination)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        if entry.file_name() == ".cipherfs-owner" {
            continue;
        }
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_reference_vault(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[test]
fn checkpoint_main_path_cold_partial_reads_checkpoint_and_signed_suffix() -> TestResult {
    let root = tempfile::tempdir()?;
    main_path(root.path(), 32)?;
    Ok(())
}

#[test]
#[ignore = "Finite 10000/100000-entry scale experiment; run explicitly with --ignored"]
fn checkpoint_main_path_10000_100000() -> TestResult {
    // Retain scale data on both success and failure for independent inspection.
    let root = tempfile::Builder::new()
        .prefix("cipherfs-checkpoint-scale-")
        .tempdir()?
        .keep();
    println!("{}", serde_json::json!({"fixture_path":root}));
    let first = main_path(&root.join("n-10000"), 10_000)?;
    let second = main_path(&root.join("n-100000"), 100_000)?;
    assert_eq!(
        first, second,
        "Open and idle maintenance work must not grow with N"
    );
    Ok(())
}
