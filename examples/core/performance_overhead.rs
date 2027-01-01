//! Finite collector microbenchmark, independent of any user vault or provider.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]
use cipherfs::core::performance::OperationMetrics;
use std::{hint::black_box, time::Instant};

fn main() {
    const COUNT: u64 = 500_000;
    let metrics = OperationMetrics::new();
    // The real recorder is shared. Do not let the optimizer prove this local
    // instance cannot be accessed elsewhere and hoist away snapshot loads.
    let metrics = black_box(&metrics);
    metrics.begin().finish(true, 0);
    let started = Instant::now();
    for index in 0..COUNT {
        black_box(index);
    }
    let baseline_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    for index in 0..COUNT {
        let guard = metrics.begin();
        black_box(index);
        guard.finish(true, 8_192);
    }
    let observed_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    for _ in 0..10_000 {
        black_box(metrics.snapshot());
    }
    let snapshots_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for index in 0..COUNT / 4 {
                    let guard = metrics.begin();
                    black_box(index);
                    guard.finish(true, 8_192);
                }
            });
        }
    });
    let shared_ns = started.elapsed().as_nanos();
    println!(
        "{}",
        serde_json::json!({
            "iterations_count": COUNT,
            "baseline_elapsed_ns": baseline_ns as u64,
            "observed_elapsed_ns": observed_ns as u64,
            "collector_overhead_per_operation_ns": (observed_ns.saturating_sub(baseline_ns) / u128::from(COUNT)) as u64,
            "snapshot_elapsed_per_operation_ns": (snapshots_ns / 10_000) as u64,
        "shared_workers_count": 4,
        "shared_wall_elapsed_per_operation_ns": (shared_ns / u128::from(COUNT)) as u64,
            "recorder_size_bytes": std::mem::size_of::<OperationMetrics>(),
            "vault_or_provider_accessed": false,
            "end_to_end_overhead_proven": false,
        })
    );
}
