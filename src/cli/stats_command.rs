//! Read the existing owner's counters without opening its vault or content.

use cipherfs::client::LocalClient;
use serde_json::{Value, json};
use std::io::{self, Write};

#[cfg(test)]
use cipherfs::client::statistics::interval;
#[cfg(test)]
use std::time::Duration;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn count(value: &Value, field: &str) -> Result<u64> {
    value[field]
        .as_u64()
        .ok_or_else(|| format!("Invalid statistics field: {field}").into())
}

fn validate(value: &Value) -> Result<()> {
    if value["schema_version"] != 1 || value["core"]["scope"] != "process" {
        return Err("Unsupported owner statistics schema; update the running owner".into());
    }
    count(&value["core"], "process_id")?;
    count(&value["core"], "observation_started_epoch_ms")?;
    Ok(())
}

fn signals(snapshot: &Value) -> Vec<&'static str> {
    let mut signals = Vec::new();
    for (class, signal) in [
        ("content", "cloud_content_capacity_full"),
        ("metadata", "cloud_metadata_capacity_full"),
    ] {
        let pool = &snapshot["cloud_reads"][class];
        if let (Some(active), Some(limit)) = (
            pool["active_workers_count"].as_u64(),
            pool["worker_limit_count"].as_u64(),
        ) {
            if limit > 0 && active >= limit {
                signals.push(signal);
            }
        }
    }
    signals
}

pub(crate) async fn run(
    client: &LocalClient,
    interval_s: Option<u64>,
    samples_count: u32,
) -> Result<()> {
    for index in 0..samples_count {
        let mut result = if let Some(seconds) = interval_s {
            let value = client
                .json(
                    "GET",
                    &format!("/diagnostics/performance?window_s={seconds}"),
                    None,
                )
                .await?;
            validate(&value["snapshot"])?;
            if !value["interval"].is_object() {
                return Err("Owner does not support recent statistics windows; update it".into());
            }
            value
        } else {
            let snapshot = client.json("GET", "/diagnostics/performance", None).await?;
            validate(&snapshot)?;
            json!({"snapshot":snapshot,"interval":null})
        };
        result["signals"] = json!(signals(&result["snapshot"]));
        result["sample_index"] = json!(index + 1);
        if crate::reporting::enabled() {
            if index + 1 == samples_count {
                crate::reporting::data(result);
            } else {
                crate::reporting::progress(
                    json!({"message":"sample","current":index+1,"total":samples_count,"data":result}),
                );
            }
        } else {
            let mut out = io::stdout().lock();
            plain(&mut out, &result)?;
            out.flush()?;
        }
    }
    Ok(())
}

fn speed(value: &Value) -> String {
    value.as_f64().map_or_else(
        || "unavailable".into(),
        |rate| {
            if rate == 0.0 {
                "0 B/s".into()
            } else if rate < 1024.0 {
                format!("{rate:.2} B/s")
            } else if rate < 1_048_576.0 {
                format!("{:.2} KiB/s", rate / 1024.0)
            } else {
                format!("{:.2} MiB/s", rate / 1_048_576.0)
            }
        },
    )
}

fn plain(out: &mut impl Write, result: &Value) -> Result<()> {
    let snapshot = &result["snapshot"];
    let cumulative = &snapshot["core"];
    let window = result.get("interval").filter(|value| !value.is_null());
    let core = window.map_or(cumulative, |value| &value["core"]);
    if let Some(window) = window {
        let ending = snapshot["sampled_at_epoch_ms"]
            .as_i64()
            .and_then(cipherfs::timestamp::rfc3339_millis)
            .unwrap_or_else(|| "unknown".into());
        writeln!(
            out,
            "Window {} · {:.2} s · ending {} · logical read {}",
            result["sample_index"],
            window["elapsed_ms"].as_f64().unwrap_or(0.0) / 1000.0,
            ending,
            speed(&window["read_rate_bytes_per_s"])
        )?;
    } else {
        writeln!(
            out,
            "Process {} · observation {:.1} s · cumulative counters",
            count(cumulative, "process_id")?,
            count(cumulative, "observation_elapsed_ms")? as f64 / 1000.0
        )?;
    }
    writeln!(
        out,
        "Stage          Completed   Failed   Active   Total ms   Mean ms   {}",
        if window.is_some() {
            "P95 bound"
        } else {
            "Max ms"
        }
    )?;
    for stage in ["read", "content_load", "decrypt", "prefetch"] {
        let value = &core[stage];
        let completed = count(value, "completed_count")?;
        let elapsed_ms = count(value, "elapsed_us")? as f64 / 1000.0;
        let mean = if completed == 0 {
            "—".into()
        } else {
            format!("{:.2}", elapsed_ms / completed as f64)
        };
        let tail = if window.is_some() {
            if value["p95_latency_bucket_unbounded"] == true {
                ">60 s".into()
            } else {
                value["p95_latency_bucket_upper_bound_us"]
                    .as_u64()
                    .map_or_else(
                        || "—".into(),
                        |bound| format!("≤{:.2} ms", bound as f64 / 1000.0),
                    )
            }
        } else {
            format!("{:.2}", count(value, "max_elapsed_us")? as f64 / 1000.0)
        };
        writeln!(
            out,
            "{stage:<14} {completed:>9} {:>8} {:>8} {elapsed_ms:>10.2} {mean:>9} {tail:>11}",
            count(value, "failed_count")?,
            count(&cumulative[stage], "in_flight_count")?
        )?;
    }
    writeln!(
        out,
        "Plaintext cache in this {}: {} hits / {} misses",
        if window.is_some() {
            "window"
        } else {
            "process lifetime"
        },
        count(core, "plaintext_cache_hit_count")?,
        count(core, "plaintext_cache_miss_count")?
    )?;
    for class in ["content", "metadata"] {
        let pool = &snapshot["cloud_reads"][class];
        if pool.is_null() {
            continue;
        }
        let counters = window.map_or(pool, |window| &window["cloud_reads"][class]);
        let oldest = pool["oldest_active_worker_age_ms"]
            .as_u64()
            .map_or_else(|| "idle".into(), |age| format!("{age} ms"));
        writeln!(
            out,
            "Cloud {class}: {}/{} workers now · oldest {oldest} · {} capacity waits · {} result timeouts",
            count(pool, "active_workers_count")?,
            count(pool, "worker_limit_count")?,
            count(counters, "capacity_wait_count")?,
            count(counters, "result_timeout_count")?
        )?;
    }
    volume_io(out, snapshot, window)?;
    let metadata = window.map_or(
        &snapshot["metadata_scans"],
        |window| &window["metadata_scans"],
    );
    if let Some(tables) = metadata["tables"].as_array() {
        let mut tables: Vec<_> = tables
            .iter()
            .filter(|table| table["scan_rows_count"].as_u64().is_some_and(|n| n > 0))
            .collect();
        tables
            .sort_by_key(|table| std::cmp::Reverse(table["scan_rows_count"].as_u64().unwrap_or(0)));
        if let Some(rate) = metadata["scan_rows_per_s"].as_f64() {
            writeln!(
                out,
                "Metadata cursor scans: {rate:.2} rows/s in this window"
            )?;
        } else {
            writeln!(out, "Metadata cursor scans: cumulative table totals")?;
        }
        for table in tables.into_iter().take(5) {
            writeln!(
                out,
                "  {}: {} rows · {} value bytes",
                table["table_name"], table["scan_rows_count"], table["scan_value_read_bytes"]
            )?;
        }
    }
    if let Some(window) = window {
        let resources = &window["resources"];
        if resources["status"] == "observed" {
            writeln!(
                out,
                "CFS owner kernel I/O: read {} · write {} (provider helpers excluded)",
                speed(&resources["owner_process"]["read_rate_bytes_per_s"]),
                speed(&resources["owner_process"]["write_rate_bytes_per_s"])
            )?;
            if let Some(devices) = resources["block_devices"].as_array() {
                for device in devices {
                    let name = device["bsd_name"]
                        .as_str()
                        .or_else(|| device["device_name"].as_str())
                        .or_else(|| device["device_id"].as_str())
                        .unwrap_or("unknown");
                    writeln!(
                        out,
                        "Device {name} (all applications): read {} · write {}",
                        speed(&device["read_rate_bytes_per_s"]),
                        speed(&device["write_rate_bytes_per_s"])
                    )?;
                    if let Some(parent) = device["parent_block_device_id"].as_str() {
                        writeln!(
                            out,
                            "  Child/partition of {parent}; these counters overlap the parent."
                        )?;
                    }
                }
            }
            writeln!(
                out,
                "Device bandwidth capacity/utilization and CFS per-device share: unknown; no disk benchmark was run."
            )?;
        } else {
            writeln!(
                out,
                "Kernel I/O rates unavailable for this window ({})",
                resources["status"]
            )?;
        }
    }
    if result["signals"]
        .as_array()
        .is_some_and(|items| !items.is_empty())
    {
        writeln!(out, "Observed signals: {}", result["signals"])?;
    }
    writeln!(
        out,
        "Process-wide wall times overlap; logical bytes are not network traffic. No active probe was run."
    )?;
    Ok(())
}

fn volume_io(out: &mut impl Write, snapshot: &Value, window: Option<&Value>) -> Result<()> {
    let view = window.map_or(&snapshot["volume_io"], |window| &window["volume_io"]);
    let Some(volumes) = view["volumes"].as_array() else {
        writeln!(out, "Volume I/O statistics unavailable from this owner.")?;
        return Ok(());
    };
    if volumes.is_empty() {
        writeln!(
            out,
            "No native volume transports have been observed in this process."
        )?;
    }
    if count(view, "untracked_registration_attempts_count")? > 0 {
        writeln!(
            out,
            "Volume statistics coverage incomplete: recorder capacity reached."
        )?;
    }
    for volume in volumes {
        writeln!(
            out,
            "Volume {} · store {} · filesystem {} · block device {}",
            volume["volume_id"].as_str().unwrap_or("unknown"),
            volume["store_id"].as_str().unwrap_or("unknown"),
            volume["filesystem_device_id"],
            volume["block_device_id"].as_str().unwrap_or("unavailable")
        )?;
        if volume["status"] == "newly_observed" {
            writeln!(
                out,
                "  New observation; rates and latency require the next window."
            )?;
            continue;
        }
        if let Some(shared) = volume["volumes_on_filesystem_count"]
            .as_u64()
            .filter(|n| *n > 1)
        {
            writeln!(
                out,
                "  {shared} observed volumes share this filesystem; device totals are shown once below."
            )?;
        }
        if let Some(shared) = volume["volumes_on_device_family_count"]
            .as_u64()
            .filter(|n| *n > 1 && volume["volumes_on_filesystem_count"].as_u64() != Some(*n))
        {
            writeln!(
                out,
                "  {shared} observed volumes reference this device family; partition totals overlap."
            )?;
        }
        for stage in [
            "metadata_read",
            "content_read",
            "metadata_write",
            "content_write",
            "list",
            "fsync",
        ] {
            let op = &volume[stage];
            let traffic = if window.is_some() {
                speed(&op["rate_bytes_per_s"])
            } else {
                format!("{} bytes", count(op, "processed_length_bytes")?)
            };
            let completed = count(op, "completed_count")?;
            let mean = if completed == 0 {
                "—".into()
            } else {
                format!(
                    "{:.3} ms",
                    count(op, "elapsed_us")? as f64 / completed as f64 / 1000.0
                )
            };
            let tail = if window.is_some() {
                if op["p95_latency_bucket_unbounded"] == true {
                    "P95 >60 s".into()
                } else {
                    op["p95_latency_bucket_upper_bound_us"]
                        .as_u64()
                        .map_or_else(
                            || "P95 —".into(),
                            |n| format!("P95 ≤{:.3} ms", n as f64 / 1000.0),
                        )
                }
            } else {
                format!(
                    "lifetime max {:.3} ms",
                    count(op, "max_elapsed_us")? as f64 / 1000.0
                )
            };
            writeln!(
                out,
                "  {stage:<15} {traffic:>16} · calls {completed} · failed {} · active {} · mean {mean} · {tail}",
                count(op, "failed_count")?,
                count(op, "in_flight_count")?
            )?;
        }
    }
    if !volumes.is_empty() {
        writeln!(
            out,
            "Volume bytes count CFS store file I/O, including metadata and read verification; page-cache hits are included. Core vault/CAS, provider helpers and block-device traffic are separate. Idle is not proof a volume is offline."
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        let stage = json!({"completed_count":2,"succeeded_count":1,"failed_count":1,"processed_length_bytes":4,"elapsed_us":8});
        json!({"schema_version":1,"core":{"scope":"process","process_id":42,"observation_started_epoch_ms":100,"plaintext_cache_hit_count":0,"plaintext_cache_miss_count":0,"read":stage,"content_load":stage,"decrypt":stage,"prefetch":stage}})
    }

    #[test]
    fn interval_uses_deltas_and_rejects_owner_restarts() -> Result<()> {
        let before = sample();
        let mut after = before.clone();
        after["core"]["read"]["processed_length_bytes"] = 24.into();
        after["core"]["read"]["completed_count"] = 3.into();
        let delta = interval(&before, &after, Duration::from_secs(2))?;
        assert_eq!(delta["read_rate_bytes_per_s"], 10.0);
        assert_eq!(delta["core"]["read"]["completed_count"], 1);
        after["core"]["process_id"] = 43.into();
        assert!(interval(&before, &after, Duration::from_secs(2)).is_err());
        after = before.clone();
        after["core"]["observation_started_epoch_ms"] = 101.into();
        assert!(interval(&before, &after, Duration::from_secs(2)).is_err());
        after = before.clone();
        after["core"]["read"]["completed_count"] = 0.into();
        assert!(interval(&before, &after, Duration::from_secs(2)).is_err());
        Ok(())
    }

    #[test]
    fn volume_plain_view_keeps_recent_rates_and_new_observations_explicit() -> Result<()> {
        let stage = json!({"completed_count":0,"failed_count":0,"in_flight_count":0,"processed_length_bytes":0,
            "elapsed_us":0,"rate_bytes_per_s":0.0,"p95_latency_bucket_upper_bound_us":null});
        let row = json!({"volume_id":"volume-a","store_id":"store","filesystem_device_id":1,"block_device_id":null,
            "status":"comparable","volumes_on_filesystem_count":2,"metadata_read":stage,"content_read":stage,
            "metadata_write":stage,"content_write":stage,"list":stage,"fsync":stage});
        let interval = json!({"volume_io":{"untracked_registration_attempts_count":0,"volumes":[row,
            {"volume_id":"volume-b","store_id":"store","status":"newly_observed"}]}});
        let mut out = Vec::new();
        volume_io(&mut out, &Value::Null, Some(&interval))?;
        let text = String::from_utf8(out)?;
        assert!(text.contains("0 B/s"));
        assert!(text.contains("P95 —"));
        assert!(text.contains("New observation"));
        assert!(text.contains("share this filesystem"));
        assert!(!text.contains("lifetime max"));
        Ok(())
    }
}
