//! Interval calculations shared by HTTP and CLI, with no reset or cumulative-max subtraction.
use serde_json::{Map, Value, json};
use std::time::Duration;

fn count(value: &Value, field: &str) -> Result<u64, &'static str> {
    value[field].as_u64().ok_or("Invalid statistics counter")
}

fn delta(before: &Value, after: &Value, field: &str) -> Result<u64, &'static str> {
    count(after, field)?
        .checked_sub(count(before, field)?)
        .ok_or("Statistics reset; sample again")
}

fn operation(before: &Value, after: &Value, elapsed: Duration) -> Result<Value, &'static str> {
    let mut value = Map::new();
    for field in [
        "completed_count",
        "succeeded_count",
        "failed_count",
        "processed_length_bytes",
        "elapsed_us",
    ] {
        value.insert(field.into(), delta(before, after, field)?.into());
    }
    let completed = value["completed_count"]
        .as_u64()
        .ok_or("Invalid completed count")?;
    let micros = value["elapsed_us"].as_u64().ok_or("Invalid elapsed time")?;
    let bytes = value["processed_length_bytes"]
        .as_u64()
        .ok_or("Invalid byte count")?;
    value.insert(
        "mean_elapsed_us".into(),
        if completed == 0 {
            Value::Null
        } else {
            json!(micros as f64 / completed as f64)
        },
    );
    value.insert(
        "rate_bytes_per_s".into(),
        json!(bytes as f64 / elapsed.as_secs_f64()),
    );
    value.insert("in_flight_count".into(), after["in_flight_count"].clone());
    // Buckets are disjoint. Their deltas describe this interval; the lifetime
    // maximum cannot be subtracted to reconstruct an interval maximum.
    let mut buckets = Vec::new();
    if let (Some(left), Some(right)) = (
        before["latency_buckets"].as_array(),
        after["latency_buckets"].as_array(),
    ) {
        if left.len() != right.len() {
            return Err("Latency bucket schema changed");
        }
        for (left, right) in left.iter().zip(right) {
            if left["upper_bound_us"] != right["upper_bound_us"] {
                return Err("Latency bucket schema changed");
            }
            buckets.push(json!({"upper_bound_us":right["upper_bound_us"],"completed_count":delta(left,right,"completed_count")?}));
        }
    }
    let total: u64 = buckets
        .iter()
        .filter_map(|b| b["completed_count"].as_u64())
        .sum();
    let rank = total - total / 20;
    let mut seen = 0;
    let p95 = buckets.iter().find(|bucket| {
        seen += bucket["completed_count"].as_u64().unwrap_or(0);
        total > 0 && seen >= rank
    });
    value.insert(
        "p95_latency_bucket_upper_bound_us".into(),
        p95.map_or(Value::Null, |b| b["upper_bound_us"].clone()),
    );
    value.insert(
        "p95_latency_bucket_unbounded".into(),
        json!(p95.is_some_and(|b| b["upper_bound_us"].is_null())),
    );
    value.insert("latency_buckets".into(), buckets.into());
    Ok(value.into())
}

fn volumes(before: &Value, after: &Value, elapsed: Duration) -> Result<Value, &'static str> {
    if before.is_null() || after.is_null() {
        return Ok(Value::Null);
    }
    let old = before["volumes"]
        .as_array()
        .ok_or("Invalid volume statistics")?;
    let current = after["volumes"]
        .as_array()
        .ok_or("Invalid volume statistics")?;
    let mut result = Vec::<Value>::new();
    for right in current {
        let left = old
            .iter()
            .find(|left| left["observation_id"] == right["observation_id"]);
        let mut value = Map::new();
        for field in [
            "vault_id",
            "store_id",
            "volume_id",
            "observation_id",
            "filesystem_device_id",
            "block_device_id",
        ] {
            value.insert(field.into(), right[field].clone());
        }
        if let Some(left) = left {
            for field in [
                "vault_id",
                "store_id",
                "volume_id",
                "filesystem_device_id",
                "block_device_id",
            ] {
                if left[field] != right[field] {
                    return Err("Volume observation identity changed");
                }
            }
            value.insert("status".into(), "comparable".into());
            for stage in [
                "metadata_read",
                "content_read",
                "metadata_write",
                "content_write",
                "list",
                "fsync",
            ] {
                value.insert(
                    stage.into(),
                    operation(&left[stage], &right[stage], elapsed)?,
                );
            }
        } else {
            // Its cumulative totals may predate the interval: never invent zero.
            value.insert("status".into(), "newly_observed".into());
        }
        result.push(value.into());
    }
    Ok(
        json!({"scope":after["scope"],"registration_limit_count":after["registration_limit_count"],"untracked_registration_attempts_count":after["untracked_registration_attempts_count"],"volumes":result}),
    )
}

fn metadata_scans(before: &Value, after: &Value, elapsed: Duration) -> Result<Value, &'static str> {
    if before.is_null() || after.is_null() {
        return Ok(Value::Null);
    }
    if [before, after].iter().any(|sample| {
        sample["scope"] != "process_metadata_cursors" || sample["zero_tables_omitted"] != true
    }) {
        return Err("Unsupported metadata scan schema");
    }
    let old = before["tables"]
        .as_array()
        .ok_or("Invalid metadata scan counters")?;
    let current = after["tables"]
        .as_array()
        .ok_or("Invalid metadata scan counters")?;
    if old.iter().any(|left| {
        !current
            .iter()
            .any(|right| right["table_name"] == left["table_name"])
    }) {
        return Err("Metadata scan counters reset");
    }
    let mut tables = Vec::new();
    let mut total = 0u64;
    for right in current {
        let left = old
            .iter()
            .find(|left| left["table_name"] == right["table_name"]);
        let difference = |field| -> Result<u64, &'static str> {
            count(right, field)?
                .checked_sub(left.map_or(Ok(0), |left| count(left, field))?)
                .ok_or("Metadata scan counters reset")
        };
        let rows = difference("scan_rows_count")?;
        let bytes = difference("scan_value_read_bytes")?;
        total = total.saturating_add(rows);
        tables.push(
            json!({"table_name":right["table_name"],"scan_rows_count":rows,
            "scan_rows_per_s":rows as f64/elapsed.as_secs_f64(),"scan_value_read_bytes":bytes,
            "scan_value_read_rate_bytes_per_s":bytes as f64/elapsed.as_secs_f64()}),
        );
    }
    Ok(
        json!({"scope":"process_metadata_cursors","scan_rows_count":total,
        "scan_rows_per_s":total as f64/elapsed.as_secs_f64(),"tables":tables,
        "untracked_rows_count":delta(before,after,"untracked_rows_count")?}),
    )
}

/// Difference compatible process snapshots over an actual monotonic interval.
pub fn interval(before: &Value, after: &Value, elapsed: Duration) -> Result<Value, &'static str> {
    if elapsed.is_zero() {
        return Err("Statistics interval must be positive");
    }
    for sample in [before, after] {
        if sample["schema_version"] != 1 || sample["core"]["scope"] != "process" {
            return Err("Unsupported statistics schema");
        }
        count(&sample["core"], "process_id")?;
        count(&sample["core"], "observation_started_epoch_ms")?;
    }
    for field in ["process_id", "observation_started_epoch_ms"] {
        if before["core"][field] != after["core"][field] {
            return Err("Owner observation restarted; sample again");
        }
    }
    let mut core = Map::new();
    for stage in ["read", "content_load", "decrypt", "prefetch"] {
        core.insert(
            stage.into(),
            operation(&before["core"][stage], &after["core"][stage], elapsed)?,
        );
    }
    for field in ["plaintext_cache_hit_count", "plaintext_cache_miss_count"] {
        core.insert(
            field.into(),
            delta(&before["core"], &after["core"], field)?.into(),
        );
    }
    let hits = core["plaintext_cache_hit_count"].as_u64().unwrap_or(0);
    let misses = core["plaintext_cache_miss_count"].as_u64().unwrap_or(0);
    core.insert(
        "plaintext_cache_hit_percent".into(),
        if hits + misses == 0 {
            Value::Null
        } else {
            json!(100.0 * hits as f64 / (hits + misses) as f64)
        },
    );
    let mut cloud = Value::Null;
    if !before["cloud_reads"].is_null() && !after["cloud_reads"].is_null() {
        let mut pools = Map::new();
        for class in ["content", "metadata"] {
            let left = &before["cloud_reads"][class];
            let right = &after["cloud_reads"][class];
            pools.insert(
                class.into(),
                json!({
                    "capacity_wait_count":delta(left,right,"capacity_wait_count")?,
                    "result_timeout_count":delta(left,right,"result_timeout_count")?,
                    "admission":operation(&left["admission"], &right["admission"], elapsed)?,
                    "worker":operation(&left["worker"], &right["worker"], elapsed)?,
                }),
            );
        }
        pools.insert(
            "request_wait".into(),
            operation(
                &before["cloud_reads"]["request_wait"],
                &after["cloud_reads"]["request_wait"],
                elapsed,
            )?,
        );
        cloud = pools.into();
    }
    Ok(
        json!({"elapsed_ms":elapsed.as_secs_f64()*1000.0,"read_rate_bytes_per_s":core["read"]["rate_bytes_per_s"],"core":core,"cloud_reads":cloud,"volume_io":volumes(&before["volume_io"], &after["volume_io"], elapsed)?,"metadata_scans":metadata_scans(&before["metadata_scans"],&after["metadata_scans"],elapsed)?}),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn quiet_windows_do_not_inherit_old_latency_or_errors() {
        let metrics = cipherfs::core::performance::OperationMetrics::new();
        metrics.begin().finish(false, 10);
        let before = serde_json::to_value(metrics.snapshot()).unwrap();
        metrics.begin().finish(true, 20);
        let after = serde_json::to_value(metrics.snapshot()).unwrap();
        let active = operation(&before, &after, Duration::from_secs(2)).unwrap();
        assert_eq!(active["failed_count"], 0);
        assert_eq!(active["processed_length_bytes"], 20);
        assert_eq!(active["rate_bytes_per_s"], 10.0);
        assert!(active.get("max_elapsed_us").is_none());
        let quiet = operation(&after, &after, Duration::from_secs(2)).unwrap();
        assert_eq!(quiet["rate_bytes_per_s"], 0.0);
        assert!(quiet["mean_elapsed_us"].is_null());
        assert!(quiet["p95_latency_bucket_upper_bound_us"].is_null());
    }

    #[test]
    fn volume_windows_keep_identities_isolated_and_new_or_reset_counters_explicit() {
        let recorder = cipherfs::core::performance::OperationMetrics::new();
        let stage = serde_json::to_value(recorder.snapshot()).unwrap();
        let volume = |id| {
            json!({"observation_id":id,"vault_id":"vault","store_id":"store","volume_id":id,
            "filesystem_device_id":1,"block_device_id":"linux:8:0",
            "metadata_read":stage,"content_read":stage,"metadata_write":stage,"content_write":stage,"list":stage,"fsync":stage})
        };
        let before = json!({"scope":"observed_volume_transports","registration_limit_count":256,
            "untracked_registration_attempts_count":0,"volumes":[volume(1),volume(2)]});
        let mut after = before.clone();
        recorder.begin().finish(true, 100);
        after["volumes"][0]["content_read"] = serde_json::to_value(recorder.snapshot()).unwrap();
        after["volumes"].as_array_mut().unwrap().push(volume(3));
        let delta = volumes(&before, &after, Duration::from_secs(5)).unwrap();
        assert_eq!(
            delta["volumes"][0]["content_read"]["rate_bytes_per_s"],
            20.0
        );
        assert_eq!(delta["volumes"][1]["content_read"]["rate_bytes_per_s"], 0.0);
        assert!(delta["volumes"][1]["content_read"]["mean_elapsed_us"].is_null());
        assert_eq!(delta["volumes"][2]["status"], "newly_observed");
        assert!(delta["volumes"][2]["content_read"].is_null());
        assert!(volumes(&after, &before, Duration::from_secs(5)).is_err());
        after["volumes"][0]["volume_id"] = json!("replacement");
        assert!(volumes(&before, &after, Duration::from_secs(5)).is_err());
    }

    #[test]
    fn metadata_table_rates_are_windowed_and_idle_does_not_reuse_hot_history() {
        let before = json!({"scope":"process_metadata_cursors","zero_tables_omitted":true,
            "untracked_rows_count":0,"tables":[{"table_name":"segment_meta","scan_rows_count":100,"scan_value_read_bytes":1000}]});
        let mut after = before.clone();
        after["tables"][0]["scan_rows_count"] = 110.into();
        after["tables"][0]["scan_value_read_bytes"] = 2000.into();
        let active = metadata_scans(&before, &after, Duration::from_secs(5)).unwrap();
        assert_eq!(active["tables"][0]["scan_rows_per_s"], 2.0);
        assert_eq!(
            active["tables"][0]["scan_value_read_rate_bytes_per_s"],
            200.0
        );
        assert_eq!(
            metadata_scans(&after, &after, Duration::from_secs(5)).unwrap()["scan_rows_per_s"],
            0.0
        );
        assert!(metadata_scans(&after, &before, Duration::from_secs(5)).is_err());
    }
}
