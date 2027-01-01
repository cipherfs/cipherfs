//! On-demand kernel observations. One bounded native collector, no business I/O.
use serde_json::{Value, json};
use std::{
    sync::OnceLock,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

static COLLECTOR: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub(super) async fn sample() -> Value {
    let Ok(permit) = COLLECTOR.try_acquire() else {
        return json!({"status":"collector_busy"});
    };
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit; // Retained by the real job even after caller timeout.
        let started = Instant::now();
        #[cfg(target_os = "macos")]
        let mut value = macos::collect();
        #[cfg(target_os = "linux")]
        let mut value = linux::collect();
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let mut value = json!({"status":"unsupported_platform"});
        static OBSERVATION: OnceLock<Instant> = OnceLock::new();
        value["sampled_at_observation_ms"] =
            json!(OBSERVATION.get_or_init(Instant::now).elapsed().as_millis() as u64);
        value["sampled_at_epoch_ms"] = json!(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64)
        );
        value["collection_elapsed_us"] = json!(started.elapsed().as_micros() as u64);
        value
    });
    match tokio::time::timeout(Duration::from_millis(200), worker).await {
        Ok(Ok(value)) => value,
        Ok(Err(_)) => json!({"status":"collector_failed"}),
        Err(_) => json!({"status":"collector_timeout"}),
    }
}

fn rate(before: &Value, after: &Value, key: &str, seconds: f64) -> Option<f64> {
    Some(after[key].as_u64()?.checked_sub(before[key].as_u64()?)? as f64 / seconds)
}

pub(super) fn interval(before: &Value, after: &Value) -> Value {
    if before["status"] != "observed" || after["status"] != "observed" {
        return json!({"status":"unavailable","before_status":before["status"],"after_status":after["status"],"read_share_percent":null,"write_share_percent":null});
    }
    let Some(elapsed_ms) = after["sampled_at_observation_ms"]
        .as_u64()
        .and_then(|end| end.checked_sub(before["sampled_at_observation_ms"].as_u64()?))
        .filter(|span| *span > 0)
    else {
        return json!({"status":"unavailable","reason":"no_comparable_kernel_samples","read_share_percent":null,"write_share_percent":null});
    };
    let seconds = elapsed_ms as f64 / 1000.0;
    let mut devices = Vec::new();
    if let Some(current) = after["block_devices"].as_array() {
        for right in current {
            let left = before["block_devices"]
                .as_array()
                .and_then(|old| old.iter().find(|d| d["device_id"] == right["device_id"]))
                .filter(|left| {
                    !right
                        .get("counter_generation_id")
                        .is_some_and(|id| id.is_null() || *id != left["counter_generation_id"])
                });
            let read = left.and_then(|left| rate(left, right, "read_length_bytes", seconds));
            let write = left.and_then(|left| rate(left, right, "written_length_bytes", seconds));
            devices.push(json!({"device_id":right["device_id"],"bsd_name":right["bsd_name"],"device_name":right["device_name"],"parent_block_device_id":right["parent_block_device_id"],"read_rate_bytes_per_s":read,"write_rate_bytes_per_s":write,"comparable":read.is_some() && write.is_some(),"utilization_percent":null}));
        }
    }
    json!({
        "status": "observed",
        "elapsed_ms": elapsed_ms,
        "owner_process": {
            "read_rate_bytes_per_s":rate(&before["owner_process"],&after["owner_process"],"read_length_bytes",seconds),
            "write_rate_bytes_per_s":rate(&before["owner_process"],&after["owner_process"],"written_length_bytes",seconds),
            "resident_size_bytes":after["owner_process"]["resident_size_bytes"],
            "includes_provider_helpers":false,
        },
        "block_devices":devices,
        "block_devices_status":after["block_devices_status"],
        "device_list_truncated":after["device_list_truncated"],
        "read_share_percent":null,"write_share_percent":null,
        "share_unavailable_reason":"owner_io_has_no_per_device_attribution_and_provider_helpers_are_separate",
        "device_capacity_measured":false,
    })
}

pub(super) fn associate_volumes(interval: &mut Value) {
    let devices = interval["resources"]["block_devices"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let volumes = interval["volume_io"]["volumes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut observed = Vec::new();
    for mut volume in volumes.iter().cloned() {
        let device = devices.iter().find(|device| {
            !volume["block_device_id"].is_null() && device["device_id"] == volume["block_device_id"]
        });
        volume["device_stats_status"] = json!(if device.is_some() {
            "linked"
        } else {
            "unavailable"
        });
        volume["parent_block_device_id"] = device.map_or(Value::Null, |device| {
            device["parent_block_device_id"].clone()
        });
        volume["volumes_on_filesystem_count"] = if volume["filesystem_device_id"].is_null() {
            Value::Null
        } else {
            json!(
                volumes
                    .iter()
                    .filter(|other| other["filesystem_device_id"] == volume["filesystem_device_id"])
                    .count()
            )
        };
        volume["device_stats_reference"] =
            device.map_or(Value::Null, |device| device["device_id"].clone());
        let family = device.map(|device| {
            if device["parent_block_device_id"].is_null() {
                &device["device_id"]
            } else {
                &device["parent_block_device_id"]
            }
        });
        volume["volumes_on_device_family_count"] = family.map_or(Value::Null, |family| {
            json!(
                volumes
                    .iter()
                    .filter(|other| {
                        devices
                            .iter()
                            .find(|device| device["device_id"] == other["block_device_id"])
                            .is_some_and(|device| {
                                if device["parent_block_device_id"].is_null() {
                                    &device["device_id"] == family
                                } else {
                                    &device["parent_block_device_id"] == family
                                }
                            })
                    })
                    .count()
            )
        });
        // Device totals stay in resources.block_devices once, never summed per volume.
        volume["device_utilization_percent"] = Value::Null;
        volume["cfs_device_share_percent"] = Value::Null;
        observed.push(volume);
    }
    if interval["volume_io"].is_object() {
        interval["volume_io"]["volumes"] = observed.into();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn native_collector_capacity_does_not_queue_more_workers() {
        let permit = COLLECTOR.try_acquire().unwrap();
        let value = sample().await;
        assert_eq!(value["status"], "collector_busy");
        drop(permit);
    }
    #[test]
    fn rates_do_not_claim_a_disk_share_and_resets_are_unknown() {
        let before = json!({"status":"observed","sampled_at_observation_ms":1000,"owner_process":{"read_length_bytes":100,"written_length_bytes":0},"block_devices":[{"device_id":"a","read_length_bytes":1000,"written_length_bytes":10}]});
        let after = json!({"status":"observed","sampled_at_observation_ms":3000,"owner_process":{"read_length_bytes":300,"written_length_bytes":20},"block_devices":[{"device_id":"a","read_length_bytes":2000,"written_length_bytes":5},{"device_id":"new","read_length_bytes":1000,"written_length_bytes":1000}]});
        let window = interval(&before, &after);
        assert_eq!(window["owner_process"]["read_rate_bytes_per_s"], 100.0);
        assert_eq!(window["block_devices"][0]["read_rate_bytes_per_s"], 500.0);
        assert!(window["block_devices"][0]["write_rate_bytes_per_s"].is_null());
        assert!(window["block_devices"][1]["read_rate_bytes_per_s"].is_null());
        assert!(window["read_share_percent"].is_null());
        assert!(interval(&before, &before)["owner_process"].is_null());
    }

    #[test]
    fn shared_devices_are_referenced_once_and_device_replacement_is_unknown() {
        let mut data = json!({"resources":{"block_devices":[{"device_id":"linux:8:0","read_rate_bytes_per_s":10.0}]},
            "volume_io":{"volumes":[{"volume_id":"a","filesystem_device_id":2048,"block_device_id":"linux:8:0"},
                {"volume_id":"b","filesystem_device_id":2048,"block_device_id":"linux:8:0"}]}});
        associate_volumes(&mut data);
        assert_eq!(
            data["resources"]["block_devices"].as_array().unwrap().len(),
            1
        );
        for row in data["volume_io"]["volumes"].as_array().unwrap() {
            assert_eq!(row["volumes_on_filesystem_count"], 2);
            assert_eq!(row["device_stats_reference"], "linux:8:0");
            assert_eq!(row["volumes_on_device_family_count"], 2);
            assert!(row["cfs_device_share_percent"].is_null());
        }
        let before = json!({"status":"observed","sampled_at_observation_ms":1,"block_devices":[{"device_id":"d","counter_generation_id":1,"read_length_bytes":100,"written_length_bytes":100}]});
        let mut after = before.clone();
        after["sampled_at_observation_ms"] = 1001.into();
        after["block_devices"][0]["counter_generation_id"] = 2.into();
        after["block_devices"][0]["read_length_bytes"] = 1000.into();
        assert!(interval(&before, &after)["block_devices"][0]["read_rate_bytes_per_s"].is_null());
    }
}
