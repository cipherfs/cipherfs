//! Read-only, bounded performance observations, independent of vault/provider I/O.

use axum::{
    Json,
    extract::Query,
    http::{HeaderMap, HeaderValue, header},
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

mod resources;
pub mod window;

static WINDOWS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

/// No query means the original immediate snapshot; a window is opt-in for HTTP.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerformanceQuery {
    pub window_s: Option<u64>,
}

/// Authenticated process-wide counters; polling neither reads nor audits files.
fn snapshot() -> Value {
    let mut value = json!({
        "schema_version": 1,
        "core": cipherfs::core::performance::snapshot(),
        "metadata_scans": cipherfs::core::performance::metadata_scan_snapshot(),
        "sampled_at_epoch_ms": jiff::Timestamp::now().as_millisecond(),
    });
    #[cfg(feature = "sync")]
    {
        value["cloud_reads"] = json!(cipherfs::sync::cloud_read_diagnostics());
        value["volume_io"] = json!(cipherfs::sync::volumes::performance_snapshot());
    }
    #[cfg(not(feature = "sync"))]
    {
        value["cloud_reads"] = Value::Null;
        value["volume_io"] = Value::Null;
    }
    value
}

/// A finite asynchronous window, never a background history collector or I/O probe.
pub async fn performance(
    Query(query): Query<PerformanceQuery>,
) -> Result<(HeaderMap, Json<Value>), crate::serve::AppError> {
    let value = if let Some(seconds) = query.window_s {
        if !(1..=3600).contains(&seconds) {
            return Err(crate::serve::AppError::BadRequest(
                "window_s must be between 1 and 3600".into(),
            ));
        }
        let _window = WINDOWS.try_acquire().map_err(|_| {
            crate::serve::AppError::Conflict(
                "Four statistics windows are already active; retry later".into(),
            )
        })?;
        let resources_before = resources::sample().await;
        let started = Instant::now();
        let before = snapshot();
        tokio::time::sleep(Duration::from_secs(seconds)).await;
        let mut after = snapshot();
        let elapsed = started.elapsed();
        let resources_after = resources::sample().await;
        let mut interval = window::interval(&before, &after, elapsed)
            .map_err(|e| crate::serve::AppError::Conflict(e.into()))?;
        interval["resources"] = resources::interval(&resources_before, &resources_after);
        resources::associate_volumes(&mut interval);
        after["resources"] = resources_after;
        json!({"schema_version":1,"window_started_epoch_ms":before["sampled_at_epoch_ms"],"sampled_at_epoch_ms":after["sampled_at_epoch_ms"],"snapshot":after,"interval":interval})
    } else {
        snapshot()
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Json(value)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn excess_windows_are_rejected_without_starting_another_sampler() {
        let permits: Vec<_> = (0..4).map(|_| WINDOWS.try_acquire().unwrap()).collect();
        let result = performance(Query(PerformanceQuery { window_s: Some(1) })).await;
        assert!(matches!(result, Err(crate::serve::AppError::Conflict(_))));
        drop(permits);
        let invalid = performance(Query(PerformanceQuery { window_s: Some(0) })).await;
        assert!(matches!(
            invalid,
            Err(crate::serve::AppError::BadRequest(_))
        ));
    }
}
