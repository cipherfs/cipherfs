//! Recent per-volume observations through the authenticated public API.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "sync")]
#![allow(clippy::unwrap_used)]
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use cipherfs::core::{Vault, storage::VolumeConfig};
use cipherfs::serve::{
    AppState,
    auth::jwt::{self, JWTClaims},
    create_router,
};
use cipherfs::sync::{ObjectName, ObjectStore, volumes};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tower::ServiceExt;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recent_volume_api_separates_replicas_and_quiet_windows_without_root_queries() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    let vault =
        Vault::create(path.join("PRIVATE_VAULT_CANARY"), "PRIVATE_PASSWORD_CANARY").unwrap();
    let disks = (0..2)
        // Short enough for the Windows store-root budget below the temporary folder.
        .map(|n| {
            // Short enough for the Windows store-root budget below the temporary folder.
            let p = path.join(format!("VOLUME_CANARY-{n}"));
            std::fs::create_dir(&p).unwrap();
            let volume = VolumeConfig::new(p);
            cipherfs::sync::volumes::set_volume_capacity_for_testing(
                &volume.path,
                Some(64 * 1024 * 1024),
            )
            .unwrap();
            volume
        })
        .collect();
    let config = volumes::add_volume_store(
        &vault,
        disks,
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )
    .unwrap();
    let group = Arc::new(volumes::VolumeGroupStore::open(&config.location).unwrap());
    let state = AppState::new(path.join("PRIVATE_VAULT_CANARY"));
    *state.vault.lock().await = Some(vault.clone());
    *state.auth_session.lock().await = Some("session".into());
    let token = jwt::encode(
        &JWTClaims {
            sub: "session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        state.jwt_secret.expose_secret(),
    )
    .unwrap();
    let app = create_router(state.clone());
    let request = || {
        Request::get("/api/v1/diagnostics/performance?window_s=1")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    let bytes = b"PRIVATE_BODY_CANARY";
    let mut observed_window = None;
    for seq in 999..1002 {
        let name = ObjectName::Segment {
            device: vault.device_id().unwrap(),
            seq,
            hash: cipherfs::core::crypto::hash_blake3(bytes)
                .try_into()
                .unwrap(),
            len: bytes.len() as u64,
        };
        let writer = group.clone();
        let io = async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            tokio::task::spawn_blocking(move || {
                let started = jiff::Timestamp::now().as_millisecond();
                writer.put(&name, &mut bytes.as_slice()).unwrap();
                (started, jiff::Timestamp::now().as_millisecond())
            })
            .await
            .unwrap()
        };
        let (response, (write_start, write_end)) = tokio::join!(app.clone().oneshot(request()), io);
        let response = response.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let wire = to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        assert!(!std::str::from_utf8(&wire).unwrap().contains("CANARY"));
        let window: Value = serde_json::from_slice(&wire).unwrap();
        let window_start = window["window_started_epoch_ms"].as_i64().unwrap();
        let window_end = window["sampled_at_epoch_ms"].as_i64().unwrap();
        // Scheduler delays can move the write across a snapshot. Only resample
        // when the response proves the whole write was outside the test window
        // or overlapped its edges. Counter assertions below never retry.
        if window_start < write_start && write_end < window_end {
            observed_window = Some(window);
            break;
        }
    }
    let active = observed_window.expect("no diagnostics window enclosed the complete test write");
    let id = serde_json::to_value(config.id).unwrap();
    let rows: Vec<_> = active["interval"]["volume_io"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["store_id"] == id)
        .collect();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["status"], "comparable");
        assert_eq!(
            row["metadata_write"]["processed_length_bytes"],
            bytes.len() as u64
        );
        assert!(row["metadata_write"]["rate_bytes_per_s"].as_f64().unwrap() > 0.0);
        assert_eq!(row["metadata_write"]["failed_count"], 0);
        #[cfg(unix)]
        assert_eq!(row["volumes_on_filesystem_count"], 2);
        assert!(row["cfs_device_share_percent"].is_null());
    }
    println!(
        "VOLUME_WINDOW_JSON {}",
        serde_json::to_string(&active).unwrap()
    );
    let response = app.clone().oneshot(request()).await.unwrap();
    let wire = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let quiet: Value = serde_json::from_slice(&wire).unwrap();
    for row in quiet["interval"]["volume_io"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["store_id"] == id)
    {
        assert_eq!(row["metadata_write"]["rate_bytes_per_s"], 0.0);
        assert_eq!(row["fsync"]["failed_count"], 0);
        assert!(row["fsync"]["mean_elapsed_us"].is_null());
        assert!(row["metadata_write"].get("max_elapsed_us").is_none());
    }
    println!(
        "VOLUME_IDLE_WINDOW_JSON {}",
        serde_json::to_string(&quiet).unwrap()
    );
    vault.close().unwrap();
}
