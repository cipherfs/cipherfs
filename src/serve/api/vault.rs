//! # Vault Operations API

use crate::serve::api::types::{
    AlgorithmsInUse, AllowedAlgorithms, ChunkingParameters, KdfParameters, StoreFormat, VaultFormat,
};
use crate::serve::{AppState, error::AppError};
use axum::{Json, extract::State};
use serde::Serialize;
use serde_json::json;

fn finality_blockers(
    vault: &cipherfs::core::Vault,
) -> cipherfs::core::Result<Vec<serde_json::Value>> {
    let members = vault.members()?;
    Ok(vault
        .finality_blocking_devices()?
        .into_iter()
        .map(|device| {
            let name = members
                .iter()
                .find(|member| member.device == device)
                .map(|member| member.name.as_str())
                .unwrap_or("");
            json!({"device": device, "name": name,
            "remedy": "Bring it online, wait for automatic dormancy if eligible, or revoke it."})
        })
        .collect())
}

/// Get Vault status
pub async fn status(State(state): State<AppState>) -> Result<Json<serde_json::Value>, AppError> {
    let vault = state.vault.lock().await;

    let is_unlocked = vault.is_some();
    let abandoned_writes = match vault.as_ref() {
        Some(vault) => vault.abandoned_source_writes()?.into_iter()
            .map(|(device, first_sequence)| json!({"device": device, "first_sequence": first_sequence}))
            .collect::<Vec<_>>(),
        None => Vec::new(),
    };
    let (expired, not_carried, displaced) = match vault.as_ref() {
        Some(vault) => vault.return_journal_status()?,
        None => Default::default(),
    };

    let enrollment_anchor_pending = match vault.as_ref() {
        Some(vault) => vault.enrollment_anchor_pending()?,
        None => None,
    };
    Ok(Json(json!({
        "unlocked": is_unlocked,
        "enrollment_anchor_pending": enrollment_anchor_pending.map(|head| blake3::Hash::from(head).to_hex().to_string()),
        "path": state.vault_path.to_string_lossy().to_string(),
        "device_dormant": vault.as_ref().map(|vault| vault.own_dormant()).transpose()?,
        "expired_during_dormancy": expired.into_iter().map(|(path, version_id)| json!({"path": path, "version_id": version_id})).collect::<Vec<_>>(),
        "not_carried_over": not_carried.into_iter().map(|(kind, target)| json!({"kind": kind, "target": target})).collect::<Vec<_>>(),
        "return_conflicts": displaced.into_iter().map(|(path, replayed_version_id, other_version_id)| json!({"path": path, "replayed_version_id": replayed_version_id, "other_version_id": other_version_id})).collect::<Vec<_>>(),
        "abandoned_source_writes": abandoned_writes
    })))
}

/// Vault statistics
#[derive(Debug, Serialize)]
pub struct VaultStats {
    #[serde(rename = "files_count")]
    pub total_files: usize,
    #[serde(rename = "size_bytes")]
    pub total_size: u64,
    pub version: String,
    pub path: String,
    pub encrypted: bool,
}

/// Get Vault statistics
pub async fn stats(State(state): State<AppState>) -> Result<Json<VaultStats>, AppError> {
    let vault = state.vault.lock().await;
    let vault = vault
        .as_ref()
        .ok_or(AppError::Unauthorized("Vault not unlocked".to_string()))?;

    // list_files() returns Vec<FileBrief> - path and size
    let files = vault.list_files()?;
    let total_files = files.len();

    // Calculate total size (directly from metadata, no need to read file content)
    let total_size = files
        .iter()
        .try_fold(0u64, |total, file| total.checked_add(file.size))
        .ok_or_else(|| AppError::Internal("File size statistics overflow".into()))?;

    Ok(Json(VaultStats {
        total_files,
        total_size,
        version: "0.1.0".to_string(),
        path: state.vault_path.to_string_lossy().to_string(),
        encrypted: true,
    }))
}

/// Get Vault info
pub async fn info(State(state): State<AppState>) -> Result<Json<serde_json::Value>, AppError> {
    let _vault = state.vault.lock().await;
    let _vault = _vault
        .as_ref()
        .ok_or(AppError::Unauthorized("Vault not unlocked".to_string()))?;

    let files = _vault.list_files()?;
    let (expired, not_carried, displaced) = _vault.return_journal_status()?;
    let total_size = files
        .iter()
        .try_fold(0u64, |total, file| total.checked_add(file.size))
        .ok_or_else(|| AppError::Internal("File size statistics overflow".into()))?;
    Ok(Json(json!({
        "version": cipherfs::core::VERSION,
        "path": state.vault_path.to_string_lossy().to_string(),
        "files_count": files.len(),
        "size_bytes": total_size,
        "encrypted": true,
        "unlocked": true,
        "algorithm": "XChaCha20-Poly1305",
        "hash_algorithm": "Blake3",
        "finality_halt": _vault.finality_halt_reason()?,
        "finality_blockers": finality_blockers(_vault)?,
        "reclamation_plans": _vault.reclamation_status()?.iter()
            .map(cipherfs::core::vault::PlanStatus::to_json)
            .collect::<Vec<_>>(),
        "store_reclaimers": _vault.stores()?.into_iter().map(|store| {
            let access = _vault.store_reclaimer(&store.id)?.as_ref().map(|setting| setting.access_kind());
            Ok::<_, cipherfs::core::Error>(json!({"store": store.id, "access": access}))
        }).collect::<cipherfs::core::Result<Vec<_>>>()?,
        "pending_reclamation_fences": _vault.pending_reclamation_fences()?.into_iter()
            .map(|fence| json!({"plan": blake3::Hash::from(fence.plan).to_hex().to_string(), "page": fence.page.map(|page| page.to_string())}))
            .collect::<Vec<_>>(),
        "enrollment_anchor_pending": _vault.enrollment_anchor_pending()?.map(|head| blake3::Hash::from(head).to_hex().to_string()),
        "device_dormant": _vault.own_dormant()?,
        "expired_during_dormancy": expired.into_iter().map(|(path, version_id)| json!({"path": path, "version_id": version_id})).collect::<Vec<_>>(),
        "not_carried_over": not_carried.into_iter().map(|(kind, target)| json!({"kind": kind, "target": target})).collect::<Vec<_>>(),
        "return_conflicts": displaced.into_iter().map(|(path, replayed_version_id, other_version_id)| json!({"path": path, "replayed_version_id": replayed_version_id, "other_version_id": other_version_id})).collect::<Vec<_>>(),
        "abandoned_source_writes": _vault.abandoned_source_writes()?.into_iter()
            .map(|(device, first_sequence)| json!({"device": device, "first_sequence": first_sequence}))
            .collect::<Vec<_>>()
    })))
}

/// Formats, ID text encoding and algorithms of the vault, and the encoding of
/// each configured store. Read-only; no store is contacted.
pub async fn format(State(state): State<AppState>) -> Result<Json<VaultFormat>, AppError> {
    let vault = state.vault.lock().await;
    let vault = vault
        .as_ref()
        .ok_or(AppError::Unauthorized("Vault not unlocked".to_string()))?;
    let info = vault.format_info()?;
    let stores = vault
        .stores()?
        .into_iter()
        .map(|store| StoreFormat {
            cloud_folder: store.location.is_cloud_folder(),
            id: store.id.to_string(),
            location: store_location_label(&store.location),
            name_encoding: store.name_encoding.text_id().to_owned(),
        })
        .collect();
    Ok(Json(VaultFormat {
        wire_format: info.wire_format,
        database_schema: info.database_schema,
        id_text_encoding: info.id_text_encoding.to_owned(),
        allowed: AllowedAlgorithms {
            hash: info.allowed.hash.to_owned(),
            signature: info.allowed.signature.to_owned(),
            kdf: info.allowed.kdf.to_owned(),
            aead: info
                .allowed
                .aead
                .iter()
                .map(|aead| (*aead).to_owned())
                .collect(),
        },
        in_use: AlgorithmsInUse {
            hash: info.in_use.hash.to_owned(),
            signature: info.in_use.signature.to_owned(),
            index_aead: info.in_use.index_aead.to_owned(),
            local_aead: info.in_use.local_aead.to_owned(),
            content_aead: info.in_use.content_aead.to_owned(),
            kdf: KdfParameters {
                algorithm: info.in_use.kdf.algorithm.to_owned(),
                memory_kib: info.in_use.kdf.memory_kib,
                iterations: info.in_use.kdf.iterations,
                parallelism: info.in_use.kdf.parallelism,
            },
            chunking: ChunkingParameters {
                algorithm: info.in_use.chunking.algorithm.to_owned(),
                min_size_bytes: info.in_use.chunking.min_size_bytes,
                average_size_bytes: info.in_use.chunking.average_size_bytes,
                max_size_bytes: info.in_use.chunking.max_size_bytes,
                chunk_size_bytes: info.in_use.chunking.chunk_size_bytes,
            },
        },
        stores,
    }))
}

fn store_location_label(location: &cipherfs::core::storage::StoreLocation) -> String {
    use cipherfs::core::storage::StoreLocation;
    match location {
        StoreLocation::Volumes { volumes, copies } => {
            format!("volumes:{} copies={copies}", volumes.len())
        }
        StoreLocation::WebDav { .. } => "webdav".into(),
        StoreLocation::Directory { path, .. } => format!("directory:{}", path.display()),
        StoreLocation::S3 { bucket, prefix, .. } => match prefix {
            Some(prefix) => format!("s3:{bucket}/{prefix}"),
            None => format!("s3:{bucket}"),
        },
    }
}

/// Explicit store inventory scan, isolated from ordinary local info requests.
pub async fn store_objects(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AppError> {
    #[cfg(feature = "sync")]
    {
        let credentials = crate::serve::credentials::request_credentials()?;
        crate::serve::credentials::spawn_session_worker(move || {
            let vault = state
                .vault
                .blocking_lock()
                .as_ref()
                .cloned()
                .ok_or(AppError::Sealed)?;
            let mut objects = serde_json::Map::new();
            for config in vault.stores()? {
                let store = cipherfs::sync::stores::open_store_for_vault_with_credential_context(
                    &vault,
                    &config.location,
                    Some(config.id),
                    credentials.context.clone(),
                )
                .map_err(|_| AppError::Internal("Store inventory unavailable".into()))?;
                credentials.track(&store)?;
                let statistics =
                    cipherfs::sync::object_statistics::store_objects(store.as_ref())
                        .map_err(|_| AppError::Internal("Store inventory scan failed".into()))?;
                objects.insert(
                    config.id.to_string(),
                    serde_json::to_value(statistics).map_err(|_| {
                        AppError::Internal("Store inventory encoding failed".into())
                    })?,
                );
            }
            Ok(Json(json!({"store_objects": objects})))
        })
        .await
        .map_err(|_| AppError::Internal("Store inventory worker failed".into()))?
    }
    #[cfg(not(feature = "sync"))]
    {
        let _ = state;
        Ok(Json(json!({"store_objects": {}})))
    }
}

#[cfg(all(test, feature = "sync"))]
mod finality_status_tests {
    use super::*;
    use cipherfs::core::vault::{Clock, PendingDevice};
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };

    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn status_names_due_anchor_blocker_and_remedy() {
        let root = tempfile::tempdir().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 10_000;
        let clock = Arc::new(TestClock(AtomicU64::new(now)));
        let path = root.path().join("a");
        let a = cipherfs::core::Vault::create_with_clock(&path, "pw", clock.clone()).unwrap();
        let pending = PendingDevice::new("offline signer").unwrap();
        let enrollment = a.enroll_device(&pending.request().unwrap()).unwrap();
        let b = pending
            .complete(root.path().join("b"), "pw", &enrollment, Default::default())
            .unwrap();
        b.set_clock(clock.clone()).unwrap();
        let excluded = PendingDevice::new("revoked signer").unwrap();
        let request = excluded.request().unwrap();
        a.enroll_device(&request).unwrap();
        a.revoke_device(request.device).unwrap();
        b.write_file("position", b"present").unwrap();
        b.flush_pending_records().unwrap();
        std::fs::create_dir_all(root.path().join("store")).unwrap();
        let store =
            crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())
                .unwrap();
        crate::sync::engine::configure_any_test_store(&a, &store, false).expect("configure store");
        let first = crate::sync::VaultSyncEngine::new(&a, &store);
        crate::sync::engine::configure_any_test_store(&b, &store, false).expect("configure store");
        let second = crate::sync::VaultSyncEngine::new(&b, &store);
        for _ in 0..3 {
            second.synchronize().unwrap();
            first.synchronize().unwrap();
        }
        clock.0.fetch_add(86_400_000, Ordering::SeqCst);
        let expected = b.device_id().unwrap().to_string();
        let state = AppState::new(path);
        *state.vault.lock().await = Some(a);
        let Json(value) = info(State(state)).await.unwrap();
        let blockers = value["finality_blockers"].as_array().unwrap();
        let entry = blockers
            .iter()
            .find(|entry| entry["device"] == expected)
            .unwrap();
        assert_eq!(entry["name"], "offline signer");
        assert_eq!(
            entry["remedy"],
            "Bring it online, wait for automatic dormancy if eligible, or revoke it."
        );
    }
}
