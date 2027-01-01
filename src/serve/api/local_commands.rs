//! Typed operations available only through the authenticated local owner transport.
//!
//! File bodies use the ordinary streaming routes. These commands carry metadata
//! and delegate mutations, export selection and synchronization to Core and Sync.

use crate::serve::{
    AppState, auth::uploads::SessionId, error::AppError, local_api::AuthenticatedLocal,
};
use axum::{Extension, Json, Router, extract::State, routing::post};
use cipherfs::core::{EntryInfo, EntryKind, FileBrief, StoreId, Vault, storage::StoreLocation};
use serde::Serialize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub use cipherfs::client::{LocalCommand, LocalPeerRequest};

/// Public metadata of an entry in the shared trash view.
#[derive(Serialize)]
pub struct LocalTrashEntry {
    pub path: String,
    pub kind: EntryKind,
    pub file_count: u64,
    pub size_bytes: u64,
    #[serde(rename = "deleted_at_epoch_ms")]
    pub deleted_ms: u64,
}

/// One failed authenticated read, without arbitrary transport or secret text.
#[derive(Serialize)]
pub struct LocalCheckError {
    pub path: String,
    pub code: &'static str,
}

/// Metadata returned by a local command. Secrets deliberately have no Debug.
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LocalReply {
    RepairMemberKeys {
        receiving_devices_count: usize,
    },
    Fsck {
        report: cipherfs::core::FsckReport,
    },
    ReferenceRepair {
        progress: cipherfs::core::ReferenceRepairProgress,
    },
    Entries {
        entries: Vec<EntryInfo>,
    },
    Files {
        files: Vec<FileBrief>,
    },
    ArtifactPolicy {
        max_wire_size_bytes: usize,
        max_entries_count: usize,
    },
    ReadConfiguration {
        has_peers: bool,
        has_stores: bool,
        has_s3_stores: bool,
        has_webdav_stores: bool,
    },
    Copy {
        copied: bool,
    },
    HeadInfo {
        path: String,
        conflict_count: usize,
        heads: Vec<LocalHead>,
    },
    RemoveDirectory {
        removed: bool,
    },
    TrashList {
        entries: Vec<LocalTrashEntry>,
    },
    TrashRestore {
        #[serde(rename = "restored_count")]
        restored: u64,
        #[serde(rename = "skipped_occupied_count")]
        skipped_occupied: u64,
    },
    Check {
        checked_files_count: usize,
        errors: Vec<LocalCheckError>,
    },
    StoresList {
        stores: Vec<cipherfs::core::storage::StoreConfig>,
    },
    StoreCheckPermissions {
        report: serde_json::Value,
    },
    StoreSetCredentials {},
    StoreReclaim {
        report: serde_json::Value,
    },
    StorePruneIndex {
        report: serde_json::Value,
    },
    StorePruneCheckpoints {
        report: serde_json::Value,
    },
    StoreShow {
        store: cipherfs::core::storage::StoreConfig,
        descriptor: serde_json::Value,
        reclaimer_access: Option<&'static str>,
    },
    StoreAdd {
        id: StoreId,
        init_info: cipherfs::core::vault::InitInfo,
        ignored_shard_options: bool,
    },
    StoreVolumeMaintenance {
        report: serde_json::Value,
        init_info: cipherfs::core::vault::InitInfo,
    },
    StoreVolumes {
        volumes: serde_json::Value,
        init_info: cipherfs::core::vault::InitInfo,
    },
    StoreRemove {
        removed: bool,
        init_info: cipherfs::core::vault::InitInfo,
    },
    PinPolicy {
        removed: Option<bool>,
        pinned_directories: Vec<String>,
        read_cache_max_bytes: u64,
    },
    LocalOnlyPatterns {
        patterns: Vec<String>,
    },
    InitInfo {
        init_info: cipherfs::core::vault::InitInfo,
    },
    RecoveryRotate {
        #[serde(serialize_with = "agent_first_data::secret::serialize_exposed")]
        recovery_key_secret: agent_first_data::secret::SecretString,
        init_info: cipherfs::core::vault::InitInfo,
    },
    SyncStore {
        report: LocalStoreSyncReport,
    },
    SyncPeer {
        report: serde_json::Value,
    },
    RegisterReadPeer {
        registered: bool,
    },
    Export {
        files_count: u64,
        missing_content: Vec<String>,
    },
}

/// Public attributes of one authenticated conflict head.
#[derive(Serialize)]
pub struct LocalHead {
    pub version: String,
    pub file: String,
    pub origin_device: String,
    pub origin_name: Option<String>,
    pub time_epoch_ms: u64,
    pub is_tombstone: bool,
}

impl From<cipherfs::core::HeadInfo> for LocalHead {
    fn from(head: cipherfs::core::HeadInfo) -> Self {
        Self {
            version: head.version.to_string(),
            file: head.file.to_string(),
            origin_device: head.origin_device.to_string(),
            origin_name: head.origin_name,
            time_epoch_ms: head.time_ms,
            is_tombstone: head.is_tombstone,
        }
    }
}

/// Work actually performed by Sync and its subsequent content fetch.
#[derive(Default, Serialize)]
pub struct LocalStoreSyncReport {
    pub uploaded_segments_count: u64,
    pub uploaded_packs_count: u64,
    pub uploaded_size_bytes: u64,
    pub applied_segments_count: u64,
    pub duplicate_segments_count: u64,
    pub pending_segments_count: u64,
    pub rejected_segments_count: u64,
    pub waiting_for_content_segments_count: u64,
    pub staging_at_reserve: bool,
    pub recovery_proof_deferred: bool,
    pub position_published: bool,
    pub fetched_units_count: u64,
    pub fetched_bytes: u64,
    pub missing_units_count: u64,
    pub evicted_bytes: u64,
}

/// Add the closed command endpoint inside the router's session-protected group.
pub(in crate::serve) fn register_routes(router: Router<AppState>) -> Router<AppState> {
    router.route("/local/command", post(command))
}

async fn command(
    State(state): State<AppState>,
    local: Option<Extension<AuthenticatedLocal>>,
    session: Option<Extension<SessionId>>,
    Json(request): Json<LocalCommand>,
) -> Result<Json<LocalReply>, AppError> {
    if local.is_none() {
        return Err(AppError::Forbidden(
            "Use the authenticated local owner transport".into(),
        ));
    }
    let Extension(session) =
        session.ok_or_else(|| AppError::Unauthorized("Local session required".into()))?;
    if state.auth_session.lock().await.as_deref() != Some(session.0.as_str()) {
        return Err(AppError::Unauthorized("Session expired or revoked".into()));
    }
    match request {
        LocalCommand::ArtifactPolicy {} => {
            let limits = state.artifact_options().logical_limits();
            Ok(Json(LocalReply::ArtifactPolicy {
                max_wire_size_bytes: limits.max_wire_size_bytes(),
                max_entries_count: limits.max_entries_count(),
            }))
        }
        LocalCommand::SyncPeer {
            peer,
            direct,
            timeout_s,
            port,
            server,
        } => {
            let report = super::sync::local_sync_peer(
                state,
                LocalPeerRequest {
                    peer,
                    direct,
                    timeout_s,
                    port,
                    server,
                },
            )
            .await?;
            Ok(Json(LocalReply::SyncPeer { report }))
        }
        LocalCommand::RegisterReadPeer { peer, direct } => {
            super::sync::local_register_read_peer(state, peer, direct).await?;
            Ok(Json(LocalReply::RegisterReadPeer { registered: true }))
        }
        request => {
            #[cfg(feature = "sync")]
            let credentials = crate::serve::credentials::request_credentials()?;
            // Dropping this request future (the client disconnected) cancels a
            // read-only check, so it cannot keep holding the vault lock unobserved.
            let cancelled = Arc::new(AtomicBool::new(false));
            let _cancel_on_drop = CancelOnDrop(cancelled.clone());
            crate::serve::credentials::spawn_session_worker(move || {
                let slot = state.vault.blocking_lock();
                // Recheck after waiting for the owner slot, before admitting any operation.
                if state.auth_session.blocking_lock().as_deref() != Some(session.0.as_str()) {
                    return Err(AppError::Unauthorized("Session expired or revoked".into()));
                }
                let vault = slot
                    .as_ref()
                    .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?
                    .clone();
                drop(slot);
                execute(
                    &vault,
                    request,
                    cancelled,
                    #[cfg(feature = "sync")]
                    &credentials,
                )
                .map(Json)
            })
            .await
            .map_err(|_| AppError::Internal("Local command worker failed".into()))?
        }
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn execute(
    vault: &Vault,
    request: LocalCommand,
    cancelled: Arc<AtomicBool>,
    #[cfg(feature = "sync")] credentials: &crate::serve::credentials::SessionCredentials,
) -> Result<LocalReply, AppError> {
    match request {
        LocalCommand::Entries { path } => Ok(LocalReply::Entries {
            entries: vault.list_entries_in_subtree(&path)?,
        }),
        LocalCommand::Files { prefix } => Ok(LocalReply::Files {
            files: vault.list_files_with_prefix(&prefix)?,
        }),
        LocalCommand::ReadConfiguration {} => {
            let stores = vault.stores()?;
            Ok(LocalReply::ReadConfiguration {
                has_peers: !vault.local_sync_peers()?.is_empty(),
                has_stores: !stores.is_empty(),
                has_s3_stores: stores
                    .iter()
                    .any(|store| matches!(&store.location, StoreLocation::S3 { .. })),
                has_webdav_stores: stores
                    .iter()
                    .any(|store| matches!(&store.location, StoreLocation::WebDav { .. })),
            })
        }
        LocalCommand::Copy {
            source,
            destination,
        } => {
            vault.copy_file(&source, &destination)?;
            Ok(LocalReply::Copy { copied: true })
        }
        LocalCommand::HeadInfo { path } => {
            let canonical = path.trim_start_matches('/');
            let groups: Vec<_> = vault
                .conflicts(&path)?
                .into_iter()
                .filter(|conflict| conflict.path == canonical)
                .collect();
            if groups.is_empty() {
                let info = vault.head(&path)?;
                Ok(LocalReply::HeadInfo {
                    path: info.path.clone(),
                    conflict_count: info.conflict_count(),
                    heads: info.heads.into_iter().map(LocalHead::from).collect(),
                })
            } else {
                let mut heads = Vec::new();
                let mut conflict_count = 0;
                for group in groups {
                    conflict_count += if group.heads.iter().any(|head| !head.is_tombstone) {
                        vault.head(&group.path)?.conflict_count()
                    } else {
                        group.heads.len().saturating_sub(1)
                    };
                    heads.extend(group.heads.into_iter().map(LocalHead::from));
                }
                Ok(LocalReply::HeadInfo {
                    path: canonical.to_owned(),
                    conflict_count,
                    heads,
                })
            }
        }
        LocalCommand::RemoveDirectory { path } => {
            vault.remove_empty_directory(&path)?;
            Ok(LocalReply::RemoveDirectory { removed: true })
        }
        LocalCommand::TrashList { prefix } => Ok(LocalReply::TrashList {
            entries: vault
                .list_trash(&prefix)?
                .into_iter()
                .map(|entry| LocalTrashEntry {
                    path: entry.path,
                    kind: entry.kind,
                    file_count: entry.file_count,
                    size_bytes: entry.size_bytes,
                    deleted_ms: entry.deleted_ms,
                })
                .collect(),
        }),
        LocalCommand::TrashRestore { prefix } => {
            let report = vault.restore_trash_prefix(&prefix)?;
            Ok(LocalReply::TrashRestore {
                restored: report.restored,
                skipped_occupied: report.skipped_occupied,
            })
        }
        LocalCommand::Fsck { verify_data } => Ok(LocalReply::Fsck {
            report: vault.fsck_cancellable(verify_data, cancelled)?,
        }),
        LocalCommand::RepairReferences {
            maximum_occurrence_count,
            restart,
        } => Ok(LocalReply::ReferenceRepair {
            progress: vault.rebuild_content_references_step(maximum_occurrence_count, restart)?,
        }),
        LocalCommand::Check { deep: _ } => {
            // Both existing CLI modes authenticate complete bodies; neither skips content.
            let files = vault.list_files()?;
            let mut errors = Vec::new();
            for file in &files {
                if let Err(error) = vault.read_to_writer(&file.path, std::io::sink()) {
                    let code = match error {
                        cipherfs::core::Error::ContentUnavailable => "content_unavailable",
                        cipherfs::core::Error::Corrupted(_) => "corrupted",
                        cipherfs::core::Error::DecryptionError(_) => "authentication_failed",
                        cipherfs::core::Error::Io(_) => "io_error",
                        _ => "read_failed",
                    };
                    errors.push(LocalCheckError {
                        path: file.path.clone(),
                        code,
                    });
                }
            }
            Ok(LocalReply::Check {
                checked_files_count: files.len(),
                errors,
            })
        }
        LocalCommand::StoresList {} => Ok(LocalReply::StoresList {
            stores: vault.stores()?,
        }),
        LocalCommand::StoreCheckPermissions { id, role } => {
            #[cfg(feature = "sync")]
            {
                let store = vault
                    .stores()?
                    .into_iter()
                    .find(|store| store.id == id)
                    .ok_or_else(|| AppError::NotFound("Store is not configured".into()))?;
                let report = match role.as_str() {
                    "writer" => {
                        let report = cipherfs::sync::check_store_writer_permissions(
                            &store,
                            credentials.context.clone(),
                        )
                        .map_err(store_error)?;
                        report.require_writer().map_err(AppError::Outcome)?;
                        serde_json::json!({"delete_denied": report.delete_denied})
                    }
                    "reclaimer" => {
                        let Some(cipherfs::core::vault::StoreReclaimer::Credential(reference)) =
                            vault.store_reclaimer(&id)?
                        else {
                            return Err(AppError::BadRequest(
                                "S3 reclaimer credentials are not configured".into(),
                            ));
                        };
                        let report = cipherfs::sync::check_store_reclaimer_permissions(
                            &store,
                            &reference,
                            credentials.context.clone(),
                        )
                        .map_err(store_error)?;
                        report.require_reclaimer().map_err(AppError::Outcome)?;
                        serde_json::json!({"delete_allowed": !report.delete_denied})
                    }
                    _ => {
                        return Err(AppError::BadRequest(
                            "Role must be writer or reclaimer".into(),
                        ));
                    }
                };
                Ok(LocalReply::StoreCheckPermissions { report })
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = (id, role);
                Err(AppError::Unsupported(
                    "Store permission checks require sync support".into(),
                ))
            }
        }
        LocalCommand::StoreSetCredentials {
            id,
            role,
            credential_source,
            credential_name,
            clear,
        } => {
            #[cfg(feature = "sync")]
            {
                let store = vault
                    .stores()?
                    .into_iter()
                    .find(|store| store.id == id)
                    .ok_or_else(|| AppError::NotFound("Store is not configured".into()))?;
                cipherfs::sync::configure_store_reclaimer(
                    vault,
                    &store,
                    &role,
                    credential_source,
                    credential_name,
                    clear,
                )?;
                Ok(LocalReply::StoreSetCredentials {})
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = (id, role, credential_source, credential_name, clear);
                Err(AppError::Unsupported(
                    "Store credentials require sync support".into(),
                ))
            }
        }
        LocalCommand::StoreReclaim { id, apply } => {
            #[cfg(feature = "sync")]
            {
                let store = vault
                    .stores()?
                    .into_iter()
                    .find(|store| store.id == id)
                    .ok_or_else(|| AppError::NotFound("Store is not configured".into()))?;
                let report = cipherfs::sync::reclaim_store(
                    &store,
                    credentials.context.clone(),
                    vault,
                    apply,
                )
                .map_err(|error| match error {
                    cipherfs::sync::SyncEngineError::Core(error) => AppError::from(error),
                    cipherfs::sync::SyncEngineError::ForeignStore => {
                        AppError::Conflict("Store belongs to another vault".into())
                    }
                    cipherfs::sync::SyncEngineError::Transport(error) => store_error(error),
                })?;
                Ok(LocalReply::StoreReclaim {
                    report: report.to_json(),
                })
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = (id, apply);
                Err(AppError::Unsupported(
                    "Reclamation requires sync support".into(),
                ))
            }
        }
        LocalCommand::StorePruneIndex { id, apply } => {
            #[cfg(feature = "sync")]
            {
                let store = vault
                    .stores()?
                    .into_iter()
                    .find(|store| store.id == id)
                    .ok_or_else(|| AppError::NotFound("Store is not configured".into()))?;
                let report = cipherfs::sync::prune_store_index(
                    &store,
                    credentials.context.clone(),
                    vault,
                    apply,
                )
                .map_err(store_error)?;
                Ok(LocalReply::StorePruneIndex {
                    report: serde_json::to_value(report)
                        .map_err(|_| AppError::Internal("Prune report encoding failed".into()))?,
                })
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = (id, apply);
                Err(AppError::Unsupported(
                    "Index pruning requires sync support".into(),
                ))
            }
        }
        LocalCommand::StorePruneCheckpoints {
            id,
            grace_ms,
            apply,
        } => {
            #[cfg(feature = "sync")]
            {
                let store = vault
                    .stores()?
                    .into_iter()
                    .find(|store| store.id == id)
                    .ok_or_else(|| AppError::NotFound("Store is not configured".into()))?;
                let report = cipherfs::sync::prune_store_checkpoints(
                    &store,
                    credentials.context.clone(),
                    vault,
                    apply,
                    std::time::Duration::from_millis(grace_ms),
                )
                .map_err(store_error)?;
                Ok(LocalReply::StorePruneCheckpoints {
                    report: serde_json::to_value(report)
                        .map_err(|_| AppError::Internal("Prune report encoding failed".into()))?,
                })
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = (id, grace_ms, apply);
                Err(AppError::Unsupported(
                    "Checkpoint pruning requires sync support".into(),
                ))
            }
        }
        LocalCommand::StoreVolumeList { id, volume_id } => {
            #[cfg(feature = "sync")]
            {
                let statuses = cipherfs::sync::volumes::volume_status(vault, id)?;
                let volumes = if let Some(volume_id) = volume_id {
                    let status = statuses
                        .into_iter()
                        .find(|status| {
                            status
                                .descriptor
                                .as_ref()
                                .is_some_and(|descriptor| descriptor.volume_id == volume_id)
                        })
                        .ok_or_else(|| {
                            AppError::NotFound("Volume is not online or not configured".into())
                        })?;
                    serde_json::to_value(status)
                } else {
                    serde_json::to_value(statuses)
                }
                .map_err(|_| AppError::Internal("Volume status encoding failed".into()))?;
                Ok(LocalReply::StoreVolumes {
                    volumes,
                    init_info: vault.init_info()?,
                })
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = (id, volume_id);
                Err(AppError::Unsupported("Volumes require sync support".into()))
            }
        }
        command @ (LocalCommand::StoreVolumeAdd { .. }
        | LocalCommand::StoreVolumeCopies { .. }
        | LocalCommand::StoreVolumeDrain { .. }
        | LocalCommand::StoreVolumeForget { .. }
        | LocalCommand::StoreVolumeRepair { .. }
        | LocalCommand::StoreVolumeRebuildMap { .. }) => {
            #[cfg(feature = "sync")]
            {
                use cipherfs::sync::volumes;
                let report = match command {
                    LocalCommand::StoreVolumeAdd { id, path } => volumes::add_volume(
                        vault,
                        id,
                        cipherfs::core::storage::VolumeConfig::new(path),
                    )?,
                    LocalCommand::StoreVolumeCopies { id, copies } => {
                        volumes::set_volume_copies(vault, id, copies)?
                    }
                    LocalCommand::StoreVolumeDrain { id, volume_id } => {
                        volumes::drain_volume(vault, id, volume_id)?
                    }
                    LocalCommand::StoreVolumeForget { id, volume_id } => {
                        volumes::forget_detached_volume(vault, id, volume_id)?
                    }
                    LocalCommand::StoreVolumeRepair { id } => {
                        volumes::repair_volume_store(vault, id)?
                    }
                    LocalCommand::StoreVolumeRebuildMap { id } => {
                        volumes::rebuild_volume_map(vault, id)?
                    }
                    _ => unreachable!(),
                };
                Ok(LocalReply::StoreVolumeMaintenance {
                    report: serde_json::to_value(report).map_err(|_| {
                        AppError::Internal("Volume maintenance encoding failed".into())
                    })?,
                    init_info: vault.init_info()?,
                })
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = command;
                Err(AppError::Unsupported("Volumes require sync support".into()))
            }
        }
        LocalCommand::StoreVolumeConvert { id } => {
            #[cfg(feature = "sync")]
            {
                let descriptor = cipherfs::sync::volumes::convert_directory_store(vault, id)?;
                let volumes = serde_json::to_value(descriptor)
                    .map_err(|_| AppError::Internal("Volume descriptor encoding failed".into()))?;
                Ok(LocalReply::StoreVolumes {
                    volumes,
                    init_info: vault.init_info()?,
                })
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = id;
                Err(AppError::Unsupported("Volumes require sync support".into()))
            }
        }
        LocalCommand::StoreShow { id } => {
            let store = vault
                .stores()?
                .into_iter()
                .find(|store| store.id == id)
                .ok_or_else(|| AppError::NotFound("Store is not configured".into()))?;
            #[cfg(feature = "sync")]
            let descriptor = {
                let status =
                    match cipherfs::sync::stores::open_store_for_vault_with_credential_context(
                        vault,
                        &store.location,
                        Some(store.id),
                        credentials.context.clone(),
                    ) {
                        Ok(transport) => {
                            credentials.track(&transport)?;
                            cipherfs::sync::store_descriptor_status(
                                vault.vault_id()?,
                                transport.as_ref(),
                            )
                        }
                        Err(error) => cipherfs::sync::StoreDescriptorStatus::Unavailable {
                            reason: error.to_string(),
                        },
                    };
                serde_json::to_value(status)
                    .map_err(|_| AppError::Internal("Store status encoding failed".into()))?
            };
            #[cfg(not(feature = "sync"))]
            let descriptor = serde_json::json!({"state": "not_applicable"});
            let reclaimer_access = vault
                .store_reclaimer(&id)?
                .as_ref()
                .map(|setting| setting.access_kind());
            Ok(LocalReply::StoreShow {
                store,
                descriptor,
                reclaimer_access,
            })
        }
        LocalCommand::StoreAdd {
            location,
            credential_ref,
            name_encoding,
            sequence_shard_chars,
            hash_shard_chars,
        } => add_store(
            vault,
            location,
            credential_ref,
            name_encoding,
            sequence_shard_chars,
            hash_shard_chars,
            #[cfg(feature = "sync")]
            credentials,
        ),
        LocalCommand::StoreRemove { id } => {
            let removed = vault.remove_store(&id)?;
            if !removed {
                return Err(AppError::NotFound("Store is not configured".into()));
            }
            Ok(LocalReply::StoreRemove {
                removed,
                init_info: vault.init_info()?,
            })
        }
        LocalCommand::PinAdd { path } => {
            vault.pin_directory(&path)?;
            pin_policy(vault, None)
        }
        LocalCommand::PinRemove { path } => {
            let removed = vault.unpin_directory(&path)?;
            pin_policy(vault, Some(removed))
        }
        LocalCommand::LocalOnlyPatterns { patterns } => {
            if let Some(patterns) = patterns {
                vault.set_local_only_patterns(&patterns)?;
            }
            Ok(LocalReply::LocalOnlyPatterns {
                patterns: vault.local_only_patterns()?,
            })
        }
        LocalCommand::InitInfo {} => Ok(LocalReply::InitInfo {
            init_info: vault.init_info()?,
        }),
        LocalCommand::RepairMemberKeys {
            device,
            carrier,
            missing,
        } => Ok(LocalReply::RepairMemberKeys {
            receiving_devices_count: vault
                .repair_reported_member_epoch_keys(device, carrier, &missing)?,
        }),
        LocalCommand::RecoveryRotate {} => {
            let recovery = vault.rotate_recovery_key()?;
            // The reply is the last point this process sees the secret.
            vault.confirm_recovery_key_delivered(&recovery)?;
            Ok(LocalReply::RecoveryRotate {
                recovery_key_secret: recovery.to_text(),
                init_info: vault.init_info()?,
            })
        }
        LocalCommand::SyncStore { location } => synchronize(
            vault,
            location,
            #[cfg(feature = "sync")]
            credentials,
        ),
        LocalCommand::Export {
            target_directory,
            include_history,
            include_conflicts,
            include_local_only,
        } => {
            if !target_directory.is_absolute() {
                return Err(AppError::BadRequest(
                    "Export target must be an absolute local path".into(),
                ));
            }
            #[cfg(feature = "sync")]
            credentials.register_sources(vault)?;
            let report = vault.export_plaintext(
                target_directory,
                cipherfs::core::ExportOptions {
                    include_history,
                    include_conflicts: include_history || include_conflicts,
                    include_local_only,
                },
            )?;
            report.ensure_complete().map_err(AppError::Outcome)?;
            Ok(LocalReply::Export {
                files_count: report.files,
                missing_content: report.missing_content,
            })
        }
        LocalCommand::ArtifactPolicy { .. }
        | LocalCommand::SyncPeer { .. }
        | LocalCommand::RegisterReadPeer { .. } => Err(AppError::Internal(
            "Peer operation requires the asynchronous owner service".into(),
        )),
    }
}

fn pin_policy(vault: &Vault, removed: Option<bool>) -> Result<LocalReply, AppError> {
    let policy = vault.local_content_policy()?;
    Ok(LocalReply::PinPolicy {
        removed,
        pinned_directories: policy.pinned_directories,
        read_cache_max_bytes: policy.read_cache_max_bytes,
    })
}

#[cfg(feature = "sync")]
fn store_error(error: cipherfs::sync::ObjectStoreError) -> AppError {
    match error {
        error @ cipherfs::sync::ObjectStoreError::AuthorizationRequired { .. } => {
            AppError::BadRequest(error.to_string())
        }
        cipherfs::sync::ObjectStoreError::InvalidConfiguration(_) => {
            AppError::BadRequest("Invalid or unavailable store configuration".into())
        }
        cipherfs::sync::ObjectStoreError::Unsupported(_) => {
            AppError::Unsupported("The store backend is not enabled".into())
        }
        _ => AppError::Internal("Store transport failed".into()),
    }
}

#[cfg(feature = "sync")]
pub(super) fn add_store(
    vault: &Vault,
    mut location: StoreLocation,
    credential_ref: Option<cipherfs::core::storage::CredentialReference>,
    name_encoding: cipherfs::core::ObjectNameEncoding,
    sequence_shard_chars: Option<u64>,
    hash_shard_chars: Option<u64>,
    credentials: &crate::serve::credentials::SessionCredentials,
) -> Result<LocalReply, AppError> {
    let creation_layout = if sequence_shard_chars.is_some() || hash_shard_chars.is_some() {
        Some(
            cipherfs::core::index::store_layout::StoreLayout::new(
                sequence_shard_chars.unwrap_or(13),
                hash_shard_chars.unwrap_or(1),
            )
            .ok_or_else(|| {
                AppError::BadRequest("Store shard widths are outside their supported ranges".into())
            })?,
        )
    } else {
        None
    };
    if let StoreLocation::Volumes { volumes, copies } = &location {
        if credential_ref.is_some() {
            return Err(AppError::BadRequest(
                "Volume groups do not use credentials".into(),
            ));
        }
        let mut volumes = volumes.clone();
        for volume in &mut volumes {
            volume.path = std::fs::canonicalize(&volume.path)
                .map_err(|_| AppError::BadRequest("Volume directory is not available".into()))?;
        }
        let config = cipherfs::sync::volumes::add_volume_store_with_layout(
            vault,
            volumes.clone(),
            *copies,
            name_encoding,
            creation_layout,
        )?;
        for volume in volumes {
            cipherfs::sync::describe_directory_store(&volume.path)?;
        }
        return Ok(LocalReply::StoreAdd {
            id: config.id,
            init_info: vault.init_info()?,
            ignored_shard_options: false,
        });
    }
    cipherfs::sync::stores::detect_cloud_folder(&mut location);
    cipherfs::sync::stores::validate_store_location(&vault.info().path, &location)
        .map_err(store_error)?;
    if let StoreLocation::Directory { path, .. } = &mut location {
        *path = std::fs::canonicalize(&*path)
            .map_err(|_| AppError::BadRequest("Store directory is not available".into()))?;
        cipherfs::sync::validate_directory_store_root(path)
            .map_err(|error| AppError::BadRequest(error.to_string()))?;
    }
    if let StoreLocation::WebDav { endpoint_url } = &mut location {
        *endpoint_url = cipherfs::core::storage::validate_webdav_endpoint(endpoint_url)?;
    }
    let id = cipherfs::sync::store_id_for_location(vault, &location)?;
    let context = if let Some(reference) = &credential_ref {
        if !matches!(location, StoreLocation::S3 { .. }) {
            return Err(AppError::BadRequest(
                "Credential references require S3".into(),
            ));
        }
        credentials
            .context
            .with_credential_reference(
                cipherfs::sync::CredentialRequest::new(id, location.clone())
                    .map_err(|_| AppError::BadRequest("Invalid credential reference".into()))?,
                reference.clone(),
            )
            .map_err(|_| AppError::BadRequest("Invalid credential reference".into()))?
    } else {
        credentials.context.clone()
    };
    let opened = if credential_ref.is_some() {
        cipherfs::sync::stores::open_store_with_credential_context(&location, id, context)
    } else {
        cipherfs::sync::stores::open_store_for_vault_with_credential_context(
            vault, &location, id, context,
        )
    };
    let store = opened.map_err(store_error)?;
    credentials.track(&store)?;
    let descriptor_existed = store.read_descriptor().map_err(store_error)?.is_some();
    let id = cipherfs::sync::VaultSyncEngine::new(vault, store.as_ref())
        .with_creation_layout(creation_layout)
        .store_id()
        .map_err(|error| match error {
            cipherfs::sync::SyncEngineError::ForeignStore => {
                AppError::Conflict("The store belongs to another vault".into())
            }
            cipherfs::sync::SyncEngineError::Core(cipherfs::core::Error::Unsupported(message)) => {
                AppError::Unsupported(message)
            }
            // A damaged or missing descriptor says what is wrong with the store.
            cipherfs::sync::SyncEngineError::Core(cipherfs::core::Error::Corrupted(message)) => {
                AppError::Conflict(message)
            }
            _ => AppError::Conflict("Cannot establish this vault's store identity".into()),
        })?;
    vault.add_store(cipherfs::core::storage::StoreConfig {
        creation_layout: if descriptor_existed {
            None
        } else {
            creation_layout
        },
        credential_ref,
        id,
        location,
        name_encoding,
    })?;
    Ok(LocalReply::StoreAdd {
        id,
        init_info: vault.init_info()?,
        ignored_shard_options: descriptor_existed && creation_layout.is_some(),
    })
}

#[cfg(not(feature = "sync"))]
fn add_store(
    _: &Vault,
    _: StoreLocation,
    _: Option<cipherfs::core::storage::CredentialReference>,
    _: cipherfs::core::ObjectNameEncoding,
    _: Option<u64>,
    _: Option<u64>,
) -> Result<LocalReply, AppError> {
    Err(AppError::Unsupported(
        "Store configuration requires the sync feature".into(),
    ))
}

#[cfg(feature = "sync")]
fn synchronize(
    vault: &Vault,
    location: StoreLocation,
    credentials: &crate::serve::credentials::SessionCredentials,
) -> Result<LocalReply, AppError> {
    let store = cipherfs::sync::stores::open_store_for_vault_with_credential_context(
        vault,
        &location,
        cipherfs::sync::store_id_for_location(vault, &location)?,
        credentials.context.clone(),
    )
    .map_err(store_error)?;
    credentials.track(&store)?;
    let creation_layout = vault
        .stores()?
        .into_iter()
        .find(|config| config.location == location)
        .and_then(|config| config.creation_layout);
    let engine_error = |error: cipherfs::sync::SyncEngineError| match error {
        cipherfs::sync::SyncEngineError::Core(error) => AppError::from(error),
        cipherfs::sync::SyncEngineError::ForeignStore => {
            AppError::Conflict("Store belongs to another vault".into())
        }
        cipherfs::sync::SyncEngineError::Transport(error) => store_error(error),
    };
    let engine = cipherfs::sync::VaultSyncEngine::new(vault, store.as_ref())
        .with_creation_layout(creation_layout)
        .with_logical_artifact_limits(credentials.artifact_options.logical_limits())
        .with_publication_barrier(true);
    cipherfs::sync::configure_exchange_store(
        vault,
        cipherfs::core::storage::StoreConfig::new(
            engine.store_id().map_err(engine_error)?,
            location,
        ),
    )?;
    let report = engine.synchronize().map_err(engine_error)?;
    cipherfs::sync::register_store_content_source(vault, store)?;
    credentials.register_sources(vault)?;
    let content = vault.fetch_missing_content()?;
    Ok(LocalReply::SyncStore {
        report: LocalStoreSyncReport {
            uploaded_segments_count: report.uploaded_segments,
            uploaded_packs_count: report.uploaded_packs,
            uploaded_size_bytes: report.uploaded_size_bytes,
            applied_segments_count: report.applied_segments,
            duplicate_segments_count: report.duplicate_segments,
            pending_segments_count: report.pending_segments,
            rejected_segments_count: report.rejected_segments,
            waiting_for_content_segments_count: report.waiting_for_content_segments,
            staging_at_reserve: report.gc.staging_at_reserve,
            recovery_proof_deferred: report.recovery_proof_deferred,
            position_published: report.position_published,
            fetched_units_count: content.fetched_units,
            fetched_bytes: content.fetched_bytes,
            missing_units_count: content.missing_units,
            evicted_bytes: content.evicted_bytes,
        },
    })
}

#[cfg(not(feature = "sync"))]
fn synchronize(_: &Vault, _: StoreLocation) -> Result<LocalReply, AppError> {
    Err(AppError::Unsupported(
        "Store synchronization requires the sync feature".into(),
    ))
}

#[cfg(test)]
#[path = "local_commands_tests.rs"]
mod tests;
