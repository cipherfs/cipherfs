//! Route ordinary commands to the live owner instead of opening its database.

use crate::{
    Commands, MaintenanceCommand, SyncCommand, TrashCommand,
    attr_command::AttrAction,
    conflicts_command::ConflictsAction,
    devices_command::{
        DevicesAction, PinAction, RoleAction, RoleArg, StoreAction, StoreKind, VolumeAction,
    },
    pairing_command::{PairAction, RecoveryAction},
    policy_command::{LocalOnlyAction, PolicyAction, PolicyField},
    retention_command::{HistoryAction, RetentionAction, RetirementsAction},
};
use cipherfs::client::{LocalBody, LocalClient, LocalCommand, reader_body};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn vault_path(command: &Commands) -> Option<&Path> {
    match command {
        Commands::Object { action } => Some(action.vault()),
        Commands::Audit { action } => Some(action.vault()),
        Commands::Init { .. }
        | Commands::RefreshDescription { .. }
        | Commands::FullStorage { .. }
        | Commands::Join { .. }
        | Commands::Completion { .. }
        | Commands::Serve { .. } => None,
        Commands::Info { vault }
        | Commands::History {
            vault,
            history_cmd: None,
            ..
        } => vault.as_deref(),
        Commands::History {
            history_cmd: Some(HistoryAction::Purge { vault, .. }),
            ..
        } => Some(vault),
        Commands::Conflicts { action } => Some(match action {
            ConflictsAction::List { vault, .. }
            | ConflictsAction::Show { vault, .. }
            | ConflictsAction::Resolve { vault, .. } => vault,
        }),
        Commands::Devices { action } => Some(match action {
            DevicesAction::List { vault }
            | DevicesAction::Revoke { vault, .. }
            | DevicesAction::RepairKeys { vault, .. } => vault,
        }),
        Commands::Role { action } => Some(match action {
            RoleAction::Show { vault } | RoleAction::Set { vault, .. } => vault,
        }),
        Commands::Pin { action } => Some(match action {
            PinAction::List { vault }
            | PinAction::Add { vault, .. }
            | PinAction::Remove { vault, .. } => vault,
        }),
        Commands::Store { action } => Some(match action {
            StoreAction::Volume { action } => action.vault(),
            StoreAction::List { vault }
            | StoreAction::Show { vault, .. }
            | StoreAction::Remove { vault, .. }
            | StoreAction::CheckPermissions { vault, .. }
            | StoreAction::SetCredentials { vault, .. }
            | StoreAction::Reclaim { vault, .. }
            | StoreAction::PruneIndex { vault, .. }
            | StoreAction::PruneCheckpoints { vault, .. } => vault,
            StoreAction::Add { kind, .. } => match kind {
                StoreKind::Directory { vault, .. }
                | StoreKind::Volumes { vault, .. }
                | StoreKind::S3 { vault, .. }
                | StoreKind::WebDav { vault, .. } => vault,
            },
        }),
        Commands::Pair { action } => match action {
            PairAction::ShowTicket { .. } => None,
            PairAction::Accept { vault, .. } => Some(vault),
        },
        Commands::Recovery { action } => Some(match action {
            RecoveryAction::Rotate { vault }
            | RecoveryAction::InitInfo { vault }
            | RecoveryAction::Claim { vault }
            | RecoveryAction::Claims { vault }
            | RecoveryAction::Accept { vault, .. }
            | RecoveryAction::Object { vault, .. }
            | RecoveryAction::Activate { vault }
            | RecoveryAction::AutoAccept { vault, .. } => vault,
        }),
        Commands::Policy { action } => Some(match action {
            PolicyAction::Show { vault } | PolicyAction::Set { vault, .. } => vault,
        }),
        Commands::LocalOnly { action } => Some(match action {
            LocalOnlyAction::Show { vault } | LocalOnlyAction::Set { vault, .. } => vault,
        }),
        Commands::Retention { action } => Some(match action {
            RetentionAction::Show { vault } | RetentionAction::Set { vault, .. } => vault,
        }),
        Commands::Retirements { action } => Some(match action {
            RetirementsAction::List { vault } | RetirementsAction::Cancel { vault, .. } => vault,
        }),
        Commands::Trash { trash_cmd } => Some(match trash_cmd {
            TrashCommand::List { vault, .. }
            | TrashCommand::Restore { vault, .. }
            | TrashCommand::Purge { vault, .. } => vault,
        }),
        Commands::Maintenance {
            maintenance_cmd: MaintenanceCommand::Check { vault, .. },
        } => Some(vault),
        Commands::Sync { sync_cmd } => Some(match sync_cmd {
            #[cfg(feature = "sync")]
            SyncCommand::Directory { vault, .. } => vault,
            SyncCommand::P2P { vault, .. }
            | SyncCommand::S3 { vault, .. }
            | SyncCommand::WebDav { vault, .. }
            | SyncCommand::Connect { vault, .. } => vault,
        }),
        Commands::Attr { action } => Some(action.vault()),
        Commands::Seal { vault }
        | Commands::Unseal { vault, .. }
        | Commands::SafeToRemove { vault }
        | Commands::ResetPassword { vault }
        | Commands::SetUpRecoveryKey { vault }
        | Commands::Open { vault }
        | Commands::Unlock { vault }
        | Commands::Write { vault, .. }
        | Commands::Read { vault, .. }
        | Commands::List { vault, .. }
        | Commands::Mkdir { vault, .. }
        | Commands::Rmdir { vault, .. }
        | Commands::Delete { vault, .. }
        | Commands::Put { vault, .. }
        | Commands::Get { vault, .. }
        | Commands::Export { vault, .. }
        | Commands::Copy { vault, .. }
        | Commands::Move { vault, .. }
        | Commands::Find { vault, .. }
        | Commands::Du { vault, .. }
        | Commands::Diff { vault, .. }
        | Commands::Status { vault, .. }
        | Commands::Stats { vault, .. }
        | Commands::Fsck { vault, .. }
        | Commands::Mount { vault, .. }
        | Commands::ChangePassword { vault } => Some(vault),
    }
}

async fn local(client: &LocalClient, command: LocalCommand) -> Result<Value> {
    // Preserve the typed error for the CLI's AFDATA adapter at the anyhow boundary.
    client
        .json(
            "POST",
            "/local/command",
            Some(serde_json::to_value(command)?),
        )
        .await
        .map_err(|error| -> Box<dyn std::error::Error> {
            error.reallocate_into_boxed_dyn_error_without_backtrace()
        })
}

fn query(value: &str) -> String {
    let mut result = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            result.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(result, "%{byte:02X}");
        }
    }
    result
}

pub(crate) fn check_owner_policy(
    policy: &Value,
    expected: cipherfs::core::LogicalArtifactLimits,
) -> Result<()> {
    let wire_size_bytes = u64::try_from(expected.max_wire_size_bytes())?;
    let entries_count = u64::try_from(expected.max_entries_count())?;
    if policy.get("max_wire_size_bytes").and_then(Value::as_u64) != Some(wire_size_bytes)
        || policy.get("max_entries_count").and_then(Value::as_u64) != Some(entries_count)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Artifact options differ from the immutable active owner policy",
        )
        .into());
    }
    Ok(())
}

/// Return false only when no live owner exists. All other errors retain its ownership.
pub(crate) async fn run(command: &Commands) -> Result<bool> {
    let Some(path) = vault_path(command) else {
        return Ok(false);
    };
    let Some(client) = LocalClient::discover(path)? else {
        return Ok(false);
    };
    feature_check(command)?;
    if let Some(expected) =
        crate::artifact_options::flagged().filter(|_| !matches!(command, Commands::Unseal { .. }))
    {
        let policy = local(&client, LocalCommand::ArtifactPolicy {}).await?;
        check_owner_policy(&policy, expected)?;
    }
    match command {
        Commands::Object { .. } => return Err(
            "Object commands require direct vault access; stop the running owner before using them"
                .into(),
        ),
        Commands::Audit { action } => crate::audit_command::local(action, &client).await?,
        Commands::Stats {
            interval_s,
            samples_count,
            cumulative,
            ..
        } => {
            let interval = if *cumulative {
                None
            } else {
                Some(interval_s.unwrap_or(5))
            };
            crate::stats_command::run(&client, interval, *samples_count).await?;
        }
        Commands::Seal { .. } => {
            client.json("POST", "/seal", None).await?;
            report!("Vault sealed");
        }
        Commands::Unseal { configured, .. } => {
            let input = if *configured {
                json!({"kind":"configured"})
            } else {
                json!({"kind":"password", "password_secret":crate::resolve_password()?.expose_secret()})
            };
            client.json("POST", "/unseal", Some(input)).await?;
            report!("Vault unsealed");
        }

        Commands::Write { path, content, .. } => {
            let body = match content {
                Some(content) => LocalBody::from(content.clone()),
                None => reader_body(tokio::io::stdin()),
            };
            upload(&client, path, body).await?;
            if crate::reporting::enabled() {
                crate::reporting::data(json!({"path":path}));
            } else {
                report!("✅ File written: {path}");
            }
        }
        Commands::Put { source, target, .. } => {
            let target = crate::into_directory(
                target.clone(),
                source.file_name().and_then(|name| name.to_str()),
            );
            let body = if source == Path::new("-") {
                reader_body(tokio::io::stdin())
            } else {
                reader_body(tokio::fs::File::from_std(crate::open_regular_input(
                    source,
                )?))
            };
            upload(&client, &target, body).await?;
            report!("✅ Imported: {} -> {target}", source.display());
        }
        Commands::Read {
            path,
            peer,
            offset_bytes,
            length_bytes,
            ..
        } => {
            let config = local(&client, LocalCommand::ReadConfiguration {}).await?;
            #[cfg(not(feature = "iroh-p2p"))]
            if config["has_peers"] == true {
                return Err("configured P2P peers require the iroh-p2p feature".into());
            }
            #[cfg(not(feature = "sync"))]
            if config["has_stores"] == true {
                return Err("configured stores require the sync feature".into());
            }
            #[cfg(all(feature = "sync", not(feature = "s3")))]
            if config["has_s3_stores"] == true {
                return Err("configured S3 stores require the s3 feature".into());
            }
            #[cfg(not(feature = "webdav"))]
            if config["has_webdav_stores"] == true {
                return Err("configured WebDAV stores require the webdav feature".into());
            }
            let _ = config;
            if let Some(peer) = peer {
                local(
                    &client,
                    LocalCommand::RegisterReadPeer {
                        peer: peer.clone(),
                        direct: false,
                    },
                )
                .await?;
            }
            let mut route = format!(
                "/local/read?path={}&offset_bytes={offset_bytes}",
                query(path)
            );
            if let Some(length) = length_bytes {
                use std::fmt::Write as _;
                write!(route, "&length_bytes={length}")?;
            }
            let response = client
                .request("GET", &route, LocalBody::empty(), None)
                .await?;
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    let mut stdout = io::stdout().lock();
                    write_body(response.into_body(), &mut stdout).await?;
                    stdout.flush()?;
                    Ok::<_, Box<dyn std::error::Error>>(())
                })
            })?;
        }
        Commands::Get { source, target, .. } => {
            download(&client, source, target).await?;
        }
        Commands::List { path, long, .. } => {
            report!("📁 Directory contents: {path}");
            let mut count = 0usize;
            each_page(&client, json!({"op":"entries","path":path}), |entries| {
                if crate::reporting::enabled() {
                    let page = entries
                        .iter()
                        .filter(|e| e["path"] != path.trim_matches('/'))
                        .collect::<Vec<_>>();
                    count += page.len();
                    crate::reporting::data(json!({"entries":page,"entries_count":count}));
                    return Ok(());
                }
                for entry in entries {
                    let name = text(entry, "path")?;
                    if name == path.trim_matches('/') {
                        continue;
                    }
                    count = count.checked_add(1).ok_or("Entry count overflow")?;
                    let icon = if entry["kind"] == "directory" {
                        "📁"
                    } else {
                        "📄"
                    };
                    let conflicts = entry["conflict_count"]
                        .as_u64()
                        .ok_or("Invalid conflict count")?;
                    let local = if entry["local_only"] == true {
                        " (local only)"
                    } else {
                        ""
                    };
                    let content_type = entry["content_type"].as_str().unwrap_or_default();
                    let size_bytes = entry["size_bytes"].as_u64().unwrap_or_default();
                    report!(
                        "{}",
                        crate::listing_line(
                            icon,
                            name,
                            local,
                            conflicts,
                            long.then_some((content_type, size_bytes)),
                        )
                    );
                }
                Ok(())
            })
            .await?;
            if crate::reporting::enabled() {
                if count == 0 {
                    crate::reporting::data(json!({"entries":[],"entries_count":0}));
                }
                return Ok(true);
            }
            if count == 0 {
                report!("   (empty)");
            }
            report!("   Total: {count} entries");
        }
        Commands::Attr { action } => attr(&client, action).await?,
        Commands::Mkdir { path, .. } => {
            let path = path.trim_matches('/');
            let (parent, name) = path.rsplit_once('/').unwrap_or(("/", path));
            client
                .json(
                    "POST",
                    "/files/directory",
                    Some(json!({"path":parent,"name":name})),
                )
                .await?;
            report!("✅ Created directory: {path}");
        }
        Commands::Rmdir { path, .. } => {
            local(
                &client,
                LocalCommand::RemoveDirectory { path: path.clone() },
            )
            .await?;
            report!("✅ Removed empty directory: {path}");
        }
        Commands::Delete { path, .. } => {
            client
                .json("DELETE", "/files/file", Some(json!({"path":path})))
                .await?;
            report!("✅ Deleted: {path}");
        }
        Commands::Copy { source, target, .. } | Commands::Move { source, target, .. } => {
            let target = crate::into_directory(
                target.clone(),
                source.trim_end_matches('/').rsplit('/').next(),
            );
            if matches!(command, Commands::Copy { .. }) {
                local(
                    &client,
                    LocalCommand::Copy {
                        source: source.clone(),
                        destination: target.clone(),
                    },
                )
                .await?;
                report!("✅ Copied: {source} -> {target}");
            } else {
                client
                    .json(
                        "POST",
                        "/files/move",
                        Some(json!({"from_path":source,"to_path":target})),
                    )
                    .await?;
                report!("✅ Moved: {source} -> {target}");
            }
        }
        Commands::Devices { action } => {
            let value = match action {
                DevicesAction::List { .. } => client.json("GET", "/devices", None).await?,
                DevicesAction::RepairKeys {
                    device,
                    carrier,
                    missing,
                    ..
                } => {
                    local(
                        &client,
                        LocalCommand::RepairMemberKeys {
                            device: *device,
                            carrier: *carrier,
                            missing: missing.clone(),
                        },
                    )
                    .await?
                }
                DevicesAction::Revoke { device, .. } => {
                    let value = client
                        .json("POST", "/devices/revoke", Some(json!({"device":device})))
                        .await?;
                    crate::local_output::publish_init_info(
                        path,
                        &local(&client, LocalCommand::InitInfo {}).await?,
                    )?;
                    value
                }
            };
            crate::local_output::print(command, &value)?;
        }
        Commands::Role { action } => {
            let value = match action {
                RoleAction::Show { .. } => client.json("GET", "/settings/device", None).await?,
                RoleAction::Set { role, read_cache_bytes, .. } => client.json("PUT", "/settings/device", Some(json!({"role":match role {RoleArg::Full=>"full",RoleArg::Partial=>"partial"},"read_cache_max_bytes":read_cache_bytes}))).await?,
            };
            crate::local_output::print(command, &value)?;
        }
        Commands::Pin { action } => {
            let value = match action {
                PinAction::List { .. } => client.json("GET", "/settings/device", None).await?,
                PinAction::Add { path, .. } => {
                    local(&client, LocalCommand::PinAdd { path: path.clone() }).await?
                }
                PinAction::Remove { path, .. } => {
                    local(&client, LocalCommand::PinRemove { path: path.clone() }).await?
                }
            };
            crate::local_output::print(command, &value)?;
        }
        Commands::Store { action } => {
            let value = match action {
                StoreAction::List { .. } => local(&client, LocalCommand::StoresList {}).await?,
                StoreAction::Volume { action } => {
                    let parse = |id: &str| {
                        cipherfs::core::normalize_id_input(id).parse::<cipherfs::core::StoreId>()
                    };
                    let request = match action {
                        VolumeAction::List { id, .. } => LocalCommand::StoreVolumeList {
                            id: parse(id)?,
                            volume_id: None,
                        },
                        VolumeAction::Show { id, volume_id, .. } => LocalCommand::StoreVolumeList {
                            id: parse(id)?,
                            volume_id: Some(parse(volume_id)?),
                        },
                        VolumeAction::Convert { id, .. } => {
                            LocalCommand::StoreVolumeConvert { id: parse(id)? }
                        }
                        VolumeAction::Add { id, dir, .. } => LocalCommand::StoreVolumeAdd {
                            id: parse(id)?,
                            path: absolute(dir)?,
                        },
                        VolumeAction::SetCopies { id, copies, .. } => {
                            LocalCommand::StoreVolumeCopies {
                                id: parse(id)?,
                                copies: *copies,
                            }
                        }
                        VolumeAction::Drain { id, volume_id, .. } => {
                            LocalCommand::StoreVolumeDrain {
                                id: parse(id)?,
                                volume_id: parse(volume_id)?,
                            }
                        }
                        VolumeAction::Forget { id, volume_id, .. } => {
                            LocalCommand::StoreVolumeForget {
                                id: parse(id)?,
                                volume_id: parse(volume_id)?,
                            }
                        }
                        VolumeAction::Repair { id, .. } => {
                            LocalCommand::StoreVolumeRepair { id: parse(id)? }
                        }
                        VolumeAction::RebuildMap { id, .. } => {
                            LocalCommand::StoreVolumeRebuildMap { id: parse(id)? }
                        }
                    };
                    local(&client, request).await?
                }

                StoreAction::Show { id, .. } => {
                    local(
                        &client,
                        LocalCommand::StoreShow {
                            id: cipherfs::core::normalize_id_input(id).parse()?,
                        },
                    )
                    .await?
                }
                StoreAction::CheckPermissions { id, role, .. } => {
                    local(
                        &client,
                        LocalCommand::StoreCheckPermissions {
                            id: cipherfs::core::normalize_id_input(id).parse()?,
                            role: role.clone(),
                        },
                    )
                    .await?
                }
                StoreAction::SetCredentials {
                    id,
                    role,
                    credential_source,
                    credential_name,
                    clear,
                    ..
                } => {
                    local(
                        &client,
                        LocalCommand::StoreSetCredentials {
                            id: cipherfs::core::normalize_id_input(id).parse()?,
                            role: role.clone(),
                            credential_source: credential_source.clone(),
                            credential_name: credential_name.clone(),
                            clear: *clear,
                        },
                    )
                    .await?
                }
                StoreAction::Reclaim { id, apply, .. } => {
                    local(
                        &client,
                        LocalCommand::StoreReclaim {
                            id: cipherfs::core::normalize_id_input(id).parse()?,
                            apply: *apply,
                        },
                    )
                    .await?
                }
                StoreAction::PruneIndex { id, apply, .. } => {
                    local(
                        &client,
                        LocalCommand::StorePruneIndex {
                            id: cipherfs::core::normalize_id_input(id).parse()?,
                            apply: *apply,
                        },
                    )
                    .await?
                }
                StoreAction::PruneCheckpoints {
                    id,
                    grace_days,
                    apply,
                    ..
                } => {
                    local(
                        &client,
                        LocalCommand::StorePruneCheckpoints {
                            id: cipherfs::core::normalize_id_input(id).parse()?,
                            grace_ms: u64::from(*grace_days) * 24 * 60 * 60 * 1000,
                            apply: *apply,
                        },
                    )
                    .await?
                }
                StoreAction::Remove { id, .. } => {
                    local(
                        &client,
                        LocalCommand::StoreRemove {
                            id: cipherfs::core::normalize_id_input(id).parse()?,
                        },
                    )
                    .await?
                }
                #[cfg(feature = "webdav")]
                StoreAction::Add {
                    kind: StoreKind::WebDav { endpoint_url, .. },
                    sequence_shard_chars,
                    hash_shard_chars,
                } => {
                    cipherfs::core::storage::validate_webdav_endpoint(endpoint_url)?;
                    let input = crate::credential_owner::prompt_webdav()?;
                    add_webdav_with_private_input(
                        &client,
                        endpoint_url,
                        &input,
                        *sequence_shard_chars,
                        *hash_shard_chars,
                    )
                    .await?
                }
                #[cfg(not(feature = "webdav"))]
                StoreAction::Add {
                    kind: StoreKind::WebDav { .. },
                    ..
                } => {
                    return Err("WebDAV stores require the webdav feature".into());
                }
                StoreAction::Add {
                    kind,
                    sequence_shard_chars,
                    hash_shard_chars,
                } => {
                    local(
                        &client,
                        LocalCommand::StoreAdd {
                            location: store_location(kind)?,
                            sequence_shard_chars: *sequence_shard_chars,
                            hash_shard_chars: *hash_shard_chars,
                            name_encoding: kind.name_encoding()?,
                            credential_ref: match kind {
                                StoreKind::S3 {
                                    credential_source: Some(source),
                                    credential_name: Some(name),
                                    ..
                                } => Some(cipherfs::core::storage::CredentialReference {
                                    source: source.clone(),
                                    name: name.clone(),
                                }),
                                _ => None,
                            },
                        },
                    )
                    .await?
                }
            };
            if !matches!(
                action,
                StoreAction::List { .. }
                    | StoreAction::Volume {
                        action: VolumeAction::List { .. } | VolumeAction::Show { .. }
                    }
                    | StoreAction::Show { .. }
                    | StoreAction::CheckPermissions { .. }
                    | StoreAction::SetCredentials { .. }
                    | StoreAction::Reclaim { .. }
            ) {
                crate::local_output::publish_init_info(path, &value)?;
            }
            crate::local_output::print(command, &value)?;
            if value
                .get("report")
                .and_then(|report| report.get("complete"))
                .and_then(serde_json::Value::as_bool)
                == Some(false)
            {
                return Err(
                    "Volume maintenance incomplete; see missing_paths in the report".into(),
                );
            }
        }
        Commands::SafeToRemove { .. } => {
            safe_to_remove(&client).await?;
        }
        Commands::Status { json: true, .. } => {
            let mut value = client.json("GET", "/vault/info", None).await?;
            value["store_objects"] =
                client.json("GET", "/vault/store-objects", None).await?["store_objects"].clone();
            crate::local_output::print(command, &value)?;
        }
        Commands::Open { .. } | Commands::Unlock { .. } | Commands::Status { .. } => {
            crate::local_output::print(command, &client.json("GET", "/vault/info", None).await?)?;
        }
        Commands::Info { .. } => {
            let mut value = client.json("GET", "/vault/info", None).await?;
            value["format"] = client.json("GET", "/vault/format", None).await?;
            crate::local_output::print(command, &value)?;
        }
        Commands::Fsck {
            verify_data,
            repair_references,
            max_occurrences,
            restart,
            ..
        } => {
            if *repair_references {
                let value = local(
                    &client,
                    LocalCommand::RepairReferences {
                        maximum_occurrence_count: *max_occurrences,
                        restart: *restart,
                    },
                )
                .await?;
                crate::reporting::result(
                    json!({"code":"reference_repair_progress","progress":value["progress"]}),
                );
                return Ok(true);
            }
            let value = local(
                &client,
                LocalCommand::Fsck {
                    verify_data: *verify_data,
                },
            )
            .await?;
            crate::reporting::result(json!({"code":"fsck_verified","report":value["report"]}));
        }
        Commands::SetUpRecoveryKey { .. } => {
            let value = client
                .json("POST", "/vault/recovery-key", Some(json!({})))
                .await?;
            crate::local_output::print(command, &value)?;
        }
        Commands::Recovery { action }
            if !matches!(
                action,
                RecoveryAction::Rotate { .. } | RecoveryAction::InitInfo { .. }
            ) =>
        {
            let value = match action {
                RecoveryAction::Claim { .. } => {
                    client
                        .json("POST", "/recovery/claim", Some(json!({})))
                        .await?
                }
                RecoveryAction::Claims { .. } => {
                    client.json("GET", "/recovery/claims", None).await?
                }
                RecoveryAction::Activate { .. } => {
                    client
                        .json("POST", "/recovery/activate", Some(json!({})))
                        .await?
                }
                RecoveryAction::AutoAccept { enabled, .. } => {
                    client
                        .json(
                            "PUT",
                            "/recovery/notice-mode",
                            Some(json!({"auto_accept": enabled})),
                        )
                        .await?
                }
                RecoveryAction::Accept { claim, .. } | RecoveryAction::Object { claim, .. } => {
                    let claims = serde_json::from_value::<Vec<cipherfs::core::RecoveryClaimInfo>>(
                        client.json("GET", "/recovery/claims", None).await?,
                    )?;
                    let reference = crate::pairing_command::find_claim(&claims, claim)?;
                    let route = if matches!(action, RecoveryAction::Object { .. }) {
                        "/recovery/object"
                    } else {
                        "/recovery/accept"
                    };
                    client
                        .json("POST", route, Some(json!({"claim": reference})))
                        .await?
                }
                _ => return Err("Unsupported recovery action".into()),
            };
            crate::reporting::data(serde_json::to_value(&value)?);
        }
        Commands::Recovery { action } => {
            let value = local(
                &client,
                match action {
                    RecoveryAction::Rotate { .. } => LocalCommand::RecoveryRotate {},
                    RecoveryAction::InitInfo { .. } => LocalCommand::InitInfo {},
                    _ => return Err("Unsupported recovery action".into()),
                },
            )
            .await?;
            if matches!(action, RecoveryAction::Rotate { .. }) {
                crate::local_output::publish_init_info(path, &value)?;
            }
            crate::local_output::print(command, &value)?;
        }
        Commands::ResetPassword { .. } => {
            let recovery = crate::resolve_recovery_key()?;
            let new_password = crate::resolve_new_password()?;
            let key_secret = recovery.to_text();
            let value=client.json("POST","/vault/reset-password",Some(json!({"recovery_key_secret":key_secret.expose_secret(),"new_password_secret":new_password.expose_secret()}))).await?;
            crate::local_output::print(command, &value)?;
        }
        Commands::ChangePassword { .. } => {
            crate::password_change_intro(path);
            let old = crate::resolve_password()?;
            let new = crate::resolve_changed_password(old.expose_secret())?;
            report!();
            tracing::info!("Changing password");
            client
                .json(
                    "POST",
                    "/auth/change-password",
                    Some(json!({"old_password_secret":old.expose_secret(),"new_password_secret":new.expose_secret()})),
                )
                .await?;
            crate::password_change_complete();
        }
        Commands::History {
            path,
            restore,
            history_cmd,
            ..
        } => match history_cmd {
            Some(HistoryAction::Purge { path, version, .. }) => {
                let (route, target) = match version {
                    Some(version) => ("/retention/version/purge", version),
                    None => (
                        "/retention/history/purge",
                        path.as_ref().ok_or("Missing path")?,
                    ),
                };
                crate::local_output::print(
                    command,
                    &client
                        .json("POST", route, Some(json!({"target":target})))
                        .await?,
                )?;
            }
            None => {
                let path = path.as_ref().ok_or("Missing path")?;
                if let Some(version) = restore {
                    crate::local_output::print(
                        command,
                        &client
                            .json(
                                "POST",
                                "/versions/restore",
                                Some(json!({"version":version})),
                            )
                            .await?,
                    )?;
                } else {
                    let mut first = true;
                    each_page(&client, json!({"op":"history","path":path}), |entries| {
                        if crate::reporting::enabled() {
                            crate::reporting::data(json!({"entries":entries}));
                            return Ok(());
                        }
                        crate::local_output::print_history_entries(
                            entries,
                            if first { Some(path.as_str()) } else { None },
                        )?;
                        first = false;
                        Ok(())
                    })
                    .await?;
                }
            }
        },
        Commands::Policy { action } => {
            let mut value = client.json("GET", "/policy", None).await?;
            if let PolicyAction::Set { field, values, .. } = action {
                // Send only the fields the update accepts; the owner keeps the
                // published local-only lists the update does not name.
                let mut update = json!({
                    "key_epoch_rotation_ms": value["key_epoch_rotation_ms"],
                    "recovery_notice_ms": value["recovery_notice_ms"],
                });
                match field {
                    PolicyField::KeyEpochRotationDays => {
                        update["key_epoch_rotation_ms"] =
                            json!(crate::policy_command::days(values)?)
                    }
                    PolicyField::RecoveryNoticeDays => {
                        update["recovery_notice_ms"] = json!(crate::policy_command::days(values)?)
                    }
                    PolicyField::LocalOnlyPatterns => update["local_only_patterns"] = json!(values),
                    PolicyField::LocalOnlyRuleFiles => {
                        update["local_only_rule_files"] = json!(values)
                    }
                }
                value = client.json("PUT", "/policy", Some(update)).await?;
            }
            crate::local_output::print(command, &value)?;
        }
        Commands::LocalOnly { action } => {
            let patterns = match action {
                LocalOnlyAction::Show { .. } => None,
                LocalOnlyAction::Set { patterns, .. } => Some(patterns.clone()),
            };
            let value = local(&client, LocalCommand::LocalOnlyPatterns { patterns }).await?;
            crate::local_output::print(command, &value)?;
        }
        Commands::Retention { action } => {
            let mut value = client.json("GET", "/retention", None).await?;
            if let RetentionAction::Set {
                version_max_age_days,
                trash_max_age_days,
                min_versions_per_file,
                grace_days,
                ..
            } = action
            {
                let day = cipherfs::core::index::retirement::DAY_MS;
                for (name, new) in [
                    ("version_max_age_ms", version_max_age_days),
                    ("trash_max_age_ms", trash_max_age_days),
                    ("grace_ms", grace_days),
                ] {
                    if let Some(new) = new {
                        value[name] = json!(u64::from(*new) * day);
                    }
                }
                if let Some(new) = min_versions_per_file {
                    value["min_versions_per_file"] = json!(new);
                }
                value = client.json("PUT", "/retention", Some(value)).await?;
            }
            crate::local_output::print(command, &value)?;
        }
        Commands::Retirements { action } => match action {
            RetirementsAction::List { .. } => {
                each_page(&client, json!({"op":"retirements"}), |entries| {
                    crate::local_output::print(command, &Value::Array(entries.to_vec()))
                })
                .await?;
            }
            RetirementsAction::Cancel { id, .. } => crate::local_output::print(
                command,
                &client
                    .json(
                        "POST",
                        "/retention/retirements/cancel",
                        Some(json!({"id":id})),
                    )
                    .await?,
            )?,
        },
        Commands::Trash { trash_cmd } => match trash_cmd {
            TrashCommand::List { prefix, .. } => {
                each_page(&client, json!({"op":"trash","prefix":prefix}), |entries| {
                    crate::local_output::print(command, &json!({"entries":entries}))
                })
                .await?;
            }
            TrashCommand::Restore { prefix, .. } => crate::local_output::print(
                command,
                &local(
                    &client,
                    LocalCommand::TrashRestore {
                        prefix: prefix.clone(),
                    },
                )
                .await?,
            )?,
            TrashCommand::Purge { prefix, .. } => crate::local_output::print(
                command,
                &client
                    .json(
                        "POST",
                        "/retention/trash/purge",
                        Some(json!({"target":prefix})),
                    )
                    .await?,
            )?,
        },
        Commands::Maintenance {
            maintenance_cmd: MaintenanceCommand::Check { deep, .. },
        } => {
            let value = local(&client, LocalCommand::Check { deep: *deep }).await?;
            crate::local_output::print(command, &value)?;
        }
        Commands::Export {
            target,
            history,
            conflicts,
            include_local_only,
            ..
        } => {
            let value = local(
                &client,
                LocalCommand::Export {
                    target_directory: absolute(target)?,
                    include_history: *history,
                    include_conflicts: *history || *conflicts,
                    include_local_only: *include_local_only,
                },
            )
            .await?;
            crate::local_output::print(command, &value)?;
        }
        Commands::Find {
            pattern,
            path,
            name_only,
            ..
        } => {
            let regex = crate::glob_regex(pattern)?;
            let mut found = false;
            let mut files_count = 0usize;
            each_page(&client, json!({"op":"files","prefix":path}), |entries| {
                if crate::reporting::enabled() {
                    let paths = entries
                        .iter()
                        .filter_map(|e| e["path"].as_str())
                        .filter(|name| regex.is_match(name.rsplit('/').next().unwrap_or(name)))
                        .collect::<Vec<_>>();
                    files_count += paths.len();
                    crate::reporting::data(json!({"paths":paths,"files_count":files_count}));
                    return Ok(());
                }
                for file in entries {
                    let name = text(file, "path")?;
                    if regex.is_match(name.rsplit('/').next().unwrap_or(name)) {
                        found = true;
                        if *name_only {
                            report!("{name}");
                        } else {
                            report!("📄 {name}");
                        }
                    }
                }
                Ok(())
            })
            .await?;
            if crate::reporting::enabled() {
                if files_count == 0 {
                    crate::reporting::data(json!({"paths":[],"files_count":0}));
                }
            } else if !found {
                report!("No matching files found");
            }
        }
        Commands::Du {
            path,
            human_readable,
            total,
            ..
        } => {
            let mut size = 0u64;
            let count = each_page(&client, json!({"op":"files","prefix":path}), |entries| {
                for file in entries {
                    size = size
                        .checked_add(file["size_bytes"].as_u64().ok_or("Invalid file size")?)
                        .ok_or("Total file size overflow")?;
                }
                Ok(())
            })
            .await?;
            if crate::reporting::enabled() {
                crate::reporting::data(json!({"size_bytes":size,"files_count":count}));
                return Ok(true);
            }
            if *human_readable {
                report!("Total size: {}", human_size(size));
            } else {
                report!("Total size: {size} bytes");
            }
            if !total {
                report!("Files: {count}");
            }
        }
        Commands::Diff { source, target, .. } => {
            let (a, asize) = digest(&client, source).await?;
            let (b, bsize) = digest(&client, target).await?;
            if crate::reporting::enabled() {
                crate::reporting::data(
                    json!({"identical":a==b && asize==bsize,"source_size_bytes":asize,"target_size_bytes":bsize}),
                );
                return Ok(true);
            }
            report!(
                "{}",
                if a == b && asize == bsize {
                    "✅ Files are identical"
                } else {
                    "❌ Files differ"
                }
            );
            report!("   Source: {source} (size: {asize} bytes)");
            report!("   Target: {target} (size: {bsize} bytes)");
        }
        Commands::Conflicts { action } => match action {
            ConflictsAction::List { prefix, .. } => {
                each_page(
                    &client,
                    json!({"op":"conflicts","prefix":prefix}),
                    |entries| crate::local_output::print(command, &Value::Array(entries.to_vec())),
                )
                .await?;
            }
            ConflictsAction::Resolve { path, keep, .. } => crate::local_output::print(
                command,
                &client
                    .json(
                        "POST",
                        "/conflicts/resolve",
                        Some(json!({"path":path,"keep":keep})),
                    )
                    .await?,
            )?,
            ConflictsAction::Show { path, version, .. } => {
                if let Some(version) = version {
                    let response = client
                        .request(
                            "GET",
                            &format!(
                                "/local/head?path={}&version={}",
                                query(path),
                                query(version)
                            ),
                            LocalBody::empty(),
                            None,
                        )
                        .await?;
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(async {
                            write_body(response.into_body(), &mut io::stdout().lock()).await
                        })
                    })?;
                } else {
                    crate::local_output::print(
                        command,
                        &local(&client, LocalCommand::HeadInfo { path: path.clone() }).await?,
                    )?;
                }
            }
        },
        Commands::Sync { sync_cmd } => sync(&client, sync_cmd, command).await?,
        Commands::Pair {
            action:
                PairAction::Accept {
                    ticket_secret_file,
                    direct,
                    ..
                },
        } => pair(&client, ticket_secret_file, *direct, command, path).await?,
        Commands::Mount {
            mount_point,
            readonly,
            unmount,
            backend,
            mount_child_ready,
            ..
        } => {
            if mount_child_ready.is_some() {
                return Err("A mount child must become its own owner".into());
            }
            let target = if mount_point.is_absolute() {
                mount_point.clone()
            } else {
                std::env::current_dir()?.join(mount_point)
            };
            client.json("POST", "/local/mount", Some(json!({
                "mount_point_path": target, "read_only": readonly, "unmount": unmount, "backend": backend,
            }))).await?;
            report!("Owner mount operation completed.");
        }
        Commands::Init { .. }
        | Commands::RefreshDescription { .. }
        | Commands::FullStorage { .. }
        | Commands::Join { .. }
        | Commands::Completion { .. }
        | Commands::Serve { .. }
        | Commands::Pair {
            action: PairAction::ShowTicket { .. },
        } => return Err("This operation requires a new vault owner process".into()),
    }
    Ok(true)
}

/// Attribute commands through the owner's file routes.
async fn attr(client: &LocalClient, action: &AttrAction) -> Result<()> {
    let attributes = |path: &str| format!("/files/attributes?path={}", query(path));
    let read = |value: Value| -> Result<Vec<cipherfs::core::Attribute>> {
        value["attributes"]
            .as_array()
            .ok_or("Invalid owner list response")?
            .iter()
            .map(|entry| {
                Ok(cipherfs::core::Attribute::new(
                    text(entry, "key")?,
                    cipherfs::core::Attribute::decode_value(text(entry, "value_base64")?)?,
                ))
            })
            .collect()
    };
    match action {
        AttrAction::List { path, .. } => {
            let value = client.json("GET", &attributes(path), None).await?;
            crate::attr_command::print_list(&read(value)?);
        }
        AttrAction::Get { path, key, .. } => {
            let value = client.json("GET", &attributes(path), None).await?;
            let found = read(value)?.into_iter().find(|a| a.key == *key);
            crate::attr_command::print_value(
                path,
                key,
                found.as_ref().map(|a| a.value.as_slice()),
            )?;
        }
        AttrAction::Set {
            path,
            key,
            value,
            value_hex,
            ..
        } => {
            let bytes = crate::attr_command::value_bytes(value, value_hex)?;
            let encoded = cipherfs::core::Attribute::new(key.clone(), bytes).value_base64();
            client
                .json(
                    "PUT",
                    "/files/attributes",
                    Some(json!({"path":path,"key":key,"value_base64":encoded})),
                )
                .await?;
            crate::attr_command::print_set(path, key);
        }
        AttrAction::Remove { path, key, .. } => {
            let value = client
                .json(
                    "DELETE",
                    "/files/attributes",
                    Some(json!({"path":path,"key":key})),
                )
                .await?;
            crate::attr_command::print_remove(path, key, value["removed"] == true)?;
        }
    }
    Ok(())
}

fn feature_check(command: &Commands) -> Result<()> {
    #[cfg(not(feature = "webdav"))]
    if matches!(
        command,
        Commands::Sync {
            sync_cmd: SyncCommand::WebDav { .. }
        } | Commands::Store {
            action: StoreAction::Add {
                kind: StoreKind::WebDav { .. },
                ..
            }
        }
    ) {
        return Err("WebDAV stores require the webdav feature".into());
    }
    #[cfg(not(feature = "sync"))]
    if matches!(command, Commands::Store { .. }) {
        return Err("Stores require the sync feature".into());
    }
    #[cfg(not(feature = "s3"))]
    if matches!(
        command,
        Commands::Sync {
            sync_cmd: SyncCommand::S3 { .. }
        }
    ) {
        return Err(
            "Unsupported operation: CLI S3 sync (requires building with the s3 feature)".into(),
        );
    }
    #[cfg(not(feature = "iroh-p2p"))]
    if matches!(
        command,
        Commands::Sync {
            sync_cmd: SyncCommand::P2P { .. } | SyncCommand::Connect { .. }
        } | Commands::Pair {
            action: PairAction::Accept { .. }
        } | Commands::Read { peer: Some(_), .. }
    ) {
        return Err("configured P2P peers require the iroh-p2p feature".into());
    }
    let _ = command;
    Ok(())
}

async fn each_page(
    client: &LocalClient,
    mut request: Value,
    mut visit: impl FnMut(&[Value]) -> Result<()>,
) -> Result<usize> {
    request["limit"] = json!(cipherfs::core::vault::MAX_PAGE_ENTRIES);
    let mut continuation: Option<String> = None;
    let mut count = 0usize;
    loop {
        request["continuation"] = json!(continuation);
        let reply = client
            .json("POST", "/local/page", Some(request.clone()))
            .await?;
        let entries = reply["entries"].as_array().ok_or("Invalid owner page")?;
        count = count
            .checked_add(entries.len())
            .ok_or("Page count overflow")?;
        visit(entries)?;
        let next = match &reply["continuation"] {
            Value::Null => None,
            Value::String(value) => Some(value.clone()),
            _ => return Err("Invalid owner continuation".into()),
        };
        if next.is_none() {
            return Ok(count);
        }
        if next == continuation {
            return Err("Owner repeated a continuation".into());
        }
        continuation = next;
    }
}

async fn safe_to_remove(client: &LocalClient) -> Result<()> {
    let limit = cipherfs::core::vault::MAX_PAGE_ENTRIES;
    let mut reply = client
        .json(
            "POST",
            "/local/page",
            Some(json!({"op":"only_local","limit":limit,"continuation":null})),
        )
        .await?;
    let count = reply["total_count"]
        .as_u64()
        .ok_or("Invalid only-local count")?;
    if count == 0 {
        report!("✅ Safe to remove: no versions are held only by this device");
        return Ok(());
    }
    tracing::warn!(
        versions_count = count,
        "Versions are held only by this device"
    );
    let mut previous: Option<String> = None;
    loop {
        for entry in reply["entries"]
            .as_array()
            .ok_or("Invalid only-local page")?
        {
            crate::local_output::print_only_local_entry(entry)?;
        }
        let next = match &reply["continuation"] {
            Value::Null => None,
            Value::String(value) => Some(value.clone()),
            _ => return Err("Invalid only-local continuation".into()),
        };
        let Some(next) = next else { break };
        if previous.as_ref() == Some(&next) {
            return Err("Owner repeated a continuation".into());
        }
        reply = client
            .json(
                "POST",
                "/local/page",
                Some(json!({"op":"only_local","limit":limit,"continuation":next})),
            )
            .await?;
        previous = Some(next);
    }
    Err(format!("{count} versions are held only by this device; removing it will lose them").into())
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    Ok(value[key].as_str().ok_or("Invalid local API string")?)
}
fn absolute(path: &Path) -> Result<PathBuf> {
    Ok(if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    })
}
fn human_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.2} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}
fn store_location(kind: &StoreKind) -> Result<cipherfs::core::storage::StoreLocation> {
    Ok(match kind {
        StoreKind::Volumes { dirs, copies, .. } => {
            cipherfs::core::storage::StoreLocation::Volumes {
                volumes: dirs
                    .iter()
                    .map(|dir| absolute(dir).map(cipherfs::core::storage::VolumeConfig::new))
                    .collect::<Result<Vec<_>>>()?,
                copies: *copies,
            }
        }
        StoreKind::WebDav { endpoint_url, .. } => cipherfs::core::storage::StoreLocation::WebDav {
            endpoint_url: cipherfs::core::storage::validate_webdav_endpoint(endpoint_url)?,
        },
        StoreKind::Directory {
            dir, cloud_folder, ..
        } => cipherfs::core::storage::StoreLocation::Directory {
            cloud_folder: *cloud_folder,
            path: absolute(dir)?,
        },
        StoreKind::S3 {
            bucket,
            region,
            endpoint,
            prefix,
            ..
        } => cipherfs::core::storage::StoreLocation::S3 {
            bucket: bucket.clone(),
            region: region.clone(),
            endpoint: endpoint.clone(),
            prefix: prefix.clone(),
        },
    })
}

async fn upload(client: &LocalClient, path: &str, body: LocalBody) -> Result<()> {
    let mut response = client
        .request(
            "PUT",
            &format!("/files/file?path={}", query(path)),
            body,
            None,
        )
        .await?;
    while let Some(frame) = response.body_mut().frame().await {
        frame?;
    }
    Ok(())
}

async fn write_body(
    mut body: cipherfs::client::LocalResponseBody,
    writer: &mut impl Write,
) -> Result<u64> {
    let mut size = 0u64;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| {
            io::Error::other(format!(
                "Download interrupted after {size} bytes; the file is incomplete: {error}"
            ))
        })?;
        if let Ok(data) = frame.into_data() {
            writer.write_all(&data)?;
            size = size
                .checked_add(data.len() as u64)
                .ok_or("File size overflow")?;
        }
    }
    writer.flush()?;
    Ok(size)
}

async fn download(client: &LocalClient, source: &str, target: &Path) -> Result<()> {
    let response = client
        .request(
            "GET",
            &format!("/files/file?path={}", query(source)),
            LocalBody::empty(),
            None,
        )
        .await?;
    if target == Path::new("-") {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                write_body(response.into_body(), &mut io::stdout().lock()).await
            })
        })?;
        return Ok(());
    }
    let mut target = target.to_owned();
    if let Ok(metadata) = std::fs::symlink_metadata(&target) {
        if metadata.file_type().is_symlink() {
            return Err("Export target must not be a symbolic link".into());
        }
        if metadata.is_dir() {
            target.push(
                Path::new(source)
                    .file_name()
                    .ok_or("Source path has no file name")?,
            );
        }
    }
    let size = tokio::task::block_in_place(|| {
        crate::export_to_path(&target, |file| {
            tokio::runtime::Handle::current().block_on(write_body(response.into_body(), file))
        })
    })?;
    report!(
        "✅ Exported: {source} -> {} ({size} bytes)",
        target.display()
    );
    Ok(())
}

async fn digest(client: &LocalClient, path: &str) -> Result<(blake3::Hash, u64)> {
    let mut body = client
        .request(
            "GET",
            &format!("/files/file?path={}", query(path)),
            LocalBody::empty(),
            None,
        )
        .await?
        .into_body();
    let mut hash = blake3::Hasher::new();
    let mut size = 0u64;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            hash.update(&data);
            size = size
                .checked_add(data.len() as u64)
                .ok_or("File size overflow")?;
        }
    }
    Ok((hash.finalize(), size))
}

async fn sync(client: &LocalClient, command: &SyncCommand, outer: &Commands) -> Result<()> {
    let value = match command {
        SyncCommand::WebDav { endpoint_url, .. } => {
            local(
                client,
                LocalCommand::SyncStore {
                    location: cipherfs::core::storage::StoreLocation::WebDav {
                        endpoint_url: cipherfs::core::storage::validate_webdav_endpoint(
                            endpoint_url,
                        )?,
                    },
                },
            )
            .await?
        }
        #[cfg(feature = "sync")]
        SyncCommand::Directory { store_dir, .. } => {
            local(
                client,
                LocalCommand::SyncStore {
                    location: cipherfs::core::storage::StoreLocation::Directory {
                        cloud_folder: false,
                        path: absolute(store_dir)?,
                    },
                },
            )
            .await?
        }
        SyncCommand::S3 {
            bucket,
            region,
            endpoint,
            prefix,
            ..
        } => {
            local(
                client,
                LocalCommand::SyncStore {
                    location: cipherfs::core::storage::StoreLocation::S3 {
                        bucket: bucket.clone(),
                        region: region.clone(),
                        endpoint: endpoint.clone(),
                        prefix: prefix.clone(),
                    },
                },
            )
            .await?
        }
        SyncCommand::P2P {
            mode,
            peer,
            port,
            direct,
            timeout,
            ..
        } => {
            local(
                client,
                LocalCommand::SyncPeer {
                    peer: peer.clone(),
                    port: *port,
                    direct: *direct,
                    timeout_s: *timeout,
                    server: mode == "server",
                },
            )
            .await?
        }
        SyncCommand::Connect {
            peer,
            direct,
            timeout,
            ..
        } => {
            local(
                client,
                LocalCommand::SyncPeer {
                    peer: Some(peer.clone()),
                    port: 0,
                    direct: *direct,
                    timeout_s: *timeout,
                    server: false,
                },
            )
            .await?
        }
    };
    crate::local_output::print(outer, &value)?;
    if matches!(command,SyncCommand::P2P {mode,..}if mode=="server") {
        tokio::signal::ctrl_c().await?;
    }
    Ok(())
}

async fn pair(
    client: &LocalClient,
    ticket_secret_file: &agent_first_data::cli::ValueSource,
    direct: bool,
    outer: &Commands,
    vault_path: &Path,
) -> Result<()> {
    let ticket_secret = ticket_secret_file.read_secret()?;
    let value = client
        .json(
            "POST",
            "/devices/pairing/start",
            Some(json!({"ticket_secret":ticket_secret.expose_secret().trim(),"direct":direct})),
        )
        .await?;
    report!("SAS: {}", text(&value, "sas_secret")?);
    let confirmation = rpassword::prompt_password(
        "Compare the SAS on the new device; if it matches exactly, enter the six digits to confirm: ",
    )?;
    let id = text(&value, "pairing_id")?;
    match client
        .json(
            "POST",
            "/devices/pairing/confirm",
            Some(json!({"pairing_id":id,"confirmed_sas_secret":confirmation.trim()})),
        )
        .await
    {
        Ok(result) => {
            crate::local_output::publish_init_info(
                vault_path,
                &local(client, LocalCommand::InitInfo {}).await?,
            )?;
            crate::local_output::print(outer, &result)?;
        }
        Err(error) => {
            let _ = client
                .json(
                    "POST",
                    "/devices/pairing/cancel",
                    Some(json!({"pairing_id":id})),
                )
                .await;
            return Err(error.into());
        }
    }
    Ok(())
}

#[cfg(feature = "webdav")]
async fn add_webdav_with_private_input(
    client: &LocalClient,
    endpoint_url: &str,
    input: &crate::credential_owner::WebDavInput,
    sequence_shard_chars: Option<u64>,
    hash_shard_chars: Option<u64>,
) -> Result<Value> {
    #[derive(serde::Serialize)]
    struct Request<'a> {
        op: &'static str,
        endpoint_url: &'a str,
        username_secret: &'a str,
        password_secret: &'a str,
        expires_at_epoch_s: Option<u64>,
        #[serde(rename = "sequence_shard_digits")]
        sequence_shard_chars: Option<u64>,
        hash_shard_chars: Option<u64>,
    }
    let request = Request {
        op: "add_webdav",
        endpoint_url,
        username_secret: input.username_secret.expose_secret(),
        password_secret: input.password_secret.expose_secret(),
        expires_at_epoch_s: None,
        sequence_shard_chars,
        hash_shard_chars,
    };
    let mut serialized = zeroize::Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *serialized, &request)?;
    if serialized.len() > 512 * 1024 {
        return Err("Invalid bounded credential command".into());
    }
    // The guarded serialization moves into the HTTP transport. Network/body
    // buffers then belong to that transport; no claim is made that it wipes them.
    let body = LocalBody::from(std::mem::take(&mut *serialized));
    let response = client
        .request("POST", "/local/credentials", body, None)
        .await?;
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            if data.len() > (16 * 1024 * 1024usize).saturating_sub(bytes.len()) {
                return Err("Local owner metadata exceeds its limit".into());
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(serde_json::from_slice(&bytes)?)
}
