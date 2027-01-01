//! Preserve the ordinary CLI presentation when operations run in the owner.

use crate::{
    Commands, MaintenanceCommand, SyncCommand, TrashCommand,
    conflicts_command::ConflictsAction,
    devices_command::{DevicesAction, PinAction, RoleAction, StoreAction},
    pairing_command::{PairAction, RecoveryAction},
    retention_command::{HistoryAction, RetentionAction, RetirementsAction},
};
use serde_json::{Value, json};
use std::{fs, path::Path};

macro_rules! human {
    ($($arg:tt)*) => {
        if !crate::reporting::enabled() { report!($($arg)*); }
    };
}

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    Ok(value[key].as_str().ok_or("Invalid owner text response")?)
}

fn count(value: &Value, key: &str) -> Result<u64> {
    Ok(value[key].as_u64().ok_or("Invalid owner count response")?)
}

fn array(value: &Value) -> Result<&[Value]> {
    Ok(value.as_array().ok_or("Invalid owner list response")?)
}

fn time(value: &Value, key: &str) -> Result<String> {
    if let Some(ms) = value[key].as_u64() {
        return Ok(crate::format_time_ms(ms));
    }
    let ms = u64::try_from(parse_owner_timestamp(text(value, key)?)?)?;
    Ok(crate::format_time_ms(ms))
}

fn parse_owner_timestamp(input: &str) -> Result<i64> {
    // Keep the original RFC 3339 grammar. Jiff also accepts other ISO 8601 forms.
    static RFC3339: std::sync::LazyLock<std::result::Result<regex::Regex, regex::Error>> =
        std::sync::LazyLock::new(|| {
            regex::Regex::new(concat!(
                r"\A([0-9]{4})(-[0-9]{2}-[0-9]{2}[Tt ](?:[01][0-9]|2[0-3]):[0-5][0-9]:)",
                r"([0-5][0-9]|60)(?:\.([0-9]+))?([Zz]|[+−-](?:[01][0-9]|2[0-3]):[0-5][0-9])\z",
            ))
        });
    let fields = RFC3339
        .as_ref()
        .map_err(|_| "Invalid owner timestamp pattern")?
        .captures(input)
        .ok_or("Invalid owner timestamp")?;
    let leap = &fields[3] == "60";
    // Move the last civil year into jiff's instant range before applying
    // the offset. A 400-year shift preserves the Gregorian calendar.
    let shifted = &fields[1] == "9999";
    let year = if shifted { "9599" } else { &fields[1] };
    let second = if leap { "59" } else { &fields[3] };
    let offset = fields[5].replace('−', "-");
    let fraction = fields.get(4).map_or("", |digits| digits.as_str());
    let millis = if fraction.is_empty() {
        0
    } else {
        let digits = &fraction[..fraction.len().min(3)];
        digits.parse::<i64>()? * 10_i64.pow(3 - digits.len() as u32)
    };
    let whole = format!("{year}{}{second}{offset}", &fields[2]).parse::<jiff::Timestamp>()?;
    let cycle_ms = if shifted { 146_097 * 86_400_000 } else { 0 };
    Ok(whole.as_millisecond() + cycle_ms + i64::from(leap) * 1_000 + millis)
}

fn frontier(value: &Value) -> Result<String> {
    let entries = array(value)?;
    if entries.is_empty() {
        return Ok("-".into());
    }
    entries
        .iter()
        .map(|entry| {
            Ok(format!(
                "{}:{}",
                text(entry, "device")?,
                count(entry, "seq")?
            ))
        })
        .collect::<Result<Vec<_>>>()
        .map(|items| items.join(","))
}

fn proposal(value: &Value) -> Result {
    if let Some(id) = value["retirement_id"].as_str() {
        human!("retirement_id={id} state=pending");
    } else if value.get("retirement_id").is_some_and(Value::is_null) {
        human!("retirement_count=0");
    } else {
        return Err("Invalid owner retirement response".into());
    }
    Ok(())
}

fn print_head(head: &Value) -> Result {
    let origin = head["origin_name"].as_str().unwrap_or("unknown");
    human!(
        "  {}  file={}  {}  device={}  {}  {}",
        text(head, "version")?,
        text(head, "file")?,
        time(head, "time_epoch_ms")?,
        text(head, "origin_device")?,
        origin,
        if head["is_tombstone"] == true {
            "deleted"
        } else {
            "content"
        }
    );
    Ok(())
}

pub(crate) fn print_only_local_entry(version: &Value) -> Result {
    human!(
        "   {}  {}  {}  {} bytes",
        text(version, "version")?,
        text(version, "path")?,
        time(version, "timestamp_rfc3339")?,
        count(version, "size_bytes")?
    );
    Ok(())
}

pub(crate) fn print_history_entries(entries: &[Value], path: Option<&str>) -> Result {
    if let Some(path) = path {
        human!("📜 File history: {path}");
    }
    for version in entries {
        let marker = if version["is_current"] == true {
            "*"
        } else {
            " "
        };
        let kind = if version["is_tombstone"] == true {
            "deleted".to_owned()
        } else {
            format!("{} bytes", count(version, "size_bytes")?)
        };
        let origin = version["origin_name"]
            .as_str()
            .unwrap_or(text(version, "origin_device")?);
        human!(
            "  {marker} {}  {}  {origin}  {}  {kind}",
            text(version, "version")?,
            time(version, "timestamp_rfc3339")?,
            text(version, "path")?
        );
    }
    Ok(())
}

/// Print domain metadata in the same format as the direct CLI implementation.
/// Streaming bodies, simple file commands, discovery and prompts stay in the client.
pub(crate) fn print(command: &Commands, value: &Value) -> Result {
    // Preserve validation of owner replies in both output modes.
    present(command, value)?;
    if crate::reporting::enabled() {
        crate::reporting::data(value.clone());
    }
    Ok(())
}

fn present(command: &Commands, value: &Value) -> Result {
    match command {
        Commands::Devices { action } => match action {
            DevicesAction::List { .. } => {
                for device in array(value)? {
                    let marker = if device["is_self"] == true { "*" } else { " " };
                    let state = if device["revoked"] == true {
                        " (revoked)"
                    } else if device["recovery_pending"] == true {
                        " (read-write; device management awaits sync confirmation from an existing device)"
                    } else if device["catching_up"] == true {
                        " (catching up)"
                    } else {
                        ""
                    };
                    let last = if device["last_sync_rfc3339"].is_null() {
                        "never".into()
                    } else {
                        time(device, "last_sync_rfc3339")?
                    };
                    human!(
                        "{marker} {}  {}  {}{state}  last sync {last}  index {}  content {}",
                        text(device, "device")?,
                        text(device, "name")?,
                        text(device, "role")?,
                        frontier(&device["index_frontier"])?,
                        frontier(&device["content_frontier"])?
                    );
                }
            }
            DevicesAction::Revoke { device, .. } => {
                human!(
                    "✅ Revoked device {device}; new epoch {}",
                    text(value, "epoch")?
                );
                human!("rotate store credentials — rotate credentials for every store");
            }
            DevicesAction::RepairKeys { .. } => {
                human!(
                    "Published epoch key repairs for {} receiving devices",
                    count(value, "receiving_devices_count")?
                );
            }
        },
        Commands::Role { action } => match action {
            RoleAction::Show { .. } => {
                human!("Role: {}", text(value, "role")?);
                human!(
                    "Read cache limit: {} bytes",
                    count(value, "read_cache_max_bytes")?
                );
            }
            RoleAction::Set { .. } => {
                human!("✅ Role: {} (published on next sync)", text(value, "role")?)
            }
        },
        Commands::Pin { action } => match action {
            PinAction::List { .. } => {
                for path in array(&value["pinned_directories"])? {
                    human!("{}", path.as_str().ok_or("Invalid owner pinned path")?);
                }
            }
            PinAction::Add { path, .. } => human!("📌 Pinned: {}", path.trim_matches('/')),
            PinAction::Remove { path, .. } => {
                if value["removed"] != true {
                    return Err(format!("Not pinned: {path}").into());
                }
                human!("Unpinned: {}", path.trim_matches('/'));
            }
        },
        Commands::Store { action } => match action {
            StoreAction::List { .. } => {
                let stores: Vec<cipherfs::core::storage::StoreConfig> =
                    serde_json::from_value(value["stores"].clone())?;
                for store in stores {
                    human!("{}", crate::devices_command::store_line(&store));
                }
            }
            StoreAction::Volume { .. } => human!(
                "{}",
                serde_json::to_string(value.get("report").unwrap_or(&value["volumes"]))?
            ),
            StoreAction::Show { .. } => {
                let store: cipherfs::core::storage::StoreConfig =
                    serde_json::from_value(value["store"].clone())?;
                crate::devices_command::print_store_show(&store, &value["descriptor"])?;
                human!(
                    "   Reclaimer access: {}",
                    value["reclaimer_access"].as_str().unwrap_or("none")
                );
            }
            StoreAction::Add { .. } => {
                human!("✅ Added store {}", text(value, "id")?);
                if value["ignored_shard_options"] == true {
                    tracing::warn!(
                        error_code = "ignored_shard_options",
                        "Store already has a descriptor, shard width options were ignored"
                    );
                }
            }
            StoreAction::CheckPermissions { .. } => human!("{}", value["report"]),
            StoreAction::SetCredentials { .. } => human!("Reclaimer setting updated"),
            StoreAction::Reclaim { .. } => human!("{}", serde_json::to_string(&value["report"])?),
            StoreAction::PruneIndex { .. } => {
                human!("{}", serde_json::to_string(&value["report"])?)
            }

            StoreAction::PruneCheckpoints { .. } => {
                human!("{}", serde_json::to_string(&value["report"])?)
            }
            StoreAction::Remove { id, .. } => {
                human!("Removed store {id} (its objects were not deleted)")
            }
        },
        Commands::SafeToRemove { .. } => {
            let versions = array(&value["versions"])?;
            if versions.is_empty() {
                human!("✅ Safe to remove: no versions are held only by this device");
            } else {
                tracing::warn!(
                    versions_count = versions.len(),
                    "Versions are held only by this device"
                );
                for version in versions {
                    print_only_local_entry(version)?;
                }
                return Err(format!(
                    "{} versions are held only by this device; removing it will lose them",
                    versions.len()
                )
                .into());
            }
        }
        Commands::Open { vault } => {
            human!("✅ Vault unlocked: {}", vault.display());
            human!("   Files: {}", count(value, "files_count")?);
        }
        Commands::Unlock { .. } => {}
        Commands::Info { vault: Some(vault) } => {
            human!("📊 Vault info: {}", vault.display());
            human!("   Path: {}", vault.display());
            human!("   Version: {}", text(value, "version")?);
            human!(
                "   Status: {}",
                if value["unlocked"] == true {
                    "unlocked"
                } else {
                    "locked"
                }
            );
            crate::print_vault_format(&value["format"])?;
        }
        Commands::Status { json: true, .. } => {
            human!("{}", serde_json::to_string(value)?);
        }
        Commands::Status { vault, .. } => {
            human!("📊 Vault status: {}", vault.display());
            human!();
            human!("📁 Basics:");
            human!("   Path: {}", vault.display());
            human!("   Version: {}", text(value, "version")?);
            human!(
                "   Status: {}",
                if value["unlocked"] == true {
                    "✅ unlocked"
                } else {
                    "🔒 locked"
                }
            );
            human!();
            human!("📦 Features:");
            human!("   ✓ End-to-end encryption (XChaCha20-Poly1305)");
            human!("   ✓ Streaming reads and writes for large files");
            human!("   ✓ Automatic inline, packed or chunked storage");
            human!("   ✓ Content-defined chunking");
            human!("   ✓ Content-addressed encrypted objects");
            #[cfg(feature = "sync")]
            human!("   ✓ Encrypted object-directory sync (authenticated change log)");
            #[cfg(not(feature = "sync"))]
            human!("   - Object-directory sync is not enabled in this build");
            human!("   ✓ Per-file versioning");
            human!("   ✓ Soft delete and restore (retention per configuration)");
            human!();
            human!("📄 File Statistics:");
            let total = count(value, "files_count")?;
            human!("   Total: {total}");
            human!("   Files: {total}");
            if let Some(stores) = value["store_reclaimers"].as_array() {
                for store in stores {
                    human!(
                        "   Store {} reclaimer access: {}",
                        text(store, "store")?,
                        store["access"].as_str().unwrap_or("none")
                    );
                }
            }
            if let Some(blockers) = value["finality_blockers"].as_array() {
                for blocker in blockers {
                    human!(
                        "   Anchor blocked by {} ({}): {}",
                        text(blocker, "name")?,
                        text(blocker, "device")?,
                        text(blocker, "remedy")?
                    );
                }
            }
            if let Some(plans) = value["reclamation_plans"].as_array() {
                for plan in plans {
                    human!("{}", crate::reclamation_plan_line(plan));
                }
            }
            if let Some(writes) = value["abandoned_source_writes"].as_array() {
                for write in writes {
                    human!(
                        "   Writes from sequence {} depend on abandoned sources of {}; publishing is stopped.",
                        count(write, "first_sequence")?,
                        text(write, "device")?
                    );
                }
            }
            if let Some(head) = value["enrollment_anchor_pending"].as_str() {
                human!("   Receive-only until enrollment anchor {head} is admitted.");
            }
            if value["device_dormant"].as_bool() == Some(true) {
                human!("   This device is dormant; publishing is stopped until member return.");
            }
            if let Some(versions) = value["expired_during_dormancy"].as_array() {
                for version in versions {
                    human!(
                        "   Expired during dormancy: {} ({})",
                        text(version, "path")?,
                        text(version, "version_id")?
                    );
                }
            }
            if let Some(records) = value["not_carried_over"].as_array() {
                for record in records {
                    human!(
                        "   Not carried over: {} {}",
                        text(record, "kind")?,
                        text(record, "target")?
                    );
                }
            }
            if let Some(conflicts) = value["return_conflicts"].as_array() {
                for conflict in conflicts {
                    human!(
                        "   Return conflict: {} shows {}; {} remains available.",
                        text(conflict, "path")?,
                        text(conflict, "replayed_version_id")?,
                        text(conflict, "other_version_id")?
                    );
                }
            }
            human!();
            human!("✅ Status check complete");
        }
        Commands::SetUpRecoveryKey { .. } => {
            crate::print_recovery_key(&cipherfs::core::RecoveryKey::parse(text(
                value,
                "recovery_key_secret",
            )?)?);
        }
        Commands::Recovery { action } => match action {
            RecoveryAction::Rotate { .. } => crate::print_recovery_key(
                &cipherfs::core::RecoveryKey::parse(text(value, "recovery_key_secret")?)?,
            ),
            RecoveryAction::InitInfo { .. } => {
                human!("{}", serde_json::to_string_pretty(&value["init_info"])?)
            }
            _ => human!("{}", serde_json::to_string(value)?),
        },
        Commands::History {
            path,
            restore,
            history_cmd,
            ..
        } => match history_cmd {
            Some(HistoryAction::Purge { .. }) => proposal(value)?,
            None if restore.is_some() => {
                human!("✅ Restored as new version: {}", text(value, "version")?)
            }
            None => {
                print_history_entries(
                    array(value)?,
                    Some(path.as_deref().ok_or("Missing history path")?),
                )?;
            }
        },
        Commands::LocalOnly { .. } => {
            human!(
                "{}",
                serde_json::to_string(&json!({ "local_only_patterns": value["patterns"] }))?
            );
        }
        Commands::Policy { .. }
        | Commands::Retention {
            action: RetentionAction::Show { .. } | RetentionAction::Set { .. },
        } => {
            human!("{}", serde_json::to_string(value)?);
        }
        Commands::Retirements { action } => match action {
            RetirementsAction::Cancel { id, .. } => human!("retirement_id={id} state=cancelled"),
            RetirementsAction::List { .. } => {
                for retirement in array(value)? {
                    let state = match text(retirement, "state")? {
                        "pending" => "Pending",
                        "cancelled" => "Cancelled",
                        "effective" => "Effective",
                        _ => return Err("Invalid retirement state".into()),
                    };
                    let reason = match text(retirement, "reason")? {
                        "explicit" => "Explicit",
                        "policy" => "Policy",
                        _ => return Err("Invalid retirement reason".into()),
                    };
                    human!(
                        "retirement_id={} state={state} reason={reason} target_count={} pending_since_epoch_ms={} effect_epoch_ms={} local_drop_epoch_ms={} store_gc_epoch_ms={}",
                        text(retirement, "id")?,
                        retirement
                            .get("target_count")
                            .and_then(Value::as_u64)
                            .map_or_else(
                                || array(&retirement["targets"]).map(|items| items.len() as u64),
                                Ok
                            )?,
                        count(retirement, "pending_since_epoch_ms")?,
                        count(retirement, "effect_epoch_ms")?,
                        count(retirement, "local_drop_epoch_ms")?,
                        count(retirement, "store_gc_epoch_ms")?
                    );
                }
            }
        },
        Commands::Trash { trash_cmd } => match trash_cmd {
            TrashCommand::Purge { .. } => proposal(value)?,
            TrashCommand::Restore { .. } => {
                human!("✅ Restored {} file(s)", count(value, "restored_count")?);
                let skipped = count(value, "skipped_occupied_count")?;
                if skipped > 0 {
                    human!(
                        "   {skipped} files left in trash because their paths are taken by other files"
                    );
                }
            }
            TrashCommand::List { .. } => {
                let entries = array(&value["entries"])?;
                if entries.is_empty() {
                    human!("   (trash is empty)");
                }
                for entry in entries {
                    human!(
                        "   {} {}  {} file(s)  {} bytes  deleted at {}",
                        if entry["kind"] == "directory" {
                            "📁"
                        } else {
                            "📄"
                        },
                        text(entry, "path")?,
                        count(entry, "file_count")?,
                        count(entry, "size_bytes")?,
                        time(entry, "deleted_at_epoch_ms")?
                    );
                }
            }
        },
        Commands::Maintenance {
            maintenance_cmd: MaintenanceCommand::Check { vault, deep },
        } => {
            tracing::info!(deep = *deep, "Checking vault integrity");
            human!("   Vault: {}", vault.display());
            human!(
                "   Mode: {}",
                if *deep { "deep check" } else { "quick check" }
            );
            human!();
            let errors = array(&value["errors"])?;
            for error in errors {
                let path = text(error, "path")?;
                let code = text(error, "code")?;
                tracing::error!(
                    error_code = code,
                    file_path_secret = path,
                    "File failed integrity check"
                );
            }
            human!();
            if !errors.is_empty() {
                return Err(format!(
                    "Vault integrity check failed with {} problems",
                    errors.len()
                )
                .into());
            }
            human!("✅ Vault check complete, no problems found");
            human!("   Files checked: {}", count(value, "checked_files_count")?);
        }
        Commands::Export { target, .. } => {
            human!(
                "Exported {} complete file(s): {}",
                count(value, "files_count")?,
                target.display()
            );
        }
        Commands::Sync { sync_cmd } => sync(sync_cmd, value)?,
        Commands::Conflicts { action } => match action {
            ConflictsAction::Resolve { .. } => {
                human!("✅ Resolved as new version: {}", text(value, "version")?)
            }
            ConflictsAction::List { .. } => {
                for group in array(value)? {
                    let heads = array(&group["heads"])?;
                    human!(
                        "{}  {}  {} heads",
                        text(group, "path")?,
                        text(group, "kind")?,
                        heads.len()
                    );
                    for head in heads {
                        print_head(head)?;
                    }
                }
            }
            ConflictsAction::Show { version: None, .. } => {
                human!(
                    "{}  {} conflicts",
                    text(value, "path")?,
                    count(value, "conflict_count")?
                );
                for head in array(&value["heads"])? {
                    print_head(head)?;
                }
            }
            ConflictsAction::Show {
                version: Some(_), ..
            } => return Err("Head bodies use the streaming client".into()),
        },
        Commands::Pair {
            action: PairAction::Accept { .. },
        } => human!("✅ Joined device {}", text(value, "device")?),
        Commands::ResetPassword { vault } => {
            human!("✅ Local password reset: {}", vault.display())
        }
        _ => return Err("This command's presentation belongs to the streaming client".into()),
    }
    Ok(())
}

fn sync(command: &SyncCommand, value: &Value) -> Result {
    let report = &value["report"];
    match command {
        #[cfg(feature = "sync")]
        SyncCommand::Directory { store_dir, .. } => {
            human!("✅ Sync complete: {}", store_dir.display());
            human!(
                "   Uploaded index segments: {}",
                count(report, "uploaded_segments_count")?
            );
            human!(
                "   Uploaded content packs: {}",
                count(report, "uploaded_packs_count")?
            );
            human!(
                "   Uploaded size: {} bytes",
                count(report, "uploaded_size_bytes")?
            );
            human!(
                "   Applied index segments: {}",
                count(report, "applied_segments_count")?
            );
            human!(
                "   Pending next sync: {}",
                count(report, "pending_segments_count")?
            );
            if report["recovery_proof_deferred"] == true {
                human!(
                    "   Recovery proof exceeds the store's per-object limit; publication deferred. Content and index sync completed"
                );
            }
            let waiting = count(report, "waiting_for_content_segments_count")?;
            if waiting > 0 {
                human!("   Index segments not yet uploaded (missing content): {waiting}");
            }
            if report["staging_at_reserve"] == true {
                human!("   Reclamation deferred because staging is at its reserve");
            }
            human!(
                "   Fetched content units: {}",
                count(report, "fetched_units_count")?
            );
            let missing = count(report, "missing_units_count")?;
            if missing > 0 {
                human!("   Content units currently unavailable: {missing}");
            }
        }
        SyncCommand::S3 { .. } | SyncCommand::WebDav { .. } => {
            let mut output = serde_json::Map::new();
            for key in [
                "uploaded_segments_count",
                "uploaded_packs_count",
                "uploaded_size_bytes",
                "waiting_for_content_segments_count",
                "applied_segments_count",
                "pending_segments_count",
                "recovery_proof_deferred",
                "fetched_units_count",
                "missing_units_count",
            ] {
                output.insert(
                    key.into(),
                    report
                        .get(key)
                        .ok_or("Invalid owner S3 sync report")?
                        .clone(),
                );
            }
            output.insert(
                "staging_at_reserve".into(),
                serde_json::Value::Bool(report["staging_at_reserve"].as_bool().unwrap_or(false)),
            );
            human!("{}", serde_json::to_string(&output)?);
        }
        SyncCommand::P2P { mode, .. } if mode == "server" => {
            human!(
                "{}",
                serde_json::to_string(
                    report
                        .get("node_addr")
                        .ok_or("Missing owner peer address")?
                )?
            );
        }
        SyncCommand::P2P { .. } | SyncCommand::Connect { .. } => {
            if report["event"] == "p2p_sync_completed" {
                human!("{}", serde_json::to_string(report)?);
            } else {
                human!(
                    "{}",
                    serde_json::to_string(
                        &serde_json::json!({"event":"p2p_sync_completed","report":report})
                    )?
                );
            }
        }
    }
    Ok(())
}

/// Publish a public snapshot only after a successful operation that changes it.
/// Callers must not invoke this for read-only `recovery init-info`.
pub(crate) fn publish_init_info(vault_path: &Path, value: &Value) -> Result {
    let Some(value) = value.get("init_info") else {
        return Ok(());
    };
    let info: cipherfs::core::vault::InitInfo = serde_json::from_value(value.clone())?;
    let directory = fs::canonicalize(vault_path)?;
    let destination = directory.join("init-info.json");
    if let Ok(metadata) = fs::symlink_metadata(&destination) {
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err("Public init-info destination must be a regular file".into());
        }
        if metadata.permissions().readonly() {
            return Err("Public init-info destination is read-only".into());
        }
    }
    let bytes = crate::pairing_command::init_info_file_bytes(&info)?;
    agent_first_data::file::write_atomic(&destination, &bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_without_public_init_info_do_not_create_or_inspect_paths() -> Result {
        let root = tempfile::tempdir()?;
        let absent = root.path().join("not-a-vault");
        publish_init_info(
            &absent,
            &serde_json::json!({"op":"stores_list","stores":[]}),
        )?;
        assert!(!absent.exists());
        Ok(())
    }

    #[test]
    fn public_sidecar_refresh_works_while_vault_is_owned_and_preserves_read_only_destination()
    -> Result {
        let root = tempfile::tempdir()?;
        let path = root.path().join("vault");
        let vault = cipherfs::core::Vault::create(&path, "synthetic-output-test-password")?;
        vault.write_file("retained", b"synthetic retained body")?;
        let info = vault.init_info()?;
        let response = serde_json::json!({"init_info":info});
        publish_init_info(&path, &response)?;
        let destination = path.join("init-info.json");
        let before = fs::read(&destination)?;
        assert_eq!(
            serde_json::from_slice::<cipherfs::core::vault::InitInfo>(&before)?,
            vault.init_info()?
        );
        assert_eq!(vault.read_file("retained")?, b"synthetic retained body");
        let mut permissions = fs::metadata(&destination)?.permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&destination, permissions)?;
        assert!(publish_init_info(&path, &response).is_err());
        assert_eq!(fs::read(&destination)?, before);
        // Leave the private test tree removable on Windows too.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        {
            let mut permissions = fs::metadata(&destination)?.permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&destination, permissions)?;
        }
        drop(vault);
        Ok(())
    }
}

#[cfg(test)]
mod timestamp_contract_tests {
    #[test]
    fn timestamp_output_contract() {
        for (value, expected) in [
            (
                serde_json::json!("1970-01-01T01:00:00.123456789+01:00"),
                "1970-01-01 00:00:00",
            ),
            (
                serde_json::json!("1970-01-01T00:00:00Z"),
                "1970-01-01 00:00:00",
            ),
            (
                serde_json::json!("2016-12-31T23:59:60.5Z"),
                "2017-01-01 00:00:00",
            ),
            (
                serde_json::json!("9999-12-31T23:59:59.999Z"),
                "9999-12-31 23:59:59",
            ),
            (
                serde_json::json!(253_402_300_800_000_u64),
                "+10000-01-01 00:00:00",
            ),
            (serde_json::json!(u64::MAX), "unknown"),
        ] {
            assert_eq!(
                super::time(&serde_json::json!({ "at": value }), "at").unwrap(),
                expected
            );
        }
        assert!(
            super::time(
                &serde_json::json!({ "at": "1969-12-31T23:59:59.999Z" }),
                "at"
            )
            .is_err()
        );
    }
}
