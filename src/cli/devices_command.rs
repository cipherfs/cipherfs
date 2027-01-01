//! Device roles, pinned directories, configured stores and safe removal.

use cipherfs::core::{Role, Vault};
use clap::{Subcommand, ValueEnum};
use std::path::PathBuf;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn open(path: &std::path::Path) -> Result<Vault> {
    Ok(Vault::open(
        path,
        crate::resolve_password()?.expose_secret(),
    )?)
}

/// Device list
#[derive(Subcommand)]
pub enum DevicesAction {
    /// Revoke another device and start a random-key epoch
    Revoke {
        device: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Reissue reported missing epoch keys to a member
    RepairKeys {
        device: cipherfs::core::DeviceId,
        /// An epoch key the recipient already holds
        #[arg(long)]
        carrier: cipherfs::core::index::KeyEpoch,
        /// An epoch key the recipient needs, repeat for each missing epoch
        #[arg(long, required = true)]
        missing: Vec<cipherfs::core::index::KeyEpoch>,
        #[arg(long)]
        vault: PathBuf,
    },
    /// List vault devices, roles and synced positions
    List {
        #[arg(long)]
        vault: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum RoleArg {
    /// Keep content for all unretired versions
    Full,
    /// Keep only pinned directories and content that has been read
    Partial,
}

/// This device's role
#[derive(Subcommand)]
pub enum RoleAction {
    /// Show this device's role and read cache limit
    Show {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Set this device's role (published to the shared index)
    Set {
        role: RoleArg,
        /// Read cache limit for partial devices (bytes)
        #[arg(long)]
        read_cache_bytes: Option<u64>,
        #[arg(long)]
        vault: PathBuf,
    },
}

/// Pinned directories (partial devices fetch and keep their current content)
#[derive(Subcommand)]
pub enum PinAction {
    /// Pin a directory, including files added later
    Add {
        #[arg(long)]
        path: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Unpin; existing content is reclaimed under read cache rules
    Remove {
        #[arg(long)]
        path: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// List pinned directories
    List {
        #[arg(long)]
        vault: PathBuf,
    },
}

/// Stores configured on this device
#[derive(Subcommand)]
pub enum StoreAction {
    /// Inspect or convert directory volumes
    Volume {
        #[command(subcommand)]
        action: VolumeAction,
    },
    /// Add a store
    Add {
        /// Sequence shard width when creating an empty store (12 through 15)
        #[arg(long = "sequence-shard-digits", global = true)]
        sequence_shard_chars: Option<u64>,
        /// Hash shard width when creating an empty store (0 through 2)
        #[arg(long, global = true)]
        hash_shard_chars: Option<u64>,
        #[command(subcommand)]
        kind: StoreKind,
    },
    /// List stores with their object-name encoding
    List {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Show one store: location, object-name encoding and its cipherfs-store.json
    Show {
        /// Store ID (upper or lower case)
        id: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Probe delete denial on a random absent S3 key; fails if deletion is allowed
    CheckPermissions {
        #[arg(long)]
        id: String,
        #[arg(long)]
        vault: PathBuf,
        /// Probe writer (default) or reclaimer access.
        #[arg(long, default_value = "writer")]
        role: String,
    },
    /// Set or clear this device's reclaimer access.
    SetCredentials {
        #[arg(long)]
        id: String,
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        role: String,
        #[arg(long)]
        credential_source: Option<String>,
        #[arg(long)]
        credential_name: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    /// Preview or run one reclamation round.
    Reclaim {
        #[arg(long)]
        id: String,
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        apply: bool,
    },
    /// Report index containers that a wider container of the same author
    /// duplicates byte for byte; with --apply, delete them. Synchronization
    /// deletes them itself where the store permits; this command, run with
    /// credentials that may delete, clears what a refusing store kept.
    PruneIndex {
        #[arg(long)]
        id: String,
        #[arg(long)]
        vault: PathBuf,
        /// Delete the verified duplicates instead of only reporting them
        #[arg(long)]
        apply: bool,
    },
    /// Remove superseded checkpoint manifests and unreachable old data shards.
    PruneCheckpoints {
        #[arg(long)]
        id: String,
        #[arg(long)]
        vault: PathBuf,
        /// Keep objects younger than this many days (zero disables the grace period).
        #[arg(long, default_value_t = 7)]
        grace_days: u32,
        /// Delete instead of reporting a dry run
        #[arg(long)]
        apply: bool,
    },
    /// Remove a store (its objects are not deleted)
    Remove {
        /// Store ID (upper or lower case)
        #[arg(long)]
        id: String,
        #[arg(long)]
        vault: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum VolumeAction {
    /// Add an empty dedicated disk to an existing logical store
    Add {
        id: String,
        #[arg(long = "dir")]
        dir: PathBuf,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Copy and verify complete files before changing the replica count
    SetCopies {
        id: String,
        copies: u8,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Copy and verify retained files before detaching a disk; objects stay intact
    Drain {
        id: String,
        volume_id: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Omit an already drained disk from active topology; retain its objects
    Forget {
        id: String,
        volume_id: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Restore complete replicas from verified existing packs
    Repair {
        id: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Reconstruct only the encrypted derived placement map
    RebuildMap {
        id: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// List all configured disks, including absent and detached disks
    List {
        id: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Show one disk's descriptor
    Show {
        id: String,
        volume_id: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Convert an existing directory in place to a one-volume, one-copy group
    Convert {
        id: String,
        #[arg(long)]
        vault: PathBuf,
    },
}

impl VolumeAction {
    pub fn vault(&self) -> &std::path::Path {
        match self {
            Self::List { vault, .. }
            | Self::Show { vault, .. }
            | Self::Convert { vault, .. }
            | Self::Add { vault, .. }
            | Self::SetCopies { vault, .. }
            | Self::Drain { vault, .. }
            | Self::Forget { vault, .. }
            | Self::Repair { vault, .. }
            | Self::RebuildMap { vault, .. } => vault,
        }
    }
}

#[derive(Subcommand)]
pub enum StoreKind {
    /// Whole-file placement across dedicated directory volumes
    Volumes {
        /// Repeat once for each existing dedicated volume directory
        #[arg(long = "dir", required = true)]
        dirs: Vec<PathBuf>,
        #[arg(long = "copies-count", default_value_t = 2)]
        copies: u8,
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, default_value = "base32-crockford")]
        name_encoding: String,
    },
    /// WebDAV collection; Basic credentials are prompted privately, never argv.
    #[command(name = "webdav")]
    WebDav {
        #[arg(long)]
        endpoint_url: String,
        #[arg(long)]
        vault: PathBuf,
        /// Object-name encoding of a new store; fixed once the store exists
        #[arg(long, default_value = "base32-crockford")]
        name_encoding: String,
    },
    /// Local directory or cloud-drive sync folder
    Directory {
        /// Existing dedicated directory; must not be inside any vault directory
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        vault: PathBuf,
        /// Do not write the format spec, test vectors and reference decryptor to the store root
        #[arg(long)]
        no_format_files: bool,
        /// Confirm cloud upload before releasing local content
        #[arg(long)]
        cloud_folder: bool,
        /// Object-name encoding of a new store; fixed once the store exists
        #[arg(long, default_value = "base32-crockford")]
        name_encoding: String,
    },
    /// S3-compatible storage with an optional owner-configured credential reference
    S3 {
        #[arg(long)]
        bucket: String,
        #[arg(long, default_value = "us-east-1")]
        region: String,
        #[arg(long = "endpoint-url")]
        endpoint: Option<String>,
        #[arg(long)]
        prefix: Option<String>,
        /// Public source identity configured on the running owner
        #[arg(long, requires = "credential_name")]
        credential_source: Option<String>,
        #[arg(long, requires = "credential_source")]
        credential_name: Option<String>,
        #[arg(long)]
        vault: PathBuf,
        /// Object-name encoding of a new store; fixed once the store exists
        #[arg(long, default_value = "base32-crockford")]
        name_encoding: String,
    },
}

impl StoreKind {
    /// The requested object-name encoding; case-insensitive input.
    pub fn name_encoding(&self) -> Result<cipherfs::core::ObjectNameEncoding> {
        let (StoreKind::WebDav { name_encoding, .. }
        | StoreKind::Volumes { name_encoding, .. }
        | StoreKind::Directory { name_encoding, .. }
        | StoreKind::S3 { name_encoding, .. }) = self;
        Ok(cipherfs::core::ObjectNameEncoding::from_text_id(
            &name_encoding.to_ascii_lowercase(),
        )?)
    }
}

#[allow(dead_code)] // Store creation is disabled in CLI-only builds without sync.
fn requested_store_layout(
    sequence_shard_chars: Option<u64>,
    hash_shard_chars: Option<u64>,
) -> Result<Option<cipherfs::core::index::store_layout::StoreLayout>> {
    if sequence_shard_chars.is_none() && hash_shard_chars.is_none() {
        return Ok(None);
    }
    Ok(Some(
        cipherfs::core::index::store_layout::StoreLayout::new(
            sequence_shard_chars.unwrap_or(13),
            hash_shard_chars.unwrap_or(1),
        )
        .ok_or("Store shard widths are outside their supported ranges")?,
    ))
}

/// One line of `store list`: ID, encoding and location.
pub fn store_line(store: &cipherfs::core::storage::StoreConfig) -> String {
    format!(
        "{}  {}  {}  cloud_folder={}",
        store.id,
        store.name_encoding,
        store_location_label(&store.location),
        store.location.is_cloud_folder()
    )
}

/// A short, non-secret label for a store location.
pub fn store_location_label(location: &cipherfs::core::storage::StoreLocation) -> String {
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

/// `store show` output from the configuration and the descriptor state (JSON
/// of [`cipherfs::sync::StoreDescriptorStatus`]).
pub fn print_store_show(
    store: &cipherfs::core::storage::StoreConfig,
    descriptor: &serde_json::Value,
) -> Result<()> {
    report!("Store {}", store.id);
    report!("   Location: {}", store_location_label(&store.location));
    report!("   Name encoding: {}", store.name_encoding);
    report!("   Cloud folder: {}", store.location.is_cloud_folder());
    if let cipherfs::core::storage::StoreLocation::Volumes { volumes, copies } = &store.location {
        report!("   Required copies: {copies}");
        for volume in volumes {
            report!(
                "   Volume: {} online={} detached={}",
                volume.path.display(),
                volume.path.is_dir(),
                volume.detached
            );
        }
    }
    let state = descriptor["state"]
        .as_str()
        .ok_or("Invalid store descriptor state")?;
    let detail = match state {
        "valid" => format!(
            "valid (name_encoding {}, sequence_shard_chars {}, hash_shard_chars {})",
            descriptor["name_encoding"].as_str().unwrap_or("?"),
            descriptor["sequence_shard_chars"],
            descriptor["hash_shard_chars"]
        ),
        "absent" => "absent (written by the next synchronization)".into(),
        "foreign_vault" => "belongs to another vault".into(),
        "not_applicable" => "not applicable".into(),
        "invalid" | "unavailable" => format!(
            "{state}: {}",
            descriptor["reason"].as_str().unwrap_or("unknown")
        ),
        other => other.to_owned(),
    };
    report!("   cipherfs-store.json: {detail}");
    Ok(())
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Full => "full",
        Role::Partial => "partial",
    }
}

fn frontier_text(frontier: &[(cipherfs::core::DeviceId, u64)]) -> String {
    if frontier.is_empty() {
        return "-".into();
    }
    frontier
        .iter()
        .map(|(device, seq)| format!("{device}:{seq}"))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn devices(action: DevicesAction) -> Result<()> {
    let vault = match action {
        DevicesAction::List { vault } => vault,
        DevicesAction::Revoke { device, vault } => {
            let vault = open(&vault)?;
            let epoch = vault.revoke_device(
                cipherfs::core::normalize_id_input(&device).parse::<cipherfs::core::DeviceId>()?,
            )?;
            crate::pairing_command::write_init_info(&vault)?;
            report!("✅ Revoked device {device}; new epoch {epoch}");
            report!("rotate store credentials — rotate credentials for every store");
            return Ok(());
        }
        DevicesAction::RepairKeys {
            device,
            carrier,
            missing,
            vault,
        } => {
            let count =
                open(&vault)?.repair_reported_member_epoch_keys(device, carrier, &missing)?;
            report!("Published epoch key repairs for {count} receiving devices");
            return Ok(());
        }
    };
    let vault = open(&vault)?;
    let members = vault.list_devices()?;
    if crate::reporting::enabled() {
        let devices = members.iter().map(|device|serde_json::json!({
            "device": device.device.to_string(), "name":device.name, "role":role_name(device.role),
            "is_self":device.is_self,"revoked":device.revoked,"recovery_pending":device.recovery_pending,
            "catching_up":device.catching_up,"last_sync_epoch_ms":device.last_sync_ms,
            "index_frontier": device.index_frontier, "content_frontier":device.content_frontier
        })).collect::<Vec<_>>();
        crate::reporting::data(serde_json::json!(devices));
        return Ok(());
    }
    for device in members {
        let marker = if device.is_self { "*" } else { " " };
        let state = if device.revoked {
            " (revoked)"
        } else if device.recovery_pending {
            " (read-write; device management awaits sync confirmation from an existing device)"
        } else if device.catching_up {
            " (catching up)"
        } else {
            ""
        };
        let last = device
            .last_sync_ms
            .map_or_else(|| "never".to_owned(), crate::format_time_ms);
        report!(
            "{marker} {}  {}  {}{state}  last sync {last}  index {}  content {}",
            device.device,
            device.name,
            role_name(device.role),
            frontier_text(&device.index_frontier),
            frontier_text(&device.content_frontier),
        );
    }
    Ok(())
}

pub fn role(action: RoleAction) -> Result<()> {
    match action {
        RoleAction::Show { vault } => {
            let vault = open(&vault)?;
            let policy = vault.local_content_policy()?;
            if crate::reporting::enabled() {
                crate::reporting::data(
                    serde_json::json!({"role":role_name(vault.role()?),"read_cache_max_bytes":policy.read_cache_max_bytes}),
                );
                return Ok(());
            }
            report!("Role: {}", role_name(vault.role()?));
            report!("Read cache limit: {} bytes", policy.read_cache_max_bytes);
        }
        RoleAction::Set {
            role,
            read_cache_bytes,
            vault,
        } => {
            let vault = open(&vault)?;
            if let Some(bytes) = read_cache_bytes {
                let mut policy = vault.local_content_policy()?;
                policy.read_cache_max_bytes = bytes;
                vault.set_local_content_policy(&policy)?;
            }
            let role = match role {
                RoleArg::Full => Role::Full,
                RoleArg::Partial => Role::Partial,
            };
            vault.set_role(role)?;
            report!("✅ Role: {} (published on next sync)", role_name(role));
        }
    }
    Ok(())
}

pub fn pin(action: PinAction) -> Result<()> {
    match action {
        PinAction::Add { path, vault } => {
            open(&vault)?.pin_directory(&path)?;
            report!("📌 Pinned: {}", path.trim_matches('/'));
        }
        PinAction::Remove { path, vault } => {
            if open(&vault)?.unpin_directory(&path)? {
                report!("Unpinned: {}", path.trim_matches('/'));
            } else {
                return Err(format!("Not pinned: {path}").into());
            }
        }
        PinAction::List { vault } => {
            let directories = open(&vault)?.local_content_policy()?.pinned_directories;
            if crate::reporting::enabled() {
                crate::reporting::data(serde_json::json!({"pinned_directories":directories}));
                return Ok(());
            }
            for directory in directories {
                report!("{directory}");
            }
        }
    }
    Ok(())
}

/// Print versions only this device holds; fails when there are any.
pub fn safe_to_remove(vault: PathBuf) -> Result<()> {
    let vault = open(&vault)?;
    let versions = vault.only_local_versions()?;
    if versions.is_empty() {
        report!("✅ Safe to remove: no versions are held only by this device");
        return Ok(());
    }
    tracing::warn!(
        versions_count = versions.len(),
        "Versions are held only by this device"
    );
    for version in &versions {
        let info = vault.version_info(version)?;
        report!(
            "   {}  {}  {}  {} bytes",
            version,
            info.path,
            crate::format_time_ms(info.time_ms),
            info.size_bytes
        );
    }
    Err(format!(
        "{} versions are held only by this device; removing it will lose them",
        versions.len()
    )
    .into())
}

#[cfg(feature = "sync")]
pub fn store(action: StoreAction) -> Result<()> {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    match action {
        StoreAction::Volume { action } => {
            let vault = open(action.vault())?;
            match action {
                action @ (VolumeAction::Add { .. }
                | VolumeAction::SetCopies { .. }
                | VolumeAction::Drain { .. }
                | VolumeAction::Forget { .. }
                | VolumeAction::Repair { .. }
                | VolumeAction::RebuildMap { .. }) => {
                    let parse = |id: &str| {
                        cipherfs::core::normalize_id_input(id).parse::<cipherfs::core::StoreId>()
                    };
                    let report = match action {
                        VolumeAction::Add { id, dir, .. } => cipherfs::sync::volumes::add_volume(
                            &vault,
                            parse(&id)?,
                            cipherfs::core::storage::VolumeConfig::new(dir.canonicalize()?),
                        )?,
                        VolumeAction::SetCopies { id, copies, .. } => {
                            cipherfs::sync::volumes::set_volume_copies(&vault, parse(&id)?, copies)?
                        }
                        VolumeAction::Drain { id, volume_id, .. } => {
                            cipherfs::sync::volumes::drain_volume(
                                &vault,
                                parse(&id)?,
                                parse(&volume_id)?,
                            )?
                        }
                        VolumeAction::Forget { id, volume_id, .. } => {
                            cipherfs::sync::volumes::forget_detached_volume(
                                &vault,
                                parse(&id)?,
                                parse(&volume_id)?,
                            )?
                        }
                        VolumeAction::Repair { id, .. } => {
                            cipherfs::sync::volumes::repair_volume_store(&vault, parse(&id)?)?
                        }
                        VolumeAction::RebuildMap { id, .. } => {
                            cipherfs::sync::volumes::rebuild_volume_map(&vault, parse(&id)?)?
                        }
                        _ => unreachable!(),
                    };
                    crate::reporting::data(serde_json::to_value(&report)?);
                    crate::pairing_command::write_init_info(&vault)?;
                    if !report.complete {
                        return Err(
                            "Volume maintenance incomplete; see missing_paths in the report".into(),
                        );
                    }
                }
                VolumeAction::Convert { id, .. } => {
                    let id = cipherfs::core::normalize_id_input(&id).parse()?;
                    crate::reporting::data(serde_json::to_value(
                        &cipherfs::sync::volumes::convert_directory_store(&vault, id)?,
                    )?);
                    crate::pairing_command::write_init_info(&vault)?;
                }
                VolumeAction::List { id, .. } => {
                    let id = cipherfs::core::normalize_id_input(&id).parse()?;
                    crate::reporting::data(serde_json::to_value(
                        &cipherfs::sync::volumes::volume_status(&vault, id)?,
                    )?);
                }
                VolumeAction::Show { id, volume_id, .. } => {
                    let id = cipherfs::core::normalize_id_input(&id).parse()?;
                    let volume_id = cipherfs::core::normalize_id_input(&volume_id)
                        .parse::<cipherfs::core::StoreId>()?;
                    let status = cipherfs::sync::volumes::volume_status(&vault, id)?
                        .into_iter()
                        .find(|status| {
                            status
                                .descriptor
                                .as_ref()
                                .is_some_and(|descriptor| descriptor.volume_id == volume_id)
                        })
                        .ok_or("Volume is not online or not configured")?;
                    crate::reporting::data(serde_json::to_value(&status)?);
                }
            }
        }
        StoreAction::Add {
            sequence_shard_chars,
            hash_shard_chars,
            kind:
                StoreKind::Volumes {
                    dirs,
                    copies,
                    vault,
                    name_encoding,
                },
        } => {
            let opened = open(&vault)?;
            let volumes = dirs
                .into_iter()
                .map(|dir| {
                    std::fs::canonicalize(dir).map(cipherfs::core::storage::VolumeConfig::new)
                })
                .collect::<std::io::Result<Vec<_>>>()?;
            let encoding = cipherfs::core::ObjectNameEncoding::from_text_id(
                &name_encoding.to_ascii_lowercase(),
            )?;
            let config = cipherfs::sync::volumes::add_volume_store_with_layout(
                &opened,
                volumes,
                copies,
                encoding,
                requested_store_layout(sequence_shard_chars, hash_shard_chars)?,
            )?;
            for volume in match &config.location {
                StoreLocation::Volumes { volumes, .. } => volumes,
                _ => unreachable!(),
            } {
                cipherfs::sync::describe_directory_store(&volume.path)?;
            }
            crate::pairing_command::write_init_info(&opened)?;
            report!("✅ Added store {}", config.id);
        }
        StoreAction::Add {
            sequence_shard_chars,
            hash_shard_chars,
            kind:
                StoreKind::WebDav {
                    endpoint_url,
                    vault,
                    name_encoding,
                },
        } => {
            cipherfs::core::ObjectNameEncoding::from_text_id(&name_encoding.to_ascii_lowercase())?;
            #[cfg(feature = "webdav")]
            {
                cipherfs::core::storage::validate_webdav_endpoint(&endpoint_url)?;
                let opened = open(&vault)?;
                let owner = crate::credential_owner::OwnedCredentials::environment_default();
                let input = crate::credential_owner::prompt_webdav()?;
                let layout = requested_store_layout(sequence_shard_chars, hash_shard_chars)?;
                let registration = cipherfs::sync::prepare_webdav_store_registration(
                    &opened,
                    owner.context(),
                    endpoint_url,
                    input.credentials()?,
                )?;
                let descriptor_existed = registration.transport().read_descriptor()?.is_some();
                let id = registration.commit_with_layout(&opened, layout)?;
                if descriptor_existed && layout.is_some() {
                    tracing::warn!(
                        error_code = "ignored_shard_options",
                        "Store already has a descriptor, shard width options were ignored"
                    );
                }
                crate::pairing_command::write_init_info(&opened)?;
                report!("✅ Added store {id}");
            }
            #[cfg(not(feature = "webdav"))]
            {
                let _ = (endpoint_url, vault, sequence_shard_chars, hash_shard_chars);
                return Err("WebDAV stores require the webdav feature".into());
            }
        }
        StoreAction::Add {
            kind,
            sequence_shard_chars,
            hash_shard_chars,
        } => {
            let creation_layout = requested_store_layout(sequence_shard_chars, hash_shard_chars)?;
            if let StoreKind::S3 {
                credential_source: Some(_),
                ..
            } = &kind
            {
                return Err("Credential references require a running configured owner".into());
            }
            let name_encoding = kind.name_encoding()?;
            let mut describe = None;
            let (vault_path, mut location) = match kind {
                StoreKind::Volumes { .. } => {
                    unreachable!("Volume groups use their registration adapter")
                }
                StoreKind::WebDav { .. } => {
                    return Err("WebDAV registration requires its guarded adapter".into());
                }
                StoreKind::Directory {
                    dir,
                    vault,
                    no_format_files,
                    cloud_folder,
                    ..
                } => {
                    // Validates separation from vault directories.
                    crate::sync_directory_store(&vault, &dir)?;
                    let path = std::fs::canonicalize(&dir).map_err(|e| {
                        if cfg!(target_os = "macos")
                            && (e.kind() == std::io::ErrorKind::PermissionDenied
                                || e.raw_os_error() == Some(1))
                        {
                            Box::<dyn std::error::Error>::from(
                                cipherfs::sync::directory_authorization_message(),
                            )
                        } else {
                            Box::<dyn std::error::Error>::from(e)
                        }
                    })?;
                    cipherfs::sync::validate_directory_store_root(&path)?;
                    if !no_format_files {
                        describe = Some(path.clone());
                    }
                    (vault, StoreLocation::Directory { cloud_folder, path })
                }
                StoreKind::S3 {
                    bucket,
                    region,
                    endpoint,
                    prefix,
                    vault,
                    ..
                } => (
                    vault,
                    StoreLocation::S3 {
                        bucket,
                        region,
                        endpoint,
                        prefix,
                    },
                ),
            };
            cipherfs::sync::stores::detect_cloud_folder(&mut location);
            let vault = open(&vault_path)?;
            let credentials = crate::credential_owner::OwnedCredentials::environment_default();
            let store = cipherfs::sync::open_store_for_vault_with_credential_context(
                &vault,
                &location,
                None,
                credentials.context(),
            )?;
            let descriptor_existed = store.read_descriptor()?.is_some();
            let id = cipherfs::sync::VaultSyncEngine::new(&vault, store.as_ref())
                .with_creation_layout(creation_layout)
                .store_id()?;
            if descriptor_existed && creation_layout.is_some() {
                tracing::warn!(
                    error_code = "ignored_shard_options",
                    "Store already has a descriptor, shard width options were ignored"
                );
            }
            vault.add_store(StoreConfig {
                credential_ref: None,
                id,
                location,
                name_encoding,
                creation_layout: (!descriptor_existed).then_some(creation_layout).flatten(),
            })?;
            if let Some(path) = describe {
                cipherfs::sync::describe_directory_store(&path)?;
            }
            crate::pairing_command::write_init_info(&vault)?;
            report!("✅ Added store {id}");
        }
        StoreAction::List { vault } => {
            for store in open(&vault)?.stores()? {
                report!("{}", store_line(&store));
            }
        }
        StoreAction::Show { id, vault } => {
            let id = cipherfs::core::normalize_id_input(&id).parse::<cipherfs::core::StoreId>()?;
            let opened = open(&vault)?;
            let store = opened
                .stores()?
                .into_iter()
                .find(|store| store.id == id)
                .ok_or("Store is not configured")?;
            let credentials = crate::credential_owner::OwnedCredentials::environment_default();
            let status = match cipherfs::sync::open_store_for_vault_with_credential_context(
                &opened,
                &store.location,
                Some(store.id),
                credentials.context(),
            ) {
                Ok(transport) => {
                    cipherfs::sync::store_descriptor_status(opened.vault_id()?, transport.as_ref())
                }
                Err(error) => cipherfs::sync::StoreDescriptorStatus::Unavailable {
                    reason: error.to_string(),
                },
            };
            print_store_show(&store, &serde_json::to_value(status)?)?;
            report!(
                "   Reclaimer access: {}",
                opened
                    .store_reclaimer(&id)?
                    .as_ref()
                    .map_or("none", |setting| setting.access_kind())
            );
        }
        StoreAction::CheckPermissions { id, vault, role } => {
            let id = cipherfs::core::normalize_id_input(&id).parse::<cipherfs::core::StoreId>()?;
            let opened = open(&vault)?;
            let store = opened
                .stores()?
                .into_iter()
                .find(|store| store.id == id)
                .ok_or("Store is not configured")?;
            let credentials = crate::credential_owner::OwnedCredentials::environment_default();
            match role.as_str() {
                "writer" => {
                    let report = cipherfs::sync::check_store_writer_permissions(
                        &store,
                        credentials.context(),
                    )?;
                    report.require_writer()?;
                    crate::reporting::data(serde_json::to_value(&report)?);
                }
                "reclaimer" => {
                    let Some(cipherfs::core::vault::StoreReclaimer::Credential(reference)) =
                        opened.store_reclaimer(&id)?
                    else {
                        return Err("S3 reclaimer credentials are not configured".into());
                    };
                    let report = cipherfs::sync::check_store_reclaimer_permissions(
                        &store,
                        &reference,
                        credentials.context(),
                    )?;
                    report.require_reclaimer()?;
                    crate::reporting::data(serde_json::json!({"delete_allowed":true}));
                }
                _ => return Err("Role must be writer or reclaimer".into()),
            }
        }
        StoreAction::SetCredentials {
            id,
            vault,
            role,
            credential_source,
            credential_name,
            clear,
        } => {
            let id = cipherfs::core::normalize_id_input(&id).parse::<cipherfs::core::StoreId>()?;
            let opened = open(&vault)?;
            let store = opened
                .stores()?
                .into_iter()
                .find(|store| store.id == id)
                .ok_or("Store is not configured")?;
            cipherfs::sync::configure_store_reclaimer(
                &opened,
                &store,
                &role,
                credential_source,
                credential_name,
                clear,
            )?;
            report!("Reclaimer setting updated");
        }
        StoreAction::Reclaim { id, vault, apply } => {
            let id = cipherfs::core::normalize_id_input(&id).parse::<cipherfs::core::StoreId>()?;
            let opened = open(&vault)?;
            let store = opened
                .stores()?
                .into_iter()
                .find(|store| store.id == id)
                .ok_or("Store is not configured")?;
            let credentials = crate::credential_owner::OwnedCredentials::environment_default();
            let report =
                cipherfs::sync::reclaim_store(&store, credentials.context(), &opened, apply)?;
            crate::reporting::data(serde_json::to_value(&report.to_json())?);
        }
        StoreAction::PruneIndex { id, vault, apply } => {
            let id = cipherfs::core::normalize_id_input(&id).parse::<cipherfs::core::StoreId>()?;
            let opened = open(&vault)?;
            let store = opened
                .stores()?
                .into_iter()
                .find(|store| store.id == id)
                .ok_or("Store is not configured")?;
            let credentials = crate::credential_owner::OwnedCredentials::environment_default();
            let report =
                cipherfs::sync::prune_store_index(&store, credentials.context(), &opened, apply)?;
            crate::reporting::data(serde_json::to_value(&report)?);
        }
        StoreAction::PruneCheckpoints {
            id,
            vault,
            grace_days,
            apply,
        } => {
            let id = cipherfs::core::normalize_id_input(&id).parse::<cipherfs::core::StoreId>()?;
            let opened = open(&vault)?;
            let store = opened
                .stores()?
                .into_iter()
                .find(|store| store.id == id)
                .ok_or("Store is not configured")?;
            let credentials = crate::credential_owner::OwnedCredentials::environment_default();
            let report = cipherfs::sync::prune_store_checkpoints(
                &store,
                credentials.context(),
                &opened,
                apply,
                std::time::Duration::from_secs(u64::from(grace_days) * 24 * 60 * 60),
            )?;
            crate::reporting::data(serde_json::to_value(&report)?);
        }
        StoreAction::Remove { id, vault } => {
            let id = cipherfs::core::normalize_id_input(&id).parse::<cipherfs::core::StoreId>()?;
            let opened = open(&vault)?;
            if !opened.remove_store(&id)? {
                return Err(format!("Store {id} is not configured").into());
            }
            crate::pairing_command::write_init_info(&opened)?;
            report!("Removed store {id} (its objects were not deleted)");
        }
    }
    Ok(())
}

#[cfg(not(feature = "sync"))]
pub fn store(_action: StoreAction) -> Result<()> {
    Err("Stores require the sync feature".into())
}
