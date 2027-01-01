//! Opening the stores a vault has configured.
//!
//! A configured store is a folder or an S3-compatible bucket. S3
//! runtime credentials come from the owner CredentialContext. Openers without a
//! context select fresh ENV resolution; private values are never persisted.

use crate::sync::credentials::{CredentialContext, CredentialError, CredentialRequest};
use crate::sync::object_store::{
    DEFAULT_INDEX_CONTAINER_TARGET_BYTES, DirectoryObjectStore, Fetch, IndexAppendReport,
    IndexLayout, IndexTail, ObjectStore, ObjectStoreError, ObjectStoreLimits, ObjectStoreResult,
    PutResult,
};
use cipherfs::core::Vault;
use cipherfs::core::storage::{StoreConfig, StoreLocation};
use cipherfs::core::{ObjectName, StoreId};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Observed access for a random, absent key in the configured namespace. This
/// does not prove an account-wide IAM policy or version-deletion permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WriterPermissionReport {
    pub delete_denied: bool,
}

impl WriterPermissionReport {
    /// A writer must be unable to delete the probe key.
    pub fn require_writer(&self) -> Result<(), crate::diagnostics::OutcomeError> {
        if self.delete_denied {
            Ok(())
        } else {
            Err(crate::diagnostics::OutcomeError::WriterCanDelete)
        }
    }

    /// The separate reclaimer must have delete access.
    pub fn require_reclaimer(&self) -> Result<(), crate::diagnostics::OutcomeError> {
        if self.delete_denied {
            Err(crate::diagnostics::OutcomeError::ReclaimerCannotDelete)
        } else {
            Ok(())
        }
    }
}

/// Check one configured S3 location using the owner's current credentials.
pub fn check_store_writer_permissions(
    store: &StoreConfig,
    credentials: CredentialContext,
) -> ObjectStoreResult<WriterPermissionReport> {
    let credentials = reference_context(store, credentials)?;
    #[cfg(feature = "s3")]
    if matches!(store.location, StoreLocation::S3 { .. }) {
        return crate::sync::S3ObjectStore::new_with_credential_context(
            &store.location,
            Some(store.id),
            credentials,
            ObjectStoreLimits::default(),
        )?
        .check_writer_permissions();
    }
    let _ = (store, credentials);
    Err(ObjectStoreError::Unsupported(
        "Writer permission checks require an S3 store and the s3 feature",
    ))
}

/// Probe an absent random S3 key using the configured reclaimer reference.
pub fn check_store_reclaimer_permissions(
    store: &StoreConfig,
    reference: &cipherfs::core::storage::CredentialReference,
    credentials: CredentialContext,
) -> ObjectStoreResult<WriterPermissionReport> {
    #[cfg(feature = "s3")]
    if matches!(store.location, StoreLocation::S3 { .. }) {
        let request = CredentialRequest::new(Some(store.id), store.location.clone())?;
        let credentials = credentials.with_reclaimer_reference(request, reference.clone())?;
        return crate::sync::S3ObjectStore::new_with_credential_context(
            &store.location,
            Some(store.id),
            credentials,
            ObjectStoreLimits::default(),
        )?
        .check_writer_permissions();
    }
    let _ = (store, reference, credentials);
    Err(ObjectStoreError::Unsupported(
        "Reclaimer permission checks require an S3 store and the s3 feature",
    ))
}

/// What `store reclaim` did in one run and where the plans of the store stand.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreReclaimReport {
    /// The work of the round; everything is zero in a run without `apply`.
    pub gc: crate::sync::StoreGcReport,
    /// Every plan of the store an admitted anchor accepted, after the run.
    pub plans: Vec<cipherfs::core::vault::PlanStatus>,
}

impl StoreReclaimReport {
    /// The same plan fields as status, with the work of this round.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "plans": self.plans.iter().map(|plan| plan.to_json()).collect::<Vec<_>>(),
            "gc": {
                "deleted_packs": self.gc.deleted_packs,
                "deleted_bytes": self.gc.deleted_bytes,
                "refused_deletes": self.gc.refused_deletes.iter().map(|item| serde_json::json!({
                    "plan": blake3::Hash::from(item.plan).to_hex().to_string(),
                    "name": item.name, "error": item.error,
                })).collect::<Vec<_>>(),
                "published_completions": self.gc.published_completions,
                "published_plan": self.gc.published_plan.map(|plan| blake3::Hash::from(plan).to_hex().to_string()),
                "planned_packs": self.gc.planned_packs,
                "planned_bytes": self.gc.planned_bytes,
                "staging_at_reserve": self.gc.staging_at_reserve,
            }
        })
    }
}

/// Set or clear the local reclaimer through the shared CLI and API path.
pub fn configure_store_reclaimer(
    vault: &Vault,
    store: &StoreConfig,
    role: &str,
    source: Option<String>,
    name: Option<String>,
    clear: bool,
) -> cipherfs::core::Result<()> {
    use cipherfs::core::{Error, vault::StoreReclaimer};
    if role == "writer" {
        return Err(Error::InvalidConfig(
            "Writer credentials are configured with store add".into(),
        ));
    }
    if role != "reclaimer" {
        return Err(Error::InvalidConfig("Role must be reclaimer".into()));
    }
    let setting = if clear {
        if source.is_some() || name.is_some() {
            return Err(Error::InvalidConfig(
                "--clear cannot be combined with a credential reference".into(),
            ));
        }
        None
    } else {
        Some(match (&store.location, source, name) {
            (StoreLocation::Volumes { .. } | StoreLocation::Directory { .. }, None, None) => StoreReclaimer::SameAccess,
            (StoreLocation::S3 { .. } | StoreLocation::WebDav { .. }, Some(source), Some(name)) => StoreReclaimer::Credential(cipherfs::core::storage::CredentialReference { source, name }),
            _ => return Err(Error::InvalidConfig("Reclaimer access requires a credential source and name for S3 or WebDAV, or neither for a local directory or volume group".into())),
        })
    };
    vault.set_store_reclaimer(&store.id, setting)
}

/// One reclamation run on a configured store, as `store reclaim` performs it.
///
/// Without `apply` nothing is published, written to the store or deleted.
/// With `apply` the device must be the reclaimer of the store
/// (`Error::PermissionDenied` otherwise): one synchronization round runs in
/// which the device plans and executes, deleting with the access its
/// reclaimer setting names.
pub fn reclaim_store(
    store: &StoreConfig,
    credentials: CredentialContext,
    vault: &Vault,
    apply: bool,
) -> Result<StoreReclaimReport, crate::sync::SyncEngineError> {
    let gc = if apply {
        let setting = match vault.store_reclaimer(&store.id) {
            Ok(setting) => setting,
            Err(cipherfs::core::Error::NotFound(_)) => None,
            Err(error) => return Err(error.into()),
        };
        if setting.is_none() {
            return Err(cipherfs::core::Error::PermissionDenied(
                "This device is not the store's reclaimer".into(),
            )
            .into());
        }
        let opened = open_store_for_vault_with_credential_context(
            vault,
            &store.location,
            Some(store.id),
            credentials,
        )?;
        let source = super::content_source::store_content_source(vault, opened.clone())?;
        vault.add_content_source(source.clone())?;
        let result = crate::sync::VaultSyncEngine::new(vault, opened.as_ref())
            .with_creation_layout(store.creation_layout)
            .synchronize();
        vault.remove_content_source(&source)?;
        result?.gc
    } else {
        crate::sync::StoreGcReport::default()
    };
    let plans = vault
        .reclamation_status()?
        .into_iter()
        .filter(|plan| plan.store == store.id)
        .collect();
    Ok(StoreReclaimReport { gc, plans })
}

/// Remove index containers of a configured store that a wider container of the
/// same author duplicates; with `apply` false, only report them. The
/// credentials must permit deletion, which ordinary synchronization never needs.
pub fn prune_store_index(
    store: &StoreConfig,
    credentials: CredentialContext,
    vault: &Vault,
    apply: bool,
) -> ObjectStoreResult<crate::sync::IndexPruneReport> {
    let credentials = reference_context(store, credentials)?;
    let opened = open_store_with_credential_context(&store.location, Some(store.id), credentials)?;
    admit_prune_store(opened.as_ref(), store, vault)?;
    crate::sync::prune_index_containers(opened.as_ref(), apply)
}

/// Prune configured checkpoint objects with the owning vault's index keys.
pub fn prune_store_checkpoints(
    store: &StoreConfig,
    credentials: CredentialContext,
    vault: &Vault,
    apply: bool,
    grace: std::time::Duration,
) -> ObjectStoreResult<crate::sync::CheckpointPruneReport> {
    let credentials = reference_context(store, credentials)?;
    let opened = open_store_with_credential_context(&store.location, Some(store.id), credentials)?;
    admit_prune_store(opened.as_ref(), store, vault)?;
    crate::sync::prune_checkpoints_with_grace(opened.as_ref(), vault, apply, grace)
}

fn admit_prune_store(
    opened: &dyn ObjectStore,
    config: &StoreConfig,
    vault: &Vault,
) -> ObjectStoreResult<()> {
    let bytes = opened
        .read_descriptor()?
        .ok_or(ObjectStoreError::Integrity)?;
    let descriptor = cipherfs::core::format::StoreDescriptor::parse(&bytes)
        .map_err(|_| ObjectStoreError::Integrity)?;
    let vault_id = vault.vault_id().map_err(|_| ObjectStoreError::Integrity)?;
    if descriptor.vault_id != vault_id || descriptor.name_encoding != config.name_encoding {
        return Err(ObjectStoreError::Integrity);
    }
    let expected = ObjectName::Store(config.id).to_string();
    let page = opened.list("s/", None, 2)?;
    if page.next_after.is_some() || page.entries.len() != 1 || page.entries[0].name != expected {
        return Err(ObjectStoreError::Integrity);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod prune_admission_tests {
    use super::*;
    use cipherfs::core::index::VaultId;
    use std::collections::BTreeMap;

    fn contents(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn visit(root: &Path, directory: &Path, found: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    visit(root, &path, found);
                } else {
                    found.insert(
                        path.strip_prefix(root).unwrap().to_owned(),
                        std::fs::read(path).unwrap(),
                    );
                }
            }
        }
        let mut found = BTreeMap::new();
        visit(root, root, &mut found);
        found
    }

    #[test]
    fn reclaim_preview_is_read_only_and_apply_requires_a_setting() {
        use cipherfs::core::vault::StoreReclaimer;
        let scratch = tempfile::tempdir().unwrap();
        let vault = Vault::create(scratch.path().join("vault"), "password").unwrap();
        let path = scratch.path().join("store");
        let config = StoreConfig::new(
            StoreId([77; 16]),
            StoreLocation::Directory {
                path: path.clone(),
                cloud_folder: false,
            },
        );
        vault.add_store(config.clone()).unwrap();
        let credentials = || {
            CredentialContext::new(Arc::new(
                crate::sync::credentials::MemoryCredentialProvider::new(),
            ))
        };
        let before = vault.local_frontier().unwrap();
        let preview = reclaim_store(&config, credentials(), &vault, false).unwrap();
        assert_eq!(preview.gc, crate::sync::StoreGcReport::default());
        assert_eq!(vault.local_frontier().unwrap(), before);
        assert!(!path.exists());
        assert!(matches!(
            reclaim_store(&config, credentials(), &vault, true),
            Err(crate::sync::SyncEngineError::Core(
                cipherfs::core::Error::PermissionDenied(_)
            ))
        ));
        assert!(!path.exists());

        std::fs::create_dir(&path).unwrap();
        let directory = DirectoryObjectStore::open(&path, ObjectStoreLimits::default()).unwrap();
        let first = crate::sync::VaultSyncEngine::new(&vault, &directory);
        let actual_id = first.store_id().unwrap();
        vault.remove_store(&config.id).unwrap();
        let config = StoreConfig::new(actual_id, config.location);
        vault.add_store(config.clone()).unwrap();
        vault
            .set_store_reclaimer(&actual_id, Some(StoreReclaimer::SameAccess))
            .unwrap();
        first.synchronize().unwrap();
        let before = contents(&path);
        let frontier = vault.local_frontier().unwrap();
        let preview = reclaim_store(&config, credentials(), &vault, false).unwrap();
        assert_eq!(preview.gc, crate::sync::StoreGcReport::default());
        assert_eq!(contents(&path), before);
        assert_eq!(vault.local_frontier().unwrap(), frontier);
        let report = reclaim_store(&config, credentials(), &vault, true).unwrap();
        let next = reclaim_store(&config, credentials(), &vault, true).unwrap();
        assert_eq!(report.gc, next.gc);
        assert_eq!(report.plans, vault.reclamation_status().unwrap());
    }

    #[test]
    fn reclaimer_command_validates_roles_and_reference_arguments() {
        let scratch = tempfile::tempdir().unwrap();
        let vault = Vault::create(scratch.path().join("vault"), "password").unwrap();
        let config = StoreConfig::new(
            StoreId([44; 16]),
            StoreLocation::S3 {
                bucket: "temporary".into(),
                region: "test".into(),
                endpoint: None,
                prefix: None,
            },
        );
        vault.add_store(config.clone()).unwrap();
        let writer =
            configure_store_reclaimer(&vault, &config, "writer", None, None, false).unwrap_err();
        assert!(writer.to_string().contains("store add"));
        assert!(
            configure_store_reclaimer(
                &vault,
                &config,
                "reclaimer",
                Some("files".into()),
                None,
                false
            )
            .is_err()
        );
        assert!(
            configure_store_reclaimer(
                &vault,
                &config,
                "reclaimer",
                Some("files".into()),
                Some("name".into()),
                true
            )
            .is_err()
        );
        configure_store_reclaimer(
            &vault,
            &config,
            "reclaimer",
            Some("files".into()),
            Some("name".into()),
            false,
        )
        .unwrap();
        assert!(matches!(
            vault.store_reclaimer(&config.id).unwrap(),
            Some(cipherfs::core::vault::StoreReclaimer::Credential(_))
        ));
        configure_store_reclaimer(&vault, &config, "reclaimer", None, None, true).unwrap();
        assert_eq!(vault.store_reclaimer(&config.id).unwrap(), None);
    }

    #[test]
    fn configured_prune_rejects_foreign_or_damaged_identity_without_writes() {
        let scratch = tempfile::tempdir().unwrap();
        let vault = Vault::create(&scratch.path().join("vault"), "password").unwrap();
        let path = scratch.path().join("store");
        std::fs::create_dir(&path).unwrap();
        let directory = DirectoryObjectStore::open(&path, ObjectStoreLimits::default()).unwrap();
        crate::sync::VaultSyncEngine::new(&vault, &directory)
            .synchronize()
            .unwrap();
        let id = crate::sync::VaultSyncEngine::new(&vault, &directory)
            .store_id()
            .unwrap();
        let config = StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: path.clone(),
                cloud_folder: false,
            },
        );
        let original_descriptor = std::fs::read(path.join("cipherfs-store.json")).unwrap();
        for case in [
            "foreign",
            "wrong-store",
            "missing",
            "conflicting",
            "unsupported",
            "malformed",
        ] {
            std::fs::write(path.join("cipherfs-store.json"), &original_descriptor).unwrap();
            for entry in std::fs::read_dir(path.join("s")).unwrap() {
                std::fs::remove_file(entry.unwrap().path()).unwrap();
            }
            std::fs::write(path.join("s").join(id.to_string()), []).unwrap();
            match case {
                "foreign" => std::fs::write(
                    path.join("cipherfs-store.json"),
                    cipherfs::core::format::StoreDescriptor::new(
                        VaultId([9; 16]),
                        Default::default(),
                    )
                    .to_bytes(),
                )
                .unwrap(),
                "wrong-store" => {
                    std::fs::remove_file(path.join("s").join(id.to_string())).unwrap();
                    std::fs::write(path.join("s").join(StoreId([8; 16]).to_string()), []).unwrap();
                }
                "missing" => std::fs::remove_file(path.join("cipherfs-store.json")).unwrap(),
                "conflicting" => {
                    std::fs::write(path.join("s").join(StoreId([8; 16]).to_string()), []).unwrap()
                }
                "unsupported" => std::fs::write(
                    path.join("cipherfs-store.json"),
                    String::from_utf8(original_descriptor.clone())
                        .unwrap()
                        .replace("\"version\":1", "\"version\":2"),
                )
                .unwrap(),
                "malformed" => std::fs::write(path.join("cipherfs-store.json"), b"{").unwrap(),
                _ => unreachable!(),
            }
            let before = contents(&path);
            for apply in [false, true] {
                assert!(
                    prune_store_index(
                        &config,
                        CredentialContext::environment_default(),
                        &vault,
                        apply
                    )
                    .is_err(),
                    "{case}"
                );
                assert_eq!(contents(&path), before, "{case}");
                assert!(
                    prune_store_checkpoints(
                        &config,
                        CredentialContext::environment_default(),
                        &vault,
                        apply,
                        std::time::Duration::ZERO
                    )
                    .is_err(),
                    "{case}"
                );
                assert_eq!(contents(&path), before, "{case}");
            }
        }
    }
}

fn reference_context(
    config: &StoreConfig,
    credentials: CredentialContext,
) -> Result<CredentialContext, CredentialError> {
    match &config.credential_ref {
        Some(reference) => credentials.with_credential_reference(
            CredentialRequest::new(Some(config.id), config.location.clone())?,
            reference.clone(),
        ),
        None => Ok(credentials),
    }
}

/// A store a background synchronizer exchanges with.
#[derive(Clone)]
pub struct StoreTarget {
    /// Non-secret label for status reports.
    pub name: String,
    /// The store.
    pub store: Arc<dyn ObjectStore>,
    /// Layout requested if this configured store still lacks its descriptor.
    pub creation_layout: Option<cipherfs::core::index::store_layout::StoreLayout>,
}

impl std::fmt::Debug for StoreTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoreTarget")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A short, non-secret label for a store location.
pub fn store_label(location: &StoreLocation) -> String {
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

/// Apply conservative path/provider detection before saving a local location.
pub fn detect_cloud_folder(location: &mut StoreLocation) {
    location.detect_cloud_folder();
    if let StoreLocation::Directory { path, cloud_folder } = location {
        if !*cloud_folder {
            *cloud_folder = crate::sync::cloud_folder::is_cloud_item(path);
        }
    }
}

/// Validate public location metadata and reject a directory that overlaps a vault.
///
/// The directory must already exist. Canonical paths prevent a link alias
/// from bypassing the same separation rule used by the CLI.
pub fn validate_store_location(
    vault_path: &Path,
    location: &StoreLocation,
) -> ObjectStoreResult<()> {
    if let StoreLocation::Volumes { volumes, .. } = location {
        location
            .validate_volumes()
            .map_err(|_| ObjectStoreError::InvalidConfiguration("Invalid volume configuration"))?;
        let mut roots = Vec::new();
        for volume in volumes {
            // Missing disks are a supported degraded state. Existing roots must
            // obey directory-store isolation and may not alias another volume.
            if !volume.path.exists() {
                continue;
            }
            validate_store_location(
                vault_path,
                &StoreLocation::Directory {
                    path: volume.path.clone(),
                    cloud_folder: false,
                },
            )?;
            let root = std::fs::canonicalize(&volume.path)?;
            if roots
                .iter()
                .any(|other: &PathBuf| root.starts_with(other) || other.starts_with(&root))
            {
                return Err(ObjectStoreError::InvalidConfiguration(
                    "Volume roots must not overlap or alias each other",
                ));
            }
            crate::sync::validate_directory_store_root(&root).map_err(|_| {
                ObjectStoreError::InvalidConfiguration("Volume path exceeds the object path budget")
            })?;
            roots.push(root);
        }
    }
    if let StoreLocation::Directory { path, .. } = location {
        let vault_directory = std::fs::canonicalize(vault_path)
            .map_err(crate::sync::cloud_folder::directory_io_error)?;
        let store_directory =
            std::fs::canonicalize(path).map_err(crate::sync::cloud_folder::directory_io_error)?;
        if store_directory.starts_with(&vault_directory)
            || vault_directory.starts_with(&store_directory)
            || store_directory.ancestors().any(|directory| {
                std::fs::symlink_metadata(directory.join("metadata.redb")).is_ok()
                    || std::fs::symlink_metadata(directory.join("metadata.fjall")).is_ok()
                    || std::fs::symlink_metadata(directory.join("metadata.lmdb")).is_ok()
            })
        {
            return Err(ObjectStoreError::InvalidConfiguration(
                "Object directory must be separate from client vault directories",
            ));
        }
    }
    #[cfg(feature = "s3")]
    if matches!(location, StoreLocation::S3 { .. }) {
        crate::sync::s3_client::validate_s3_location(location)?;
    }
    if let StoreLocation::WebDav { endpoint_url } = location {
        cipherfs::core::storage::validate_webdav_endpoint(endpoint_url).map_err(|_| {
            ObjectStoreError::InvalidConfiguration("Invalid WebDAV public collection URL")
        })?;
    }
    Ok(())
}

/// Open a configured store after checking its separation from `vault`.
pub fn open_store_for_vault(
    vault: &Vault,
    location: &StoreLocation,
) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
    open_store_for_vault_with_credential_context(
        vault,
        location,
        None,
        CredentialContext::environment_default(),
    )
}

/// Open with the same context used by every configured and scoped transport.
pub fn open_store_for_vault_with_credential_context(
    vault: &Vault,
    location: &StoreLocation,
    store_id: Option<StoreId>,
    credentials: CredentialContext,
) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
    validate_store_location(&vault.info().path, location)?;
    if let Ok(device) = vault.device_id() {
        // Objects below this device's ID are its own uploads, which the
        // provider need not keep locally once confirmed.
        crate::sync::cloud_folder::release_note_own_device(&device);
    }
    let configurations = vault
        .stores()
        .map_err(|_| ObjectStoreError::Transport("Local store configuration unavailable"))?;
    let configured = configurations.iter().find(|config| match store_id {
        Some(id) => config.id == id,
        None => config.location == *location,
    });
    let credentials = if let Some(configured) = configured {
        if configured.location != *location {
            return Err(ObjectStoreError::InvalidConfiguration(
                "Configured store location mismatch",
            ));
        }
        if let Some(reference) = &configured.credential_ref {
            credentials.with_credential_reference(
                CredentialRequest::new(store_id, location.clone())?,
                reference.clone(),
            )?
        } else {
            credentials
        }
    } else {
        credentials
    };
    if let Some(config) = configured.filter(|_| {
        matches!(
            location,
            StoreLocation::Directory { .. } | StoreLocation::Volumes { .. }
        )
    }) {
        if matches!(location, StoreLocation::Volumes { .. }) {
            crate::sync::volumes::resume_forget_intent(vault, config.id).map_err(|_| {
                ObjectStoreError::InvalidConfiguration("Pending volume forget could not resume")
            })?;
        }
        let source = vault
            .volume_store_config_source()
            .map_err(|_| ObjectStoreError::Transport("Volume configuration source unavailable"))?;
        let vault_id = vault
            .vault_id()
            .map_err(|_| ObjectStoreError::Transport("Vault identity unavailable"))?;
        return Ok(Arc::new(crate::sync::volumes::LiveVolumeStore::new(
            config.id, vault_id, source,
        )?));
    }
    open_store_with_credential_context(location, store_id, credentials)
}

/// Write the self-describing files (format specification, public vectors and
/// reference decryptor) into a directory store's root. Store objects are not
/// touched; listing and collection ignore these names.
pub fn describe_directory_store(path: &std::path::Path) -> cipherfs::core::Result<()> {
    let map_error = |error| match error {
        cipherfs::core::Error::Io(io) => match crate::sync::cloud_folder::directory_io_error(io) {
            ObjectStoreError::Io(io) => cipherfs::core::Error::Io(io),
            other => cipherfs::core::Error::InvalidConfig(other.to_string()),
        },
        other => other,
    };
    std::fs::create_dir_all(path)
        .map_err(cipherfs::core::Error::from)
        .map_err(map_error)?;
    cipherfs::core::format::write_shared_description(path).map_err(map_error)?;
    cipherfs::core::storage::sync_directory(path)?;
    Ok(())
}

/// Open one store location.
pub fn open_store(location: &StoreLocation) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
    open_store_with_credential_context(location, None, CredentialContext::environment_default())
}

/// Open a location without adding fallback to the supplied owner context.
pub fn open_store_with_credential_context(
    location: &StoreLocation,
    store_id: Option<StoreId>,
    credentials: CredentialContext,
) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
    match location {
        StoreLocation::Volumes { .. } => Ok(Arc::new(
            crate::sync::volumes::VolumeGroupStore::open(location)?,
        )),
        #[cfg(feature = "webdav")]
        StoreLocation::WebDav { .. } => Ok(Arc::new(
            crate::sync::WebDavObjectStore::new_with_credential_context(
                crate::sync::WebDavLocation::from_store_location(location)?,
                store_id,
                credentials,
                crate::sync::WebDavTransportLimits::default(),
            )?,
        )),
        #[cfg(not(feature = "webdav"))]
        StoreLocation::WebDav { .. } => {
            let _ = (store_id, credentials);
            Err(ObjectStoreError::Unsupported(
                "WebDAV stores need the webdav feature",
            ))
        }
        StoreLocation::Directory { path, cloud_folder } => Ok(Arc::new(
            DirectoryObjectStore::open(path, ObjectStoreLimits::default())?
                .with_cloud_folder(*cloud_folder),
        )),
        #[cfg(feature = "s3")]
        StoreLocation::S3 { .. } => Ok(Arc::new(
            crate::sync::S3ObjectStore::new_with_credential_context(
                location,
                store_id,
                credentials,
                ObjectStoreLimits::default(),
            )?,
        )),
        #[cfg(not(feature = "s3"))]
        StoreLocation::S3 { .. } => {
            let _ = (store_id, credentials);
            Err(ObjectStoreError::Unsupported(
                "S3 stores need the s3 feature",
            ))
        }
    }
}

/// Open every store configured on `vault`. A store that cannot be opened
/// is skipped with a warning and reported in the second list.
pub fn configured_stores(
    vault: &Vault,
) -> cipherfs::core::Result<(Vec<StoreTarget>, Vec<(StoreConfig, ObjectStoreError)>)> {
    configured_stores_with_credential_context(vault, CredentialContext::environment_default())
}

/// Known stores carry their identity and complete unchanged location binding.
pub fn configured_stores_with_credential_context(
    vault: &Vault,
    credentials: CredentialContext,
) -> cipherfs::core::Result<(Vec<StoreTarget>, Vec<(StoreConfig, ObjectStoreError)>)> {
    let mut opened = Vec::new();
    let mut failed = Vec::new();
    for config in vault.stores()? {
        match open_store_for_vault_with_credential_context(
            vault,
            &config.location,
            Some(config.id),
            credentials.clone(),
        ) {
            Ok(store) => opened.push(StoreTarget {
                name: store_label(&config.location),
                store,
                creation_layout: config.creation_layout,
            }),
            Err(error) => {
                tracing::warn!(
                    error_code = "store_open_failed",
                    "A configured store cannot be opened"
                );
                failed.push((config, error));
            }
        }
    }
    Ok((opened, failed))
}

/// Keep temporarily unavailable stores in the background retry set. Invalid
/// configuration and unsupported features still fail before starting a service.
pub fn configured_background_stores(
    vault: &Vault,
) -> Result<Vec<StoreTarget>, crate::sync::SyncEngineError> {
    configured_background_stores_with_credential_context(
        vault,
        CredentialContext::environment_default(),
    )
}

/// On a Full, configure the store an exchange is about to use, as `store add`
/// does, unless this vault already has it. A Full keeps no content preparation
/// for a store it has not configured, so an exchange with one could not upload
/// content. A Partial keeps its stores as they are: it reads through a store
/// only once someone adds it.
pub fn configure_exchange_store(vault: &Vault, store: StoreConfig) -> cipherfs::core::Result<()> {
    if vault.role()? != cipherfs::core::Role::Full
        || vault.stores()?.iter().any(|config| config.id == store.id)
    {
        return Ok(());
    }
    vault.add_store(store)
}

/// Known identities retain their exact configured location binding.
pub fn store_id_for_location(
    vault: &Vault,
    location: &StoreLocation,
) -> cipherfs::core::Result<Option<StoreId>> {
    Ok(vault
        .stores()?
        .into_iter()
        .find(|store| &store.location == location)
        .map(|store| store.id))
}

/// Metadata authority for runtime injection, shared by every owning adapter.
pub fn configured_s3_location(
    vault: &Vault,
    store_id: StoreId,
) -> cipherfs::core::Result<StoreLocation> {
    let location = vault
        .stores()?
        .into_iter()
        .find(|store| store.id == store_id)
        .ok_or_else(|| {
            cipherfs::core::Error::InvalidConfig("Unknown configured store identity".into())
        })?
        .location;
    if !matches!(&location, StoreLocation::S3 { .. }) {
        return Err(cipherfs::core::Error::InvalidConfig(
            "Credential injection requires a configured S3 store".into(),
        ));
    }
    Ok(location)
}

/// Transient failures retry through the same context, never a captured value.
pub fn configured_background_stores_with_credential_context(
    vault: &Vault,
    credentials: CredentialContext,
) -> Result<Vec<StoreTarget>, crate::sync::SyncEngineError> {
    let (stores, failures) = configured_stores_with_credential_context(vault, credentials.clone())?;
    configured_background_stores_from_opened(vault, credentials, stores, failures)
}

/// Apply one shared deferral policy to an already opened configuration result.
/// Owner adapters can retain safe failure counts without resolving twice.
pub fn configured_background_stores_from_opened(
    vault: &Vault,
    credentials: CredentialContext,
    mut stores: Vec<StoreTarget>,
    failures: Vec<(StoreConfig, ObjectStoreError)>,
) -> Result<Vec<StoreTarget>, crate::sync::SyncEngineError> {
    for (config, error) in failures {
        match error {
            ObjectStoreError::Io(_)
            | ObjectStoreError::Transport(_)
            | ObjectStoreError::HttpStatus { .. }
            | ObjectStoreError::Credential(
                CredentialError::Missing | CredentialError::Unavailable | CredentialError::Expired,
            ) => {
                let credential_request = if matches!(&config.location, StoreLocation::S3 { .. }) {
                    Some(
                        CredentialRequest::new(Some(config.id), config.location.clone())
                            .map_err(ObjectStoreError::from)?,
                    )
                } else {
                    None
                };
                stores.push(StoreTarget {
                    name: store_label(&config.location),
                    creation_layout: config.creation_layout,
                    store: Arc::new(DeferredStore {
                        location: config.location,
                        credential_request,
                        store_id: config.id,
                        credentials: credentials.clone(),
                        vault_path: vault.info().path,
                        opened: Mutex::new(None),
                        cancelled: AtomicBool::new(false),
                    }),
                });
            }
            error => return Err(error.into()),
        }
    }
    Ok(stores)
}

struct DeferredStore {
    location: StoreLocation,
    credential_request: Option<CredentialRequest>,
    store_id: StoreId,
    credentials: CredentialContext,
    vault_path: PathBuf,
    opened: Mutex<Option<Arc<dyn ObjectStore>>>,
    cancelled: AtomicBool,
}

impl DeferredStore {
    fn resolve(&self) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
        if self.credentials.is_closed() {
            return Err(CredentialError::Cancelled.into());
        }
        if self.cancelled.load(Ordering::Acquire) {
            return Err(ObjectStoreError::Transport("configured store cancelled"));
        }
        let opened = self
            .opened
            .lock()
            .map_err(|_| {
                ObjectStoreError::Transport("configured store initialization lock failed")
            })?
            .clone();
        // Never hold the cache mutex while executing an application provider.
        let store = match opened {
            Some(store) => store,
            None => {
                validate_store_location(&self.vault_path, &self.location)?;
                let store_id = Some(self.store_id);
                let candidate = open_store_with_credential_context(
                    &self.location,
                    store_id,
                    self.credentials.clone(),
                )?;
                let mut opened = self.opened.lock().map_err(|_| {
                    ObjectStoreError::Transport("configured store initialization lock failed")
                })?;
                opened.get_or_insert(candidate).clone()
            }
        };
        // Check after publication and unlocking. Concurrent cancellation sees
        // the published transport or is covered here; sibling contexts stay live.
        if self.credentials.is_closed() {
            store.cancel_pending();
            return Err(CredentialError::Cancelled.into());
        }
        if self.cancelled.load(Ordering::Acquire) {
            store.cancel_pending();
            return Err(ObjectStoreError::Transport("configured store cancelled"));
        }
        Ok(store)
    }
}

impl ObjectStore for DeferredStore {
    fn reclaimer_transport(
        &self,
        reference: &cipherfs::core::storage::CredentialReference,
    ) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
        self.resolve()?.reclaimer_transport(reference)
    }
    fn layout(&self) -> ObjectStoreResult<cipherfs::core::index::store_layout::StoreLayout> {
        self.resolve()?.layout()
    }
    fn object_created_at(
        &self,
        name: &crate::sync::ObjectName,
    ) -> ObjectStoreResult<Option<std::time::SystemTime>> {
        self.resolve()?.object_created_at(name)
    }

    fn index_layout(&self) -> IndexLayout {
        self.resolve()
            .map_or(IndexLayout::Containers, |store| store.index_layout())
    }
    fn index_container_target_bytes(&self) -> u64 {
        self.resolve()
            .map_or(DEFAULT_INDEX_CONTAINER_TARGET_BYTES, |store| {
                store.index_container_target_bytes()
            })
    }
    fn index_appendable(&self) -> bool {
        self.resolve().is_ok_and(|store| store.index_appendable())
    }
    fn append_index(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        self.resolve()?
            .append_index(device, through_seq, return_start, segment)
    }
    fn append_index_after_checkpoint(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        compacted_through: u64,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        self.resolve()?.append_index_after_checkpoint(
            device,
            through_seq,
            return_start,
            compacted_through,
            segment,
        )
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<IndexTail>> {
        self.resolve()?.list_index_tails()
    }
    fn read_index_tail(&self, tail: &IndexTail) -> ObjectStoreResult<Fetch> {
        self.resolve()?.read_index_tail(tail)
    }
    fn prefetch_content(&self, name: &crate::sync::ObjectName) {
        if self.is_closed() {
            return;
        }
        let store = self
            .opened
            .try_lock()
            .ok()
            .and_then(|opened| opened.clone());
        if let Some(store) = store {
            store.prefetch_content(name);
        }
    }
    fn volume_store_id(&self) -> Option<cipherfs::core::StoreId> {
        match &self.location {
            StoreLocation::Volumes { .. } => Some(self.store_id),
            _ => None,
        }
    }
    fn online_volume_ids(&self) -> ObjectStoreResult<Option<Vec<cipherfs::core::StoreId>>> {
        self.resolve()?.online_volume_ids()
    }
    fn volume_copies(&self) -> ObjectStoreResult<Option<u8>> {
        self.resolve()?.volume_copies()
    }
    fn online_volume_paths(
        &self,
    ) -> ObjectStoreResult<Vec<(std::path::PathBuf, cipherfs::core::StoreId)>> {
        self.resolve()?.online_volume_paths()
    }
    fn reconcile_volume_metadata(&self) -> ObjectStoreResult<()> {
        self.resolve()?.reconcile_volume_metadata()
    }
    fn refresh_volume_topology(&self) -> ObjectStoreResult<()> {
        self.resolve()?.refresh_volume_topology()
    }
    fn prepare_file_placement(
        &self,
        file: cipherfs::core::FileId,
        units: &[([u8; 32], u32)],
        cached: Option<&cipherfs::core::RemotePackPlacement>,
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        self.resolve()?
            .prepare_file_placement(file, units, cached, locators)
    }
    fn find_complete_version_placement(
        &self,
        units: &[([u8; 32], u32)],
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        self.resolve()?
            .find_complete_version_placement(units, locators)
    }
    fn confirm_pack_placement(
        &self,
        name: &crate::sync::ObjectName,
        placement: &cipherfs::core::RemotePackPlacement,
    ) -> ObjectStoreResult<bool> {
        self.resolve()?.confirm_pack_placement(name, placement)
    }
    fn put_prepared_pack(
        &self,
        prepared: &cipherfs::core::PreparedRemotePack,
        placement: Option<&cipherfs::core::RemotePackPlacement>,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<PutResult> {
        self.resolve()?
            .put_prepared_pack(prepared, placement, payload)
    }

    fn limits(&self) -> ObjectStoreLimits {
        ObjectStoreLimits::default()
    }

    fn content_available(&self) -> bool {
        if self.cancelled.load(Ordering::Acquire) || self.credentials.is_closed() {
            return false;
        }
        self.opened
            .try_lock()
            .ok()
            .and_then(|opened| opened.clone())
            .is_some_and(|store| store.content_available())
    }

    fn is_closed(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || self.credentials.is_closed()
    }

    fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
        let opened = self
            .opened
            .try_lock()
            .ok()
            .and_then(|opened| opened.clone())
            .map(|store| store.scoped_transport().unwrap_or(store));
        Some(Arc::new(Self {
            location: self.location.clone(),
            credential_request: self.credential_request.clone(),
            store_id: self.store_id,
            credentials: self.credentials.clone(),
            vault_path: self.vault_path.clone(),
            opened: Mutex::new(opened),
            cancelled: AtomicBool::new(false),
        }))
    }

    fn cancel_pending(&self) {
        self.cancelled.store(true, Ordering::Release);
        let store = self
            .opened
            .try_lock()
            .ok()
            .and_then(|opened| opened.clone());
        if let Some(store) = store {
            store.cancel_pending();
        }
    }

    fn requires_upload_confirmation(&self) -> bool {
        self.location.is_cloud_folder()
            || (matches!(self.location, StoreLocation::Directory { .. })
                && self
                    .opened
                    .try_lock()
                    .ok()
                    .and_then(|opened| opened.clone())
                    // An unresolved directory may be a native cloud provider
                    // outside the detected roots. Lock contention or missing
                    // metadata must not bypass its confirmation barrier.
                    .is_none_or(|store| store.requires_upload_confirmation()))
    }
    fn uploads_confirmed(&self) -> ObjectStoreResult<bool> {
        self.resolve()?.uploads_confirmed()
    }
    fn upload_state(
        &self,
        target: crate::sync::object_store::UploadTarget<'_>,
    ) -> ObjectStoreResult<crate::sync::object_store::UploadState> {
        self.resolve()?.upload_state(target)
    }
    fn recreate_object(&self, name: &crate::sync::ObjectName) -> ObjectStoreResult<bool> {
        self.resolve()?.recreate_object(name)
    }

    fn put(
        &self,
        name: &crate::sync::ObjectName,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<crate::sync::PutResult> {
        self.resolve()?.put(name, payload)
    }

    fn get(&self, name: &crate::sync::ObjectName) -> ObjectStoreResult<crate::sync::Fetch> {
        self.resolve()?.get(name)
    }

    fn get_to_writer(
        &self,
        name: &crate::sync::ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.resolve()?.get_to_writer(name, output)
    }

    fn get_range(
        &self,
        name: &crate::sync::ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<crate::sync::Fetch> {
        self.resolve()?.get_range(name, offset_bytes, length_bytes)
    }

    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<crate::sync::ObjectPage> {
        self.resolve()?.list(prefix, after, page_size)
    }

    fn confirms_absent(&self, name: &crate::sync::ObjectName) -> ObjectStoreResult<bool> {
        self.resolve()?.confirms_absent(name)
    }
    fn delete(&self, name: &crate::sync::ObjectName) -> ObjectStoreResult<()> {
        self.resolve()?.delete(name)
    }
    fn delete_duplicate_index_container(
        &self,
        name: &crate::sync::ObjectName,
    ) -> ObjectStoreResult<()> {
        self.resolve()?.delete_duplicate_index_container(name)
    }

    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.resolve()?.read_descriptor()
    }

    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.resolve()?.create_descriptor(bytes)
    }

    fn supports_range(&self) -> bool {
        if matches!(&self.location, StoreLocation::WebDav { .. }) {
            return self
                .opened
                .try_lock()
                .ok()
                .and_then(|slot| slot.clone())
                .is_some_and(|store| store.supports_range());
        }
        // Preserve the existing Directory/S3 capability contract.
        true
    }
}

#[cfg(test)]
mod cloud_tests {
    use super::*;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn deferred_directory_cannot_bypass_confirmation_before_detection_or_during_contention() {
        let root = tempfile::tempdir().unwrap();
        let directory =
            DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap();
        let deferred = DeferredStore {
            location: StoreLocation::Directory {
                path: root.path().to_path_buf(),
                cloud_folder: false,
            },
            credential_request: None,
            store_id: StoreId::random(),
            credentials: CredentialContext::environment_default(),
            vault_path: root.path().join("unused-vault"),
            opened: Mutex::new(None),
            cancelled: AtomicBool::new(false),
        };
        assert!(deferred.requires_upload_confirmation());
        *deferred.opened.lock().unwrap() = Some(Arc::new(directory.clone()));
        assert!(!deferred.requires_upload_confirmation());
        let guard = deferred.opened.lock().unwrap();
        assert!(deferred.requires_upload_confirmation());
        drop(guard);
        assert!(!deferred.requires_upload_confirmation());
        *deferred.opened.lock().unwrap() = Some(Arc::new(directory.with_cloud_folder(true)));
        assert!(deferred.requires_upload_confirmation());
    }
}

/// Register every configured store as a content source of `vault`;
/// returns how many were registered.
pub fn register_configured_stores(vault: &Vault) -> cipherfs::core::Result<usize> {
    register_configured_stores_with_context(vault, CredentialContext::environment_default())
}

/// Register sources using the existing owner context, including later reads.
pub fn register_configured_stores_with_context(
    vault: &Vault,
    credentials: CredentialContext,
) -> cipherfs::core::Result<usize> {
    let (stores, _) = configured_stores_with_credential_context(vault, credentials)?;
    for target in &stores {
        crate::sync::register_store_content_source(vault, Arc::clone(&target.store))?;
    }
    Ok(stores.len())
}

/// Join a new device from every configured store's authenticated recovery envelopes.
pub fn join_with_recovery_key(
    path: impl AsRef<std::path::Path>,
    password: &str,
    name: impl Into<String>,
    init_info: &cipherfs::core::vault::InitInfo,
    recovery: &cipherfs::core::RecoveryKey,
) -> Result<Vault, crate::sync::SyncEngineError> {
    join_with_recovery_key_with_credential_context(
        path,
        password,
        name,
        init_info,
        recovery,
        CredentialContext::environment_default(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
}

/// The caller owns revocation. Every recovery/discovery/content phase uses
/// this same context; errors never revoke other users of the caller context.
/// Recovery envelopes may be carried as multipart artifacts. The same local
/// Core policy bounds envelope admission and the subsequent store exchange;
/// Core recovery/authority validation remains the only source of identity
/// and enrollment permission.
pub fn join_with_recovery_key_with_credential_context(
    path: impl AsRef<std::path::Path>,
    password: &str,
    name: impl Into<String>,
    init_info: &cipherfs::core::vault::InitInfo,
    recovery: &cipherfs::core::RecoveryKey,
    credentials: CredentialContext,
    logical: cipherfs::core::LogicalArtifactLimits,
) -> Result<Vault, crate::sync::SyncEngineError> {
    join_with_recovery_key_with_credential_context_and_maintenance(
        path,
        password,
        name,
        init_info,
        recovery,
        credentials,
        logical,
        crate::sync::StoreMaintenanceOptions::default(),
    )
}

/// Explicit experimental maintenance for this recovery exchange only.
#[allow(clippy::too_many_arguments)]
pub fn join_with_recovery_key_with_credential_context_and_maintenance(
    path: impl AsRef<std::path::Path>,
    password: &str,
    name: impl Into<String>,
    init_info: &cipherfs::core::vault::InitInfo,
    recovery: &cipherfs::core::RecoveryKey,
    credentials: CredentialContext,
    logical: cipherfs::core::LogicalArtifactLimits,
    maintenance: crate::sync::StoreMaintenanceOptions,
) -> Result<Vault, crate::sync::SyncEngineError> {
    join_with_recovery_anchor(
        path,
        password,
        name,
        init_info,
        recovery,
        credentials,
        logical,
        maintenance,
        None,
    )
}

/// Pin a verified branch when recovering from conflicting complete anchors.
#[allow(clippy::too_many_arguments)]
pub fn join_with_recovery_anchor(
    path: impl AsRef<std::path::Path>,
    password: &str,
    name: impl Into<String>,
    init_info: &cipherfs::core::vault::InitInfo,
    recovery: &cipherfs::core::RecoveryKey,
    credentials: CredentialContext,
    logical: cipherfs::core::LogicalArtifactLimits,
    maintenance: crate::sync::StoreMaintenanceOptions,
    selected: Option<[u8; 32]>,
) -> Result<Vault, crate::sync::SyncEngineError> {
    maintenance.validate()?;
    let destination = path.as_ref();
    if destination.file_name().is_none() {
        return Err(
            cipherfs::core::Error::InvalidConfig("Invalid recovery destination".into()).into(),
        );
    }
    match std::fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(cipherfs::core::Error::AlreadyExists(
                "Recovery destination already exists".into(),
            )
            .into());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(cipherfs::core::Error::from(error).into()),
    }
    recover_from_configured_stores(
        destination,
        password,
        name.into(),
        init_info,
        recovery,
        &credentials,
        logical,
        maintenance,
        selected,
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn join_with_recovery_key_with_clock(
    path: impl AsRef<std::path::Path>,
    password: &str,
    name: impl Into<String>,
    init_info: &cipherfs::core::vault::InitInfo,
    recovery: &cipherfs::core::RecoveryKey,
    clock: Arc<dyn cipherfs::core::Clock>,
) -> Result<Vault, crate::sync::SyncEngineError> {
    let destination = path.as_ref();
    if destination.file_name().is_none() {
        return Err(
            cipherfs::core::Error::InvalidConfig("Invalid recovery destination".into()).into(),
        );
    }
    match std::fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(cipherfs::core::Error::AlreadyExists(
                "Recovery destination already exists".into(),
            )
            .into());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(cipherfs::core::Error::from(error).into()),
    }
    recover_from_configured_stores(
        destination,
        password,
        name.into(),
        init_info,
        recovery,
        &CredentialContext::environment_default(),
        cipherfs::core::LogicalArtifactLimits::default(),
        crate::sync::StoreMaintenanceOptions::default(),
        None,
        Some(clock),
    )
}

fn open_recovery_stores(
    vault: &Vault,
    configured: &[StoreConfig],
    credentials: &CredentialContext,
) -> Result<Vec<Arc<dyn ObjectStore>>, crate::sync::SyncEngineError> {
    let mut stores = Vec::new();
    for config in configured {
        let store = open_store_for_vault_with_credential_context(
            vault,
            &config.location,
            Some(config.id),
            credentials.clone(),
        )?;
        crate::sync::register_store_content_source(vault, store.clone())?;
        stores.push(store);
    }
    Ok(stores)
}

pub(super) fn recovery_store_unavailable(error: &ObjectStoreError) -> bool {
    match error {
        ObjectStoreError::ContentUnavailable
        | ObjectStoreError::AuthorizationRequired { .. }
        | ObjectStoreError::Credential(_)
        | ObjectStoreError::Transport(_) => true,
        ObjectStoreError::HttpStatus { status_code } => {
            matches!(status_code, 401 | 403 | 404 | 408 | 429 | 500..=599)
        }
        ObjectStoreError::Io(error) => !matches!(
            error.kind(),
            std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput
        ),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn recover_from_configured_stores(
    destination: &Path,
    password: &str,
    name: String,
    init_info: &cipherfs::core::vault::InitInfo,
    recovery: &cipherfs::core::RecoveryKey,
    credentials: &CredentialContext,
    logical: cipherfs::core::LogicalArtifactLimits,
    maintenance: crate::sync::StoreMaintenanceOptions,
    selected: Option<[u8; 32]>,
    clock: Option<Arc<dyn cipherfs::core::Clock>>,
) -> Result<Vault, crate::sync::SyncEngineError> {
    let limits = logical;
    let mut objects = Vec::new();
    let mut envelope_origins = BTreeMap::<ObjectName, Vec<usize>>::new();
    let mut discovery_stores = Vec::new();
    let mut reachable = Vec::new();
    'stores: for config in &init_info.stores {
        let store = match open_store_with_credential_context(
            &config.location,
            Some(config.id),
            credentials.clone(),
        ) {
            Ok(store) => store,
            Err(error) if recovery_store_unavailable(&error) => {
                tracing::warn!(store = %config.id, %error, "Recovery store unavailable");
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        use crate::sync::stored_artifact::{ArtifactKind, StoredArtifactError, list_artifacts};
        let artifacts = match list_artifacts(store.as_ref(), ArtifactKind::Recovery, limits) {
            Ok(artifacts) => artifacts,
            Err(StoredArtifactError::Store(error @ ObjectStoreError::InvalidConfiguration(_))) => {
                if let Ok(Some(bytes)) = store.read_descriptor() {
                    cipherfs::core::format::StoreDescriptor::parse(&bytes)?;
                }
                return Err(error.into());
            }
            Err(StoredArtifactError::Store(error)) if recovery_store_unavailable(&error) => {
                tracing::warn!(store = %config.id, %error, "Recovery store unavailable");
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let mut candidates = Vec::new();
        for artifact in artifacts {
            let original = match artifact.read(store.as_ref(), limits) {
                Ok(original) => original,
                Err(StoredArtifactError::Incomplete) => continue,
                Err(StoredArtifactError::Store(error)) if recovery_store_unavailable(&error) => {
                    tracing::warn!(store = %config.id, %error, "Recovery store unavailable");
                    continue 'stores;
                }
                Err(error) => {
                    tracing::warn!(phase = "recovery_envelope_read", %error);
                    return Err(error.into());
                }
            };
            // Preserve the listed identity so Core can bind it to the signed epoch.
            candidates.push(original.into_core_candidate());
        }
        for (name, bytes) in candidates {
            let origins = envelope_origins.entry(name).or_default();
            if origins.is_empty() {
                objects.push((name, bytes));
            }
            origins.push(discovery_stores.len());
        }
        discovery_stores.push(store);
        reachable.push(config.clone());
    }
    if discovery_stores.is_empty() {
        return Err(cipherfs::core::Error::ContentUnavailable.into());
    }
    // Later recovery envelopes can depend on authority based on an admitted
    // anchor. Verify that history before trying the genesis-only proof.
    enum VerifiedAuthority {
        Archive(super::archive_store::RecoveryArchive),
        Log(cipherfs::core::vault::VerifiedRecoveryLog),
    }
    let mut checked_openings = BTreeMap::new();
    let mut has_opening = |name: ObjectName, opening, archive_store| {
        for &origin in envelope_origins.get(&name).into_iter().flatten() {
            if archive_store == Some(origin) {
                return Ok(true);
            }
            let found = match checked_openings.entry((origin, opening)) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    *entry.insert(super::archive_store::has_epoch_opening(
                        discovery_stores[origin].as_ref(),
                        opening,
                    )?)
                }
            };
            if found {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let recovery_started = std::time::Instant::now();
    let (archive, superseded_recovery_key) = super::archive_store::discover_recovery(
        &discovery_stores,
        init_info,
        recovery,
        &objects,
        logical,
        selected,
        &mut has_opening,
    )
    .inspect_err(|error| tracing::warn!(phase = "recovery_archive_discovery", %error))?;
    let authority = match archive {
        Some(archive) => VerifiedAuthority::Archive(archive),
        None => VerifiedAuthority::Log(
            cipherfs::core::vault::VerifiedRecoveryLog::read_with_envelope_origin(
                init_info,
                recovery,
                &objects,
                logical,
                |visit| super::archive_store::visit_reachable_suffix(&discovery_stores, &[], visit),
                |name, opening| match name {
                    Some(name) => has_opening(name, opening, None),
                    None => Ok(false),
                },
            )
            .map_err(|error| {
                if !matches!(
                    error,
                    cipherfs::core::Error::Unsupported(_)
                        | cipherfs::core::Error::UnsupportedFormat { .. }
                ) {
                    if let Some(format) = first_verified_archive_only_stop_notice(
                        &discovery_stores,
                        init_info,
                        recovery,
                        &objects,
                        logical,
                    ) {
                        return cipherfs::core::Error::UnsupportedFormat {
                            format,
                            supported: cipherfs::core::wire::LOCAL_MAX_FORMAT,
                        };
                    }
                    if let Some(unsupported) =
                        first_unsupported_recovery_object(&discovery_stores, &objects)
                    {
                        return unsupported;
                    }
                }
                if superseded_recovery_key
                    && cipherfs::core::vault::VerifiedRecoveryLog::needs_archive(&error)
                {
                    cipherfs::core::Error::InvalidPassword
                } else {
                    error
                }
            })?,
        ),
    };
    tracing::debug!(target: "cipherfs_measurement", phase = "proof_discovery", cumulative_ms = recovery_started.elapsed().as_millis(), "native recovery phase");
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(cipherfs::core::Error::from)?;
    let staging = tempfile::Builder::new()
        .prefix(".cipherfs-recovery-")
        .tempdir_in(parent)
        .map_err(cipherfs::core::Error::from)?;
    let path = staging.path().join("vault");
    let vault = match authority {
        VerifiedAuthority::Archive(archive) => Vault::join_with_verified_recovery_archive(
            &path,
            password,
            name,
            init_info,
            recovery,
            archive.authority,
            (&archive.manifest, &archive.carriers),
            logical,
            &mut |object| {
                super::archive_store::fetch(discovery_stores[archive.store_index].as_ref(), object)
            },
            clock.clone(),
        )?,
        VerifiedAuthority::Log(log) => log.complete_with_clock(
            &path,
            password,
            name,
            init_info,
            recovery,
            logical,
            true,
            clock.clone(),
        )?,
    };
    tracing::debug!(target: "cipherfs_measurement", phase = "vault_creation", cumulative_ms = recovery_started.elapsed().as_millis(), "native recovery phase");
    let stores = open_recovery_stores(&vault, &reachable, credentials)?;
    let mut paths = std::collections::BTreeMap::new();
    for store in &stores {
        let engine = crate::sync::VaultSyncEngine::new(&vault, store.as_ref())
            .with_maintenance_options(maintenance)
            .with_logical_artifact_limits(logical);
        let store_id = engine.store_id()?;
        engine
            .collect_recovery_paths(store_id, &mut paths)
            .inspect_err(|error| tracing::warn!(phase = "recovery_checkpoint_selection", %error))?;
    }
    if let Some(identity) =
        crate::core::vault::RecoveryPath::choose(paths.values().map(|(_, path)| path), selected)?
    {
        vault.select_staged_recovery_checkpoint(identity, paths[&identity].0)?;
    }
    tracing::debug!(target: "cipherfs_measurement", phase = "checkpoint_selection", cumulative_ms = recovery_started.elapsed().as_millis(), "native recovery phase");
    for _ in 0..64 {
        let mut caught_up = true;
        for (index, store) in stores.iter().enumerate() {
            // Finish only after the round has checked every configured store.
            let report = crate::sync::VaultSyncEngine::new(&vault, store.as_ref())
                .with_maintenance_options(maintenance)
                .with_logical_artifact_limits(logical)
                .synchronize_with_recovery_handoff(caught_up && index + 1 == stores.len())
                .inspect_err(|error| tracing::warn!(phase = "recovery_synchronization", %error))?;
            caught_up &= report.pending_segments == 0;
        }
        if !vault.store_recovery_handoff_pending()? {
            break;
        }
    }
    tracing::debug!(target: "cipherfs_measurement", phase = "sync_handoff", cumulative_ms = recovery_started.elapsed().as_millis(), "native recovery phase");
    if !vault.matches_current_recovery_key(recovery)? || !vault.is_member(&vault.device_id()?)? {
        // A deferred r/ proof can leave an older envelope visible. Normal
        // segment sync still discovers that its self-admission is stale.
        return Err(cipherfs::core::Error::InvalidPassword.into());
    }
    vault.require_enrollment_anchor()?;
    vault.close()?;
    super::index_tail::rename_index_tail(&path, destination)
        .map_err(cipherfs::core::Error::from)?;
    cipherfs::core::storage::sync_directory(parent).map_err(cipherfs::core::Error::from)?;
    let vault = match clock {
        Some(clock) => Vault::open_with_clock(destination, password, clock)?,
        None => Vault::open(destination, password)?,
    };
    open_recovery_stores(&vault, &reachable, credentials)?;
    Ok(vault)
}

/// Dedicated archive-only stop-notice check for cold recovery from stores that
/// retain only `{cipherfs-store.json, s/, u/ notice, covering r/, M_seal,
/// M_seal.authority_archive_pages, M_seal.anchor_archive_pages}` with all `i/`,
/// `p/`, and `catalogue_root` data shards deleted (`FORMAT.md §6.5 / §8 / §10`).
fn first_verified_archive_only_stop_notice(
    stores: &[Arc<dyn ObjectStore>],
    init_info: &cipherfs::core::vault::InitInfo,
    recovery: &cipherfs::core::RecoveryKey,
    envelopes: &[(ObjectName, Vec<u8>)],
    limits: cipherfs::core::LogicalArtifactLimits,
) -> Option<u32> {
    for store in stores {
        let mut notices = Vec::new();
        let mut after = None;
        loop {
            let Ok(page) = store.list("u/", after.as_deref(), 256) else {
                break;
            };
            for entry in page.entries {
                let Some(name @ ObjectName::FormatNotice { .. }) = ObjectName::parse(&entry.name)
                else {
                    continue;
                };
                if let Ok(Fetch::Found(wire)) = store.get(&name)
                    && name.matches_payload(&wire)
                {
                    notices.push(wire);
                }
            }
            match page.next_after {
                Some(next) if after.as_ref().is_none_or(|prev| prev < &next) => after = Some(next),
                _ => break,
            }
        }
        if notices.is_empty() {
            continue;
        }
        let mut after = None;
        loop {
            let Ok(page) = store.list("c/", after.as_deref(), 256) else {
                break;
            };
            for entry in page.entries {
                let Some(name @ ObjectName::Checkpoint { .. }) = ObjectName::parse(&entry.name)
                else {
                    continue;
                };
                let Ok(Fetch::Found(manifest_wire)) = store.get(&name) else {
                    continue;
                };
                if !name.matches_payload(&manifest_wire) {
                    continue;
                }
                for notice in &notices {
                    let mut fetch =
                        |object: ObjectName| super::archive_store::fetch(store.as_ref(), &object);
                    if let Ok(Some(format)) = Vault::check_cold_archive_only_stop_notice(
                        init_info,
                        recovery,
                        envelopes,
                        (name, &manifest_wire),
                        notice,
                        limits,
                        &mut fetch,
                    ) {
                        return Some(format);
                    }
                }
            }
            match page.next_after {
                Some(next) if after.as_ref().is_none_or(|prev| prev < &next) => after = Some(next),
                _ => break,
            }
        }
    }
    None
}

/// Prioritize `Error::Unsupported` / `Error::UnsupportedFormat` when a recovery
/// store contains `format > 1` or unknown-algorithm objects in `r/`, `c/`, `i/`,
/// or `cipherfs-store.json` that prevent opening any Format-1 recovery envelope
/// or genesis segment (`FORMAT.md §8, §10`).
fn first_unsupported_recovery_object(
    stores: &[Arc<dyn ObjectStore>],
    envelopes: &[(ObjectName, Vec<u8>)],
) -> Option<cipherfs::core::Error> {
    use cipherfs::core::Error;
    use cipherfs::core::format::signed_header;
    use cipherfs::core::index::container;

    let is_unsupported =
        |err: &Error| matches!(err, Error::Unsupported(_) | Error::UnsupportedFormat { .. });
    for (_, bytes) in envelopes {
        if let Err(err) = signed_header::parse_prefix(bytes, signed_header::RECOVERY_MAGIC)
            .and_then(|prefix| prefix.ensure_format_one())
            && is_unsupported(&err)
        {
            return Some(err);
        }
    }
    for store in stores {
        if let Ok(Some(bytes)) = store.read_descriptor()
            && let Err(err) = cipherfs::core::format::StoreDescriptor::parse(&bytes)
            && is_unsupported(&err)
        {
            return Some(err);
        }
        // Check c/ checkpoint manifests for format > 1 or unknown algorithm > 1.
        let mut after = None;
        loop {
            let Ok(page) = store.list("c/", after.as_deref(), 256) else {
                break;
            };
            for entry in page.entries {
                let Some(name @ ObjectName::Checkpoint { .. }) = ObjectName::parse(&entry.name)
                else {
                    continue;
                };
                if let Ok(Fetch::Found(wire)) = store.get(&name)
                    && name.matches_payload(&wire)
                {
                    if let Err(err) = signed_header::parse_epoch_header(
                        &wire,
                        signed_header::CHECKPOINT_MANIFEST_MAGIC,
                    ) && is_unsupported(&err)
                    {
                        return Some(err);
                    }
                }
            }
            match page.next_after {
                Some(next) if after.as_ref().is_none_or(|prev| prev < &next) => after = Some(next),
                _ => break,
            }
        }
        // Check i/ segment containers and single segments for format > 1 or unknown algorithm > 1.
        let mut after = None;
        loop {
            let Ok(page) = store.list("i/", after.as_deref(), 256) else {
                break;
            };
            for entry in page.entries {
                match ObjectName::parse(&entry.name) {
                    Some(name @ ObjectName::Segment { .. }) => {
                        if let Ok(Fetch::Found(wire)) = store.get(&name)
                            && name.matches_payload(&wire)
                            && let Err(err) = signed_header::parse_epoch_header(
                                &wire,
                                signed_header::SEGMENT_MAGIC,
                            )
                            && is_unsupported(&err)
                        {
                            return Some(err);
                        }
                    }
                    Some(name @ ObjectName::SegmentContainer { .. }) => {
                        if let Ok(Fetch::Found(wire)) = store.get(&name)
                            && name.matches_payload(&wire)
                        {
                            match container::decode_sealed(&wire) {
                                Ok(entries) => {
                                    for item in entries {
                                        let seg = &wire[item.offset..item.offset + item.len];
                                        if let Err(err) = signed_header::parse_epoch_header(
                                            seg,
                                            signed_header::SEGMENT_MAGIC,
                                        ) && is_unsupported(&err)
                                        {
                                            return Some(err);
                                        }
                                    }
                                }
                                Err(err) if is_unsupported(&err) => return Some(err),
                                Err(_) => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            match page.next_after {
                Some(next) if after.as_ref().is_none_or(|prev| prev < &next) => after = Some(next),
                _ => break,
            }
        }
    }
    None
}

#[cfg(feature = "webdav")]
pub fn configured_webdav_location(
    vault: &Vault,
    store_id: StoreId,
) -> cipherfs::core::Result<crate::sync::WebDavLocation> {
    let location = vault
        .stores()?
        .into_iter()
        .find(|store| store.id == store_id)
        .ok_or_else(|| {
            cipherfs::core::Error::InvalidConfig("Unknown configured store identity".into())
        })?
        .location;
    crate::sync::WebDavLocation::from_store_location(&location).map_err(|_| {
        cipherfs::core::Error::InvalidConfig(
            "Credential injection requires a configured WebDAV store".into(),
        )
    })
}

/// One bootstrap scope. Adapters may register transport cancellation before network I/O.
#[cfg(feature = "webdav")]
pub struct WebDavStoreRegistration {
    owner: CredentialContext,
    scope: CredentialContext,
    location: crate::sync::WebDavLocation,
    store: Arc<dyn ObjectStore>,
}
#[cfg(feature = "webdav")]
impl WebDavStoreRegistration {
    pub fn transport(&self) -> Arc<dyn ObjectStore> {
        self.store.clone()
    }
    pub fn commit(self, vault: &Vault) -> Result<StoreId, crate::sync::SyncEngineError> {
        self.commit_with_layout(vault, None)
    }
    pub fn commit_with_layout(
        self,
        vault: &Vault,
        creation_layout: Option<cipherfs::core::index::store_layout::StoreLayout>,
    ) -> Result<StoreId, crate::sync::SyncEngineError> {
        let descriptor_existed = self.store.read_descriptor()?.is_some();
        let id = crate::sync::VaultSyncEngine::new(vault, self.store.as_ref())
            .with_creation_layout(creation_layout)
            .store_id()?;
        let credentials = self
            .scope
            .resolve_webdav(&crate::sync::WebDavCredentialRequest::new(
                Some(id),
                self.location.clone(),
            ))
            .map_err(ObjectStoreError::from)?;
        if self.owner.is_closed() {
            return Err(ObjectStoreError::from(CredentialError::Cancelled).into());
        }
        vault.add_store(StoreConfig {
            creation_layout: if descriptor_existed {
                None
            } else {
                creation_layout
            },
            name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
            credential_ref: None,
            id,
            location: self.location.store_location(),
        })?;
        self.owner
            .set_webdav_credentials(id, self.location, credentials)
            .map_err(ObjectStoreError::from)?;
        Ok(id)
    }
}
#[cfg(feature = "webdav")]
pub fn prepare_webdav_store_registration(
    vault: &Vault,
    context: CredentialContext,
    endpoint_url: String,
    credentials: crate::sync::WebDavCredentials,
) -> ObjectStoreResult<WebDavStoreRegistration> {
    let location = crate::sync::WebDavLocation::new(endpoint_url)?;
    validate_store_location(&vault.info().path, &location.store_location())?;
    let scope = context.with_static_webdav_credentials_override(
        crate::sync::WebDavCredentialRequest::new(None, location.clone()),
        credentials,
    )?;
    let store = open_store_for_vault_with_credential_context(
        vault,
        &location.store_location(),
        None,
        scope.clone(),
    )?;
    Ok(WebDavStoreRegistration {
        owner: context,
        scope,
        location,
        store,
    })
}
#[cfg(feature = "webdav")]
pub fn add_webdav_store_with_credentials(
    vault: &Vault,
    context: CredentialContext,
    endpoint_url: String,
    credentials: crate::sync::WebDavCredentials,
) -> Result<StoreId, crate::sync::SyncEngineError> {
    prepare_webdav_store_registration(vault, context, endpoint_url, credentials)?.commit(vault)
}

#[cfg(feature = "webdav")]
pub fn add_webdav_store_with_credentials_and_layout(
    vault: &Vault,
    context: CredentialContext,
    endpoint_url: String,
    credentials: crate::sync::WebDavCredentials,
    creation_layout: Option<cipherfs::core::index::store_layout::StoreLayout>,
) -> Result<StoreId, crate::sync::SyncEngineError> {
    prepare_webdav_store_registration(vault, context, endpoint_url, credentials)?
        .commit_with_layout(vault, creation_layout)
}
