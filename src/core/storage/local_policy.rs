//! Encrypted device-local content choices, peer routes and store
//! configuration; never synchronized.

use super::metadata_store::{MetadataStore, Table, TxRead};
use crate::core::index::StoreId;
use crate::core::wire::{WireValue, decode_message, metadata_generated as mpb};
use crate::core::{Error, Result};
use prost::Message;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const POLICY_IDENTITY: &str = crate::core::format::labels::LOCAL_CONTENT_POLICY_SETTING;
const SYNC_PEERS_IDENTITY: &str = crate::core::format::labels::LOCAL_SYNC_PEERS_SETTING;
const VOLUME_STORES_IDENTITY: &str = crate::core::format::labels::LOCAL_STORES_SETTING;
const LOCAL_ONLY_IDENTITY: &str = crate::core::format::labels::LOCAL_ONLY_PATTERNS_SETTING;
const MAX_POLICY_SIZE_BYTES: usize = 1024 * 1024;
const MAX_SYNC_PEERS: usize = 64;
const MAX_SYNC_PEER_BYTES: usize = 8 * 1024;
const MAX_STORES: usize = 32;

/// Default read-cache budget of a partial device.
pub const DEFAULT_READ_CACHE_MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// This device's content choices. Only partial devices use them: a full
/// device keeps all unretired content regardless.
///
/// Pinned directories cover future descendants. These choices describe this
/// device only and never enter the shared index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalContentPolicy {
    /// Directories whose current content a partial device fetches and keeps.
    pub pinned_directories: Vec<String>,
    /// Budget for content a partial device keeps after reading it; least
    /// recently used content beyond it is evicted.
    pub read_cache_max_bytes: u64,
}

impl Default for LocalContentPolicy {
    fn default() -> Self {
        Self {
            pinned_directories: Vec::new(),
            read_cache_max_bytes: DEFAULT_READ_CACHE_MAX_BYTES,
        }
    }
}

impl LocalContentPolicy {
    /// Validate rules before changing persisted local policy.
    pub fn validate(&self) -> Result<()> {
        for path in &self.pinned_directories {
            validate_rule_path(path)?;
        }
        let encoded = serde_json::to_vec(self)
            .map_err(|_| Error::InvalidConfig("Invalid local content policy".into()))?;
        if encoded.len() > MAX_POLICY_SIZE_BYTES {
            return Err(Error::InvalidConfig(
                "Local content policy exceeds the size limit".into(),
            ));
        }
        Ok(())
    }

    /// Whether `path` lies below a pinned directory (`docs` pins `docs/…`,
    /// not `docs-other`).
    pub fn is_pinned(&self, path: &str) -> bool {
        self.pinned_directories.iter().any(|directory| {
            path.strip_prefix(directory.as_str())
                .is_some_and(|suffix| suffix.starts_with('/'))
        })
    }

    /// Pin a directory, including files created beneath it later.
    pub fn pin(&mut self, directory: &str) -> Result<()> {
        let directory = directory.trim_matches('/');
        validate_rule_path(directory)?;
        if !self.pinned_directories.iter().any(|rule| rule == directory) {
            self.pinned_directories.push(directory.to_owned());
            self.pinned_directories.sort();
        }
        Ok(())
    }

    /// Unpin a directory; returns whether it was pinned. Content stays until
    /// evicted.
    pub fn unpin(&mut self, directory: &str) -> bool {
        let directory = directory.trim_matches('/');
        let before = self.pinned_directories.len();
        self.pinned_directories.retain(|rule| rule != directory);
        before != self.pinned_directories.len()
    }
}

fn validate_rule_path(path: &str) -> Result<()> {
    crate::core::index::validate_path(path).map_err(|_| {
        Error::InvalidConfig("Pinned directories must be canonical vault paths".into())
    })
}

/// Public location metadata only; runtime credentials are never persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StoreLocation {
    /// Device-local group of whole-file directory volumes.
    Volumes {
        /// One to 64 distinct volume roots.
        volumes: Vec<VolumeConfig>,
        /// Required complete copies of each file.
        copies: u8,
    },
    /// A WebDAV collection using runtime Basic credentials.
    #[serde(rename = "webdav")]
    WebDav {
        /// Public collection URL, without userinfo, query or fragment.
        endpoint_url: String,
    },
    /// A local or cloud-synced folder.
    Directory {
        /// Absolute folder path.
        path: std::path::PathBuf,
        /// Require cloud upload confirmation before acknowledging stored content.
        #[serde(default)]
        cloud_folder: bool,
    },
    /// An S3-compatible bucket.
    S3 {
        /// Bucket name.
        bucket: String,
        /// Region.
        region: String,
        /// Endpoint URL for S3-compatible services.
        #[serde(rename = "endpoint_url")]
        endpoint: Option<String>,
        /// Key prefix inside the bucket.
        prefix: Option<String>,
    },
}

/// One directory volume; identities are read from its volume descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeConfig {
    /// Absolute directory path.
    pub path: std::path::PathBuf,
    /// Excluded from new writes after a completed drain.
    #[serde(default)]
    pub detached: bool,
}

impl VolumeConfig {
    /// An attached volume with real filesystem capacity.
    pub fn new(path: std::path::PathBuf) -> Self {
        Self {
            path,
            detached: false,
        }
    }
}

fn is_cloud_storage_path(path: &std::path::Path, home: &std::path::Path) -> bool {
    path.starts_with(home.join("Library/CloudStorage"))
}

impl StoreLocation {
    pub(crate) fn has_sole_write_volume(&self) -> bool {
        matches!(
            self,
            Self::Volumes { volumes, copies: 1 }
                if volumes.iter().filter(|volume| !volume.detached).count() == 1
        )
    }

    /// Validate device-local volume bounds without requiring every disk online.
    pub fn validate_volumes(&self) -> Result<()> {
        if let Self::Volumes { volumes, copies } = self {
            if volumes.is_empty()
                || volumes.len() > 64
                || *copies == 0
                || usize::from(*copies) > volumes.iter().filter(|volume| !volume.detached).count()
            {
                return Err(Error::InvalidConfig(
                    "Configure 1..64 volumes and copies between 1 and the attached volume count"
                        .into(),
                ));
            }
            for (position, volume) in volumes.iter().enumerate() {
                if !volume.path.is_absolute()
                    || volume.path.to_str().is_none()
                    || volumes[..position]
                        .iter()
                        .any(|other| other.path == volume.path)
                {
                    return Err(Error::InvalidConfig(
                        "Volume roots must be distinct absolute UTF-8 paths".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Detect File Provider folders and known Windows OneDrive roots. Explicit
    /// cloud-folder requests are never disabled by automatic detection.
    pub fn detect_cloud_folder(&mut self) {
        if let Self::Directory { path, cloud_folder } = self {
            let canonical = std::fs::canonicalize(&*path).ok();
            let path = canonical.as_deref().unwrap_or(path);
            let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
            if let Some(home) = home {
                *cloud_folder |= is_cloud_storage_path(path, std::path::Path::new(&home));
            }
            #[cfg(windows)]
            for variable in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
                if let Some(root) = std::env::var_os(variable).filter(|root| !root.is_empty()) {
                    *cloud_folder |= path.starts_with(root);
                }
            }
        }
    }

    /// Whether this location requires a confirmed cloud copy.
    pub fn is_cloud_folder(&self) -> bool {
        matches!(
            self,
            Self::Directory {
                cloud_folder: true,
                ..
            }
        )
    }
}

/// One configured store of this device.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    /// The store's identity (its `s/<id>` marker).
    pub id: StoreId,
    /// Where it lives.
    pub location: StoreLocation,
    /// A public reference to external credentials, resolved by the local owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<super::CredentialReference>,
    /// Registered encoding of the store's object names, fixed at creation.
    #[serde(default)]
    pub name_encoding: crate::core::ObjectNameEncoding,
    /// Layout requested only when this device creates an absent descriptor.
    #[serde(skip)]
    pub creation_layout: Option<crate::core::index::store_layout::StoreLayout>,
}
impl StoreConfig {
    /// A configuration with the current object-name encoding and no
    /// credential reference.
    pub fn new(id: StoreId, mut location: StoreLocation) -> Self {
        location.detect_cloud_folder();
        Self {
            id,
            location,
            credential_ref: None,
            name_encoding: crate::core::ObjectNameEncoding::CURRENT,
            creation_layout: None,
        }
    }
}
impl std::fmt::Debug for StoreConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoreConfig")
            .field("id", &self.id)
            .field("has_credential_reference", &self.credential_ref.is_some())
            .field("name_encoding", &self.name_encoding)
            .field("creation_layout", &self.creation_layout)
            .finish_non_exhaustive()
    }
}
impl MetadataStore {
    /// Read this client's encrypted policy; absent policy means content-on-demand.
    pub fn local_content_policy(&self) -> Result<LocalContentPolicy> {
        let Some(policy) = self.read_local_record::<LocalContentPolicy>(POLICY_IDENTITY)? else {
            return Ok(LocalContentPolicy::default());
        };
        Ok(policy)
    }

    /// Atomically persist encrypted local policy without producing a sync change.
    pub fn set_local_content_policy(&self, policy: &LocalContentPolicy) -> Result<()> {
        policy.validate()?;
        self.write_local_record(POLICY_IDENTITY, policy)
    }

    /// Read this client's encrypted background peer routes; absent means none.
    pub fn local_sync_peers(&self) -> Result<Vec<String>> {
        let Some(peers) = self.read_local_record::<SyncPeers>(SYNC_PEERS_IDENTITY)? else {
            return Ok(Vec::new());
        };
        Ok(peers.routes)
    }

    /// Atomically replace this client's encrypted peer routes without a sync change.
    pub fn set_local_sync_peers(&self, peers: &[String]) -> Result<()> {
        validate_sync_peers(peers)?;
        self.write_local_record(
            SYNC_PEERS_IDENTITY,
            &SyncPeers {
                routes: peers.to_vec(),
            },
        )
    }

    /// This device's gitignore-syntax local-only patterns; absent means none.
    pub fn local_only_patterns(&self) -> Result<Vec<String>> {
        Ok(self
            .read_local_record::<LocalOnlyPatternList>(LOCAL_ONLY_IDENTITY)?
            .map(|list| list.0)
            .unwrap_or_default())
    }

    /// Atomically replace this device's local-only patterns without a sync change.
    pub fn set_local_only_patterns(&self, patterns: &[String]) -> Result<()> {
        self.write_local_record(
            LOCAL_ONLY_IDENTITY,
            &LocalOnlyPatternList(patterns.to_vec()),
        )
    }

    /// This device's configured stores.
    pub fn local_stores(&self) -> Result<Vec<StoreConfig>> {
        let stores = self.read_local_record::<LocalStoreConfigs>(VOLUME_STORES_IDENTITY)?;
        let Some(stores) = stores else {
            return Ok(Vec::new());
        };
        let tx = self.read()?;
        let mut stores = stores.0;
        for store in &mut stores {
            store.credential_ref = tx.get_sealed(Table::StoreCredentials, &store.id.0)?;
        }
        validate_stores(&stores)?;
        Ok(stores)
    }

    /// Replace this device's configured stores without a sync change.
    pub fn set_local_stores(&self, stores: &[StoreConfig]) -> Result<()> {
        validate_stores(stores)?;
        let plain = Zeroizing::new(LocalStoreConfigs(stores.to_vec()).encode_wire()?);
        if plain.len() > MAX_POLICY_SIZE_BYTES {
            return Err(Error::InvalidConfig(
                "Local settings record exceeds its limit".into(),
            ));
        }
        let tx = self.write()?;
        let sealed = tx.crypto().seal(
            Table::Settings.name(),
            VOLUME_STORES_IDENTITY.as_bytes(),
            &plain,
        )?;
        tx.put_raw(Table::Settings, VOLUME_STORES_IDENTITY.as_bytes(), &sealed)?;
        tx.clear(Table::StoreCredentials)?;
        for (key, _) in tx.range_raw(Table::StoreReclaimers, &[], None, usize::MAX)? {
            let setting =
                tx.get_sealed::<crate::core::vault::StoreReclaimer>(Table::StoreReclaimers, &key)?;
            let valid = stores
                .iter()
                .find(|store| store.id.0.as_slice() == key)
                .is_some_and(|store| {
                    matches!(
                        (&store.location, &setting),
                        (
                            StoreLocation::Directory {
                                cloud_folder: false,
                                ..
                            },
                            Some(crate::core::vault::StoreReclaimer::SameAccess)
                        ) | (
                            StoreLocation::S3 { .. },
                            Some(crate::core::vault::StoreReclaimer::Credential(_))
                        )
                    )
                });
            if !valid {
                tx.remove_raw(Table::StoreReclaimers, &key)?;
            }
        }
        for store in stores {
            if let Some(reference) = &store.credential_ref {
                tx.put_sealed(Table::StoreCredentials, &store.id.0, reference)?;
            }
        }
        tx.commit()
    }

    pub(in crate::core) fn read_local_record<T: WireValue>(
        &self,
        identity: &str,
    ) -> Result<Option<T>> {
        let tx = self.read()?;
        let Some(sealed) = tx.get_raw(Table::Settings, identity.as_bytes())? else {
            return Ok(None);
        };
        let plain = tx
            .crypto()
            .open(Table::Settings.name(), identity.as_bytes(), &sealed)?;
        if plain.len() > MAX_POLICY_SIZE_BYTES {
            return Err(Error::Corrupted(
                "Local settings record exceeds its limit".into(),
            ));
        }
        T::decode_wire(&plain).map(Some)
    }

    pub(in crate::core) fn write_local_record<T: WireValue>(
        &self,
        identity: &str,
        value: &T,
    ) -> Result<()> {
        let plain = Zeroizing::new(value.encode_wire()?);
        if plain.len() > MAX_POLICY_SIZE_BYTES {
            return Err(Error::InvalidConfig(
                "Local settings record exceeds its limit".into(),
            ));
        }
        let tx = self.write()?;
        let sealed = tx
            .crypto()
            .seal(Table::Settings.name(), identity.as_bytes(), &plain)?;
        tx.put_raw(Table::Settings, identity.as_bytes(), &sealed)?;
        tx.commit()
    }
}

/// Canonical public WebDAV collection URL. HTTPS, or an explicit loopback IP
/// over HTTP for an owned local service; URL credentials and tokens are rejected.
/// This initial transport profile does not accept percent-encoded base paths.
pub fn validate_webdav_endpoint(endpoint_url: &str) -> Result<String> {
    let invalid = || Error::InvalidConfig("Invalid WebDAV public collection URL".into());
    if endpoint_url.len() > 4096 {
        return Err(invalid());
    }
    let mut url = url::Url::parse(endpoint_url).map_err(|_| invalid())?;
    let loopback = url
        .host_str()
        .and_then(|host| {
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .ok()
        })
        .is_some_and(|ip| ip.is_loopback());
    if !(url.scheme() == "https" || url.scheme() == "http" && loopback)
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path().contains('%')
    {
        return Err(invalid());
    }
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    let normalized: String = url.into();
    if normalized.len() > 4096 {
        return Err(invalid());
    }
    Ok(normalized)
}

fn validate_stores(stores: &[StoreConfig]) -> Result<()> {
    for store in stores {
        store.location.validate_volumes()?;
        if let StoreLocation::Directory { path, .. } = &store.location {
            if !path.is_absolute() {
                return Err(Error::Corrupted(
                    "Directory store path is not absolute".into(),
                ));
            }
        }
        if let Some(reference) = &store.credential_ref {
            reference.validate()?;
            if !matches!(store.location, StoreLocation::S3 { .. }) {
                return Err(Error::InvalidConfig(
                    "Credential references require an S3 store".into(),
                ));
            }
        }
        if let StoreLocation::WebDav { endpoint_url } = &store.location {
            validate_webdav_endpoint(endpoint_url)?;
        }
    }
    if stores.len() > MAX_STORES {
        return Err(Error::InvalidConfig(format!(
            "Configure at most {MAX_STORES} stores"
        )));
    }
    let mut ids: Vec<StoreId> = stores.iter().map(|store| store.id).collect();
    ids.sort();
    ids.dedup();
    if ids.len() != stores.len() {
        return Err(Error::InvalidConfig(
            "Store identities must be unique".into(),
        ));
    }
    Ok(())
}

pub(in crate::core) struct LocalOnlyPatternList(pub(in crate::core) Vec<String>);
pub(in crate::core) struct SyncPeers {
    pub(in crate::core) routes: Vec<String>,
}
struct LocalStoreConfigs(Vec<StoreConfig>);

pub(crate) fn store_to_local(store: &StoreConfig) -> Result<mpb::LocalStoreConfig> {
    validate_stores(std::slice::from_ref(store))?;
    let location = match &store.location {
        StoreLocation::Volumes { volumes, copies } => {
            mpb::local_store_config::Location::Volumes(mpb::LocalVolumeStore {
                store_id: store.id.0.to_vec(),
                name_encoding: store.name_encoding.id() as i32,
                copies: u32::from(*copies),
                volumes: volumes
                    .iter()
                    .map(|volume| mpb::LocalVolumeConfig {
                        path: volume.path.to_string_lossy().into_owned(),
                        detached: volume.detached,
                    })
                    .collect(),
            })
        }
        _ => mpb::local_store_config::Location::Single(
            crate::core::wire::database::store_to_proto(store)?,
        ),
    };
    Ok(mpb::LocalStoreConfig {
        location: Some(location),
        sequence_shard_chars: store
            .creation_layout
            .map(|layout| u32::from(layout.sequence_shard_digits())),
        hash_shard_chars: store
            .creation_layout
            .map(|layout| u32::from(layout.hash_shard_chars())),
    })
}

pub(crate) fn store_from_local(store: mpb::LocalStoreConfig) -> Result<StoreConfig> {
    let creation_layout = match (store.sequence_shard_chars, store.hash_shard_chars) {
        (None, None) => None,
        (Some(sequence), Some(hash)) => Some(
            crate::core::index::store_layout::StoreLayout::new(
                u64::from(sequence),
                u64::from(hash),
            )
            .ok_or_else(|| Error::Corrupted("Invalid requested store layout".into()))?,
        ),
        _ => return Err(Error::Corrupted("Incomplete requested store layout".into())),
    };
    let config = match store.location {
        Some(mpb::local_store_config::Location::Single(single)) => {
            let mut config = crate::core::wire::database::store_from_proto(&single)?;
            config.creation_layout = creation_layout;
            config
        }
        Some(mpb::local_store_config::Location::Volumes(volume)) => StoreConfig {
            id: StoreId(crate::core::helpers::try_bytes_into(&volume.store_id)?),
            name_encoding: crate::core::ObjectNameEncoding::try_from(volume.name_encoding as u32)?,
            credential_ref: None,
            creation_layout,
            location: StoreLocation::Volumes {
                copies: u8::try_from(volume.copies)
                    .map_err(|_| Error::Corrupted("Invalid volume copies".into()))?,
                volumes: volume
                    .volumes
                    .into_iter()
                    .map(|volume| VolumeConfig {
                        path: volume.path.into(),
                        detached: volume.detached,
                    })
                    .collect(),
            },
        },
        None => return Err(Error::Corrupted("Missing local store location".into())),
    };
    validate_stores(std::slice::from_ref(&config))?;
    Ok(config)
}

impl WireValue for LocalStoreConfigs {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        validate_stores(&self.0)?;
        let stores = self.0.iter().map(store_to_local).collect::<Result<_>>()?;
        Ok(mpb::LocalStoreConfigList { stores }.encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let list: mpb::LocalStoreConfigList = decode_message(bytes)?;
        let stores = list
            .stores
            .into_iter()
            .map(store_from_local)
            .collect::<Result<Vec<_>>>()?;
        validate_stores(&stores)?;
        Ok(Self(stores))
    }
}

impl WireValue for LocalContentPolicy {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(mpb::LocalContentPolicy {
            pinned_directories: self.pinned_directories.clone(),
            read_cache_max_bytes: self.read_cache_max_bytes,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: mpb::LocalContentPolicy = decode_message(bytes)?;
        let policy = Self {
            pinned_directories: value.pinned_directories,
            read_cache_max_bytes: value.read_cache_max_bytes,
        };
        policy
            .validate()
            .map_err(|_| Error::Corrupted("Invalid local content policy record".into()))?;
        Ok(policy)
    }
}
impl WireValue for LocalOnlyPatternList {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        crate::core::index::validate_local_only_patterns(&self.0)?;
        Ok(crate::core::wire::metadata_generated::LocalOnlyPatterns {
            patterns: self.0.clone(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: crate::core::wire::metadata_generated::LocalOnlyPatterns =
            decode_message(bytes)?;
        crate::core::index::validate_local_only_patterns(&value.patterns)
            .map_err(|_| Error::Corrupted("Invalid local-only patterns record".into()))?;
        Ok(Self(value.patterns))
    }
}
impl WireValue for SyncPeers {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        validate_sync_peers(&self.routes)?;
        Ok(crate::core::wire::metadata_generated::SyncPeers {
            routes: self.routes.clone(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: crate::core::wire::metadata_generated::SyncPeers = decode_message(bytes)?;
        validate_sync_peers(&value.routes)
            .map_err(|_| Error::Corrupted("Invalid local sync peers record".into()))?;
        Ok(Self {
            routes: value.routes,
        })
    }
}
fn validate_sync_peers(peers: &[String]) -> Result<()> {
    if peers.len() > MAX_SYNC_PEERS
        || peers
            .iter()
            .any(|peer| peer.is_empty() || peer.len() > MAX_SYNC_PEER_BYTES)
    {
        return Err(Error::InvalidConfig(format!(
            "Configure at most {MAX_SYNC_PEERS} nonempty peer routes of at most {MAX_SYNC_PEER_BYTES} bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn store_from_proto_validation_rejects_relative_directory_paths() -> Result<()> {
        for path in ["", "a/b"] {
            let store = StoreConfig::new(
                StoreId::random(),
                StoreLocation::Directory {
                    path: path.into(),
                    cloud_folder: false,
                },
            );
            assert!(matches!(
                validate_stores(&[store]),
                Err(Error::Corrupted(_))
            ));
        }
        let root = tempfile::tempdir()?;
        let store = StoreConfig::new(
            StoreId::random(),
            StoreLocation::Directory {
                path: root.path().join("資料"),
                cloud_folder: false,
            },
        );
        validate_stores(&[store])
    }

    #[test]
    fn volume_configuration_persists_local_topology_atomically() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut database = MetadataStore::create(root.path().join("volumes.redb"))?;
        database.unlock(&[7; 32], false)?;
        let directory = StoreConfig::new(
            StoreId::random(),
            StoreLocation::Directory {
                path: root.path().join("old"),
                cloud_folder: false,
            },
        );
        database.set_local_stores(&[directory.clone()])?;
        assert_eq!(database.local_stores()?, vec![directory.clone()]);
        let group = StoreConfig::new(
            StoreId::random(),
            StoreLocation::Volumes {
                copies: 2,
                volumes: (0..6)
                    .map(|number| VolumeConfig::new(root.path().join(format!("disk{number}"))))
                    .collect(),
            },
        );
        let expected = vec![group, directory];
        database.set_local_stores(&expected)?;
        assert_eq!(database.local_stores()?, expected);
        drop(database);
        let mut reopened = MetadataStore::open(root.path().join("volumes.redb"))?;
        reopened.unlock(&[7; 32], false)?;
        assert_eq!(reopened.local_stores()?, expected);
        let mut invalid = expected.clone();
        invalid[0].location = StoreLocation::Volumes {
            copies: 2,
            volumes: vec![VolumeConfig::new(root.path().join("only"))],
        };
        assert!(reopened.set_local_stores(&invalid).is_err());
        assert_eq!(reopened.local_stores()?, expected);
        Ok(())
    }

    #[test]
    fn volume_configuration_rejects_zero_excess_duplicate_relative_and_detached_candidates() {
        let root = tempfile::tempdir().unwrap();
        let volume = VolumeConfig::new(root.path().join("disk"));
        for (volumes, copies) in [
            (vec![], 1),
            (vec![volume.clone()], 0),
            (vec![volume.clone()], 2),
            (vec![volume.clone(), volume.clone()], 1),
            (vec![VolumeConfig::new("relative".into())], 1),
            (
                (0..65)
                    .map(|number| VolumeConfig::new(root.path().join(number.to_string())))
                    .collect(),
                1,
            ),
            (
                vec![VolumeConfig {
                    detached: true,
                    ..volume
                }],
                1,
            ),
        ] {
            assert!(
                StoreLocation::Volumes { volumes, copies }
                    .validate_volumes()
                    .is_err()
            );
        }
    }

    #[test]
    fn credential_references_persist_separately_and_are_removed_atomically_with_stores()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("references.redb"))?;
        store.unlock(&[7; 32], false)?;
        let configured = StoreConfig {
            creation_layout: None,
            name_encoding: crate::core::ObjectNameEncoding::CURRENT,
            id: StoreId::random(),
            location: StoreLocation::S3 {
                bucket: "reference-test".into(),
                region: "test".into(),
                endpoint: None,
                prefix: Some("reference".into()),
            },
            credential_ref: Some(super::super::CredentialReference {
                source: "source-canary".into(),
                name: "record-canary".into(),
            }),
        };
        store.set_local_stores(std::slice::from_ref(&configured))?;
        assert_eq!(store.local_stores()?, vec![configured.clone()]);
        let raw = store
            .read()?
            .get_raw(Table::StoreCredentials, &configured.id.0)?
            .ok_or_else(|| Error::Other("Missing credential reference fixture".into()))?;
        for canary in [b"source-canary".as_slice(), b"record-canary".as_slice()] {
            assert!(!raw.windows(canary.len()).any(|part| part == canary));
        }
        let mut invalid = configured.clone();
        invalid
            .credential_ref
            .as_mut()
            .ok_or_else(|| Error::Other("Missing reference fixture".into()))?
            .name = "../invalid".into();
        assert!(store.set_local_stores(&[invalid]).is_err());
        assert_eq!(store.local_stores()?, vec![configured]);
        store.set_local_stores(&[])?;
        assert!(store.local_stores()?.is_empty());
        assert!(
            store
                .read()?
                .range_raw(Table::StoreCredentials, &[], None, 1)?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn pins_cover_descendants_only() {
        let mut policy = LocalContentPolicy::default();
        assert!(!policy.is_pinned("docs/new-file"));
        policy.pin("docs").unwrap();
        policy.pin("/docs/").unwrap();
        assert_eq!(policy.pinned_directories, vec!["docs".to_owned()]);
        assert!(policy.pin("a//b").is_err());
        assert!(policy.is_pinned("docs/new-file"));
        assert!(policy.is_pinned("docs/deep/future-file"));
        assert!(!policy.is_pinned("docs-other/file"));
        assert!(!policy.is_pinned("docs"));
        assert!(policy.unpin("docs"));
        assert!(!policy.unpin("docs"));
        assert!(!policy.is_pinned("docs/new-file"));
    }

    #[test]
    fn settings_persist_direct_protobuf_and_keep_presence_order_and_limits() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("settings.redb"))?;
        store.unlock(&[7; 32], false)?;
        let policy = LocalContentPolicy {
            pinned_directories: vec!["synthetic/b".into(), "synthetic/a".into()],
            read_cache_max_bytes: 123,
        };
        let peers = vec![
            "synthetic peer two".to_owned(),
            "synthetic peer one".to_owned(),
        ];
        let stores = vec![StoreConfig {
            creation_layout: crate::core::index::store_layout::StoreLayout::new(14, 2),
            name_encoding: crate::core::ObjectNameEncoding::CURRENT,
            credential_ref: None,
            id: StoreId([1; 16]),
            location: StoreLocation::S3 {
                bucket: "synthetic bucket".into(),
                region: "synthetic region".into(),
                endpoint: None,
                prefix: Some(String::new()),
            },
        }];
        store.set_local_content_policy(&policy)?;
        store.set_local_sync_peers(&peers)?;
        store.set_local_stores(&stores)?;
        assert_eq!(store.local_content_policy()?, policy);
        assert_eq!(store.local_sync_peers()?, peers);
        assert_eq!(store.local_stores()?, stores);
        let tx = store.read()?;
        let sealed = crate::core::wire::required(
            tx.get_raw(Table::Settings, POLICY_IDENTITY.as_bytes())?,
            "synthetic policy",
        )?;
        let plain =
            tx.crypto()
                .open(Table::Settings.name(), POLICY_IDENTITY.as_bytes(), &sealed)?;
        assert_eq!(
            decode_message::<mpb::LocalContentPolicy>(&plain)?.pinned_directories,
            policy.pinned_directories
        );
        assert!(
            LocalContentPolicy::decode_wire(
                br#"{"pinned_directories":[],"read_cache_max_bytes":1}"#
            )
            .is_err()
        );
        assert!(
            SyncPeers {
                routes: vec!["synthetic peer".into(); MAX_SYNC_PEERS + 1]
            }
            .encode_wire()
            .is_err()
        );
        assert!(
            LocalStoreConfigs(vec![stores[0].clone(), stores[0].clone()])
                .encode_wire()
                .is_err()
        );
        let invalid = crate::core::wire::metadata_generated::LocalStoreConfigList {
            stores: vec![crate::core::wire::metadata_generated::LocalStoreConfig {
                location: None,
                sequence_shard_chars: None,
                hash_shard_chars: None,
            }],
        };
        assert!(LocalStoreConfigs::decode_wire(&invalid.encode_to_vec()).is_err());
        Ok(())
    }
}

#[cfg(test)]
mod cloud_folder_tests {
    use super::*;
    use std::path::Path;
    #[test]
    fn cloud_path_detection_uses_components_and_preserves_explicit_setting() {
        let home = Path::new("/users/test");
        assert!(is_cloud_storage_path(
            Path::new("/users/test/Library/CloudStorage/OneDrive-Personal/store"),
            home
        ));
        assert!(!is_cloud_storage_path(
            Path::new("/users/test/Library/CloudStorage-other/store"),
            home
        ));
        assert!(!is_cloud_storage_path(
            Path::new("/users/other/Library/CloudStorage/provider"),
            home
        ));
        let mut location = StoreLocation::Directory {
            path: "/ordinary/folder".into(),
            cloud_folder: true,
        };
        location.detect_cloud_folder();
        assert!(location.is_cloud_folder());
    }
}

/// Identities of the stores this device reads from: the configured ones and
/// those it has recorded packs in.
pub(in crate::core) fn content_store_ids(
    tx: &impl TxRead,
) -> Result<std::collections::BTreeSet<StoreId>> {
    let mut ids = std::collections::BTreeSet::new();
    let identity = VOLUME_STORES_IDENTITY.as_bytes();
    if let Some(sealed) = tx.get_raw(Table::Settings, identity)? {
        let plain = tx
            .crypto()
            .open(Table::Settings.name(), identity, &sealed)?;
        ids.extend(
            LocalStoreConfigs::decode_wire(&plain)?
                .0
                .iter()
                .map(|store| store.id),
        );
    }
    // One row per store: each step starts after the previous store's rows.
    let mut start = Vec::new();
    while let Some((key, _)) = tx.range_raw(Table::StorePacks, &start, None, 1)?.pop() {
        let id = key
            .get(..16)
            .ok_or_else(|| Error::Corrupted("Invalid store pack key".into()))?;
        ids.insert(StoreId(crate::core::helpers::try_bytes_into(id)?));
        start = crate::core::helpers::prefix_end(id);
        if start.is_empty() {
            break;
        }
    }
    Ok(ids)
}

/// Lock-free transport lookup; credential values are never part of this view.
pub(in crate::core) fn volume_location_snapshot(
    db: &super::kv::KvDatabase,
    crypto: &super::local_crypto::LocalCrypto,
    id: StoreId,
) -> Result<Option<StoreLocation>> {
    let tx = db
        .begin_read()
        .map_err(|error| Error::database(error.to_string()))?;
    let table = tx
        .open_table(Table::Settings.definition())
        .map_err(|error| Error::database(error.to_string()))?;
    let Some(sealed) = table
        .get(VOLUME_STORES_IDENTITY.as_bytes())
        .map_err(|error| Error::database(error.to_string()))?
    else {
        return Ok(None);
    };
    let plain = crypto.open(
        Table::Settings.name(),
        VOLUME_STORES_IDENTITY.as_bytes(),
        sealed.value(),
    )?;
    if plain.len() > MAX_POLICY_SIZE_BYTES {
        return Err(Error::Corrupted(
            "Local settings record exceeds its limit".into(),
        ));
    }
    let stores = LocalStoreConfigs::decode_wire(&plain)?.0;
    validate_stores(&stores)?;
    Ok(stores
        .into_iter()
        .find(|store| store.id == id)
        .map(|store| store.location)
        .filter(|location| {
            matches!(
                location,
                StoreLocation::Directory { .. } | StoreLocation::Volumes { .. }
            )
        }))
}

#[cfg(test)]
mod volume_snapshot_tests {
    use super::*;
    #[test]
    fn lock_free_directory_view_reads_the_local_configuration() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut metadata = MetadataStore::create(root.path().join("local.redb"))?;
        metadata.unlock(&[7; 32], false)?;
        let config = StoreConfig::new(
            StoreId::random(),
            StoreLocation::Directory {
                path: root.path().join("disk"),
                cloud_folder: true,
            },
        );
        metadata.set_local_stores(&[config.clone()])?;
        let db = metadata.shared().upgrade().ok_or(Error::Aborted)?;
        let crypto = metadata.shared_crypto()?.upgrade().ok_or(Error::Aborted)?;
        assert_eq!(
            volume_location_snapshot(&db, &crypto, config.id)?,
            Some(config.location)
        );
        Ok(())
    }
}
