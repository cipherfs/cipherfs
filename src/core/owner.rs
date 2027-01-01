//! Process ownership and private discovery of a vault's local API.
//!
//! An operating-system file lock decides ownership. The JSON record is only
//! discovery data: a stale record or a reused PID can never retain the lease.

use crate::core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fs::{File, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "linux"))]
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use zeroize::Zeroizing;

pub(in crate::core) mod private;
use private::{FileIdentity, PrivateDirectory};

const FORMAT_VERSION: u32 = 1;
const MAX_RECORD_LEN_BYTES: u64 = 16_384;
const OWNER_FILE: &str = "owner.json";
const LOCK_FILE: &str = "owner.lock";
const PRIVATE_DIRECTORY: &str = ".cipherfs-owner";

/// A local transport address. It never contains a bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocalEndpoint {
    /// A socket in the vault's private owner directory.
    UnixSocket {
        /// Absolute socket pathname.
        path: PathBuf,
    },
    /// A local Windows pipe scoped to this particular lease.
    WindowsNamedPipe {
        /// Local pipe name beginning with `\\.\pipe\cipherfs-`.
        name: String,
    },
}

/// Public discovery information for the process currently owning a vault.
///
/// The token's pathname is public metadata; its contents are read only from
/// the separately protected file and are never serialized in this record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerInfo {
    /// Owner-record schema version.
    pub format_version: u32,
    /// Operating-system process identifier.
    pub process_id: u32,
    /// OS-reported process creation time, Unix epoch seconds.
    pub process_started_epoch_s: u64,
    /// Random, public identifier fencing this acquisition against older ones.
    pub lease_id: String,
    /// Published local API address, after the listener is ready.
    pub endpoint: Option<LocalEndpoint>,
    /// Protected bearer-token file, never the token value.
    pub token_file_path: Option<PathBuf>,
}

impl std::fmt::Display for OwnerInfo {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Vault is owned by process {}", self.process_id)
    }
}

#[cfg(target_os = "linux")]
fn process_started_epoch_s(process_id: u32) -> Option<u64> {
    // Name the process leader explicitly. Under user-mode emulation, reading
    // /proc/<self>/stat from a worker can instead expose that worker's start
    // time; another process then rejects the same live owner's identity.
    let stat =
        std::fs::read_to_string(format!("/proc/{process_id}/task/{process_id}/stat")).ok()?;
    let (identity, fields) = stat.rsplit_once(") ")?;
    if identity.split_once(" (")?.0.parse::<u32>().ok()? != process_id {
        return None;
    }
    let start_ticks = fields
        .split_ascii_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()?;
    let boot_epoch_s = std::fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse::<u64>()
        .ok()?;
    boot_epoch_s.checked_add(start_ticks.checked_div(rustix::param::clock_ticks_per_second())?)
}

#[cfg(not(target_os = "linux"))]
fn process_started_epoch_s(process_id: u32) -> Option<u64> {
    let pid = Pid::from_u32(process_id);
    // An unreadable process table answers like an absent process.
    let mut system = System::new().ok()?;
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().without_tasks(),
    );
    system.process(pid).map(|process| process.start_time())
}

fn random_identifier() -> String {
    let mut bytes = [0; 16];
    crate::core::crypto::fill_random_infallible(&mut bytes);
    hex::encode(bytes)
}

fn valid_identifier(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn validate_record(info: &OwnerInfo, root: &Path) -> Result<()> {
    if info.format_version != FORMAT_VERSION
        || info.process_id == 0
        || info.process_started_epoch_s == 0
        || !valid_identifier(&info.lease_id)
    {
        return Err(Error::Corrupted("Invalid vault owner record".into()));
    }
    match (&info.endpoint, &info.token_file_path) {
        (None, None) => Ok(()),
        (Some(endpoint), Some(token_file_path)) => {
            if token_file_path != &root.join(PRIVATE_DIRECTORY).join("local-api.token") {
                return Err(Error::PermissionDenied(
                    "Invalid local API token path".into(),
                ));
            }
            validate_endpoint(endpoint, root, &info.lease_id)
        }
        _ => Err(Error::Corrupted("Incomplete local API owner record".into())),
    }
}

fn validate_endpoint(endpoint: &LocalEndpoint, root: &Path, lease_id: &str) -> Result<()> {
    match endpoint {
        LocalEndpoint::UnixSocket { path } => {
            if !cfg!(unix) || path != &root.join(PRIVATE_DIRECTORY).join("local-api.sock") {
                return Err(Error::PermissionDenied(
                    "Invalid local API socket path".into(),
                ));
            }
        }
        LocalEndpoint::WindowsNamedPipe { name } => {
            if !cfg!(windows) || name != &format!(r"\\.\pipe\cipherfs-{lease_id}") {
                return Err(Error::PermissionDenied(
                    "Invalid local API pipe name".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_endpoint_file(endpoint: &LocalEndpoint) -> Result<()> {
    #[cfg(unix)]
    if let LocalEndpoint::UnixSocket { path } = endpoint {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(Error::PermissionDenied(
                "Invalid local API socket file".into(),
            ));
        }
    }
    #[cfg(windows)]
    let _ = endpoint;
    Ok(())
}

fn read_record(root: &PrivateDirectory) -> Result<Option<(OwnerInfo, FileIdentity)>> {
    let file = match root.open_file(OWNER_FILE, false) {
        Ok(file) => file,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let identity = FileIdentity::of(&file)?;
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_LEN_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_LEN_BYTES {
        return Err(Error::Corrupted(
            "Vault owner record exceeds size limit".into(),
        ));
    }
    let info: OwnerInfo = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Corrupted("Invalid vault owner record".into()))?;
    validate_record(&info, root.path())?;
    Ok(Some((info, identity)))
}

/// Discover a live owner without acquiring the vault or changing any files.
///
/// A record is returned only while the kernel lease remains held and its OS
/// process creation time matches. Unreachable endpoints do not revoke a lease.
pub fn read_owner(path: impl AsRef<Path>) -> Result<Option<OwnerInfo>> {
    let root = PrivateDirectory::vault(path.as_ref())?;
    let directory = match root.child(PRIVATE_DIRECTORY, false) {
        Ok(directory) => directory,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let lock = match directory.open_file(LOCK_FILE, false) {
        Ok(lock) => lock,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    match lock.try_lock() {
        Ok(()) => Ok(None),
        Err(TryLockError::WouldBlock) => {
            directory.verify_file(LOCK_FILE, FileIdentity::of(&lock)?)?;
            let Some((info, identity)) = read_record(&root)? else {
                return Ok(None);
            };
            if process_started_epoch_s(info.process_id) != Some(info.process_started_epoch_s) {
                return Ok(None);
            }
            root.verify_file(OWNER_FILE, identity)?;
            if let Some(endpoint) = &info.endpoint {
                validate_endpoint_file(endpoint)?;
            }
            if let Some(token_file_path) = &info.token_file_path {
                private::open_private_file(token_file_path)?;
            }
            Ok(Some(info))
        }
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// Create a new protected file without following symbolic links.
///
/// Its parent must already be private. Unix files use 0600; Windows files use
/// a protected DACL granting only the current process user access. Existing
/// files are never truncated or silently adopted.
pub fn create_private_file(path: impl AsRef<Path>) -> Result<File> {
    private::create_private_file(path.as_ref())
}

/// Return the current Windows user's SID for an owner-only named-pipe DACL.
#[cfg(windows)]
pub fn current_user_sid() -> Result<String> {
    Ok(windows_permissions::utilities::current_process_sid()?.to_string())
}

/// Read a protected file into memory that is cleared when dropped.
///
/// Symlinks, hard links, foreign owners and permissive permissions are rejected.
/// The limit is applied before allocating an unbounded buffer.
pub fn read_private_file(path: impl AsRef<Path>, max_len_bytes: u64) -> Result<Zeroizing<Vec<u8>>> {
    let file = private::open_private_file(path.as_ref())?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_len_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_len_bytes {
        return Err(Error::Corrupted("Private file exceeds size limit".into()));
    }
    Ok(bytes)
}

/// Read an owner-only service credential, including systemd's read-only files.
/// Unix credential files may be 0400 or 0600, in a non-writable directory owned
/// by this user or root. Discovery-token permissions remain unchanged.
pub fn read_credential_file(
    path: impl AsRef<Path>,
    max_len_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let file = private::open_credential_file(path.as_ref())?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_len_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_len_bytes {
        return Err(Error::Corrupted(
            "Credential file exceeds size limit".into(),
        ));
    }
    Ok(bytes)
}

pub(in crate::core) struct OwnerLease {
    root: PrivateDirectory,
    directory: PrivateDirectory,
    info: OwnerInfo,
    record_identity: Option<FileIdentity>,
    // Retain the published inode so its identifier cannot be reused before
    // cleanup. Replacement publication drops this only after the new file.
    record_file: Option<File>,
    lock_identity: FileIdentity,
    // This stable inode is never unlinked. Release it only after the record
    // cleanup and after every database field of VaultInner has been dropped.
    lock: File,
}

impl OwnerLease {
    pub(in crate::core) fn acquire(path: &Path) -> Result<Self> {
        let root = PrivateDirectory::vault(path)?;
        let directory = root.child(PRIVATE_DIRECTORY, true)?;
        let lock = directory.open_file(LOCK_FILE, true)?;
        let lock_identity = FileIdentity::of(&lock)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return match read_owner(root.path()) {
                    Ok(Some(owner)) => Err(Error::Owned(owner)),
                    _ => Err(Error::Locked("Vault is owned by another process".into())),
                };
            }
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        directory.verify_file(LOCK_FILE, lock_identity)?;
        let process_id = std::process::id();
        let process_started_epoch_s = process_started_epoch_s(process_id)
            .filter(|start| *start > 0)
            .ok_or_else(|| Error::Unsupported("Cannot identify the owning OS process".into()))?;
        Ok(Self {
            root,
            directory,
            info: OwnerInfo {
                format_version: FORMAT_VERSION,
                process_id,
                process_started_epoch_s,
                lease_id: random_identifier(),
                endpoint: None,
                token_file_path: None,
            },
            record_identity: None,
            record_file: None,
            lock_identity,
            lock,
        })
    }

    pub(in crate::core) fn vault_path(&self) -> &Path {
        self.root.path()
    }

    pub(in crate::core) fn info(&self) -> OwnerInfo {
        self.info.clone()
    }

    pub(in crate::core) fn publish(&mut self) -> Result<()> {
        self.directory.verify_file(LOCK_FILE, self.lock_identity)?;
        if let Some(identity) = self.record_identity {
            self.root.verify_file(OWNER_FILE, identity)?;
            if !read_record(&self.root)?
                .is_some_and(|(info, _)| info.lease_id == self.info.lease_id)
            {
                return Err(Error::PermissionDenied(
                    "Vault owner record was replaced".into(),
                ));
            }
        } else {
            // A previous process may have crashed at any point in publication.
            // The acquired kernel lease, rather than the old JSON PID, fences
            // its replacement. Still refuse non-private or linked records.
            match self.root.open_file(OWNER_FILE, false) {
                Ok(_) => {}
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let temporary = format!(".owner-{}.tmp", random_identifier());
        let mut file = self.root.create_file(&temporary)?;
        let result = (|| {
            let bytes = serde_json::to_vec(&self.info)
                .map_err(|_| Error::Other("Cannot encode vault owner record".into()))?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            self.root.replace(&temporary, OWNER_FILE)?;
            self.record_identity = Some(FileIdentity::of(&file)?);
            self.record_file = Some(file);
            self.root.sync()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = self.root.remove(&temporary);
        }
        result
    }

    pub(in crate::core) fn publish_endpoint(
        &mut self,
        endpoint: LocalEndpoint,
        token_file_path: &Path,
    ) -> Result<()> {
        let mut candidate = self.info.clone();
        candidate.endpoint = Some(endpoint);
        candidate.token_file_path = Some(token_file_path.to_path_buf());
        validate_record(&candidate, self.root.path())?;
        if let Some(endpoint) = &candidate.endpoint {
            validate_endpoint_file(endpoint)?;
        }
        private::open_private_file(token_file_path)?;
        let previous = std::mem::replace(&mut self.info, candidate);
        if let Err(error) = self.publish() {
            self.info = previous;
            return Err(error);
        }
        Ok(())
    }

    pub(in crate::core) fn clear_endpoint(&mut self) -> Result<()> {
        let previous = self.info.clone();
        self.info.endpoint = None;
        self.info.token_file_path = None;
        if let Err(error) = self.publish() {
            self.info = previous;
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for OwnerLease {
    fn drop(&mut self) {
        if let Some(identity) = self.record_identity {
            if self
                .record_file
                .as_ref()
                .is_some_and(|file| FileIdentity::of(file).is_ok_and(|actual| actual == identity))
                && self.root.verify_file(OWNER_FILE, identity).is_ok()
                && read_record(&self.root).is_ok_and(|record| {
                    record.is_some_and(|(info, actual)| {
                        actual == identity && info.lease_id == self.info.lease_id
                    })
                })
            {
                let _ = self.root.remove(OWNER_FILE);
                let _ = self.root.sync();
            }
        }
        // A pre-exec child may still hold a descriptor for this same open-file
        // description. End the lease before closing our final owned handle.
        let _ = self.lock.unlock();
    }
}

#[cfg(test)]
mod tests;
