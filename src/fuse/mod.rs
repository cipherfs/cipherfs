//! FUSE adapter for authenticated Vault operations.
//!
//! Reads decrypt only overlapping units. Open handles contain inode identities,
//! never whole plaintext files. The core owns content and metadata mutations.
//! Created files expose private `0600` permissions (`0700` when executable).
//! Creation, truncation and append use atomic core operations. Modification
//! times are synced; the executable bit is kept best effort; other mode,
//! owner and time changes are unsupported. Directories derive from file
//! paths or explicit entries; `mkdir` and `rmdir` publish and remove directory
//! entries, so empty directories sync. `symlink` fails with EPERM. When a file
//! and a directory share a name, the directory is shown. Retained file handles survive unlink and replacement without
//! recreating their former names. Direct-I/O reads return at most 1 MiB per
//! request. Status-change time is captured per virtual inode for this mount.
//!
//! ```rust,no_run
//! use cipherfs::core::Vault;
//! use cipherfs::fuse::{EncryptedFuse, FuseMount};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let vault = Vault::open("./vault", "password")?;
//! let mut session = FuseMount::new(EncryptedFuse::with_vault(vault))
//!     .mount_point("./mnt")?.mount()?;
//! session.run()?;
//! # Ok(()) }
//! ```

use cipherfs::core::Vault;
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
use cipherfs::core::{EntryInfo, EntryKind, Error, VaultFileHandle};
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
use cipherfs::core::{epoch_ns_to_system_time, system_time_to_epoch_ns};
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
use libc::{EACCES, EBADF, EINVAL, EISDIR, ENOENT, ENOSYS, ENOTDIR};
use libc::{EIO, ENODEV};
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
use std::ffi::OsStr;
use std::sync::{Arc, Mutex, MutexGuard};
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
mod conflicts;
#[cfg(not(target_os = "macos"))]
mod kernel;
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
mod metadata_guard;
mod mount;
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
use conflicts::{CONFLICT_ROOT, ConflictHead, is_conflict_path};
#[cfg(all(feature = "fuse-t", any(target_os = "macos", test)))]
mod native;
#[cfg(unix)]
pub use mount::unmount_owned;
pub use mount::{BackgroundSession, FuseMount, MountBackend, MountSession, ShutdownHandle};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
enum FileType {
    Directory,
    RegularFile,
}
#[derive(Clone, Copy)]
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
struct FileAttr {
    ino: u64,
    size: u64,
    #[cfg(any(not(target_os = "macos"), feature = "fuse-t"))]
    blocks: u64,
    // Read by the kernel (fuser) backend only.
    #[cfg(not(target_os = "macos"))]
    atime: SystemTime,
    mtime: SystemTime,
    ctime: SystemTime,
    #[cfg(not(target_os = "macos"))]
    crtime: SystemTime,
    kind: FileType,
    perm: u16,
    nlink: u32,
    uid: u32,
    gid: u32,
}

#[derive(Clone)]
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
struct Entry {
    mounted_path: String,
    stored_path: Option<String>,
    kind: EntryKind,
    head: Option<ConflictHead>,
}

#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
struct OpenHandle {
    ino: u64,
    flags: i32,
    file: VaultFileHandle,
}

/// An admitted read keeps its open description alive without retaining the
/// mount's inode/descriptor bookkeeping lock across remote content fetches.
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
struct PreparedRead {
    file: Option<VaultFileHandle>,
    offset_bytes: u64,
    length_bytes: u64,
}

#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
impl PreparedRead {
    fn read(self) -> Result<Vec<u8>, i32> {
        let mut bytes = Vec::new();
        if let Some(file) = self.file {
            file.read_range_to_writer(self.offset_bytes, self.length_bytes, &mut bytes)
                .map_err(errno)?;
        }
        Ok(bytes)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
struct InodeProjection {
    kind: FileType,
    size_bytes: u64,
    modified: SystemTime,
    link_count: u32,
    perm: u16,
    uid: u32,
    gid: u32,
}

#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
struct InodeStatus {
    changed: SystemTime,
    observed: Option<InodeProjection>,
}

#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
impl InodeStatus {
    fn materialized() -> Self {
        Self {
            changed: SystemTime::now(),
            observed: None,
        }
    }
}

/// A thin FUSE view of a Vault, without plaintext file or block caches.
pub struct EncryptedFuse {
    audit_daemon: bool,
    vault: Option<Arc<Mutex<Vault>>>,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    path_to_inode: HashMap<String, u64>,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    inode_to_path: HashMap<u64, String>,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    stored_paths: HashMap<u64, String>,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    entry_kinds: HashMap<u64, EntryKind>,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    conflict_heads: HashMap<u64, ConflictHead>,
    // Status time belongs to a virtual inode for this mount. The persistent
    // core supplies mtime seconds, not an independent POSIX ctime. The short
    // bookkeeping lock permits shared attribute queries without retaining data.
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    inode_status: Mutex<HashMap<u64, InodeStatus>>,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    open_files: HashMap<u64, OpenHandle>,
    // macOS mount-only marker; it never creates a Core file or content unit.
    metadata_marker: bool,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    marker_inodes: BTreeSet<u64>,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    marker_handles: HashMap<u64, u64>,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    next_inode: u64,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    next_fh: u64,
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    root_inode: u64,
    uid: u32,
    gid: u32,
    #[cfg(not(target_os = "macos"))]
    mount_ready: Arc<std::sync::atomic::AtomicBool>,
    // Core entry lookups made on behalf of callbacks; callbacks record no Core events.
    #[cfg(test)]
    core_lookups: std::sync::atomic::AtomicU64,
}

/// Capacity figures a mount reports to the operating system (`statfs`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpaceReport {
    pub block_size_bytes: u32,
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub available_blocks: u64,
    pub total_inodes: u64,
    pub free_inodes: u64,
}

impl EncryptedFuse {
    /// Capacity of the disk holding the vault's local database. Local writes land
    /// there first, so it is the space a copy into the mount can actually use; a
    /// mount without a vault reports zeros. Without this, Finder shows "Zero bytes
    /// available" and refuses copies.
    pub fn space_report(&self) -> Result<SpaceReport, i32> {
        let Some(vault) = &self.vault else {
            return Ok(SpaceReport::default());
        };
        let path = vault.lock().map_err(|_| EIO)?.local_path().to_path_buf();
        mount::disk_space(&path)
    }
}

#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
fn errno(error: Error) -> i32 {
    match error {
        Error::NotFound(_) => ENOENT,
        Error::ContentUnavailable => EIO,
        Error::AlreadyExists(_) => libc::EEXIST,
        Error::IsDirectory => EISDIR,
        Error::NotDirectory => ENOTDIR,
        Error::DirectoryNotEmpty => libc::ENOTEMPTY,
        Error::ConflictError(_) => EIO,
        Error::PermissionDenied(_) | Error::Locked(_) | Error::Sealed => EACCES,
        Error::Unsupported(_) => ENOSYS,
        Error::InvalidPath(_) | Error::InvalidConfig(_) => EINVAL,
        Error::StorageFull => libc::ENOSPC,
        Error::Io(error) => error.raw_os_error().unwrap_or(EIO),
        _ => EIO,
    }
}

#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
fn rename_allows_overwrite(flags: u32) -> Result<bool, i32> {
    match flags {
        0 => Ok(true),
        #[cfg(target_os = "linux")]
        libc::RENAME_NOREPLACE => Ok(false),
        #[cfg(target_os = "macos")]
        libc::RENAME_EXCL => Ok(false),
        _ => Err(libc::ENOSYS),
    }
}

#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
fn mounted_path(stored_path: &str) -> Result<String, i32> {
    let relative = stored_path.trim_matches('/');
    if relative.is_empty()
        || relative.contains('\0')
        || relative
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(EINVAL);
    }
    Ok(format!("/{relative}"))
}

impl EncryptedFuse {
    /// Create an unattached adapter. Content operations return `ENODEV`.
    pub fn new() -> Self {
        Self {
            audit_daemon: false,
            vault: None,
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            path_to_inode: HashMap::from([("/".into(), 1)]),
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            inode_to_path: HashMap::from([(1, "/".into())]),
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            stored_paths: HashMap::new(),
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            entry_kinds: HashMap::from([(1, EntryKind::Directory)]),
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            conflict_heads: HashMap::new(),
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            inode_status: Mutex::new(HashMap::from([(1, InodeStatus::materialized())])),
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            open_files: HashMap::new(),
            metadata_marker: false,
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            marker_inodes: BTreeSet::new(),
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            marker_handles: HashMap::new(),
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            next_inode: 2,
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            next_fh: 1,
            #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
            root_inode: 1,
            uid: 0,
            gid: 0,
            #[cfg(not(target_os = "macos"))]
            mount_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(test)]
            core_lookups: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Select daemon mount policy; callback identity still comes from the OS.
    pub fn with_daemon_audit(mut self, daemon: bool) -> Self {
        self.audit_daemon = daemon;
        self
    }
    /// Create a FUSE view of an unlocked Vault.
    pub fn with_vault(vault: Vault) -> Self {
        let mut filesystem = Self::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(metadata) = std::fs::metadata(&vault.info().path) {
                filesystem.uid = metadata.uid();
                filesystem.gid = metadata.gid();
            }
        }
        filesystem.vault = Some(Arc::new(Mutex::new(vault)));
        filesystem
    }

    /// Create a FUSE view sharing the same Vault with a background service.
    pub fn with_shared_vault(vault: Arc<Vault>) -> Self {
        Self::with_vault(vault.as_ref().clone())
    }

    fn vault(&self) -> Result<MutexGuard<'_, Vault>, i32> {
        self.vault.as_ref().ok_or(ENODEV)?.lock().map_err(|_| EIO)
    }
}

#[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
impl EncryptedFuse {
    fn alloc_inode(&mut self) -> Result<u64, i32> {
        let ino = self.next_inode;
        self.next_inode = ino.checked_add(1).ok_or(EIO)?;
        self.inode_status
            .get_mut()
            .map_err(|_| EIO)?
            .insert(ino, InodeStatus::materialized());
        Ok(ino)
    }

    fn observe_attr(&self, mut attr: FileAttr) -> Result<FileAttr, i32> {
        let projection = InodeProjection {
            kind: attr.kind,
            size_bytes: attr.size,
            modified: attr.mtime,
            link_count: attr.nlink,
            perm: attr.perm,
            uid: attr.uid,
            gid: attr.gid,
        };
        let mut statuses = self.inode_status.lock().map_err(|_| EIO)?;
        let status = statuses.get_mut(&attr.ino).ok_or(EIO)?;
        // First stat establishes a baseline without changing materialization
        // time. Subsequent identical reads never manufacture a new timestamp.
        if status
            .observed
            .is_some_and(|previous| previous != projection)
        {
            status.changed = SystemTime::now();
        }
        status.observed = Some(projection);
        attr.ctime = status.changed;
        Ok(attr)
    }

    fn touch_inodes(&self, inodes: impl IntoIterator<Item = u64>) {
        let changed = SystemTime::now();
        let mut statuses = self
            .inode_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for ino in inodes {
            if let Some(status) = statuses.get_mut(&ino) {
                status.changed = changed;
                // The operation already captured its status change. The next
                // query adopts the resulting projection without a second tick.
                status.observed = None;
            }
        }
    }

    fn touch_parents(&self, paths: &[&str]) {
        let parents: BTreeSet<_> = paths
            .iter()
            .filter_map(|path| path.rsplit_once('/'))
            .filter_map(|(parent, _)| {
                self.path_to_inode
                    .get(if parent.is_empty() { "/" } else { parent })
                    .copied()
            })
            .collect();
        self.touch_inodes(parents);
    }

    fn register_entry(&mut self, entry: &Entry) -> Result<u64, i32> {
        if let Some(ino) = self.path_to_inode.get(&entry.mounted_path).copied() {
            let changed_kind = self
                .entry_kinds
                .get(&ino)
                .is_some_and(|kind| *kind != entry.kind);
            let changed_style = self.stored_paths.get(&ino) != entry.stored_path.as_ref()
                || self.conflict_heads.get(&ino) != entry.head.as_ref();
            let mut orphaned = false;
            for handle in self.open_files.values().filter(|handle| handle.ino == ino) {
                if !self.conflict_heads.contains_key(&ino)
                    && !handle.file.is_linked().map_err(errno)?
                {
                    self.handle_attr(ino, &handle.file)?;
                    orphaned = true;
                }
            }
            if changed_kind || changed_style || orphaned {
                if self.entry_kinds.get(&ino) == Some(&EntryKind::Directory) {
                    let prefix = format!("{}/", entry.mounted_path);
                    let children: Vec<_> = self
                        .path_to_inode
                        .keys()
                        .filter(|path| path.starts_with(&prefix))
                        .cloned()
                        .collect();
                    for child in children {
                        self.remove_inode(&child);
                    }
                }
                self.remove_inode(&entry.mounted_path);
            }
        }
        let ino = if let Some(ino) = self.path_to_inode.get(&entry.mounted_path) {
            *ino
        } else {
            let ino = self.alloc_inode()?;
            self.path_to_inode.insert(entry.mounted_path.clone(), ino);
            self.inode_to_path.insert(ino, entry.mounted_path.clone());
            ino
        };
        if let Some(stored_path) = &entry.stored_path {
            self.stored_paths.insert(ino, stored_path.clone());
        } else {
            self.stored_paths.remove(&ino);
        }
        self.entry_kinds.insert(ino, entry.kind);
        if entry.mounted_path == metadata_guard::MARKER_PATH && entry.stored_path.is_none() {
            self.marker_inodes.insert(ino);
        }
        if let Some(head) = &entry.head {
            self.conflict_heads.insert(ino, head.clone());
        } else {
            self.conflict_heads.remove(&ino);
        }
        Ok(ino)
    }

    fn child_path(&self, parent: u64, name: &OsStr) -> Result<String, i32> {
        if self.stat_inode(parent)?.kind != FileType::Directory {
            return Err(ENOTDIR);
        }
        let parent = self.inode_to_path.get(&parent).ok_or(ENOENT)?;
        let name = name.to_str().ok_or(EINVAL)?;
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\0')
        {
            return Err(EINVAL);
        }
        Ok(format!("{}/{name}", parent.trim_end_matches('/')))
    }

    /// Direct children of a mounted directory. A directory hides a file of
    /// the same name; that file stays readable through the core API.
    fn entries(&self, directory: &str) -> Result<Vec<Entry>, i32> {
        if is_conflict_path(directory) {
            return self.conflict_entries(directory);
        }
        let listed = self
            .vault()?
            .list(directory.trim_matches('/'))
            .map_err(errno)?;
        let mut entries = Self::project_entries(directory, listed)?;
        for handle in self.open_files.values() {
            let info = handle.file.info().map_err(errno)?;
            let path = mounted_path(&info.path)?;
            let parent = path
                .rsplit_once('/')
                .map(|(parent, _)| if parent.is_empty() { "/" } else { parent });
            if handle.file.is_linked().map_err(errno)?
                && parent == Some(directory)
                && !entries.iter().any(|entry| entry.mounted_path == path)
            {
                entries.push(Entry {
                    mounted_path: path,
                    stored_path: Some(info.path),
                    kind: EntryKind::File,
                    head: None,
                });
            }
        }
        if directory == "/" {
            entries.retain(|entry| !is_conflict_path(&entry.mounted_path));
            entries.push(self.conflict_entry(CONFLICT_ROOT)?);
            if self.missing_metadata_marker()? {
                entries.push(Self::metadata_marker_entry());
            }
            entries.sort_by(|left, right| left.mounted_path.cmp(&right.mounted_path));
        }
        Ok(entries)
    }

    fn project_entries(
        directory: &str,
        files: impl IntoIterator<Item = EntryInfo>,
    ) -> Result<Vec<Entry>, i32> {
        let prefix = format!("{}/", directory.trim_end_matches('/'));
        let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
        for file in files {
            let full_path = mounted_path(&file.path)?;
            let Some(name) = full_path.strip_prefix(&prefix) else {
                continue;
            };
            if name.contains('/') {
                continue;
            }
            let entry = Entry {
                mounted_path: full_path.clone(),
                stored_path: Some(file.path),
                kind: file.kind,
                head: None,
            };
            match entries.get(name) {
                Some(previous) if previous.kind == EntryKind::Directory => {}
                _ => {
                    entries.insert(name.into(), entry);
                }
            }
        }
        Ok(entries.into_values().collect())
    }

    fn lookup_path(&mut self, path: &str) -> Result<u64, i32> {
        if let Some(ino) = self.path_to_inode.get(path).copied() {
            for handle in self.open_files.values().filter(|handle| handle.ino == ino) {
                if handle.file.is_linked().map_err(errno)?
                    && mounted_path(&handle.file.info().map_err(errno)?.path)? == path
                {
                    return Ok(ino);
                }
            }
        }
        if path == metadata_guard::MARKER_PATH && self.missing_metadata_marker()? {
            return self.register_entry(&Self::metadata_marker_entry());
        }
        if is_conflict_path(path) {
            let entry = self.conflict_entry(path)?;
            return self.register_entry(&entry);
        }
        let relative = path.strip_prefix('/').ok_or(EINVAL)?;
        if relative.is_empty() {
            return Err(ENOENT);
        }
        let parent = path
            .rsplit_once('/')
            .map(|(parent, _)| if parent.is_empty() { "/" } else { parent })
            .ok_or(EINVAL)?;
        let _ = parent;
        #[cfg(test)]
        self.core_lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let info = self.vault()?.get_entry_info(relative).map_err(errno)?;
        let entry = Entry {
            mounted_path: path.to_string(),
            stored_path: Some(info.path),
            kind: info.kind,
            head: None,
        };
        self.register_entry(&entry)
    }

    /// Attributes of a directory (`None`) or a file (size, mtime in signed Unix
    /// epoch nanoseconds, executable).
    fn attr(&self, ino: u64, info: Option<(u64, i64, bool)>) -> FileAttr {
        let (kind, size, mtime_ns, executable) = info.map_or(
            (FileType::Directory, 0, 0, false),
            |(size, mtime_ns, executable)| (FileType::RegularFile, size, mtime_ns, executable),
        );
        let mtime = epoch_ns_to_system_time(mtime_ns).unwrap_or(UNIX_EPOCH);
        FileAttr {
            ino,
            size,
            #[cfg(any(not(target_os = "macos"), feature = "fuse-t"))]
            blocks: size.div_ceil(512),
            #[cfg(not(target_os = "macos"))]
            atime: mtime,
            mtime,
            ctime: self
                .inode_status
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&ino)
                .map_or(UNIX_EPOCH, |status| status.changed),
            #[cfg(not(target_os = "macos"))]
            crtime: mtime,
            kind,
            perm: if kind == FileType::Directory || executable {
                0o700
            } else {
                0o600
            },
            nlink: if kind == FileType::Directory { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
        }
    }

    fn stat_inode(&self, ino: u64) -> Result<FileAttr, i32> {
        if self.marker_inodes.contains(&ino) {
            return self.metadata_marker_attr(ino);
        }
        if let Some(handle) = self.open_files.values().find(|handle| handle.ino == ino) {
            return self.handle_attr(ino, &handle.file);
        }
        let path = self.inode_to_path.get(&ino).ok_or(ENOENT)?;
        if let Some(head) = self.conflict_heads.get(&ino) {
            return self.conflict_attr(ino, head);
        }
        if let Some(stored_path) = self.stored_paths.get(&ino) {
            #[cfg(test)]
            self.core_lookups
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let info = self.vault()?.get_entry_info(stored_path).map_err(errno)?;
            let attr = if info.kind == EntryKind::File {
                self.attr(ino, Some((info.size_bytes, info.mtime_ns, info.executable)))
            } else {
                self.attr(ino, None)
            };
            return self.observe_attr(attr);
        }
        if ino != self.root_inode && path != CONFLICT_ROOT && self.entries(path)?.is_empty() {
            return Err(ENOENT);
        }
        let mut attr = self.attr(ino, None);
        if is_conflict_path(path) {
            attr.perm = 0o500;
        }
        self.observe_attr(attr)
    }

    fn handle_attr(&self, ino: u64, handle: &VaultFileHandle) -> Result<FileAttr, i32> {
        let info = handle.info().map_err(errno)?;
        let mut attr = self.attr(ino, Some((info.size, info.mtime_ns, info.executable)));
        if self.conflict_heads.contains_key(&ino) {
            attr.perm = 0o400;
        } else if !handle.is_linked().map_err(errno)? {
            attr.nlink = 0;
        }
        self.observe_attr(attr)
    }

    fn file_path(&self, ino: u64) -> Result<&str, i32> {
        if self.entry_kinds.get(&ino) == Some(&EntryKind::Directory) {
            return Err(EISDIR);
        }
        self.stored_paths
            .get(&ino)
            .map(String::as_str)
            .ok_or(ENOENT)
    }

    #[cfg(test)]
    fn read_inode(&self, ino: u64, offset: i64, size: u32) -> Result<Vec<u8>, i32> {
        let offset_bytes = u64::try_from(offset).map_err(|_| EINVAL)?;
        if self.marker_inodes.contains(&ino) {
            return Ok(Vec::new());
        }
        if let Some(head) = self.conflict_heads.get(&ino) {
            let mut bytes = Vec::new();
            self.vault()?
                .open_head_handle(&head.path, &head.version)
                .map_err(errno)?
                .read_range_to_writer(offset_bytes, u64::from(size), &mut bytes)
                .map_err(errno)?;
            return Ok(bytes);
        }
        let stored_path = self.file_path(ino)?;
        self.vault()?
            .read_range(stored_path, offset_bytes, u64::from(size))
            .map_err(errno)
    }

    #[cfg(test)]
    fn write_inode(&self, ino: u64, offset: i64, data: &[u8]) -> Result<u32, i32> {
        self.writable_inode(ino)?;
        let offset_bytes = u64::try_from(offset).map_err(|_| EINVAL)?;
        let count = u32::try_from(data.len()).map_err(|_| EINVAL)?;
        let stored_path = self.file_path(ino)?;
        self.vault()?
            .write_range(stored_path, offset_bytes, data)
            .map_err(errno)?;
        if !data.is_empty() {
            self.touch_inodes([ino]);
        }
        Ok(count)
    }

    fn write_handle(&self, ino: u64, fh: u64, offset: i64, data: &[u8]) -> Result<u32, i32> {
        self.check_handle(ino, fh, true)?;
        if offset < 0 {
            return Err(EINVAL);
        }
        let count = u32::try_from(data.len()).map_err(|_| EINVAL)?;
        if self.open_files[&fh].flags & libc::O_APPEND != 0 {
            self.open_files[&fh].file.append(data).map_err(errno)?;
        } else {
            self.open_files[&fh]
                .file
                .write_range(offset as u64, data)
                .map_err(errno)?;
        }
        if !data.is_empty() {
            self.touch_inodes([ino]);
        }
        Ok(count)
    }

    #[cfg(any(test, not(target_os = "macos")))]
    fn read_handle(&self, ino: u64, fh: u64, offset: i64, size: u32) -> Result<Vec<u8>, i32> {
        self.prepare_read_handle(ino, fh, offset, size)?.read()
    }

    fn prepare_read_handle(
        &self,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
    ) -> Result<PreparedRead, i32> {
        self.check_handle(ino, fh, false)?;
        let offset = u64::try_from(offset).map_err(|_| EINVAL)?;
        Ok(PreparedRead {
            file: (!self.marker_handles.contains_key(&fh))
                .then(|| self.open_files[&fh].file.clone()),
            offset_bytes: offset,
            length_bytes: u64::from(size.min(1024 * 1024)),
        })
    }

    fn truncate_inode(&self, ino: u64, size_bytes: u64) -> Result<FileAttr, i32> {
        self.writable_inode(ino)?;
        if let Some(handle) = self.open_files.values().find(|handle| handle.ino == ino) {
            let previous_size = handle.file.info().map_err(errno)?.size;
            handle.file.truncate(size_bytes).map_err(errno)?;
            if previous_size != size_bytes {
                self.touch_inodes([ino]);
            }
            return self.handle_attr(ino, &handle.file);
        }
        let stored_path = self.file_path(ino)?;
        let previous_size = self
            .vault()?
            .get_file_info(stored_path)
            .map_err(errno)?
            .size;
        self.vault()?
            .truncate_file(stored_path, size_bytes)
            .map_err(errno)?;
        if previous_size != size_bytes {
            self.touch_inodes([ino]);
        }
        self.stat_inode(ino)
    }

    fn set_inode_metadata(
        &self,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        fh: Option<u64>,
    ) -> Result<FileAttr, i32> {
        self.writable_inode(ino)?;
        if let (Some(_), Some(fh)) = (size, fh) {
            self.check_handle(ino, fh, true)?;
        }
        let attr = self.stat_inode(ino)?;
        // Copy utilities may reapply the existing permissions and ownership.
        // Only the owner execute bit is kept; any other change is refused
        // before truncation.
        let executable = match mode.map(|mode| mode & 0o7777) {
            None => None,
            Some(mode) if mode == u32::from(attr.perm) => None,
            Some(mode)
                if attr.kind == FileType::RegularFile
                    && mode & 0o7077 == 0
                    && mode & 0o600 == 0o600 =>
            {
                Some(mode & 0o100 != 0)
            }
            Some(_) => return Err(ENOSYS),
        };
        if uid.is_some_and(|uid| uid != attr.uid) || gid.is_some_and(|gid| gid != attr.gid) {
            return Err(ENOSYS);
        }
        let mut attr = match (size, fh) {
            (Some(size_bytes), Some(fh)) => {
                let file = &self.open_files.get(&fh).ok_or(EBADF)?.file;
                let previous_size_bytes = file.info().map_err(errno)?.size;
                file.truncate(size_bytes).map_err(errno)?;
                if previous_size_bytes != size_bytes {
                    self.touch_inodes([ino]);
                }
                self.handle_attr(ino, file)?
            }
            (Some(size_bytes), None) => self.truncate_inode(ino, size_bytes)?,
            (None, _) => attr,
        };
        if let Some(executable) = executable {
            let stored_path = self.file_path(ino)?;
            self.vault()?
                .set_executable(stored_path, executable)
                .map_err(errno)?;
            self.touch_inodes([ino]);
            attr = self.stat_inode(ino)?;
        }
        Ok(attr)
    }

    /// Persist a modification time; `None` means now.
    fn set_inode_mtime(&self, ino: u64, mtime: Option<SystemTime>) -> Result<FileAttr, i32> {
        self.writable_inode(ino)?;
        let attr = self.stat_inode(ino)?;
        if attr.kind != FileType::RegularFile {
            // Directory times are not stored.
            return Ok(attr);
        }
        let mtime_ns = system_time_to_epoch_ns(mtime.unwrap_or_else(SystemTime::now));
        let stored_path = self.file_path(ino)?;
        self.vault()?
            .set_mtime(stored_path, mtime_ns)
            .map_err(errno)?;
        self.touch_inodes([ino]);
        self.stat_inode(ino)
    }

    fn open_inode(&mut self, ino: u64, flags: i32) -> Result<u64, i32> {
        if self.marker_inodes.contains(&ino) {
            if flags & libc::O_ACCMODE != libc::O_RDONLY
                || flags & (libc::O_TRUNC | libc::O_CREAT | libc::O_APPEND) != 0
            {
                return Err(libc::EROFS);
            }
            let fh = self.next_fh;
            self.next_fh = fh.checked_add(1).ok_or(EIO)?;
            self.marker_handles.insert(fh, ino);
            return Ok(fh);
        }
        if self
            .inode_to_path
            .get(&ino)
            .is_some_and(|path| is_conflict_path(path))
            && (flags & libc::O_ACCMODE != libc::O_RDONLY
                || flags & (libc::O_TRUNC | libc::O_CREAT | libc::O_APPEND) != 0)
        {
            return Err(libc::EROFS);
        }
        Self::validate_open_flags(flags)?;
        let fh = self.next_fh;
        let next_fh = fh.checked_add(1).ok_or(EIO)?;
        for handle in self.open_files.values().filter(|handle| handle.ino == ino) {
            if !self.conflict_heads.contains_key(&ino) && !handle.file.is_linked().map_err(errno)? {
                // A remote publication may reuse the cached name. Only lookup
                // can assign that replacement its own mount inode.
                return Err(ENOENT);
            }
        }
        let attr = self.stat_inode(ino)?;
        if attr.kind != FileType::RegularFile {
            return Err(EISDIR);
        }
        let file = if let Some(head) = self.conflict_heads.get(&ino) {
            self.vault()?
                .open_head_handle(&head.path, &head.version)
                .map_err(errno)?
        } else {
            self.vault()?
                .open_file_handle_with_options(
                    self.file_path(ino)?,
                    false,
                    false,
                    flags & libc::O_TRUNC != 0,
                )
                .map_err(errno)?
        };
        if flags & libc::O_TRUNC != 0 && attr.size != 0 {
            self.touch_inodes([ino]);
        }
        self.next_fh = next_fh;
        self.open_files.insert(fh, OpenHandle { ino, flags, file });
        Ok(fh)
    }

    fn validate_open_flags(flags: i32) -> Result<(), i32> {
        if flags & libc::O_ACCMODE == libc::O_ACCMODE {
            return Err(EINVAL);
        }
        if flags & libc::O_TRUNC != 0 && flags & libc::O_ACCMODE == libc::O_RDONLY {
            return Err(EACCES);
        }
        Ok(())
    }

    fn create_path(&mut self, parent: u64, name: &OsStr, flags: i32) -> Result<u64, i32> {
        Self::validate_open_flags(flags)?;
        let entry = self.creation_entry(parent, name, EntryKind::File)?;
        let previous_size = self.existing_file_size(&entry)?;
        self.vault()?
            .create_file(
                entry.stored_path.as_deref().ok_or(EISDIR)?,
                flags & libc::O_EXCL != 0,
                flags & libc::O_TRUNC != 0,
            )
            .map_err(errno)?;
        let ino = self.register_entry(&entry)?;
        self.record_file_creation(ino, parent, previous_size, flags);
        Ok(ino)
    }

    fn existing_file_size(&self, entry: &Entry) -> Result<Option<u64>, i32> {
        match self
            .vault()?
            .get_file_info(entry.stored_path.as_deref().ok_or(EISDIR)?)
        {
            Ok(info) => Ok(Some(info.size)),
            Err(Error::NotFound(_)) => Ok(None),
            Err(error) => Err(errno(error)),
        }
    }

    fn record_file_creation(&self, ino: u64, parent: u64, previous_size: Option<u64>, flags: i32) {
        if previous_size.is_none() {
            self.touch_inodes([ino, parent]);
        } else if flags & libc::O_TRUNC != 0 && previous_size != Some(0) {
            self.touch_inodes([ino]);
        }
    }

    fn creation_entry(&mut self, parent: u64, name: &OsStr, kind: EntryKind) -> Result<Entry, i32> {
        let path = self.child_path(parent, name)?;
        self.writable_path(&path)?;
        let stored_path = match self.lookup_path(&path) {
            Ok(ino) => {
                if self.entry_kinds.get(&ino) != Some(&kind) {
                    return Err(if kind == EntryKind::File {
                        EISDIR
                    } else {
                        libc::EEXIST
                    });
                }
                self.stored_paths.get(&ino).ok_or(ENOENT)?.clone()
            }
            Err(ENOENT) => self.child_stored_path(parent, name)?,
            Err(error) => return Err(error),
        };
        Ok(Entry {
            mounted_path: path,
            stored_path: Some(stored_path),
            kind,
            head: None,
        })
    }

    fn child_stored_path(&self, parent: u64, name: &OsStr) -> Result<String, i32> {
        let name = name.to_str().ok_or(EINVAL)?;
        if parent == self.root_inode {
            return Ok(name.into());
        }
        let stored_parent = self.stored_paths.get(&parent).ok_or(ENOENT)?;
        Ok(format!("{stored_parent}/{name}"))
    }

    fn create_inode(
        &mut self,
        parent: u64,
        name: &OsStr,
        flags: i32,
    ) -> Result<(FileAttr, u64), i32> {
        let fh = self.next_fh;
        let next_fh = fh.checked_add(1).ok_or(EIO)?;
        Self::validate_open_flags(flags)?;
        let entry = self.creation_entry(parent, name, EntryKind::File)?;
        let previous_size = self.existing_file_size(&entry)?;
        let file = self
            .vault()?
            .open_file_handle_with_options(
                entry.stored_path.as_deref().ok_or(EISDIR)?,
                true,
                flags & libc::O_EXCL != 0,
                flags & libc::O_TRUNC != 0,
            )
            .map_err(errno)?;
        let ino = self.register_entry(&entry)?;
        self.record_file_creation(ino, parent, previous_size, flags);
        let attr = self.handle_attr(ino, &file)?;
        self.next_fh = next_fh;
        self.open_files.insert(fh, OpenHandle { ino, flags, file });
        Ok((attr, fh))
    }

    fn check_handle(&self, ino: u64, fh: u64, write: bool) -> Result<(), i32> {
        if let Some(marker) = self.marker_handles.get(&fh) {
            return if *marker != ino {
                Err(EBADF)
            } else if write {
                Err(libc::EROFS)
            } else {
                Ok(())
            };
        }
        let handle = self.open_files.get(&fh).ok_or(EBADF)?;
        if write && handle.ino == ino && self.conflict_heads.contains_key(&ino) {
            return Err(libc::EROFS);
        }
        if handle.ino != ino
            || (write && handle.flags & libc::O_ACCMODE == libc::O_RDONLY)
            || (!write && handle.flags & libc::O_ACCMODE == libc::O_WRONLY)
        {
            return Err(EBADF);
        }
        Ok(())
    }

    fn remove_inode(&mut self, path: &str) {
        if let Some(ino) = self.path_to_inode.remove(path) {
            self.inode_to_path.remove(&ino);
            self.stored_paths.remove(&ino);
            self.entry_kinds.remove(&ino);
            self.conflict_heads.remove(&ino);
            if !self.marker_handles.values().any(|marker| *marker == ino) {
                self.marker_inodes.remove(&ino);
            }
            if !self.open_files.values().any(|handle| handle.ino == ino)
                && !self.marker_handles.values().any(|marker| *marker == ino)
            {
                self.inode_status
                    .get_mut()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .remove(&ino);
            }
        }
    }

    fn unlink_path(&mut self, path: &str) -> Result<(), i32> {
        self.writable_path(path)?;
        self.flush_namespace(path)?;
        let ino = self.lookup_path(path)?;
        let stored_path = self.file_path(ino)?.to_string();
        self.vault()?.delete_file(&stored_path).map_err(errno)?;
        self.touch_inodes([ino]);
        self.touch_parents(&[path]);
        self.remove_inode(path);
        Ok(())
    }

    fn rename_path(&mut self, source: &str, destination: &str, overwrite: bool) -> Result<(), i32> {
        self.writable_path(source)?;
        self.writable_path(destination)?;
        self.flush_namespace(source)?;
        self.flush_namespace(destination)?;
        let ino = self.lookup_path(source)?;
        let kind = *self.entry_kinds.get(&ino).ok_or(ENOENT)?;
        let stored_source = self.stored_paths.get(&ino).ok_or(ENOENT)?.clone();
        let stored_destination = match self.lookup_path(destination) {
            Ok(_) if !overwrite => return Err(libc::EEXIST),
            Ok(destination_ino) => self
                .stored_paths
                .get(&destination_ino)
                .ok_or(ENOENT)?
                .clone(),
            Err(ENOENT) => {
                let (parent_path, name) = destination.rsplit_once('/').ok_or(EINVAL)?;
                let parent_path = if parent_path.is_empty() {
                    "/"
                } else {
                    parent_path
                };
                let parent = if parent_path == "/" {
                    self.root_inode
                } else {
                    self.lookup_path(parent_path)?
                };
                if self.stat_inode(parent)?.kind != FileType::Directory {
                    return Err(ENOTDIR);
                }
                self.child_stored_path(parent, OsStr::new(name))?
            }
            Err(error) => return Err(error),
        };
        let prefix = format!("{source}/");
        let moves: Vec<_> = self
            .path_to_inode
            .iter()
            .filter(|(path, _)| {
                source != destination
                    && (path.as_str() == source
                        || (kind == EntryKind::Directory && path.starts_with(&prefix)))
            })
            .map(|(path, ino)| {
                let stored = self
                    .stored_paths
                    .get(ino)
                    .map(|path| {
                        let suffix = path.strip_prefix(&stored_source).ok_or(EIO)?;
                        if !suffix.is_empty() && !suffix.starts_with('/') {
                            return Err(EIO);
                        }
                        Ok(format!("{stored_destination}{suffix}"))
                    })
                    .transpose()?;
                Ok((
                    path.clone(),
                    *ino,
                    format!("{destination}{}", &path[source.len()..]),
                    stored,
                ))
            })
            .collect::<Result<_, i32>>()?;
        match kind {
            EntryKind::File => self
                .vault()?
                .move_file_with_overwrite(&stored_source, &stored_destination, overwrite)
                .map_err(errno)?,
            EntryKind::Directory => self
                .vault()?
                .rename_directory(&stored_source, &stored_destination, overwrite)
                .map_err(errno)?,
        }
        if source != destination {
            self.touch_inodes([ino]);
            self.touch_parents(&[source, destination]);
            let target_prefix = format!("{destination}/");
            let replaced: Vec<_> = self
                .path_to_inode
                .keys()
                .filter(|path| {
                    path.as_str() == destination
                        || (kind == EntryKind::Directory && path.starts_with(&target_prefix))
                })
                .cloned()
                .collect();
            for path in replaced {
                if let Some(replaced_ino) = self.path_to_inode.get(&path) {
                    self.touch_inodes([*replaced_ino]);
                }
                self.remove_inode(&path);
            }
            for (old, ino, new, stored) in moves {
                self.path_to_inode.remove(&old);
                self.path_to_inode.insert(new.clone(), ino);
                self.inode_to_path.insert(ino, new);
                if let Some(stored) = stored {
                    self.stored_paths.insert(ino, stored);
                }
            }
        }
        Ok(())
    }

    fn copy_whole_file(
        &self,
        source: u64,
        destination: u64,
        length_bytes: u64,
    ) -> Result<u32, i32> {
        self.writable_inode(destination)?;
        if source == destination {
            return Err(EINVAL);
        }
        let source_path = self.file_path(source)?;
        let destination_path = self.file_path(destination)?;
        for handle in self
            .open_files
            .values()
            .filter(|handle| handle.ino == source || handle.ino == destination)
        {
            handle.file.flush().map_err(errno)?;
        }
        let vault = self.vault()?;
        let source_info = vault.get_file_info(source_path).map_err(errno)?;
        let destination_info = vault.get_file_info(destination_path).map_err(errno)?;
        if length_bytes < source_info.size || destination_info.size > source_info.size {
            return Err(ENOSYS);
        }
        let copied = u32::try_from(source_info.size).map_err(|_| ENOSYS)?;
        vault
            .copy_file_contents(source_path, destination_path)
            .map_err(errno)?;
        drop(vault);
        self.touch_inodes([destination]);
        Ok(copied)
    }

    fn mkdir_path(&mut self, parent: u64, name: &OsStr) -> Result<FileAttr, i32> {
        let entry = self.creation_entry(parent, name, EntryKind::Directory)?;
        self.vault()?
            .create_directory(entry.stored_path.as_deref().ok_or(ENOENT)?)
            .map_err(errno)?;
        let ino = self.register_entry(&entry)?;
        self.touch_inodes([ino, parent]);
        self.stat_inode(ino)
    }

    fn rmdir_path(&mut self, path: &str) -> Result<(), i32> {
        self.writable_path(path)?;
        let ino = self.lookup_path(path)?;
        if self.entry_kinds.get(&ino) != Some(&EntryKind::Directory) {
            return Err(ENOTDIR);
        }
        if !self.entries(path)?.is_empty() {
            return Err(libc::ENOTEMPTY);
        }
        let stored = self.stored_paths.get(&ino).ok_or(ENOENT)?.clone();
        self.vault()?
            .remove_empty_directory(&stored)
            .map_err(errno)?;
        self.touch_inodes([ino]);
        self.touch_parents(&[path]);
        self.remove_inode(path);
        Ok(())
    }

    fn flush_namespace(&self, path: &str) -> Result<(), i32> {
        let prefix = format!("{path}/");
        for handle in self.open_files.values() {
            let current = mounted_path(&handle.file.info().map_err(errno)?.path)?;
            if current == path || current.starts_with(&prefix) {
                handle.file.flush().map_err(errno)?;
            }
        }
        Ok(())
    }

    fn flush_handle(&self, ino: u64, fh: u64) -> Result<(), i32> {
        if self.marker_handles.contains_key(&fh) {
            return self.check_handle(ino, fh, false);
        }
        let handle = self.open_files.get(&fh).ok_or(EBADF)?;
        if handle.ino != ino {
            return Err(EBADF);
        }
        handle.file.flush().map_err(errno)?;
        Ok(())
    }

    fn release_handle(&mut self, ino: u64, fh: u64) -> Result<(), i32> {
        if self.marker_handles.contains_key(&fh) {
            self.check_handle(ino, fh, false)?;
            self.marker_handles.remove(&fh);
            if !self.inode_to_path.contains_key(&ino)
                && !self.marker_handles.values().any(|marker| *marker == ino)
            {
                self.marker_inodes.remove(&ino);
                self.inode_status.get_mut().map_err(|_| EIO)?.remove(&ino);
            }
            return Ok(());
        }
        if self
            .open_files
            .get(&fh)
            .is_none_or(|handle| handle.ino != ino)
        {
            return Err(EBADF);
        }
        let released = self
            .open_files
            .remove(&fh)
            .ok_or(EBADF)?
            .file
            .release()
            .map_err(errno);
        if !self.inode_to_path.contains_key(&ino)
            && !self.open_files.values().any(|handle| handle.ino == ino)
        {
            self.inode_status
                .get_mut()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&ino);
        }
        let collected = self.vault()?.collect_closed_file_handles().map_err(errno);
        released?;
        collected
    }

    fn copy_handles(
        &self,
        source: u64,
        source_fh: u64,
        destination: u64,
        destination_fh: u64,
        length: u64,
    ) -> Result<u32, i32> {
        if self.marker_handles.contains_key(&source_fh)
            || self.marker_handles.contains_key(&destination_fh)
        {
            return Err(ENOSYS);
        }
        self.check_handle(source, source_fh, false)?;
        self.check_handle(destination, destination_fh, true)?;
        if self.open_files[&destination_fh].flags & libc::O_APPEND != 0 {
            return Err(EBADF);
        }
        if !self.open_files[&source_fh]
            .file
            .is_linked()
            .map_err(errno)?
            || !self.open_files[&destination_fh]
                .file
                .is_linked()
                .map_err(errno)?
        {
            return Err(ENOSYS);
        }
        self.copy_whole_file(source, destination, length)
    }
}

impl Default for EncryptedFuse {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io;
    use tempfile::TempDir;

    #[test]
    fn space_report_describes_the_disk_holding_the_vault() {
        let storage = TempDir::new().unwrap();
        let vault = Vault::create(storage.path(), "password").unwrap();
        let report = EncryptedFuse::with_vault(vault).space_report().unwrap();
        assert!(report.block_size_bytes > 0);
        assert!(report.total_blocks > 0);
        assert!(report.available_blocks <= report.free_blocks);
        assert!(report.free_blocks <= report.total_blocks);
        assert_eq!(
            EncryptedFuse::new().space_report().unwrap(),
            SpaceReport::default()
        );
    }

    #[cfg(feature = "iroh-p2p")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn partial_device_quic_vault_and_fuse_reads_evict_safely_and_fail_offline() {
        use cipherfs::core::index::Role;
        use cipherfs::sync::{
            BackgroundSync, BackgroundSyncOptions, NodeAddr, P2pSyncNode, RelayConfig,
        };
        use std::time::{Duration, Instant};
        let root = TempDir::new().unwrap();
        let full = Arc::new(Vault::create(root.path().join("full"), "password").unwrap());
        let pending = cipherfs::core::vault::PendingDevice::new("partial").unwrap();
        let bundle = full.enroll_device(&pending.request().unwrap()).unwrap();
        let partial = Arc::new(
            pending
                .complete(
                    root.path().join("partial"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
                .unwrap(),
        );
        partial.set_role(Role::Partial).unwrap();
        // Incompressible, so each cached copy keeps its full size against the
        // read-cache budget.
        let body = |byte: u8, len: usize| {
            let mut body = vec![0; len];
            blake3::Hasher::new()
                .update(&[byte])
                .finalize_xof()
                .fill(&mut body);
            body
        };
        for (path, byte) in [
            ("old", 11),
            ("held", 22),
            ("unheld", 33),
            ("pinned/guide", 44),
        ] {
            full.write_file(
                path,
                &body(
                    byte,
                    if path.starts_with("pinned/") {
                        4096
                    } else {
                        100_000
                    },
                ),
            )
            .unwrap();
            full.flush_remote_pack(true).unwrap().unwrap();
        }
        full.publish_sync_position().unwrap();
        full.flush_pending_records().unwrap();
        let mut policy = partial.local_content_policy().unwrap();
        policy.pinned_directories = vec!["pinned".into()];
        policy.read_cache_max_bytes = 120_000;
        partial.set_local_content_policy(&policy).unwrap();
        let source = P2pSyncNode::bind(full.clone(), RelayConfig::no_relay())
            .await
            .unwrap();
        let background = BackgroundSync::start(
            partial.clone(),
            BackgroundSyncOptions {
                relay: RelayConfig::no_relay(),
                poll_interval: Duration::from_secs(3600),
                ..Default::default()
            },
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let source_addr = source.node_addr().await.unwrap();
        let source_addr = NodeAddr::new(source.node_id())
            .with_direct_addresses(source_addr.direct_addresses().copied());
        background.synchronize(source_addr.clone()).await.unwrap();
        // Publish the Full device's holder position before testing confirmed eviction.
        source
            .synchronize_and_wait(background.node_addr().await.unwrap())
            .await
            .unwrap();
        background.synchronize(source_addr.clone()).await.unwrap();
        for path in ["old", "held", "unheld", "pinned/guide"] {
            let version = partial.head(path).unwrap().version;
            assert!(
                partial
                    .version_availability(&version)
                    .unwrap()
                    .contains(&cipherfs::core::Holder::Device(full.device_id().unwrap()))
            );
        }
        assert!(!partial.is_content_cached("old").unwrap());
        assert!(!partial.is_content_cached("held").unwrap());
        assert!(!partial.is_content_cached("unheld").unwrap());
        assert_eq!(partial.read_file("pinned/guide").unwrap(), body(44, 4096));
        assert_eq!(partial.read_file("old").unwrap(), body(11, 100_000));
        partial
            .write_file("unpublished", &body(55, 80_000))
            .unwrap();
        assert!(!full.exists("unpublished").unwrap());
        let mut fuse = EncryptedFuse::with_shared_vault(partial.clone());
        let held = fuse.lookup_path("/held").unwrap();
        let handle = fuse.open_inode(held, libc::O_RDONLY).unwrap();
        // The content worker publishes a change after eviction. Subscribe
        // before the read that schedules it so a fast round cannot be missed.
        let mut content_changes = background.subscribe_changes();
        assert_eq!(
            fuse.read_handle(held, handle, 0, 100_000).unwrap(),
            body(22, 100_000)
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while partial.is_content_cached("old").unwrap()
                || !partial.is_content_cached("pinned/guide").unwrap()
            {
                content_changes.changed().await.unwrap();
            }
        })
        .await
        .expect("ordinary reads did not schedule confirmed cache eviction");
        assert!(
            partial.is_content_cached("held").unwrap(),
            "open FUSE snapshot was evicted"
        );
        assert!(
            partial.is_content_cached("unpublished").unwrap(),
            "unconfirmed local write was evicted"
        );
        assert!(partial.cached_content_bytes().unwrap() <= policy.read_cache_max_bytes);
        policy.read_cache_max_bytes = 16_000;
        partial.set_local_content_policy(&policy).unwrap();
        fuse.release_handle(held, handle).unwrap();
        partial.evict_read_cache().unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while partial.is_content_cached("held").unwrap() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("release did not evict eligible handle content");
        assert!(partial.is_content_cached("unpublished").unwrap());
        source.shutdown().await.unwrap();
        // Keep the peer configured: background reconnect is active throughout both reads.
        background.add_peer(source_addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if background
                    .status()
                    .await
                    .iter()
                    .any(|status| status.is_syncing)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("background reconnect did not start");
        let started = Instant::now();
        assert!(matches!(
            partial.read_file("unheld"),
            Err(cipherfs::core::Error::ContentUnavailable)
        ));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "offline Vault read waited for reconnect"
        );
        let ino = fuse.lookup_path("/unheld").unwrap();
        let fh = fuse.open_inode(ino, libc::O_RDONLY).unwrap();
        let started = Instant::now();
        let errno = fuse.read_handle(ino, fh, 0, 100_000).unwrap_err();
        let elapsed = started.elapsed();
        fuse.release_handle(ino, fh).unwrap();
        assert_eq!(
            background.status().await.len(),
            1,
            "offline peer configuration was removed"
        );
        background.shutdown().await.unwrap();
        assert_eq!(errno, libc::EIO);
        assert!(
            elapsed < Duration::from_millis(500),
            "offline FUSE read waited for reconnect: {elapsed:?}"
        );
    }

    #[cfg(feature = "sync")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn last_fuse_handle_release_schedules_pending_eviction() {
        let root = TempDir::new().unwrap();
        let full = Vault::create(root.path().join("full"), "password").unwrap();
        full.write_file("remote", b"confirmed open content")
            .unwrap();
        let pending = cipherfs::core::vault::PendingDevice::new("partial").unwrap();
        let bundle = full.enroll_device(&pending.request().unwrap()).unwrap();
        let partial = pending
            .complete(
                root.path().join("partial"),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
        partial
            .set_role(cipherfs::core::index::Role::Partial)
            .unwrap();
        full.flush_remote_pack(true).unwrap().unwrap();
        full.publish_sync_position().unwrap();
        import_history(&full, &partial);
        let version = partial.head("remote").unwrap().version;
        assert!(
            partial
                .version_availability(&version)
                .unwrap()
                .contains(&cipherfs::core::Holder::Device(full.device_id().unwrap())),
            "the Full device must confirm the remote content before eviction"
        );
        let mut policy = partial.local_content_policy().unwrap();
        policy.read_cache_max_bytes = 0;
        partial.set_local_content_policy(&policy).unwrap();
        partial
            .write_file("unsynced", b"unconfirmed stays")
            .unwrap();
        let partial = Arc::new(partial);
        let background = cipherfs::sync::BackgroundSync::start(
            partial.clone(),
            Default::default(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!background.content_status().is_fetching);
        let mut fuse = EncryptedFuse::with_shared_vault(partial.clone());
        let ino = fuse.lookup_path("/remote").unwrap();
        let first = fuse.open_inode(ino, libc::O_RDONLY).unwrap();
        let second = fuse.open_inode(ino, libc::O_RDONLY).unwrap();
        assert_eq!(
            fuse.read_handle(ino, first, 0, 100).unwrap(),
            b"confirmed open content"
        );
        let units = full.content_units("remote").unwrap();
        fuse.release_handle(ino, first).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            units
                .iter()
                .all(|unit| partial.get_cached_ciphertext(unit).unwrap().is_some()),
            "another open handle must keep its snapshot protected"
        );
        fuse.release_handle(ino, second).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while units
                .iter()
                .any(|unit| partial.get_cached_ciphertext(unit).unwrap().is_some())
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("last FUSE release did not schedule budget eviction");
        assert!(
            partial
                .content_units("unsynced")
                .unwrap()
                .iter()
                .all(|unit| partial.get_cached_ciphertext(unit).unwrap().is_some())
        );
        background.shutdown().await.unwrap();
    }

    #[test]
    fn shared_vault_content_sources_reach_fuse_handles_without_read_ahead() {
        let root = TempDir::new().unwrap();
        let full = Vault::create(root.path().join("full"), "password").unwrap();
        let pending = cipherfs::core::vault::PendingDevice::new("partial fuse").unwrap();
        let bundle = full.enroll_device(&pending.request().unwrap()).unwrap();
        let partial_path = root.path().join("partial");
        let partial = pending
            .complete(
                &partial_path,
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
        partial
            .set_role(cipherfs::core::index::Role::Partial)
            .unwrap();
        full.write_file("remote", b"shared content source").unwrap();
        let frontier: Vec<_> = partial
            .local_frontier()
            .unwrap()
            .into_iter()
            .map(|segment| (segment.device, segment.seq))
            .collect();
        for (_, bytes) in full.export_segments_since(&frontier).unwrap() {
            partial.import_segment(&bytes).unwrap();
        }
        let partial = Arc::new(partial);
        let mut fuse = EncryptedFuse::with_shared_vault(partial.clone());
        assert_eq!(fuse.entries("/").unwrap().len(), 2);
        let inode = fuse.lookup_path("/remote").unwrap();
        let handle = fuse.open_inode(inode, libc::O_RDONLY).unwrap();
        assert_eq!(partial.cached_content_bytes().unwrap(), 0);
        assert!(fuse.read_handle(inode, handle, 0, 32).is_err());
        partial
            .add_content_source(full.cached_ciphertext_source().unwrap())
            .unwrap();
        assert_eq!(
            fuse.read_handle(inode, handle, 0, 32).unwrap(),
            b"shared content source"
        );
        fuse.release_handle(inode, handle).unwrap();
        drop(fuse);
        assert_eq!(Arc::strong_count(&partial), 1);
        drop(partial);
        Vault::open(&partial_path, "password").unwrap();
    }

    /// Exchange segments both ways and let each side fetch the other's content.
    fn import_history(source: &Vault, target: &Vault) {
        target
            .add_content_source(source.cached_ciphertext_source().unwrap())
            .unwrap();
        loop {
            let frontier: Vec<_> = target
                .local_frontier()
                .unwrap()
                .into_iter()
                .map(|segment| (segment.device, segment.seq))
                .collect();
            let mut progress = false;
            for (_, bytes) in source.export_segments_since(&frontier).unwrap() {
                if target.import_segment(&bytes).unwrap() == cipherfs::core::ImportOutcome::Imported
                {
                    progress = true;
                }
            }
            if !progress {
                return;
            }
        }
    }

    fn own_segments(vault: &Vault) -> u64 {
        vault.flush_pending_records().unwrap();
        let device = vault.device_id().unwrap();
        vault
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|segment| segment.device == device)
            .unwrap()
            .seq
    }

    #[test]
    fn a_directory_shadows_a_file_of_the_same_name_and_mkdir_is_synchronized() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("dir/item", b"relative").unwrap();
        vault.write_file("dir2/item", b"other").unwrap();
        vault.write_file("dir", b"shadowed file").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let names: Vec<_> = fuse
            .entries("/")
            .unwrap()
            .into_iter()
            .map(|entry| (entry.mounted_path, entry.kind))
            .collect();
        assert_eq!(
            names,
            [
                (CONFLICT_ROOT.to_owned(), EntryKind::Directory),
                ("/dir".to_owned(), EntryKind::Directory),
                ("/dir2".to_owned(), EntryKind::Directory)
            ]
        );
        let ino = fuse.lookup_path("/dir").unwrap();
        assert_eq!(fuse.stat_inode(ino).unwrap().kind, FileType::Directory);
        let ino = fuse.lookup_path("/dir/item").unwrap();
        assert_eq!(fuse.read_inode(ino, 1, 4).unwrap(), b"elat");
        assert_eq!(fuse.lookup_path("/dir/missing").err(), Some(ENOENT));
        // An empty directory is published as a synchronized entry.
        let before = own_segments(&fuse.vault().unwrap());
        let made = fuse.mkdir_path(1, OsStr::new("empty")).unwrap();
        assert_eq!(made.kind, FileType::Directory);
        assert_eq!(own_segments(&fuse.vault().unwrap()), before + 1);
        assert_eq!(EncryptedFuse::new().entries("/").err(), Some(ENODEV));
    }

    #[test]
    fn conflict_view_lists_every_content_head_and_shadowed_file_read_only() {
        let root = TempDir::new().unwrap();
        let a = Vault::create(root.path().join("a"), "password").unwrap();
        let b = {
            let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&a).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        root.path().join("b"),
                        "password",
                        &bundle,
                        cipherfs::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap();
        a.write_file("notes/file", b"base").unwrap();
        import_history(&a, &b);
        a.write_file("notes/file", b"edit a").unwrap();
        b.write_file("notes/file", b"edit b").unwrap();
        a.write_file("a", b"shadowed").unwrap();
        a.write_file("a/b", b"child").unwrap();
        import_history(&b, &a);
        let observer = a.clone();
        let mut fuse = EncryptedFuse::with_vault(a);
        let root_inode = fuse.lookup_path(CONFLICT_ROOT).unwrap();
        assert_eq!(fuse.stat_inode(root_inode).unwrap().perm, 0o500);
        let names: Vec<_> = fuse
            .entries(CONFLICT_ROOT)
            .unwrap()
            .into_iter()
            .map(|entry| entry.mounted_path)
            .collect();
        assert_eq!(
            names,
            ["/.cipherfs-conflicts/a", "/.cipherfs-conflicts/notes"]
        );
        let mut pinned = None;
        for path in ["a", "notes/file"] {
            let virtual_dir = format!("{CONFLICT_ROOT}/{path}");
            let entries = fuse.entries(&virtual_dir).unwrap();
            assert_eq!(entries.len(), if path == "a" { 1 } else { 2 });
            for entry in entries {
                let head = entry.head.as_ref().unwrap();
                let version_info = observer.version_info(&head.version).unwrap();
                let expected_name = format!(
                    "{}-{}-{}",
                    version_info.time_ms,
                    version_info.origin_device,
                    format_args!("b3-{}", &head.version.to_string()[3..15])
                );
                assert!(entry.mounted_path.ends_with(&expected_name));
                let ino = fuse.lookup_path(&entry.mounted_path).unwrap();
                assert_eq!(fuse.stat_inode(ino).unwrap().perm, 0o400);
                assert_eq!(fuse.open_inode(ino, libc::O_RDWR).err(), Some(libc::EROFS));
                assert_eq!(
                    fuse.open_inode(ino, libc::O_RDONLY | libc::O_TRUNC).err(),
                    Some(libc::EROFS)
                );
                let fh = fuse.open_inode(ino, libc::O_RDONLY).unwrap();
                let mut expected = Vec::new();
                observer
                    .read_head_to_writer(path, &head.version, &mut expected)
                    .unwrap();
                assert_eq!(fuse.read_handle(ino, fh, 0, 1024).unwrap(), expected);
                assert_eq!(
                    fuse.write_handle(ino, fh, 0, b"no").err(),
                    Some(libc::EROFS)
                );
                assert_eq!(fuse.truncate_inode(ino, 0).err(), Some(libc::EROFS));
                assert_eq!(fuse.set_inode_mtime(ino, None).err(), Some(libc::EROFS));
                assert_eq!(
                    fuse.set_inode_metadata(ino, None, None, None, None, None)
                        .err(),
                    Some(libc::EROFS)
                );
                assert_eq!(
                    fuse.unlink_path(&entry.mounted_path).err(),
                    Some(libc::EROFS)
                );
                assert_eq!(
                    fuse.rename_path(&entry.mounted_path, "/moved", true).err(),
                    Some(libc::EROFS)
                );
                if path == "notes/file" {
                    pinned = Some((ino, fh, expected));
                }
            }
        }
        let (ino, fh, expected) = pinned.unwrap();
        observer.write_file("notes/file", b"resolved").unwrap();
        assert!(
            fuse.entries("/.cipherfs-conflicts/notes/file")
                .unwrap()
                .is_empty()
        );
        assert_eq!(fuse.read_handle(ino, fh, 0, 1024).unwrap(), expected);
        assert_eq!(fuse.stat_inode(ino).unwrap().nlink, 1);
    }

    #[test]
    fn conflict_root_is_reserved_even_without_conflicts() {
        let root = TempDir::new().unwrap();
        let vault = Vault::create(root.path(), "password").unwrap();
        // Core may store this key; the mount always projects the reserved view.
        vault
            .write_file(".cipherfs-conflicts", b"hidden reserved key")
            .unwrap();
        vault.write_file("normal", b"normal").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let root = fuse.lookup_path(CONFLICT_ROOT).unwrap();
        assert_eq!(fuse.stat_inode(root).unwrap().kind, FileType::Directory);
        assert!(fuse.entries(CONFLICT_ROOT).unwrap().is_empty());
        assert_eq!(
            fuse.mkdir_path(1, OsStr::new(".cipherfs-conflicts")).err(),
            Some(libc::EROFS)
        );
        assert_eq!(
            fuse.create_path(
                1,
                OsStr::new(".cipherfs-conflicts"),
                libc::O_CREAT | libc::O_RDWR
            )
            .err(),
            Some(libc::EROFS)
        );
        assert_eq!(
            fuse.create_path(root, OsStr::new("new"), libc::O_CREAT | libc::O_RDWR)
                .err(),
            Some(libc::EROFS)
        );
        assert_eq!(
            fuse.mkdir_path(root, OsStr::new("new")).err(),
            Some(libc::EROFS)
        );
        assert_eq!(fuse.unlink_path(CONFLICT_ROOT).err(), Some(libc::EROFS));
        assert_eq!(fuse.rmdir_path(CONFLICT_ROOT).err(), Some(libc::EROFS));
        assert_eq!(
            fuse.rename_path("/normal", "/.cipherfs-conflicts/new", true)
                .err(),
            Some(libc::EROFS)
        );
        assert_eq!(
            fuse.lookup_path("/.cipherfs-conflicts/missing").err(),
            Some(ENOENT)
        );
    }

    #[test]
    fn modification_time_and_executable_bit_persist() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("script", b"#!/bin/sh").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let ino = fuse.lookup_path("/script").unwrap();
        let mtime = UNIX_EPOCH + Duration::new(1_600_000_000, 123_456_789);
        assert_eq!(fuse.set_inode_mtime(ino, Some(mtime)).unwrap().mtime, mtime);
        let before_epoch = UNIX_EPOCH - Duration::new(1, 250_000_000);
        assert_eq!(
            fuse.set_inode_mtime(ino, Some(before_epoch)).unwrap().mtime,
            before_epoch
        );
        assert_eq!(
            fuse.vault()
                .unwrap()
                .get_file_info("script")
                .unwrap()
                .mtime_ns,
            -1_250_000_000
        );
        assert_eq!(fuse.set_inode_mtime(ino, Some(mtime)).unwrap().mtime, mtime);
        let attr = fuse
            .set_inode_metadata(ino, Some(0o700), None, None, None, None)
            .unwrap();
        assert_eq!(attr.perm, 0o700);
        assert_eq!(
            fuse.set_inode_metadata(ino, Some(0o755), None, None, None, None)
                .err(),
            Some(ENOSYS)
        );
        let directory_ino = 1;
        assert_eq!(
            fuse.set_inode_metadata(directory_ino, Some(0o600), None, None, None, None)
                .err(),
            Some(ENOSYS)
        );
        drop(fuse);
        let reopened = Vault::open(directory.path(), "password").unwrap();
        let info = reopened.get_file_info("script").unwrap();
        assert_eq!(info.mtime_ns, 1_600_000_000_123_456_789);
        assert!(info.executable);
    }

    #[test]
    fn inode_status_time_changes_only_for_successful_mutations() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("file", b"old").unwrap();
        let before_mount = SystemTime::now();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let root = fuse.stat_inode(1).unwrap();
        assert!(root.ctime >= before_mount && root.ctime <= SystemTime::now());
        let ino = fuse.lookup_path("/file").unwrap();
        let fh = fuse.open_inode(ino, libc::O_RDWR).unwrap();
        let initial = fuse.stat_inode(ino).unwrap();
        assert!(initial.ctime >= before_mount && initial.ctime <= SystemTime::now());
        assert_eq!(fuse.read_handle(ino, fh, 0, 3).unwrap(), b"old");
        assert_eq!(fuse.write_handle(ino, fh, 0, b"").unwrap(), 0);
        assert_eq!(fuse.truncate_inode(ino, 3).unwrap().ctime, initial.ctime);
        assert_eq!(
            fuse.set_inode_metadata(
                ino,
                Some(0o600),
                Some(initial.uid),
                Some(initial.gid),
                None,
                Some(fh),
            )
            .unwrap()
            .ctime,
            initial.ctime
        );
        let (_, second_fh) = fuse
            .create_inode(1, OsStr::new("file"), libc::O_RDWR | libc::O_CREAT)
            .unwrap();
        assert_eq!(
            fuse.create_inode(1, OsStr::new("file"), libc::O_RDWR | libc::O_EXCL)
                .err(),
            Some(libc::EEXIST)
        );
        assert_eq!(fuse.write_handle(ino, fh, -1, b"bad").err(), Some(EINVAL));
        assert_eq!(
            fuse.set_inode_metadata(ino, Some(0o644), None, None, Some(0), Some(fh))
                .err(),
            Some(ENOSYS)
        );
        let readonly_fh = fuse.open_inode(ino, libc::O_RDONLY).unwrap();
        assert_eq!(
            fuse.write_handle(ino, readonly_fh, 0, b"bad").err(),
            Some(EBADF)
        );
        fuse.rename_path("/file", "/file", true).unwrap();
        fuse.flush_handle(ino, fh).unwrap();
        assert_eq!(fuse.stat_inode(ino).unwrap().ctime, initial.ctime);
        assert_eq!(fuse.stat_inode(1).unwrap().ctime, root.ctime);
        fuse.write_handle(ino, fh, 0, b"new").unwrap();
        let written = fuse.stat_inode(ino).unwrap();
        assert_ne!(written.ctime, initial.ctime);
        assert_eq!(fuse.stat_inode(ino).unwrap().ctime, written.ctime);
        let truncated = fuse.truncate_inode(ino, 1).unwrap();
        assert_ne!(truncated.ctime, written.ctime);
        assert_eq!(fuse.stat_inode(ino).unwrap().ctime, truncated.ctime);
        assert_eq!(fuse.stat_inode(1).unwrap().ctime, root.ctime);
        for handle in [fh, second_fh, readonly_fh] {
            fuse.release_handle(ino, handle).unwrap();
        }
        assert!(fuse.inode_status.lock().unwrap().contains_key(&ino));
    }

    #[test]
    fn exclusive_rename_preserves_source_and_existing_destination() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("source", b"source").unwrap();
        vault.write_file("occupied", b"destination").unwrap();
        vault.write_file("directory/nested", b"nested").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault.clone());
        #[cfg(target_os = "linux")]
        let exclusive = libc::RENAME_NOREPLACE;
        #[cfg(target_os = "macos")]
        let exclusive = libc::RENAME_EXCL;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(rename_allows_overwrite(exclusive), Ok(false));
        #[cfg(target_os = "linux")]
        for flag in [libc::RENAME_EXCHANGE, libc::RENAME_WHITEOUT] {
            assert_eq!(rename_allows_overwrite(flag), Err(ENOSYS));
        }
        assert_eq!(rename_allows_overwrite(0), Ok(true));
        assert_eq!(
            fuse.rename_path("/source", "/occupied", false),
            Err(libc::EEXIST)
        );
        assert_eq!(
            fuse.rename_path("/directory", "/occupied", false),
            Err(libc::EEXIST)
        );
        assert_eq!(
            fuse.rename_path("/source", "/source", false),
            Err(libc::EEXIST)
        );
        assert_eq!(vault.read_file("source").unwrap(), b"source");
        assert_eq!(vault.read_file("occupied").unwrap(), b"destination");
        let units = vault.content_units("source").unwrap();
        fuse.rename_path("/source", "/renamed", false).unwrap();
        assert_eq!(vault.content_units("renamed").unwrap(), units);
        fuse.rename_path("/directory", "/moved", false).unwrap();
        assert_eq!(vault.read_file("moved/nested").unwrap(), b"nested");
    }

    #[test]
    fn namespace_status_time_remains_bound_to_retained_inode_identity() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("source", b"source").unwrap();
        vault.write_file("destination", b"old destination").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let source = fuse.lookup_path("/source").unwrap();
        let destination = fuse.lookup_path("/destination").unwrap();
        let source_fh = fuse.open_inode(source, libc::O_RDWR).unwrap();
        let old_fh = fuse.open_inode(destination, libc::O_RDWR).unwrap();
        let second_old_fh = fuse.open_inode(destination, libc::O_RDWR).unwrap();
        let initial_source = fuse.stat_inode(source).unwrap().ctime;
        let initial_destination = fuse.stat_inode(destination).unwrap().ctime;
        let initial_root = fuse.stat_inode(1).unwrap().ctime;
        fuse.rename_path("/source", "/destination", true).unwrap();
        assert_eq!(fuse.lookup_path("/destination").unwrap(), source);
        let current_time = fuse.stat_inode(source).unwrap().ctime;
        let orphan = fuse.stat_inode(destination).unwrap();
        assert_ne!(current_time, initial_source);
        assert_ne!(orphan.ctime, initial_destination);
        assert_eq!(orphan.nlink, 0);
        assert_ne!(fuse.stat_inode(1).unwrap().ctime, initial_root);
        fuse.write_handle(destination, old_fh, 0, b"orphan")
            .unwrap();
        assert_ne!(fuse.stat_inode(destination).unwrap().ctime, orphan.ctime);
        assert_eq!(fuse.stat_inode(source).unwrap().ctime, current_time);
        fuse.release_handle(destination, old_fh).unwrap();
        assert!(fuse.inode_status.lock().unwrap().contains_key(&destination));
        fuse.release_handle(destination, second_old_fh).unwrap();
        assert!(!fuse.inode_status.lock().unwrap().contains_key(&destination));
        fuse.unlink_path("/destination").unwrap();
        let unlinked = fuse.stat_inode(source).unwrap();
        assert_eq!(unlinked.nlink, 0);
        assert_ne!(unlinked.ctime, current_time);
        let (created, created_fh) = fuse
            .create_inode(1, OsStr::new("destination"), libc::O_RDWR | libc::O_EXCL)
            .unwrap();
        assert_ne!(created.ino, source);
        fuse.write_handle(source, source_fh, 0, b"retained")
            .unwrap();
        assert_eq!(fuse.stat_inode(created.ino).unwrap().ctime, created.ctime);
        fuse.release_handle(source, source_fh).unwrap();
        assert!(!fuse.inode_status.lock().unwrap().contains_key(&source));
        fuse.release_handle(created.ino, created_fh).unwrap();
        let root_before_directory = fuse.stat_inode(1).unwrap().ctime;
        let dir = fuse.mkdir_path(1, OsStr::new("directory")).unwrap();
        assert_ne!(fuse.stat_inode(1).unwrap().ctime, root_before_directory);
        fuse.mkdir_path(dir.ino, OsStr::new("child")).unwrap();
        let dir_time = fuse.stat_inode(dir.ino).unwrap().ctime;
        let root_time = fuse.stat_inode(1).unwrap().ctime;
        assert_eq!(fuse.rmdir_path("/directory").err(), Some(libc::ENOTEMPTY));
        assert_eq!(fuse.stat_inode(dir.ino).unwrap().ctime, dir_time);
        assert_eq!(fuse.stat_inode(1).unwrap().ctime, root_time);
        fuse.rmdir_path("/directory/child").unwrap();
        assert_ne!(fuse.stat_inode(dir.ino).unwrap().ctime, dir_time);
        fuse.rename_path("/directory", "/moved", true).unwrap();
        assert_eq!(fuse.lookup_path("/moved").unwrap(), dir.ino);
        fuse.rmdir_path("/moved").unwrap();
        assert!(!fuse.inode_status.lock().unwrap().contains_key(&dir.ino));
    }

    #[test]
    fn externally_observed_status_changes_tick_once_and_replacement_gets_a_new_clock() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("file", b"old").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let ino = fuse.lookup_path("/file").unwrap();
        let before = fuse.stat_inode(ino).unwrap().ctime;
        fuse.vault()
            .unwrap()
            .write_file("file", b"first replacement")
            .unwrap();
        let observed = fuse.stat_inode(ino).unwrap();
        assert_ne!(observed.ctime, before);
        assert_eq!(fuse.stat_inode(ino).unwrap().ctime, observed.ctime);
        let fh = fuse.open_inode(ino, libc::O_RDWR).unwrap();
        // Local core overwrite preserves an existing handle's inode identity.
        // A genuine namespace removal/recreation detaches the old handle.
        fuse.vault().unwrap().delete_file("file").unwrap();
        fuse.vault()
            .unwrap()
            .write_file("file", b"other replacement")
            .unwrap();
        let old = fuse.stat_inode(ino).unwrap();
        assert_eq!(old.nlink, 0);
        assert_ne!(old.ctime, observed.ctime);
        let replacement = fuse.lookup_path("/file").unwrap();
        assert_ne!(replacement, ino);
        assert_eq!(fuse.stat_inode(ino).unwrap().ctime, old.ctime);
        let new = fuse.stat_inode(replacement).unwrap().ctime;
        assert_eq!(fuse.stat_inode(replacement).unwrap().ctime, new);
        fuse.release_handle(ino, fh).unwrap();
        assert!(!fuse.inode_status.lock().unwrap().contains_key(&ino));
        assert!(fuse.inode_status.lock().unwrap().contains_key(&replacement));
    }

    fn remove_staged_ciphertext(vault_path: &std::path::Path) {
        for entry in std::fs::read_dir(vault_path.join("staging")).unwrap() {
            std::fs::remove_file(entry.unwrap().path()).unwrap();
        }
    }

    #[test]
    fn open_and_small_reads_do_not_load_unselected_large_content() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.set_role(crate::core::Role::Partial).unwrap();
        let size_bytes = 64 * 1024 * 1024;
        // Varied bytes: equal plaintext would name a single unit.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let body = (0..size_bytes)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect::<Vec<_>>();
        vault
            .write_from_reader("large", io::Cursor::new(&body))
            .unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let ino = fuse.lookup_path("/large").unwrap();
        assert_eq!(fuse.stat_inode(ino).unwrap().size, size_bytes);
        let fh = fuse.open_inode(ino, libc::O_RDONLY).unwrap();
        assert_eq!(fuse.open_files.len(), 1);
        assert_eq!(fuse.open_files[&fh].ino, ino);
        assert_eq!(fuse.read_inode(ino, 7, 19).unwrap(), &body[7..26]);
        assert_eq!(
            fuse.read_inode(ino, size_bytes as i64 + 100, 3).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(fuse.read_inode(ino, -1, 7).err(), Some(EINVAL));
        // Missing content proves open/stat query metadata; only read needs units.
        remove_staged_ciphertext(directory.path());
        fuse.open_inode(ino, libc::O_RDONLY).unwrap();
        assert_eq!(fuse.stat_inode(ino).unwrap().size, size_bytes);
        // The first unit's plaintext stays cached; an unread unit needs its ciphertext.
        assert!(fuse.read_inode(ino, (size_bytes / 2) as i64, 19).is_err());
    }

    #[test]
    fn core_patch_truncate_copy_and_rename_drive_fuse() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("source", b"abcdef").unwrap();
        vault.write_file("destination", b"old").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let source = fuse.lookup_path("/source").unwrap();
        let destination = fuse.lookup_path("/destination").unwrap();
        assert_eq!(fuse.write_inode(source, 2, b"XY").unwrap(), 2);
        assert_eq!(fuse.read_inode(source, 0, 8).unwrap(), b"abXYef");
        fuse.write_inode(source, 8, b"!").unwrap();
        assert_eq!(fuse.read_inode(source, 0, 12).unwrap(), b"abXYef\0\0!");
        assert_eq!(fuse.truncate_inode(source, 4).unwrap().size, 4);
        let destination_time = fuse.stat_inode(destination).unwrap().ctime;
        let parent_time = fuse.stat_inode(1).unwrap().ctime;
        assert_eq!(fuse.copy_whole_file(source, destination, 4).unwrap(), 4);
        assert_eq!(fuse.read_inode(destination, 0, 10).unwrap(), b"abXY");
        assert_ne!(
            fuse.stat_inode(destination).unwrap().ctime,
            destination_time
        );
        assert_eq!(fuse.stat_inode(1).unwrap().ctime, parent_time);
        fuse.rename_path("/source", "/moved", true).unwrap();
        assert_eq!(fuse.lookup_path("/source").err(), Some(ENOENT));
        assert_eq!(fuse.read_inode(source, 0, 10).unwrap(), b"abXY");
        fuse.rename_path("/moved", "/destination", true).unwrap();
        assert_eq!(fuse.lookup_path("/moved").err(), Some(ENOENT));
        assert_eq!(fuse.lookup_path("/destination").unwrap(), source);
        assert_eq!(fuse.read_inode(source, 0, 10).unwrap(), b"abXY");
        let handle = fuse.open_inode(source, libc::O_RDONLY).unwrap();
        assert_eq!(fuse.check_handle(source, handle, true).err(), Some(EBADF));
        let append = fuse
            .open_inode(source, libc::O_APPEND | libc::O_WRONLY)
            .unwrap();
        assert_eq!(fuse.write_handle(source, append, 0, b"!").unwrap(), 1);
        fuse.flush_handle(source, append).unwrap();
        assert_eq!(fuse.read_inode(source, 0, 10).unwrap(), b"abXY!");
    }

    #[test]
    fn creation_copy_editor_replace_and_unlink_persist_through_reopen() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let (source, source_handle) = fuse
            .create_inode(
                1,
                OsStr::new("source"),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
            )
            .unwrap();
        assert_eq!(source.size, 0);
        assert_eq!(source.perm, 0o600);
        fuse.write_handle(source.ino, source_handle, 0, b"abcdef")
            .unwrap();
        let (destination, _) = fuse
            .create_inode(1, OsStr::new("copy"), libc::O_CREAT | libc::O_WRONLY)
            .unwrap();
        assert_eq!(
            fuse.copy_whole_file(source.ino, destination.ino, 6)
                .unwrap(),
            6
        );
        assert_eq!(fuse.read_inode(destination.ino, 0, 10).unwrap(), b"abcdef");
        let copied = fuse
            .set_inode_metadata(destination.ino, Some(0o600), None, None, None, None)
            .unwrap();
        assert_eq!(copied.size, 6);
        assert_eq!(
            fuse.set_inode_metadata(destination.ino, Some(0o644), None, None, Some(0), None)
                .err(),
            Some(ENOSYS)
        );
        assert_eq!(fuse.read_inode(destination.ino, 0, 10).unwrap(), b"abcdef");
        let handles = fuse.open_files.len();
        assert_eq!(
            fuse.create_inode(
                1,
                OsStr::new("source"),
                libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC | libc::O_WRONLY,
            )
            .err(),
            Some(libc::EEXIST)
        );
        assert_eq!(fuse.open_files.len(), handles);
        assert_eq!(fuse.read_inode(source.ino, 0, 10).unwrap(), b"abcdef");
        let (preserved, _) = fuse
            .create_inode(1, OsStr::new("source"), libc::O_CREAT | libc::O_WRONLY)
            .unwrap();
        assert_eq!(preserved.ino, source.ino);
        assert_eq!(preserved.size, 6);
        let truncating = fuse
            .open_inode(source.ino, libc::O_WRONLY | libc::O_TRUNC)
            .unwrap();
        fuse.flush_handle(source.ino, truncating).unwrap();
        assert_eq!(fuse.stat_inode(source.ino).unwrap().size, 0);
        fuse.write_handle(source.ino, truncating, 0, b"replaced")
            .unwrap();
        let (temporary, temporary_handle) = fuse
            .create_inode(
                1,
                OsStr::new(".source.tmp"),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
            )
            .unwrap();
        fuse.write_handle(temporary.ino, temporary_handle, 0, b"edited content")
            .unwrap();
        fuse.write_handle(temporary.ino, temporary_handle, 7, b"data")
            .unwrap();
        fuse.truncate_inode(temporary.ino, 11).unwrap();
        fuse.rename_path("/.source.tmp", "/source", true).unwrap();
        assert_eq!(
            fuse.read_inode(temporary.ino, 0, 30).unwrap(),
            b"edited data"
        );
        fuse.unlink_path("/copy").unwrap();
        drop(fuse);
        let reopened = Vault::open(directory.path(), "password").unwrap();
        assert_eq!(reopened.read_file("source").unwrap(), b"edited data");
        assert!(!reopened.exists("copy").unwrap());
        assert!(!reopened.exists(".source.tmp").unwrap());
    }

    #[test]
    fn junk_files_and_build_directories_land_as_local_only_entries() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        let mut policy = vault.vault_policy().unwrap();
        policy.local_only_patterns = vec![".DS_Store".into(), "._*".into(), "target/".into()];
        vault.set_vault_policy(policy).unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let before = own_segments(&fuse.vault().unwrap());
        let (attr, handle) = fuse
            .create_inode(1, OsStr::new(".DS_Store"), libc::O_CREAT | libc::O_RDWR)
            .unwrap();
        fuse.write_handle(attr.ino, handle, 0, b"finder state")
            .unwrap();
        fuse.release_handle(attr.ino, handle).unwrap();
        let (apple_double, handle) = fuse
            .create_inode(1, OsStr::new("._photo.jpg"), libc::O_CREAT | libc::O_WRONLY)
            .unwrap();
        fuse.write_handle(apple_double.ino, handle, 0, b"fork")
            .unwrap();
        fuse.release_handle(apple_double.ino, handle).unwrap();
        let target = fuse.mkdir_path(1, OsStr::new("target")).unwrap();
        let (object, handle) = fuse
            .create_inode(
                target.ino,
                OsStr::new("app.o"),
                libc::O_CREAT | libc::O_WRONLY,
            )
            .unwrap();
        fuse.write_handle(object.ino, handle, 0, b"object").unwrap();
        fuse.release_handle(object.ino, handle).unwrap();
        // Nothing reached the signed log, yet everything is visible and readable.
        assert_eq!(own_segments(&fuse.vault().unwrap()), before);
        let ino = fuse.lookup_path("/.DS_Store").unwrap();
        assert_eq!(fuse.read_inode(ino, 0, 100).unwrap(), b"finder state");
        let names: Vec<_> = fuse
            .entries("/")
            .unwrap()
            .into_iter()
            .map(|entry| entry.mounted_path)
            .collect();
        assert!(
            names.contains(&"/target".to_owned()) && names.contains(&"/._photo.jpg".to_owned())
        );
        let ino = fuse.lookup_path("/target/app.o").unwrap();
        assert_eq!(fuse.read_inode(ino, 0, 100).unwrap(), b"object");
        fuse.unlink_path("/._photo.jpg").unwrap();
        assert_eq!(fuse.lookup_path("/._photo.jpg").err(), Some(ENOENT));
        let vault = fuse.vault().unwrap();
        assert!(vault.get_file_info(".DS_Store").unwrap().local_only);
        assert!(vault.get_file_info("target/app.o").unwrap().local_only);
        assert_eq!(own_segments(&vault), before);
    }

    #[test]
    fn file_names_at_the_utf8_component_limit_round_trip_through_the_adapter() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let name = "漢".repeat(255);
        let path = format!("/{name}");
        let (file, handle) = fuse
            .create_inode(1, OsStr::new(&name), libc::O_CREAT | libc::O_RDWR)
            .unwrap();
        fuse.write_handle(file.ino, handle, 0, b"content").unwrap();
        fuse.release_handle(file.ino, handle).unwrap();
        let found = fuse.lookup_path(&path).unwrap();
        assert_eq!(fuse.read_inode(found, 0, 7).unwrap(), b"content");
        assert!(
            fuse.entries("/")
                .unwrap()
                .iter()
                .any(|entry| entry.mounted_path == path)
        );
    }

    #[test]
    fn created_nested_files_append_at_eof_and_reject_invalid_flags() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("/directory/seed", b"seed").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let parent = fuse.lookup_path("/directory").unwrap();
        let (attr, first) = fuse
            .create_inode(
                parent,
                OsStr::new("created"),
                libc::O_CREAT | libc::O_RDWR | libc::O_APPEND,
            )
            .unwrap();
        let second = fuse
            .open_inode(attr.ino, libc::O_WRONLY | libc::O_APPEND)
            .unwrap();
        fuse.write_handle(attr.ino, first, 100, b"first").unwrap();
        fuse.flush_handle(attr.ino, first).unwrap();
        fuse.write_handle(attr.ino, second, 0, b"second").unwrap();
        fuse.flush_handle(attr.ino, second).unwrap();
        assert_eq!(fuse.read_inode(attr.ino, 0, 100).unwrap(), b"firstsecond");
        assert_eq!(
            fuse.write_handle(attr.ino, second, -1, b"invalid").err(),
            Some(EINVAL)
        );
        let readonly = fuse.open_inode(attr.ino, libc::O_RDONLY).unwrap();
        assert_eq!(
            fuse.write_handle(attr.ino, readonly, 0, b"invalid").err(),
            Some(EBADF)
        );
        assert_eq!(
            fuse.open_inode(attr.ino, libc::O_RDONLY | libc::O_TRUNC)
                .err(),
            Some(EACCES)
        );
        assert_eq!(
            fuse.create_inode(1, OsStr::new("invalid"), libc::O_ACCMODE)
                .err(),
            Some(EINVAL)
        );
        assert!(!fuse.vault().unwrap().exists("invalid").unwrap());
        assert_eq!(
            fuse.create_inode(attr.ino, OsStr::new("child"), libc::O_WRONLY)
                .err(),
            Some(ENOTDIR)
        );
        assert_eq!(
            fuse.create_inode(1, OsStr::new("directory"), libc::O_WRONLY)
                .err(),
            Some(EISDIR)
        );
        let truncating = fuse
            .open_inode(attr.ino, libc::O_WRONLY | libc::O_APPEND | libc::O_TRUNC)
            .unwrap();
        fuse.write_handle(attr.ino, truncating, 50, b"new").unwrap();
        fuse.flush_handle(attr.ino, truncating).unwrap();
        assert_eq!(fuse.read_inode(attr.ino, 0, 100).unwrap(), b"new");
        drop(fuse);
        let reopened = Vault::open(directory.path(), "password").unwrap();
        assert_eq!(reopened.read_file("/directory/created").unwrap(), b"new");
        assert_eq!(reopened.read_file("/directory/seed").unwrap(), b"seed");
    }

    #[test]
    fn uncached_content_refuses_append_and_partial_truncate_but_allows_full_truncation() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.set_role(crate::core::Role::Partial).unwrap();
        vault.write_file("file", &vec![73; 65537]).unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let ino = fuse.lookup_path("/file").unwrap();
        let append = fuse
            .open_inode(ino, libc::O_WRONLY | libc::O_APPEND)
            .unwrap();
        let unchanged = fuse.stat_inode(ino).unwrap().ctime;
        let parent_unchanged = fuse.stat_inode(1).unwrap().ctime;
        remove_staged_ciphertext(directory.path());
        let handles = fuse.open_files.len();
        // Edits that keep part of the old contents need the uncached unit.
        assert!(fuse.write_handle(ino, append, 0, b"new").is_err());
        assert!(fuse.truncate_inode(ino, 1).is_err());
        assert_eq!(fuse.open_files.len(), handles);
        assert_eq!(fuse.stat_inode(ino).unwrap().size, 65537);
        assert_eq!(fuse.stat_inode(ino).unwrap().ctime, unchanged);
        assert_eq!(fuse.stat_inode(1).unwrap().ctime, parent_unchanged);
        assert!(fuse.read_inode(ino, 0, 3).is_err());
        // Full truncation discards the old contents without fetching them.
        let truncating = fuse
            .open_inode(ino, libc::O_WRONLY | libc::O_TRUNC)
            .unwrap();
        fuse.flush_handle(ino, truncating).unwrap();
        assert_eq!(fuse.stat_inode(ino).unwrap().size, 0);
    }

    #[test]
    fn failed_release_still_removes_the_frontend_description() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.set_role(crate::core::Role::Partial).unwrap();
        vault.write_file("file", &vec![73; 65537]).unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let ino = fuse.lookup_path("/file").unwrap();
        let fh = fuse.open_inode(ino, libc::O_RDWR).unwrap();
        fuse.write_handle(ino, fh, 1, b"changed").unwrap();
        remove_staged_ciphertext(directory.path());
        assert!(fuse.release_handle(ino, fh).is_err());
        assert!(!fuse.open_files.contains_key(&fh));
    }

    #[test]
    fn missing_content_never_becomes_successful_write_or_truncate() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("file", b"previous").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let ino = fuse.lookup_path("/file").unwrap();
        fuse.vault().unwrap().delete_file("file").unwrap();
        assert_eq!(fuse.write_inode(ino, 2, b"new").err(), Some(ENOENT));
        assert_eq!(fuse.truncate_inode(ino, 1).err(), Some(ENOENT));
        assert!(!fuse.vault().unwrap().exists("file").unwrap());
    }

    #[test]
    fn reference_copy_preserves_missing_content_and_retains_previous_destination() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.set_role(crate::core::Role::Partial).unwrap();
        vault.write_file("source", &vec![73; 65537]).unwrap();
        let missing = vault.flush_remote_pack(true).unwrap().unwrap();
        vault.write_file("destination", b"previous").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let source = fuse.lookup_path("/source").unwrap();
        let destination = fuse.lookup_path("/destination").unwrap();
        std::fs::remove_file(
            directory
                .path()
                .join("staging")
                .join(format!("{:016x}.pack", missing.prepared.pack_id.slot())),
        )
        .unwrap();
        assert_eq!(
            fuse.copy_whole_file(source, destination, 65537).unwrap(),
            65537
        );
        assert_eq!(fuse.stat_inode(destination).unwrap().size, 65537);
        assert_eq!(fuse.read_inode(destination, 0, 10).err(), Some(EIO));
        let history = fuse.vault().unwrap().file_history("destination").unwrap();
        assert_eq!(history.len(), 2);
        let mut previous = Vec::new();
        fuse.vault()
            .unwrap()
            .read_version_to_writer(&history[1].version, &mut previous)
            .unwrap();
        assert_eq!(previous, b"previous");
    }

    #[test]
    fn retained_descriptors_survive_unlink_recreation_gc_and_last_release_at_all_thresholds() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        for size in [0usize, 4095, 4096, 65536, 65537, 8 * 1024 * 1024 + 19] {
            fuse.vault()
                .unwrap()
                .write_file("file", &vec![0x41; size])
                .unwrap();
            let ino = fuse.lookup_path("/file").unwrap();
            let first = fuse.open_inode(ino, libc::O_RDWR).unwrap();
            let second = fuse.open_inode(ino, libc::O_RDWR | libc::O_APPEND).unwrap();
            let readonly = fuse.open_inode(ino, libc::O_RDONLY).unwrap();
            assert!(
                fuse.open_files[&first]
                    .file
                    .is_same_inode(&fuse.open_files[&second].file)
            );
            // Unlink must capture the last native write without a descriptor read.
            fuse.vault()
                .unwrap()
                .write_file("file", &vec![0x42; size])
                .unwrap();
            fuse.unlink_path("/file").unwrap();
            assert_eq!(fuse.stat_inode(ino).unwrap().nlink, 0);
            let offset = size.saturating_sub(17);
            assert_eq!(
                fuse.read_handle(ino, first, offset as i64, 17).unwrap(),
                vec![0x42; size - offset]
            );
            while fuse
                .vault()
                .unwrap()
                .flush_remote_pack(true)
                .unwrap()
                .is_some()
            {}
            let history_count = || own_segments(&fuse.vault().unwrap());
            let history = history_count();
            assert_eq!(
                fuse.write_handle(ino, readonly, 0, b"denied").err(),
                Some(EBADF)
            );
            assert_eq!(fuse.read_handle(ino, first, -1, 2).err(), Some(EINVAL));
            fuse.write_handle(ino, first, 0, b"orphan").unwrap();
            fuse.flush_handle(ino, first).unwrap();
            fuse.write_handle(ino, second, 0, b"+").unwrap();
            fuse.flush_handle(ino, second).unwrap();
            assert_eq!(fuse.read_handle(ino, readonly, 0, 6).unwrap(), b"orphan");
            fuse.set_inode_metadata(ino, None, None, None, Some(3), Some(first))
                .unwrap();
            fuse.flush_handle(ino, first).unwrap();
            assert_eq!(fuse.stat_inode(ino).unwrap().size, 3);
            assert_eq!(fuse.read_handle(ino, readonly, 0, 10).unwrap(), b"orp");
            assert_eq!(history_count(), history);
            assert!(!fuse.vault().unwrap().exists("file").unwrap());
            let (fresh, fresh_fh) = fuse
                .create_inode(
                    1,
                    OsStr::new("file"),
                    libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                )
                .unwrap();
            assert_ne!(fresh.ino, ino);
            fuse.write_handle(fresh.ino, fresh_fh, 0, b"fresh").unwrap();
            assert_eq!(
                fuse.copy_handles(ino, first, fresh.ino, fresh_fh, 3).err(),
                Some(ENOSYS)
            );
            assert_eq!(fuse.release_handle(fresh.ino, first).err(), Some(EBADF));
            assert!(fuse.open_files.contains_key(&first));
            fuse.write_handle(ino, second, 100, b"!").unwrap();
            fuse.flush_handle(ino, second).unwrap();
            assert_eq!(fuse.read_handle(ino, first, 0, 10).unwrap(), b"orp!");
            fuse.vault().unwrap().collect_closed_file_handles().unwrap();
            assert_eq!(fuse.read_handle(ino, first, 0, 10).unwrap(), b"orp!");
            assert_eq!(
                fuse.read_handle(fresh.ino, fresh_fh, 0, 10).unwrap(),
                b"fresh"
            );
            fuse.flush_handle(ino, readonly).unwrap();
            fuse.release_handle(ino, first).unwrap();
            fuse.release_handle(ino, readonly).unwrap();
            fuse.flush_handle(ino, second).unwrap();
            fuse.release_handle(ino, second).unwrap();
            assert_eq!(fuse.stat_inode(ino).err(), Some(ENOENT));
            fuse.vault().unwrap().collect_closed_file_handles().unwrap();
            fuse.release_handle(fresh.ino, fresh_fh).unwrap();
            fuse.unlink_path("/file").unwrap();
        }
    }

    #[test]
    fn rename_over_keeps_old_destination_descriptor_and_source_identity() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.write_file("source", &vec![0x53; 65537]).unwrap();
        vault.write_file("destination", &vec![0x44; 4096]).unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let source = fuse.lookup_path("/source").unwrap();
        let destination = fuse.lookup_path("/destination").unwrap();
        let source_fh = fuse.open_inode(source, libc::O_RDWR).unwrap();
        let destination_fh = fuse.open_inode(destination, libc::O_RDWR).unwrap();
        fuse.vault()
            .unwrap()
            .write_file("destination", &vec![0x45; 8192])
            .unwrap();
        fuse.rename_path("/source", "/destination", true).unwrap();
        assert_eq!(fuse.lookup_path("/destination").unwrap(), source);
        assert_eq!(fuse.stat_inode(destination).unwrap().nlink, 0);
        assert_eq!(
            fuse.read_handle(destination, destination_fh, 8000, 10)
                .unwrap(),
            vec![0x45; 10]
        );
        let duplicate = fuse.open_inode(source, libc::O_RDWR).unwrap();
        assert!(
            fuse.open_files[&source_fh]
                .file
                .is_same_inode(&fuse.open_files[&duplicate].file)
        );
        fuse.write_handle(destination, destination_fh, 0, b"old inode")
            .unwrap();
        fuse.write_handle(source, source_fh, 0, b"new inode")
            .unwrap();
        fuse.flush_handle(source, source_fh).unwrap();
        assert_eq!(
            fuse.read_handle(source, duplicate, 0, 9).unwrap(),
            b"new inode"
        );
        assert_eq!(
            fuse.read_handle(destination, destination_fh, 0, 9).unwrap(),
            b"old inode"
        );
        let (recreated, recreated_fh) = fuse
            .create_inode(1, OsStr::new("source"), libc::O_CREAT | libc::O_RDWR)
            .unwrap();
        assert_ne!(recreated.ino, source);
        fuse.write_handle(recreated.ino, recreated_fh, 0, b"recreated")
            .unwrap();
        assert_eq!(
            fuse.read_handle(source, source_fh, 0, 9).unwrap(),
            b"new inode"
        );
        assert_eq!(fuse.flush_handle(destination, source_fh).err(), Some(EBADF));
        fuse.flush_handle(destination, destination_fh).unwrap();
        drop(fuse);
        let reopened = Vault::open(directory.path(), "password").unwrap();
        assert_eq!(reopened.read_range("source", 0, 9).unwrap(), b"recreated");
        assert_eq!(
            reopened.read_range("destination", 0, 9).unwrap(),
            b"new inode"
        );
    }

    #[test]
    fn empty_directories_persist_and_rebind_subtree_descriptors_atomically() {
        let directory = TempDir::new().unwrap();
        let vault = Vault::create(directory.path(), "password").unwrap();
        vault.create_directory("/absolute").unwrap();
        let mut fuse = EncryptedFuse::with_vault(vault);
        let absolute = fuse.lookup_path("/absolute").unwrap();
        let relative = fuse.mkdir_path(1, OsStr::new("relative")).unwrap();
        let empty = fuse.mkdir_path(relative.ino, OsStr::new("empty")).unwrap();
        assert_eq!(empty.kind, FileType::Directory);
        assert_eq!(empty.perm, 0o700);
        assert_eq!(
            fuse.mkdir_path(relative.ino, OsStr::new("empty")).err(),
            Some(libc::EEXIST)
        );
        let (file, fh) = fuse
            .create_inode(
                relative.ino,
                OsStr::new("file"),
                libc::O_CREAT | libc::O_RDWR,
            )
            .unwrap();
        fuse.write_handle(file.ino, fh, 0, b"retained child")
            .unwrap();
        let (absolute_file, absolute_fh) = fuse
            .create_inode(absolute, OsStr::new("file"), libc::O_CREAT | libc::O_RDWR)
            .unwrap();
        fuse.write_handle(absolute_file.ino, absolute_fh, 0, b"absolute")
            .unwrap();
        fuse.flush_handle(absolute_file.ino, absolute_fh).unwrap();
        assert!(fuse.vault().unwrap().exists("absolute/file").unwrap());
        assert_eq!(fuse.unlink_path("/relative").err(), Some(EISDIR));
        assert_eq!(fuse.rmdir_path("/relative/file").err(), Some(ENOTDIR));
        assert_eq!(fuse.rmdir_path("/relative").err(), Some(libc::ENOTEMPTY));
        let target = fuse.mkdir_path(absolute, OsStr::new("moved")).unwrap();
        let (_, blocker) = fuse
            .create_inode(
                target.ino,
                OsStr::new("blocker"),
                libc::O_CREAT | libc::O_RDWR,
            )
            .unwrap();
        assert_eq!(
            fuse.rename_path("/relative", "/absolute/moved", true).err(),
            Some(libc::ENOTEMPTY)
        );
        assert_eq!(
            fuse.read_handle(file.ino, fh, 0, 30).unwrap(),
            b"retained child"
        );
        assert_eq!(fuse.stat_inode(file.ino).unwrap().nlink, 1);
        let blocker_ino = fuse.open_files[&blocker].ino;
        fuse.unlink_path("/absolute/moved/blocker").unwrap();
        fuse.release_handle(blocker_ino, blocker).unwrap();
        fuse.rename_path("/relative", "/absolute/moved", true)
            .unwrap();
        assert_eq!(fuse.lookup_path("/absolute/moved").unwrap(), relative.ino);
        assert_eq!(fuse.lookup_path("/absolute/moved/file").unwrap(), file.ino);
        assert_eq!(
            fuse.lookup_path("/absolute/moved/empty").unwrap(),
            empty.ino
        );
        fuse.write_handle(file.ino, fh, 0, b"moved").unwrap();
        fuse.flush_handle(file.ino, fh).unwrap();
        assert_eq!(
            fuse.vault()
                .unwrap()
                .read_range("/absolute/moved/file", 0, 5)
                .unwrap(),
            b"moved"
        );
        assert!(!fuse.vault().unwrap().exists("relative/file").unwrap());
        let empty_root = fuse.mkdir_path(1, OsStr::new("persist-empty")).unwrap();
        fuse.rmdir_path("/absolute/moved/empty").unwrap();
        assert_eq!(fuse.stat_inode(empty.ino).err(), Some(ENOENT));
        drop(fuse);
        let reopened = Vault::open(directory.path(), "password").unwrap();
        assert_eq!(
            reopened.get_entry_info("persist-empty").unwrap().kind,
            EntryKind::Directory
        );
        assert_eq!(
            reopened.get_entry_info("/absolute/moved").unwrap().kind,
            EntryKind::Directory
        );
        let mut fuse = EncryptedFuse::with_vault(reopened);
        let reopened_empty = fuse.lookup_path("/persist-empty").unwrap();
        assert_eq!(
            fuse.stat_inode(reopened_empty).unwrap().kind,
            empty_root.kind
        );
    }

    #[test]
    fn remote_replacement_delete_and_recreation_preserve_cached_old_descriptors() {
        let source_directory = TempDir::new().unwrap();
        let replica_directory = TempDir::new().unwrap();
        let source = Vault::create(source_directory.path(), "password").unwrap();
        source.write_file("source", &vec![0x53; 65537]).unwrap();
        source.copy_file("source", "destination").unwrap();
        source.write_file("removed", &vec![0x44; 4096]).unwrap();
        let replica = {
            let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&source).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        replica_directory.path(),
                        "password",
                        &bundle,
                        cipherfs::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap();
        import_history(&source, &replica);
        let mut fuse = EncryptedFuse::with_vault(replica);
        let old_destination = fuse.lookup_path("/destination").unwrap();
        let old_destination_fh = fuse.open_inode(old_destination, libc::O_RDWR).unwrap();
        let removed = fuse.lookup_path("/removed").unwrap();
        let removed_fh = fuse.open_inode(removed, libc::O_RDWR).unwrap();
        // A remote rename over the destination deletes that file's identity.
        source
            .move_file_with_overwrite("source", "destination", true)
            .unwrap();
        source.delete_file("removed").unwrap();
        import_history(&source, &fuse.vault().unwrap());
        assert_eq!(fuse.stat_inode(old_destination).unwrap().nlink, 0);
        assert_eq!(fuse.stat_inode(removed).unwrap().nlink, 0);
        assert_eq!(
            fuse.open_inode(old_destination, libc::O_RDONLY).err(),
            Some(ENOENT)
        );
        assert_eq!(fuse.lookup_path("/removed").err(), Some(ENOENT));
        let replaced = fuse.lookup_path("/destination").unwrap();
        assert_ne!(replaced, old_destination);
        let replaced_fh = fuse.open_inode(replaced, libc::O_RDWR).unwrap();
        // A remote edit of the same file identity keeps its descriptor linked.
        source
            .write_file("destination", &vec![0x52; 65537])
            .unwrap();
        import_history(&source, &fuse.vault().unwrap());
        assert_eq!(fuse.stat_inode(replaced).unwrap().nlink, 1);
        assert_eq!(fuse.lookup_path("/destination").unwrap(), replaced);
        assert_eq!(
            fuse.read_handle(replaced, replaced_fh, 65520, 17).unwrap(),
            vec![0x52; 17]
        );
        source.write_file("removed", b"newly recreated").unwrap();
        import_history(&source, &fuse.vault().unwrap());
        let recreated = fuse.lookup_path("/removed").unwrap();
        assert_ne!(recreated, removed);
        let recreated_fh = fuse.open_inode(recreated, libc::O_RDONLY).unwrap();
        fuse.unlink_path("/removed").unwrap();
        assert_eq!(
            fuse.read_handle(recreated, recreated_fh, 0, 100).unwrap(),
            b"newly recreated"
        );
        fuse.write_handle(old_destination, old_destination_fh, 0, b"older")
            .unwrap();
        fuse.set_inode_metadata(removed, None, None, None, Some(5), Some(removed_fh))
            .unwrap();
        fuse.write_handle(removed, removed_fh, 0, b"third").unwrap();
        fuse.vault().unwrap().collect_closed_file_handles().unwrap();
        assert_eq!(
            fuse.read_handle(old_destination, old_destination_fh, 0, 5)
                .unwrap(),
            b"older"
        );
        assert_eq!(
            fuse.read_handle(removed, removed_fh, 0, 9).unwrap(),
            b"third"
        );
        for (ino, fh) in [
            (old_destination, old_destination_fh),
            (replaced, replaced_fh),
            (removed, removed_fh),
            (recreated, recreated_fh),
        ] {
            fuse.release_handle(ino, fh).unwrap();
        }
        drop(fuse);
        let reopened = Vault::open(replica_directory.path(), "password").unwrap();
        assert_eq!(
            reopened.read_range("destination", 0, 6).unwrap(),
            vec![0x52; 6]
        );
        assert!(!reopened.exists("source").unwrap());
        assert!(!reopened.exists("removed").unwrap());
    }
}

#[cfg(any(not(target_os = "macos"), feature = "fuse-t"))]
mod audit;
