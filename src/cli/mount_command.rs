//! Owned CLI mounts and a private password/ready handshake for independent
//! background processes. No password is put in argv, a file, or child env.
#![allow(unsafe_code)]
#[cfg(test)]
use crate::content_runtime::ContentRuntime;
use agent_first_data::secret::SecretString;
#[cfg(all(test, feature = "sync"))]
use cipherfs::core::Vault;
use cipherfs::fuse::{EncryptedFuse, FuseMount, MountBackend};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_PASSWORD_LEN_BYTES: usize = 65_536;
const MAX_RECORD_LEN_BYTES: usize = 16_384;
const MAX_STARTUP_ERROR_LEN_BYTES: usize = 16_384;
const UNMOUNT_OWNER_EXIT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerRecord {
    format_version: u32,
    process_id: u32,
    vault_path: PathBuf,
    mount_point: PathBuf,
    mounted_device_id: u64,
}

fn write_password(mut writer: impl Write, password: &str) -> io::Result<()> {
    if password.len() > MAX_PASSWORD_LEN_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mount password exceeds size limit",
        ));
    }
    writer.write_all(&(password.len() as u32).to_be_bytes())?;
    writer.write_all(password.as_bytes())?;
    writer.flush()
}

fn read_password(mut reader: impl Read) -> io::Result<SecretString> {
    let mut size = [0; 4];
    reader.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_PASSWORD_LEN_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mount password frame exceeds size limit",
        ));
    }
    let mut bytes = Zeroizing::new(vec![0; size]);
    reader.read_exact(&mut bytes)?;
    if reader.read(&mut [0])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trailing mount password frame data",
        ));
    }
    let password = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mount password is not UTF-8"))?;
    Ok(SecretString::new(password))
}

#[cfg(unix)]
fn private_directory(path: &Path, create: bool) -> io::Result<File> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    if create {
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mount registry directory is not private",
        ));
    }
    Ok(directory)
}

#[cfg(unix)]
fn registry_path(mount_point: &Path) -> io::Result<(File, PathBuf)> {
    use std::os::unix::ffi::OsStrExt;
    let directory = PathBuf::from(format!("/tmp/cipherfs-mount-{}", unsafe {
        libc::geteuid()
    }));
    let parent = private_directory(&directory, true)?;
    let key = blake3::hash(mount_point.as_os_str().as_bytes()).to_hex();
    Ok((parent, directory.join(format!("{key}.json"))))
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct RecordIdentity {
    inode: u64,
    device_id: u64,
}

#[cfg(unix)]
fn registry_lock(path: &Path) -> io::Result<File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("registry parent missing"))?;
    let open = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(directory.join(".owner-records.lock"))
    };
    // Darwin can fail a concurrent non-exclusive O_CREAT of one name with
    // ENOENT while another process creates it; the retry then opens it.
    let mut attempts = 0;
    let lock = loop {
        match open() {
            Err(error) if error.kind() == io::ErrorKind::NotFound && attempts < 16 => {
                attempts += 1;
            }
            result => break result?,
        }
    };
    let metadata = lock.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mount registry lock is not private",
        ));
    }
    loop {
        // Every mutation opens this stable inode separately. Closing the file
        // releases its advisory lock, including on errors and process death.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(lock);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(unix)]
fn read_record_with_identity(path: &Path) -> io::Result<(OwnerRecord, RecordIdentity)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mount owner record is not private",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_LEN_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_RECORD_LEN_BYTES {
        return Err(io::Error::other("mount owner record exceeds size limit"));
    }
    let record: OwnerRecord = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid mount owner record"))?;
    if record.format_version != 1 || record.process_id == 0 || record.process_id > i32::MAX as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported mount owner record",
        ));
    }
    Ok((
        record,
        RecordIdentity {
            inode: metadata.ino(),
            device_id: metadata.dev(),
        },
    ))
}

#[cfg(unix)]
fn read_record(path: &Path) -> io::Result<OwnerRecord> {
    read_record_with_identity(path).map(|(record, _)| record)
}

#[cfg(unix)]
fn record_has_identity(path: &Path, identity: RecordIdentity) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o777 == 0o600
            && metadata.nlink() == 1
            && metadata.ino() == identity.inode
            && metadata.dev() == identity.device_id
    })
}

#[cfg(unix)]
fn process_is_dead(process_id: u32) -> bool {
    // EPERM, an existing process (including a reused PID), and all unknown
    // errors cannot authorize recovery.
    (unsafe { libc::kill(process_id as i32, 0) }) != 0
        && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(unix)]
fn wait_for_owner_exit(process_id: u32, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if process_is_dead(process_id) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "filesystem unmounted but the mount owner has not exited",
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(target_os = "macos")]
fn has_exact_mount(path: &Path) -> io::Result<bool> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if !(0..=4096).contains(&count) {
        return Err(io::Error::other("cannot inspect mount table"));
    }
    let mut mounts: Vec<libc::statfs> = Vec::with_capacity(count as usize + 1);
    let actual = unsafe {
        libc::getfsstat(
            mounts.as_mut_ptr(),
            (mounts.capacity() * std::mem::size_of::<libc::statfs>()) as i32,
            libc::MNT_NOWAIT,
        )
    };
    // A full buffer might omit a mount added since the count query. Recovery
    // requires proven absence, so reject that ambiguous snapshot.
    if actual < 0 || actual as usize >= mounts.capacity() {
        return Err(io::Error::other("cannot inspect mount table"));
    }
    // getfsstat initialized exactly these entries in the allocated buffer.
    unsafe { mounts.set_len(actual as usize) };
    Ok(mounts.iter().any(|mount| unsafe {
        CStr::from_ptr(mount.f_mntonname.as_ptr()).to_bytes() == path.as_os_str().as_bytes()
    }))
}

#[cfg(target_os = "linux")]
fn has_exact_mount(path: &Path) -> io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = Vec::new();
    File::open("/proc/self/mountinfo")?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1024 * 1024 {
        return Err(io::Error::other("mount table exceeds limit"));
    }
    for line in bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let target = line
            .split(|byte| *byte == b' ')
            .nth(4)
            .ok_or_else(|| io::Error::other("invalid mount table entry"))?;
        let mut decoded = Vec::with_capacity(target.len());
        let mut index = 0;
        while index < target.len() {
            if target[index] == b'\\' {
                let escape = target
                    .get(index + 1..index + 4)
                    .filter(|escape| {
                        (b'0'..=b'3').contains(&escape[0])
                            && escape[1..].iter().all(|byte| (b'0'..=b'7').contains(byte))
                    })
                    .ok_or_else(|| io::Error::other("invalid mount table path escape"))?;
                decoded.push((escape[0] - b'0') * 64 + (escape[1] - b'0') * 8 + escape[2] - b'0');
                index += 4;
            } else {
                decoded.push(target[index]);
                index += 1;
            }
        }
        if decoded == path.as_os_str().as_bytes() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn has_exact_mount(_: &Path) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "stale mount recovery requires a supported OS mount table",
    ))
}

/// Caller holds the registry lock. A crash can leave either a pre-ready
/// reservation or a completed record; neither proves the mount is absent.
#[cfg(unix)]
fn reclaim_stale_record(path: &Path, mount_point: &Path) -> io::Result<()> {
    let (record, identity) = read_record_with_identity(path)?;
    if record.mount_point != mount_point || !process_is_dead(record.process_id) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "mount reservation has a live or unverified owner",
        ));
    }
    if has_exact_mount(mount_point)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "stale owner record still has a mounted filesystem",
        ));
    }
    if !record_has_identity(path, identity) || !process_is_dead(record.process_id) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mount reservation changed during recovery",
        ));
    }
    fs::remove_file(path)
}

#[cfg(unix)]
struct RegistryOwner {
    parent: File,
    path: PathBuf,
    record: OwnerRecord,
    removed: bool,
    owned_inode: u64,
    owned_device_id: u64,
}
#[cfg(unix)]
impl RegistryOwner {
    fn reserve(vault_path: PathBuf, mount_point: PathBuf) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let (parent, path) = registry_path(&mount_point)?;
        let lock = registry_lock(&path)?;
        let record = OwnerRecord {
            format_version: 1,
            process_id: std::process::id(),
            vault_path,
            mount_point,
            mounted_device_id: 0,
        };
        let directory = path
            .parent()
            .ok_or_else(|| io::Error::other("registry parent missing"))?;
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(temporary.as_file_mut(), &record)?;
        temporary.write_all(b"\n")?;
        temporary.as_file().sync_all()?;
        let metadata = temporary.as_file().metadata()?;
        // Publish a complete frame atomically. A crash before publication must
        // never leave an empty/partial keyed reservation blocking the next run.
        let _file = match temporary.persist_noclobber(&path) {
            Ok(file) => file,
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                reclaim_stale_record(&path, &record.mount_point)?;
                parent.sync_all()?;
                error
                    .file
                    .persist_noclobber(&path)
                    .map_err(|error| error.error)?
            }
            Err(error) => return Err(error.error),
        };
        // Own the published inode before the fallible directory sync.
        let owner = Self {
            parent,
            path,
            record,
            removed: false,
            owned_inode: metadata.ino(),
            owned_device_id: metadata.dev(),
        };
        let initialization = owner.parent.sync_all();
        // On failed initialization, Owner::drop reacquires the lock to remove
        // its inode; release this acquisition before returning.
        drop(lock);
        initialization?;
        Ok(owner)
    }
    fn mounted(&mut self, device_id: u64) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let _lock = registry_lock(&self.path)?;
        let (previous, identity) = read_record_with_identity(&self.path)?;
        if identity.inode != self.owned_inode
            || identity.device_id != self.owned_device_id
            || previous.process_id != self.record.process_id
            || previous.mount_point != self.record.mount_point
            || previous.vault_path != self.record.vault_path
            || previous.mounted_device_id != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mount reservation changed",
            ));
        }
        self.record.mounted_device_id = device_id;
        let directory = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("registry parent missing"))?;
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(temporary.as_file_mut(), &self.record)?;
        temporary.write_all(b"\n")?;
        temporary.as_file().sync_all()?;
        let metadata = temporary.as_file().metadata()?;
        temporary.persist(&self.path).map_err(|error| error.error)?;
        self.owned_inode = metadata.ino();
        self.owned_device_id = metadata.dev();
        self.parent.sync_all()
    }
    fn remove(&mut self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let _lock = registry_lock(&self.path)?;
        let owned_inode = fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.ino() == self.owned_inode
                && metadata.dev() == self.owned_device_id
        });
        match read_record(&self.path) {
            Ok(record)
                if owned_inode
                    && record.process_id == self.record.process_id
                    && record.vault_path == self.record.vault_path
                    && record.mount_point == self.record.mount_point =>
            {
                fs::remove_file(&self.path)?;
                self.parent.sync_all()?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            // A failed initial write can leave incomplete JSON. Remove only
            // the exact inode created by our reservation, never a replacement.
            Err(_) if owned_inode => {
                fs::remove_file(&self.path)?;
                self.parent.sync_all()?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "mount owner record changed",
                ));
            }
        }
        self.removed = true;
        Ok(())
    }
}
#[cfg(unix)]
impl Drop for RegistryOwner {
    fn drop(&mut self) {
        if !self.removed {
            let _ = self.remove();
        }
    }
}

#[cfg(unix)]
fn external_unmount(vault_path: &Path, mount_point: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let (parent, path) = registry_path(mount_point)?;
    let lock = registry_lock(&path)?;
    let (record, identity) = read_record_with_identity(&path)?;
    if record.vault_path != vault_path
        || record.mount_point != mount_point
        || record.mounted_device_id == 0
        || fs::metadata(mount_point)?.dev() != record.mounted_device_id
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mount owner record does not match requested Vault and mount",
        ));
    }
    // A live owner is required; stale metadata cannot authorize unmounting a
    // later filesystem which happens to reuse a device number.
    if unsafe { libc::kill(record.process_id as i32, 0) } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "recorded mount owner is no longer running",
        ));
    }
    // Never hold a registry lock across OS unmount/helper work. The loop owner
    // needs that lock to remove its record; identity is rechecked afterwards.
    drop(lock);
    cipherfs::fuse::unmount_owned(mount_point, record.mounted_device_id)?;
    // The OS mount can disappear before the event loop releases the Vault.
    // Success also requires owner exit, so immediate reopen/remount cannot
    // race its database lock. Unknown liveness and PID reuse time out safely.
    wait_for_owner_exit(record.process_id, UNMOUNT_OWNER_EXIT_TIMEOUT)?;
    let _lock = registry_lock(&path)?;
    // The owner normally removes its record when the event loop exits.
    match read_record(&path) {
        Ok(current)
            if current.process_id == record.process_id
                && current.mounted_device_id == record.mounted_device_id
                && record_has_identity(&path, identity) =>
        {
            fs::remove_file(&path)?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mount owner record changed during unmount",
            ));
        }
        Err(error) => return Err(error),
    }
    parent.sync_all()
}

#[cfg(unix)]
fn write_ready(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let parent_path = path
        .parent()
        .ok_or_else(|| io::Error::other("ready parent missing"))?;
    let parent = private_directory(parent_path, false)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(b"mounted\n")?;
    file.sync_all()?;
    parent.sync_all()
}

#[cfg(unix)]
fn configure_detached_child(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command
        .current_dir("/")
        .env_remove("CIPHERFS_PASSWORD_SECRET")
        .env_remove("PASSWORD")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // This runs between fork and exec in a multithreaded parent. setsid is
    // async-signal-safe; do not allocate, lock, log, or touch runtime state.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
}

#[cfg(unix)]
fn write_startup_error(ready: &Path, error: &dyn std::fmt::Display) -> io::Result<()> {
    let directory = ready
        .parent()
        .ok_or_else(|| io::Error::other("startup response parent missing"))?;
    let parent = private_directory(directory, false)?;
    let mut message = error.to_string();
    if message.len() > MAX_STARTUP_ERROR_LEN_BYTES {
        let mut boundary = MAX_STARTUP_ERROR_LEN_BYTES - "\n[truncated]".len();
        while !message.is_char_boundary(boundary) {
            boundary -= 1;
        }
        message.truncate(boundary);
        message.push_str("\n[truncated]");
    }
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(message.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist_noclobber(ready.with_extension("error"))
        .map_err(|error| error.error)?;
    parent.sync_all()
}

#[cfg(unix)]
fn read_startup_error(ready: &Path) -> io::Result<Option<String>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(ready.with_extension("error"))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mount child startup error response is not private",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_STARTUP_ERROR_LEN_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_STARTUP_ERROR_LEN_BYTES {
        return Err(io::Error::other(
            "mount child startup error exceeds size limit",
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| io::Error::other("mount child startup error is not UTF-8"))
}

#[cfg(unix)]
fn stop_child(child: &mut Child, vault_path: &Path, mount_point: &Path) {
    if let Ok((_, path)) = registry_path(mount_point) {
        if let Ok(record) = read_record(&path) {
            if record.process_id == child.id()
                && record.vault_path == vault_path
                && record.mount_point == mount_point
                && record.mounted_device_id != 0
            {
                let _ = cipherfs::fuse::unmount_owned(mount_point, record.mounted_device_id);
            }
        }
    }
    // try_wait may already have reaped a failed startup. Never signal its
    // released PID; it could now belong to an unrelated process.
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn background(
    vault_path: &Path,
    mount_point: &Path,
    readonly: bool,
    backend: &str,
    password: &str,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let ready_directory = tempfile::Builder::new()
        .prefix("cipherfs-mount-ready-")
        .tempdir()?;
    fs::set_permissions(ready_directory.path(), fs::Permissions::from_mode(0o700))?;
    let ready = ready_directory.path().join("ready");
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("mount")
        .arg("--vault")
        .arg(vault_path)
        .arg("--mount-point")
        .arg(mount_point)
        .arg("--backend")
        .arg(backend)
        .arg("--mount-child-ready")
        .arg(&ready);
    configure_detached_child(&mut command);
    if readonly {
        command.arg("--readonly");
    }
    let mut child = command.spawn()?;
    let startup = (|| -> io::Result<()> {
        let input = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("mount child has no password pipe"))?;
        write_password(input, password)?; // Pipe closes here, terminating the frame.
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            if let Some(status) = child.try_wait()? {
                let detail = read_startup_error(&ready)?
                    .map(|message| format!(": {message}"))
                    .unwrap_or_default();
                return Err(io::Error::other(format!(
                    "mount child exited before ready ({status}){detail}"
                )));
            }
            match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&ready)
            {
                Ok(file) => {
                    let metadata = file.metadata()?;
                    if !metadata.is_file()
                        || metadata.uid() != unsafe { libc::geteuid() }
                        || metadata.mode() & 0o777 != 0o600
                        || metadata.nlink() != 1
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "mount child ready file is not private",
                        ));
                    }
                    let mut bytes = Vec::new();
                    file.take(9).read_to_end(&mut bytes)?;
                    if bytes == b"mounted\n" {
                        let (_, record_path) = registry_path(mount_point)?;
                        let record = read_record(&record_path)?;
                        if record.process_id != child.id()
                            || record.mount_point != mount_point
                            || record.vault_path != vault_path
                            || record.mounted_device_id == 0
                            || fs::metadata(mount_point)?.dev() != record.mounted_device_id
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "mount child owner record does not match ready state",
                            ));
                        }
                        return Ok(());
                    }
                    if !bytes.is_empty() {
                        return Err(io::Error::other("invalid mount child ready response"));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "mount child did not become ready within 40 seconds",
                ));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    })();
    if let Err(error) = startup {
        stop_child(&mut child, vault_path, mount_point);
        return Err(error.into());
    }
    report!("CipherFS mounted in background (process {}).", child.id());
    Ok(())
}

#[cfg(test)]
async fn prepare_mount(
    vault_path: &Path,
    password: &str,
) -> Result<(ContentRuntime, EncryptedFuse)> {
    let runtime = ContentRuntime::open(vault_path, password, None).await?;
    let filesystem = EncryptedFuse::with_shared_vault(runtime.vault());
    Ok((runtime, filesystem))
}

/// Every mount stays in the same process and shares its already opened Vault.
#[derive(Default)]
pub(super) struct OwnerMounts {
    #[cfg(unix)]
    mounts: std::sync::Mutex<std::collections::BTreeMap<PathBuf, OwnedMount>>,
    // Targets whose session ended while their filesystem stayed mounted.
    #[cfg(unix)]
    lost: std::sync::Mutex<std::collections::BTreeMap<PathBuf, Remount>>,
    stopped: std::sync::atomic::AtomicBool,
}

#[cfg(unix)]
struct OwnedMount {
    // Drop the filesystem worker before releasing its registry reservation.
    background: cipherfs::fuse::BackgroundSession,
    registry: RegistryOwner,
    remount: Remount,
}

/// What mounting a target again needs.
#[cfg(unix)]
#[derive(Clone)]
struct Remount {
    vault: std::sync::Arc<cipherfs::core::Vault>,
    vault_path: PathBuf,
    backend: MountBackend,
    read_only: bool,
}

/// How often the owner checks that its filesystem sessions still run.
#[cfg(unix)]
const SESSION_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Unmount a target whose filesystem session is gone, without touching the
/// filesystem itself: on a dead FUSE-T server even a stat would wait forever,
/// and so does every reader until the mount is removed.
#[cfg(unix)]
fn force_unmount_lost(path: &Path) -> io::Result<()> {
    if !has_exact_mount(path)? {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    let status = Command::new("/sbin/umount").arg("-f").arg(path).status()?;
    #[cfg(not(target_os = "macos"))]
    let status = Command::new("fusermount3")
        .arg("-uz")
        .arg(path)
        .status()
        .or_else(|_| Command::new("fusermount").arg("-uz").arg(path).status())?;
    if !status.success() {
        return Err(io::Error::other(
            "forced unmount of a lost filesystem failed",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn start_mount(
    path: &Path,
    remount: &Remount,
) -> std::result::Result<OwnedMount, (&'static str, io::Error)> {
    use std::os::unix::fs::MetadataExt;
    let mut registry = RegistryOwner::reserve(
        fs::canonicalize(&remount.vault_path).map_err(|e| ("canonicalize_vault", e))?,
        path.to_path_buf(),
    )
    .map_err(|e| ("registry_reserve", e))?;
    let background = FuseMount::new(
        EncryptedFuse::with_shared_vault(remount.vault.clone()).with_daemon_audit(true),
    )
    .backend(remount.backend)
    .read_only(remount.read_only)
    .mount_point(path)
    .map_err(|e| ("mount_point", io::Error::other(e.to_string())))?
    .mount()
    .map_err(|e| ("mount", io::Error::other(e.to_string())))?
    .spawn()
    .map_err(|e| ("spawn", io::Error::other(e.to_string())))?;
    registry
        .mounted(
            fs::metadata(path)
                .map_err(|e| ("mounted_metadata", e))?
                .dev(),
        )
        .map_err(|e| ("registry_mounted", e))?;
    Ok(OwnedMount {
        background,
        registry,
        remount: remount.clone(),
    })
}

#[cfg(unix)]
impl OwnerMounts {
    /// A mount service that notices filesystem sessions ending on their own
    /// and mounts a lost target again.
    pub(super) fn started() -> std::sync::Arc<Self> {
        let mounts = std::sync::Arc::new(Self::default());
        let watched = std::sync::Arc::downgrade(&mounts);
        let spawned = std::thread::Builder::new()
            .name("cipherfs-mount-watch".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(SESSION_CHECK_INTERVAL);
                    let Some(mounts) = watched.upgrade() else {
                        return;
                    };
                    if mounts.stopped.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    mounts.settle_lost();
                }
            });
        if let Err(error) = spawned {
            tracing::warn!(error = %error, "Mount session watch did not start");
        }
        mounts
    }

    /// Record sessions that ended on their own. A target that is still
    /// mounted lost its filesystem: it is unmounted by force, so its readers
    /// get an error instead of waiting, and kept to be mounted again.
    fn reap_ended(&self) {
        let Ok(mut mounts) = self.mounts.lock() else {
            return;
        };
        let ended: Vec<_> = mounts
            .iter()
            .filter(|(_, mount)| mount.background.is_finished())
            .map(|(path, _)| path.clone())
            .collect();
        for path in ended {
            let Some(mount) = mounts.remove(&path) else {
                continue;
            };
            let outcome = mount.background.join();
            let still_mounted = has_exact_mount(&path).unwrap_or(false);
            tracing::warn!(
                error_code = "owner_mount_session_ended",
                mount_point = %path.display(),
                still_mounted,
                error = outcome.as_ref().err().map(ToString::to_string),
                "Owner mount session ended"
            );
            if still_mounted && let Err(error) = force_unmount_lost(&path) {
                tracing::warn!(
                    error_code = "owner_mount_force_unmount_failed",
                    mount_point = %path.display(),
                    error = %error,
                    "Lost filesystem could not be unmounted"
                );
            }
            let mut registry = mount.registry;
            if let Err(error) = registry.remove() {
                tracing::warn!(error = %error, "Ended mount kept its owner record");
            }
            if still_mounted && let Ok(mut lost) = self.lost.lock() {
                lost.insert(path, mount.remount);
            }
        }
    }

    /// Reap ended sessions and mount lost targets again.
    fn settle_lost(&self) {
        self.reap_ended();
        let Ok(mut lost) = self.lost.lock() else {
            return;
        };
        let targets: Vec<_> = lost.keys().cloned().collect();
        for path in targets {
            if has_exact_mount(&path).unwrap_or(true) {
                if let Err(error) = force_unmount_lost(&path) {
                    tracing::debug!(error = %error, "Lost filesystem is still mounted");
                }
                continue;
            }
            let Ok(mut mounts) = self.mounts.lock() else {
                return;
            };
            let Some(remount) = lost.get(&path).cloned() else {
                continue;
            };
            match start_mount(&path, &remount) {
                Ok(mount) => {
                    tracing::info!(mount_point_path = %path.display(), "Owner mount restored");
                    mounts.insert(path.clone(), mount);
                    lost.remove(&path);
                }
                Err((stage, error)) => tracing::warn!(
                    error_code = "owner_mount_restore_failed",
                    stage,
                    mount_point = %path.display(),
                    error = %error,
                    "Owner mount restore failed; retrying"
                ),
            }
        }
    }

    fn insert(
        &self,
        mount_point: PathBuf,
        mut registry: RegistryOwner,
        background: cipherfs::fuse::BackgroundSession,
        remount: Remount,
    ) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        registry.mounted(fs::metadata(&mount_point)?.dev())?;
        self.mounts
            .lock()
            .map_err(|_| io::Error::other("mount service lock failed"))?
            .insert(
                mount_point,
                OwnedMount {
                    background,
                    registry,
                    remount,
                },
            );
        Ok(())
    }

    fn active(&self) -> io::Result<bool> {
        let mut mounts = self
            .mounts
            .lock()
            .map_err(|_| io::Error::other("mount service lock failed"))?;
        let ended: Vec<_> = mounts
            .iter()
            .filter(|(_, mount)| mount.background.is_finished())
            .map(|(path, _)| path.clone())
            .collect();
        for path in ended {
            if let Some(mount) = mounts.remove(&path) {
                mount.background.join()?;
                let mut registry = mount.registry;
                registry.remove()?;
            }
        }
        Ok(!mounts.is_empty())
    }
}

impl cipherfs::serve::owner_mount::OwnerMountService for OwnerMounts {
    fn request(
        &self,
        vault: cipherfs::core::Vault,
        vault_path: PathBuf,
        request: cipherfs::serve::owner_mount::MountRequest,
    ) -> std::result::Result<(), cipherfs::serve::AppError> {
        use cipherfs::serve::AppError;
        #[cfg(unix)]
        {
            // The response stays generic; the log names the failed step.
            let failed = |stage: &'static str| {
                move |error: &dyn std::fmt::Display| {
                    tracing::warn!(
                        error_code = "owner_mount_failed",
                        stage,
                        error = %error,
                        "Owner mount operation failed"
                    );
                    AppError::Internal("Owner mount operation failed".into())
                }
            };
            if !request.mount_point_path.is_absolute() {
                return Err(AppError::BadRequest("Mount point must be absolute".into()));
            }
            // A session that ended on its own no longer holds its target.
            self.reap_ended();
            if let Ok(mut lost) = self.lost.lock()
                && let Ok(path) = fs::canonicalize(&request.mount_point_path)
            {
                lost.remove(&path);
            }
            if !request.unmount
                && has_exact_mount(&request.mount_point_path)
                    .map_err(|e| failed("mount_table")(&e))?
            {
                return Err(AppError::Conflict(
                    "Mount point already has a mounted filesystem".into(),
                ));
            }
            if !request.mount_point_path.exists() && !request.unmount {
                fs::create_dir_all(&request.mount_point_path)
                    .map_err(|e| failed("create_mount_point")(&e))?;
            }
            let path = fs::canonicalize(&request.mount_point_path)
                .map_err(|e| failed("canonicalize_mount_point")(&e))?;
            let mut mounts = self
                .mounts
                .lock()
                .map_err(|e| failed("mount_service_lock")(&e))?;
            if request.unmount {
                let mount = mounts.remove(&path).ok_or_else(|| {
                    AppError::NotFound("This owner has no mount at the requested target".into())
                })?;
                mount
                    .background
                    .shutdown_handle()
                    .shutdown()
                    .map_err(|e| failed("unmount_shutdown")(&e))?;
                mount
                    .background
                    .join()
                    .map_err(|e| failed("unmount_join")(&e))?;
                let mut registry = mount.registry;
                registry
                    .remove()
                    .map_err(|e| failed("unmount_registry")(&e))?;
                return Ok(());
            }
            if mounts.contains_key(&path) {
                return Err(AppError::Conflict(
                    "This owner already mounted the target".into(),
                ));
            }
            let backend = match request.backend.as_str() {
                "auto" => MountBackend::Auto,
                "kernel" => MountBackend::Kernel,
                "fuse-t" => MountBackend::FuseT,
                _ => return Err(AppError::BadRequest("Invalid mount backend".into())),
            };
            let remount = Remount {
                vault: std::sync::Arc::new(vault),
                vault_path,
                backend,
                read_only: request.read_only,
            };
            let mount = start_mount(&path, &remount).map_err(|(stage, e)| failed(stage)(&e))?;
            mounts.insert(path, mount);
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (vault, vault_path, request);
            Err(AppError::Unsupported(
                "FUSE mounting requires a Unix platform".into(),
            ))
        }
    }

    fn shutdown(&self) -> std::result::Result<(), cipherfs::serve::AppError> {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        #[cfg(unix)]
        {
            if let Ok(mut lost) = self.lost.lock() {
                lost.clear();
            }
            let mut failed = false;
            let mounts = std::mem::take(&mut *self.mounts.lock().map_err(|_| {
                cipherfs::serve::AppError::Internal("Mount service lock failed".into())
            })?);
            for (_, mount) in mounts {
                failed |= mount.background.shutdown_handle().shutdown().is_err();
                failed |= mount.background.join().is_err();
                let mut registry = mount.registry;
                failed |= registry.remove().is_err();
            }
            if failed {
                return Err(cipherfs::serve::AppError::Internal(
                    "Owner mount shutdown failed".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Called from the CLI's Tokio runtime. Background mode starts an independent
/// executable; native libfuse/session state is never inherited by our fork.
#[cfg(unix)]
pub(super) async fn run(
    vault_path: &Path,
    mount_point: &Path,
    readonly: bool,
    background_mode: bool,
    unmount: bool,
    backend: &str,
    child_ready: Option<PathBuf>,
) -> Result<()> {
    let response = child_ready.clone();
    let result = run_foreground(
        vault_path,
        mount_point,
        readonly,
        background_mode,
        unmount,
        backend,
        child_ready,
    )
    .await;
    if let (Err(error), Some(ready)) = (&result, response) {
        // stderr and the helper's inherited stderr stay detached throughout
        // startup and operation. Only this bounded domain error is returned to
        // the parent; after ready its temporary response directory is removed.
        let _ = write_startup_error(&ready, error);
    }
    result
}

#[cfg(unix)]
async fn run_foreground(
    vault_path: &Path,
    mount_point: &Path,
    readonly: bool,
    background_mode: bool,
    unmount: bool,
    backend: &str,
    child_ready: Option<PathBuf>,
) -> Result<()> {
    let selected = match backend {
        "auto" => MountBackend::Auto,
        "kernel" => MountBackend::Kernel,
        "fuse-t" => MountBackend::FuseT,
        _ => {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "invalid mount backend").into(),
            );
        }
    };
    if child_ready.is_some() && (background_mode || unmount) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mount child cannot background or unmount",
        )
        .into());
    }
    let vault_path = fs::canonicalize(vault_path)?;
    if !mount_point.exists() && !unmount {
        fs::create_dir_all(mount_point)?;
    }
    let mount_point = fs::canonicalize(mount_point)?;
    if unmount {
        external_unmount(&vault_path, &mount_point)?;
        return Ok(());
    }
    let password = if child_ready.is_some() {
        read_password(io::stdin().lock())?
    } else {
        crate::resolve_password()?
    };
    if background_mode {
        return background(
            &vault_path,
            &mount_point,
            readonly,
            backend,
            password.expose_secret(),
        );
    }
    let registry = RegistryOwner::reserve(vault_path.clone(), mount_point.clone())?;
    let registry_vault_path = vault_path.clone();
    let mounts = std::sync::Arc::new(OwnerMounts::default());
    let mut state =
        cipherfs::serve::AppState::new_with_options(vault_path, crate::artifact_options::current());
    state.local_api.set_mount_service(mounts.clone());
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = async {
        cipherfs::serve::login_owner(&state, password).await?;
        #[cfg(feature = "sync")]
        cipherfs::serve::api::sync::resume_background(state.clone()).await;
        let vault = state
            .vault
            .lock()
            .await
            .as_ref()
            .cloned()
            .ok_or("Mount owner is locked")?;
        let vault = std::sync::Arc::new(vault);
        let filesystem = EncryptedFuse::with_shared_vault(vault.clone());
        // Mount readiness blocks; keep the owner's API/runtime scheduled.
        tokio::task::block_in_place(|| -> Result<()> {
            let background = FuseMount::new(filesystem)
                .backend(selected)
                .read_only(readonly)
                .mount_point(&mount_point)?
                .mount()?
                .spawn()?;
            let remount = Remount {
                vault,
                vault_path: registry_vault_path,
                backend: selected,
                read_only: readonly,
            };
            mounts.insert(mount_point, registry, background, remount)?;
            if let Some(ready) = child_ready {
                write_ready(&ready)?;
            } else {
                report!("CipherFS mounted. Press Ctrl-C to unmount.");
            }
            Ok(())
        })?;
        loop {
            tokio::select! {
                _ = interrupt.recv() => break,
                _ = terminate.recv() => break,
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    if !mounts.active()? { break; }
                }
            }
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    }
    .await;
    let close = cipherfs::serve::logout_owner(&state).await;
    state.local_api.wait_idle().await;
    result?;
    close?;
    Ok(())
}

#[cfg(not(unix))]
pub(super) async fn run(
    _: &Path,
    _: &Path,
    _: bool,
    _: bool,
    _: bool,
    _: &str,
    _: Option<PathBuf>,
) -> Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "FUSE mounting requires a Unix platform",
    )
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn mounted_target_is_rejected_before_accessing_vault_or_target_contents() {
        use cipherfs::serve::owner_mount::{MountRequest, OwnerMountService};
        let storage = tempfile::tempdir().unwrap();
        let vault = Vault::create(storage.path(), "password").unwrap();
        let missing_vault = storage.path().join("does-not-exist");
        let result = OwnerMounts::default().request(
            vault,
            missing_vault.clone(),
            MountRequest {
                mount_point_path: PathBuf::from("/"),
                read_only: true,
                unmount: false,
                backend: "auto".into(),
            },
        );
        assert!(matches!(
            result,
            Err(cipherfs::serve::AppError::Conflict(_))
        ));
        assert!(!missing_vault.exists());
    }

    #[cfg(feature = "sync")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn partial_mount_preparation_fetches_missing_content_from_configured_store() {
        use cipherfs::core::index::Role;
        use cipherfs::core::storage::{StoreConfig, StoreLocation};
        use cipherfs::sync::{DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine};

        let root = tempfile::tempdir().unwrap();
        let full = Vault::create(root.path().join("full"), "password").unwrap();
        let pending = cipherfs::core::vault::PendingDevice::new("partial mount").unwrap();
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
        partial.set_role(Role::Partial).unwrap();
        let store_path = root.path().join("store");
        fs::create_dir(&store_path).unwrap();
        let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default()).unwrap();
        // The Full uploads to a store it has configured.
        let store_id = VaultSyncEngine::new(&full, &store).store_id().unwrap();
        full.add_store(StoreConfig::new(
            store_id,
            StoreLocation::Directory {
                path: store_path.clone(),
                cloud_folder: false,
            },
        ))
        .unwrap();
        let content: Vec<_> = (0..8193).map(|offset| (offset % 251) as u8).collect();
        full.write_file("remote", &content).unwrap();
        VaultSyncEngine::new(&full, &store)
            .with_publication_barrier(true)
            .synchronize()
            .unwrap();
        VaultSyncEngine::new(&partial, &store)
            .synchronize()
            .unwrap();
        partial
            .add_store(StoreConfig {
                creation_layout: None,
                name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                credential_ref: None,
                id: cipherfs::core::StoreId::random(),
                location: StoreLocation::Directory {
                    cloud_folder: false,
                    path: store_path,
                },
            })
            .unwrap();
        partial
            .add_store(StoreConfig {
                creation_layout: None,
                name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                credential_ref: None,
                id: cipherfs::core::StoreId::random(),
                location: StoreLocation::Directory {
                    cloud_folder: false,
                    path: root.path().join("offline-store"),
                },
            })
            .unwrap();
        assert_eq!(partial.cached_content_bytes().unwrap(), 0);
        assert!(matches!(
            partial.read_file("remote"),
            Err(cipherfs::core::Error::ContentUnavailable)
        ));
        drop(partial);
        let (runtime, filesystem) = prepare_mount(&partial_path, "password").await.unwrap();
        let vault = runtime.vault();
        let read_vault = vault.clone();
        let result = crate::spawn_audit_worker(move || read_vault.read_file("remote"))
            .await
            .unwrap();
        assert_eq!(
            result.unwrap(),
            content,
            "mount preparation must connect configured sources"
        );
        drop(filesystem);
        drop(vault);
        runtime.shutdown().await.unwrap();
        Vault::open(&partial_path, "password").unwrap();
    }

    #[cfg(feature = "iroh-p2p")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn partial_mount_preparation_fetches_missing_content_from_saved_peer() {
        use cipherfs::core::index::Role;
        use cipherfs::sync::{NodeAddr, P2pSyncNode, RelayConfig};
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        let full = Vault::create(root.path().join("full"), "password").unwrap();
        let pending = cipherfs::core::vault::PendingDevice::new("partial mount").unwrap();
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
        partial.set_role(Role::Partial).unwrap();
        let content: Vec<_> = (0..8193).map(|offset| (offset % 251) as u8).collect();
        full.write_file("remote", &content).unwrap();
        full.flush_pending_records().unwrap();
        let frontier: Vec<_> = partial
            .local_frontier()
            .unwrap()
            .into_iter()
            .map(|segment| (segment.device, segment.seq))
            .collect();
        for (_, bytes) in full.export_segments_since(&frontier).unwrap() {
            partial.import_segment(&bytes).unwrap();
        }
        assert_eq!(partial.cached_content_bytes().unwrap(), 0);
        assert!(matches!(
            partial.read_file("remote"),
            Err(cipherfs::core::Error::ContentUnavailable)
        ));
        let full = Arc::new(full);
        let node = P2pSyncNode::bind(full, RelayConfig::no_relay())
            .await
            .unwrap();
        let address = serde_json::to_value(node.node_addr().await.unwrap()).unwrap();
        let port = address["info"]["direct_addresses"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|address| address.as_str()?.parse::<std::net::SocketAddr>().ok())
            .find(std::net::SocketAddr::is_ipv4)
            .unwrap()
            .port();
        let address =
            NodeAddr::new(node.node_id()).with_direct_addresses([std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                port,
            ))]);
        partial
            .set_local_sync_peers(&[cipherfs::sync::node_addr_to_json(&address).unwrap()])
            .unwrap();
        drop(partial);
        let (runtime, filesystem) = prepare_mount(&partial_path, "password").await.unwrap();
        let vault = runtime.vault();
        let observed = Arc::downgrade(&vault);
        let result = crate::spawn_audit_worker(move || vault.read_file("remote"))
            .await
            .unwrap();
        assert_eq!(result.unwrap(), content);
        drop(filesystem);
        runtime.shutdown().await.unwrap();
        assert!(observed.upgrade().is_none());
        Vault::open(&partial_path, "password").unwrap();
        node.shutdown().await.unwrap();
    }

    #[cfg(all(unix, feature = "sync"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn native_startup_failure_stops_mount_runtime_and_removes_owner_record() {
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let vault_path = root.path().join("vault");
        let vault = Vault::create(&vault_path, "password").unwrap();
        vault
            .add_store(cipherfs::core::storage::StoreConfig {
                creation_layout: None,
                name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                credential_ref: None,
                id: cipherfs::core::StoreId::random(),
                location: cipherfs::core::storage::StoreLocation::Directory {
                    cloud_folder: false,
                    path: root.path().join("unavailable-store"),
                },
            })
            .unwrap();
        drop(vault);
        let mount = root.path().join("mount");
        fs::create_dir(&mount).unwrap();
        fs::write(mount.join("keep"), b"native mounting must not be attempted").unwrap();
        *crate::PASSWORD_INPUT.lock().unwrap() = Some(SecretString::new("password"));
        let result = run_foreground(&vault_path, &mount, false, false, false, "auto", None).await;
        *crate::PASSWORD_INPUT.lock().unwrap() = None;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("mount point must be empty")
        );
        Vault::open(&vault_path, "password").unwrap();
        // Reserving the same pair also proves the failed mount removed its owner.
        RegistryOwner::reserve(
            fs::canonicalize(&vault_path).unwrap(),
            fs::canonicalize(&mount).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn private_password_frame_is_bounded_and_strict() {
        let mut frame = Vec::new();
        write_password(&mut frame, "secret-密码").unwrap();
        assert_eq!(
            read_password(&frame[..]).unwrap().expose_secret(),
            "secret-密码"
        );
        assert!(read_password(&[0xff; 4][..]).is_err());
        assert!(read_password(&[0, 0, 0, 3, b'a'][..]).is_err());
        frame.push(1);
        assert!(read_password(&frame[..]).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn owner_records_are_private_strict_and_removed_on_failure() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let vault = tempfile::tempdir().unwrap();
        let mount = tempfile::tempdir().unwrap();
        let mount_path = fs::canonicalize(mount.path()).unwrap();
        let mut owner =
            RegistryOwner::reserve(fs::canonicalize(vault.path()).unwrap(), mount_path.clone())
                .unwrap();
        assert_eq!(fs::metadata(&owner.path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(read_record(&owner.path).unwrap().mounted_device_id, 0);
        owner.mounted(1234).unwrap();
        assert_eq!(read_record(&owner.path).unwrap().mounted_device_id, 1234);
        assert!(RegistryOwner::reserve(vault.path().into(), mount_path).is_err());
        let path = owner.path.clone();
        drop(owner);
        assert!(!path.exists());
        let owner = RegistryOwner::reserve(
            fs::canonicalize(vault.path()).unwrap(),
            fs::canonicalize(mount.path()).unwrap(),
        )
        .unwrap();
        fs::write(&owner.path, b"partial failed write").unwrap();
        drop(owner);
        assert!(!path.exists());
        fs::write(&path, b"{}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_record(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    fn dead_process_id() -> u32 {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let process_id = child.id();
        assert!(child.wait().unwrap().success());
        assert!(process_is_dead(process_id));
        process_id
    }

    #[cfg(unix)]
    #[test]
    fn unmount_completion_requires_owner_exit() {
        wait_for_owner_exit(dead_process_id(), Duration::ZERO).unwrap();
        let error = wait_for_owner_exit(std::process::id(), Duration::ZERO).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!process_is_dead(std::process::id()));
    }

    #[cfg(unix)]
    fn leave_stale_record(vault: &Path, mount: &Path, mounted_device_id: u64) -> PathBuf {
        let mut owner = RegistryOwner::reserve(vault.to_owned(), mount.to_owned()).unwrap();
        owner.record.process_id = dead_process_id();
        owner.record.mounted_device_id = mounted_device_id;
        fs::write(&owner.path, serde_json::to_vec(&owner.record).unwrap()).unwrap();
        owner.removed = true; // Simulate a crashed process which cannot run Drop.
        owner.path.clone()
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn dead_owner_without_a_mount_can_be_reserved_again_before_or_after_ready() {
        let vault = tempfile::tempdir().unwrap();
        let mount = tempfile::tempdir().unwrap();
        let vault_path = fs::canonicalize(vault.path()).unwrap();
        let mount_path = fs::canonicalize(mount.path()).unwrap();
        assert!(!has_exact_mount(&mount_path).unwrap());
        for mounted_device_id in [0, 1234] {
            let path = leave_stale_record(&vault_path, &mount_path, mounted_device_id);
            let owner = RegistryOwner::reserve(vault_path.clone(), mount_path.clone()).unwrap();
            assert_eq!(read_record(&path).unwrap().process_id, std::process::id());
            assert_eq!(read_record(&path).unwrap().mounted_device_id, 0);
            assert!(RegistryOwner::reserve(vault_path.clone(), mount_path.clone()).is_err());
            drop(owner);
            assert!(!path.exists());
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn stale_recovery_keeps_live_malformed_mismatched_and_still_mounted_records() {
        let vault = tempfile::tempdir().unwrap();
        let mount = tempfile::tempdir().unwrap();
        let mount_path = fs::canonicalize(mount.path()).unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let mut record = OwnerRecord {
            format_version: 1,
            process_id: std::process::id(),
            vault_path: vault.path().to_owned(),
            mount_point: mount_path.clone(),
            mounted_device_id: 0,
        };
        let mut assert_preserved = |record: &OwnerRecord, requested: &Path| {
            let bytes = serde_json::to_vec(record).unwrap();
            file.as_file_mut().set_len(0).unwrap();
            fs::write(file.path(), &bytes).unwrap();
            assert!(reclaim_stale_record(file.path(), requested).is_err());
            assert_eq!(fs::read(file.path()).unwrap(), bytes);
        };
        assert_preserved(&record, &mount_path);
        record.process_id = dead_process_id();
        assert_preserved(&record, &mount_path.join("different"));
        // This only reads the OS mount table. It never mounts or unmounts root.
        assert!(has_exact_mount(Path::new("/")).unwrap());
        record.mount_point = PathBuf::from("/");
        record.mounted_device_id = 1234;
        assert_preserved(&record, Path::new("/"));
        fs::write(file.path(), b"{malformed").unwrap();
        assert!(reclaim_stale_record(file.path(), &mount_path).is_err());
        assert_eq!(fs::read(file.path()).unwrap(), b"{malformed");
    }

    #[cfg(unix)]
    #[test]
    fn owner_cleanup_and_ready_transition_refuse_a_replacement_inode() {
        let vault = tempfile::tempdir().unwrap();
        let mount = tempfile::tempdir().unwrap();
        let mut owner = RegistryOwner::reserve(
            fs::canonicalize(vault.path()).unwrap(),
            fs::canonicalize(mount.path()).unwrap(),
        )
        .unwrap();
        let bytes = serde_json::to_vec(&owner.record).unwrap();
        let mut replacement =
            tempfile::NamedTempFile::new_in(owner.path.parent().unwrap()).unwrap();
        replacement.write_all(&bytes).unwrap();
        replacement.persist(&owner.path).unwrap();
        assert!(owner.mounted(1234).is_err());
        assert!(owner.remove().is_err());
        assert_eq!(fs::read(&owner.path).unwrap(), bytes);
        fs::remove_file(&owner.path).unwrap();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn concurrent_recovery_keeps_a_single_reservation_owner() {
        use std::sync::{Arc, Barrier};
        let vault = tempfile::tempdir().unwrap();
        let mount = tempfile::tempdir().unwrap();
        let vault_path = fs::canonicalize(vault.path()).unwrap();
        let mount_path = fs::canonicalize(mount.path()).unwrap();
        let path = leave_stale_record(&vault_path, &mount_path, 0);
        let start = Arc::new(Barrier::new(3));
        let finish = Arc::new(Barrier::new(3));
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let vault_path = vault_path.clone();
                let mount_path = mount_path.clone();
                let start = start.clone();
                let finish = finish.clone();
                std::thread::spawn(move || {
                    start.wait();
                    let owner = RegistryOwner::reserve(vault_path, mount_path);
                    let reserved = owner.is_ok();
                    finish.wait(); // Keep the winner alive until both attempted.
                    drop(owner);
                    reserved
                })
            })
            .collect();
        start.wait();
        finish.wait();
        assert_eq!(
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .filter(|reserved| *reserved)
                .count(),
            1
        );
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn registry_lock_refuses_a_public_or_linked_lock_file() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("record.json");
        let lock_path = directory.path().join(".owner-records.lock");
        fs::write(&lock_path, b"").unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            registry_lock(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let linked = directory.path().join("linked-lock");
        fs::hard_link(&lock_path, &linked).unwrap();
        assert_eq!(
            registry_lock(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn detached_background_child_probe() {
        use std::os::unix::fs::MetadataExt;
        let Some(ready) = std::env::var_os("CIPHERFS_TEST_MOUNT_READY") else {
            return; // Executed explicitly as a separate process by the test below.
        };
        let ready = PathBuf::from(ready);
        let password = read_password(io::stdin().lock()).unwrap();
        assert_eq!(password.expose_secret(), "probe-only-password");
        assert!(std::env::var_os("CIPHERFS_PASSWORD_SECRET").is_none());
        assert!(std::env::var_os("PASSWORD").is_none());
        assert_eq!(std::env::current_dir().unwrap(), Path::new("/"));
        let process_id = unsafe { libc::getpid() };
        assert_eq!(unsafe { libc::getsid(0) }, process_id);
        assert_eq!(unsafe { libc::getpgrp() }, process_id);
        assert!(
            OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .is_err()
        );
        let null_device = fs::metadata("/dev/null").unwrap().rdev();
        for descriptor in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
            assert_eq!(unsafe { libc::fstat(descriptor, metadata.as_mut_ptr()) }, 0);
            // fstat initialized the structure after returning success.
            let metadata = unsafe { metadata.assume_init() };
            assert_eq!(metadata.st_mode & libc::S_IFMT, libc::S_IFCHR);
            assert_eq!(metadata.st_rdev as u64, null_device);
        }
        // Large writes to both channels must finish without a parent reader,
        // terminal, persistent log file, or a pipe retained by the child.
        io::stdout().write_all(&vec![b'o'; 256 * 1024]).unwrap();
        io::stderr().write_all(&vec![b'e'; 256 * 1024]).unwrap();
        let missing_vault = ready.parent().unwrap().join("missing-vault");
        let result = run(
            &missing_vault,
            ready.parent().unwrap(),
            false,
            false,
            false,
            "auto",
            Some(ready.clone()),
        )
        .await;
        assert_eq!(
            read_startup_error(&ready).unwrap().unwrap(),
            result.unwrap_err().to_string()
        );
        // Exit before any Vault/native mount is created, like a startup failure.
        std::process::exit(7);
    }

    #[cfg(unix)]
    #[test]
    fn detached_child_keeps_password_framing_and_returns_private_startup_failure() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ready = directory.path().join("ready");
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "mount_command::tests::detached_background_child_probe",
                "--nocapture",
            ])
            .env("CIPHERFS_TEST_MOUNT_READY", &ready)
            .env("CIPHERFS_PASSWORD_SECRET", "probe-only-password")
            .env("PASSWORD", "probe-only-password");
        configure_detached_child(&mut command);
        let mut child = command.spawn().unwrap();
        write_password(child.stdin.take().unwrap(), "probe-only-password").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("detached child did not exit after its startup failure");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(7));
        let message = read_startup_error(&ready).unwrap().unwrap();
        assert!(message.contains("os error"));
        assert!(!message.contains("probe-only-password"));
        assert!(!ready.exists());
        let metadata = fs::metadata(ready.with_extension("error")).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 1);
        assert!(metadata.len() <= MAX_STARTUP_ERROR_LEN_BYTES as u64);
    }

    #[cfg(unix)]
    #[test]
    fn startup_diagnostics_are_bounded_private_and_never_overwrite_a_response() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ready = directory.path().join("ready");
        assert!(read_startup_error(&ready).unwrap().is_none());
        write_startup_error(&ready, &"界".repeat(MAX_STARTUP_ERROR_LEN_BYTES)).unwrap();
        let path = ready.with_extension("error");
        let message = read_startup_error(&ready).unwrap().unwrap();
        assert!(message.ends_with("\n[truncated]"));
        assert!(fs::metadata(&path).unwrap().len() <= MAX_STARTUP_ERROR_LEN_BYTES as u64);
        assert!(write_startup_error(&ready, &"replacement").is_err());
        assert_eq!(read_startup_error(&ready).unwrap().unwrap(), message);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_startup_error(&ready).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&path, directory.path().join("linked-error")).unwrap();
        assert!(read_startup_error(&ready).is_err());
    }
}
