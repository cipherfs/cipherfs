//! Native callback boundary. libfuse owns its protocol and platform structures.
// The only unsafe code is conversion of arguments supplied by our C shim.
#![allow(unsafe_code)]

use super::*;
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(target_os = "macos")]
mod runtime;
#[cfg(target_os = "macos")]
pub(in crate::fuse) use runtime::{Session, ensure_mount_point_unmounted};

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct NativeAttr {
    inode: u64,
    size_bytes: u64,
    blocks: u64,
    modified_unix_secs: i64,
    changed_unix_secs: u64,
    modified_nanoseconds: u32,
    changed_nanoseconds: u32,
    mode: u32,
    link_count: u32,
    uid: u32,
    gid: u32,
}

impl From<FileAttr> for NativeAttr {
    fn from(value: FileAttr) -> Self {
        let changed = value.ctime.duration_since(UNIX_EPOCH).unwrap_or_default();
        // Signed seconds with a non-negative nanosecond part, as `timespec`.
        let modified = cipherfs::core::system_time_to_epoch_ns(value.mtime);
        Self {
            inode: value.ino,
            size_bytes: value.size,
            blocks: value.blocks,
            modified_unix_secs: modified.div_euclid(1_000_000_000),
            changed_unix_secs: changed.as_secs(),
            modified_nanoseconds: modified.rem_euclid(1_000_000_000) as u32,
            changed_nanoseconds: changed.subsec_nanos(),
            mode: u32::from(value.perm)
                | match value.kind {
                    FileType::Directory => u32::from(libc::S_IFDIR),
                    FileType::RegularFile => u32::from(libc::S_IFREG),
                },
            link_count: value.nlink,
            uid: value.uid,
            gid: value.gid,
        }
    }
}

type Emit = unsafe extern "C" fn(*mut c_void, *const c_char, *const NativeAttr, i64) -> i32;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct NativeSpace {
    block_size_bytes: u64,
    total_blocks: u64,
    free_blocks: u64,
    available_blocks: u64,
    total_inodes: u64,
    free_inodes: u64,
}

#[repr(C)]
struct Call {
    operation: u32,
    flags: i32,
    path: *const c_char,
    second_path: *const c_char,
    data: *mut u8,
    data_len_bytes: usize,
    offset_bytes: i64,
    file_handle: u64,
    attr: *mut NativeAttr,
    argument: u64,
    second_argument: u64,
    emit: Option<Emit>,
    emit_context: *mut c_void,
    caller_observed: u32,
    caller_uid: u32,
    caller_gid: u32,
    caller_pid: u32,
    space: *mut NativeSpace,
}

struct Context {
    // Dropped first: records buffered summaries while the vault is still open.
    audit_coalescer: cipherfs::core::audit::AuditCoalescer,
    audit_daemon: bool,
    audit_vault: Option<cipherfs::core::Vault>,
    filesystem: Mutex<EncryptedFuse>,
    // Both locks are acquired only in filesystem-then-directory order. Directory
    // descriptors share the file descriptor allocator and retain inode identity
    // while libfuse omits paths under nullpath_ok.
    directory_handles: Mutex<HashMap<u64, u64>>,
    read_only: bool,
    initialized: AtomicBool,
    callback_failed: AtomicBool,
    read_calls: AtomicU64,
    returned_read_bytes: AtomicU64,
}

impl Context {
    fn new(filesystem: EncryptedFuse, read_only: bool) -> Self {
        Self {
            audit_coalescer: cipherfs::core::audit::AuditCoalescer::new(),
            audit_vault: filesystem
                .vault
                .as_ref()
                .and_then(|vault| vault.lock().ok().map(|v| v.clone())),
            audit_daemon: filesystem.audit_daemon,
            filesystem: Mutex::new(filesystem),
            directory_handles: Mutex::new(HashMap::new()),
            read_only,
            initialized: AtomicBool::new(false),
            callback_failed: AtomicBool::new(false),
            read_calls: AtomicU64::new(0),
            returned_read_bytes: AtomicU64::new(0),
        }
    }

    unsafe fn path(pointer: *const c_char) -> Result<String, i32> {
        unsafe {
            if pointer.is_null() {
                return Err(EINVAL);
            }
            let path = CStr::from_ptr(pointer).to_str().map_err(|_| EINVAL)?;
            if path.len() > 65_536
                || !path.starts_with('/')
                || (path != "/" && (path.ends_with('/') || mounted_path(path)? != path))
            {
                return Err(EINVAL);
            }
            Ok(path.to_owned())
        }
    }

    fn inode(filesystem: &mut EncryptedFuse, path: &str) -> Result<u64, i32> {
        if path == "/" {
            Ok(filesystem.root_inode)
        } else {
            filesystem.lookup_path(path)
        }
    }

    unsafe fn handle_inode(&self, filesystem: &mut EncryptedFuse, call: &Call) -> Result<u64, i32> {
        unsafe {
            if call.file_handle != 0 {
                if let Some(handle) = filesystem.open_files.get(&call.file_handle) {
                    Ok(handle.ino)
                } else if let Some(ino) = filesystem.marker_handles.get(&call.file_handle) {
                    Ok(*ino)
                } else {
                    self.directory_handles
                        .lock()
                        .map_err(|_| EIO)?
                        .get(&call.file_handle)
                        .copied()
                        .ok_or(EBADF)
                }
            } else {
                Self::inode(filesystem, &Self::path(call.path)?)
            }
        }
    }

    fn parent(filesystem: &mut EncryptedFuse, path: &str) -> Result<(u64, String), i32> {
        let (parent, name) = path.rsplit_once('/').ok_or(EINVAL)?;
        if name.is_empty() {
            return Err(EINVAL);
        }
        Ok((
            Self::inode(filesystem, if parent.is_empty() { "/" } else { parent })?,
            name.to_owned(),
        ))
    }

    unsafe fn invoke(&self, call: &mut Call) -> Result<i64, i32> {
        unsafe {
            if call.operation == 20 {
                self.initialized.store(true, Ordering::Release);
                return Ok(0);
            }
            let writes = matches!(
                call.operation,
                3 | 5 | 6 | 9 | 10 | 11 | 12 | 14 | 15 | 16 | 17 | 19
            ) || (call.operation == 2
                && (call.flags & libc::O_ACCMODE != libc::O_RDONLY
                    || call.flags & libc::O_TRUNC != 0));
            if self.read_only && writes {
                return Err(libc::EROFS);
            }
            if call.operation == 4 {
                if call.data_len_bytes > 0 && call.data.is_null() {
                    return Err(EINVAL);
                }
                let prepared = {
                    let mut filesystem = self.filesystem.lock().map_err(|_| EIO)?;
                    let ino = self.handle_inode(&mut filesystem, call)?;
                    filesystem.prepare_read_handle(
                        ino,
                        call.file_handle,
                        call.offset_bytes,
                        call.data_len_bytes.min(1024 * 1024) as u32,
                    )?
                };
                // Only immutable read admission needs the mount lock. Core pins
                // the read independently; a slow provider must not block getattr,
                // readdir or the backup exclusion checker on another descriptor.
                let bytes = prepared.read()?;
                if !bytes.is_empty() {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), call.data, bytes.len());
                }
                return Ok(bytes.len() as i64);
            }
            let mut filesystem = self.filesystem.lock().map_err(|_| EIO)?;
            match call.operation {
                24 => {
                    if call.space.is_null() {
                        return Err(EINVAL);
                    }
                    let space = filesystem.space_report()?;
                    *call.space = NativeSpace {
                        block_size_bytes: u64::from(space.block_size_bytes),
                        total_blocks: space.total_blocks,
                        free_blocks: space.free_blocks,
                        available_blocks: space.available_blocks,
                        total_inodes: space.total_inodes,
                        free_inodes: space.free_inodes,
                    };
                    Ok(0)
                }
                1 => {
                    if call.attr.is_null() {
                        return Err(EINVAL);
                    }
                    let ino = self.handle_inode(&mut filesystem, call)?;
                    *call.attr = filesystem.stat_inode(ino)?.into();
                    Ok(0)
                }
                2 => {
                    let path = Self::path(call.path)?;
                    let ino = Self::inode(&mut filesystem, &path)?;
                    call.file_handle = filesystem.open_inode(ino, call.flags)?;
                    Ok(0)
                }
                3 => {
                    let kind = call.argument as u32 & u32::from(libc::S_IFMT);
                    if kind != 0 && kind != u32::from(libc::S_IFREG) {
                        return Err(ENOSYS);
                    }
                    let (parent, name) = Self::parent(&mut filesystem, &Self::path(call.path)?)?;
                    let (_, handle) =
                        filesystem.create_inode(parent, OsStr::new(&name), call.flags)?;
                    call.file_handle = handle;
                    Ok(0)
                }
                5 => {
                    if call.data_len_bytes > 1024 * 1024
                        || (call.data_len_bytes > 0 && call.data.is_null())
                    {
                        return Err(EINVAL);
                    }
                    let bytes = if call.data_len_bytes == 0 {
                        &[]
                    } else {
                        std::slice::from_raw_parts(call.data, call.data_len_bytes)
                    };
                    let ino = self.handle_inode(&mut filesystem, call)?;
                    filesystem
                        .write_handle(ino, call.file_handle, call.offset_bytes, bytes)
                        .map(i64::from)
                }
                6 => {
                    let size = u64::try_from(call.offset_bytes).map_err(|_| EINVAL)?;
                    let ino = self.handle_inode(&mut filesystem, call)?;
                    filesystem.set_inode_metadata(
                        ino,
                        None,
                        None,
                        None,
                        Some(size),
                        (call.file_handle != 0).then_some(call.file_handle),
                    )?;
                    Ok(0)
                }
                7 | 8 => {
                    let ino = self.handle_inode(&mut filesystem, call)?;
                    if call.operation == 7 {
                        filesystem.release_handle(ino, call.file_handle)?;
                    } else {
                        filesystem.flush_handle(ino, call.file_handle)?;
                    }
                    Ok(0)
                }
                9 => {
                    let (parent, name) = Self::parent(&mut filesystem, &Self::path(call.path)?)?;
                    filesystem.mkdir_path(parent, OsStr::new(&name))?;
                    Ok(0)
                }
                10 | 11 => {
                    let path = Self::path(call.path)?;
                    if call.operation == 10 {
                        filesystem.rmdir_path(&path)?;
                    } else {
                        filesystem.unlink_path(&path)?;
                    }
                    Ok(0)
                }
                12 => {
                    let overwrite = rename_allows_overwrite(call.flags as u32)?;
                    filesystem.rename_path(
                        &Self::path(call.path)?,
                        &Self::path(call.second_path)?,
                        overwrite,
                    )?;
                    Ok(0)
                }
                13 => {
                    let offset = usize::try_from(call.offset_bytes).map_err(|_| EINVAL)?;
                    let (path, ino) = if call.file_handle == 0 {
                        let path = Self::path(call.path)?;
                        let ino = Self::inode(&mut filesystem, &path)?;
                        (path, ino)
                    } else {
                        let ino = self
                            .directory_handles
                            .lock()
                            .map_err(|_| EIO)?
                            .get(&call.file_handle)
                            .copied()
                            .ok_or(EBADF)?;
                        let path = filesystem.inode_to_path.get(&ino).ok_or(ENOENT)?.clone();
                        (path, ino)
                    };
                    let attr = filesystem.stat_inode(ino)?;
                    if attr.kind != FileType::Directory {
                        return Err(ENOTDIR);
                    }
                    let emit = call.emit.ok_or(EINVAL)?;
                    let emit_entry =
                        |name: &str, attr: FileAttr, next: usize| -> Result<bool, i32> {
                            let name = CString::new(name).map_err(|_| EINVAL)?;
                            let attr: NativeAttr = attr.into();
                            Ok(crate::fuse::audit::directory_reply(
                                emit(call.emit_context, name.as_ptr(), &attr, next as i64) != 0,
                            ))
                        };
                    if offset == 0 && emit_entry(".", attr, 1)? {
                        return Ok(0);
                    }
                    if offset <= 1 {
                        let parent_path = path
                            .rsplit_once('/')
                            .map(|(parent, _)| parent)
                            .filter(|parent| !parent.is_empty())
                            .unwrap_or("/");
                        let parent = Self::inode(&mut filesystem, parent_path)?;
                        if emit_entry("..", filesystem.stat_inode(parent)?, 2)? {
                            return Ok(0);
                        }
                    }
                    // Each page needs attributes only for entries the caller may
                    // consume. Looking up the entire directory before checking its
                    // offset/buffer caused repeated Core lookups and audit bursts.
                    for (index, entry) in filesystem
                        .entries(&path)?
                        .into_iter()
                        .enumerate()
                        .skip(offset.saturating_sub(2))
                    {
                        let ino = filesystem.register_entry(&entry)?;
                        let name = entry.mounted_path.rsplit('/').next().ok_or(EINVAL)?;
                        if emit_entry(name, filesystem.stat_inode(ino)?, index + 3)? {
                            break;
                        }
                    }
                    Ok(0)
                }
                14 | 15 => {
                    let ino = self.handle_inode(&mut filesystem, call)?;
                    let mode = (call.operation == 14).then_some(call.argument as u32);
                    let uid = (call.operation == 15 && call.argument != u64::from(u32::MAX))
                        .then_some(call.argument as u32);
                    let gid = (call.operation == 15 && call.second_argument != u64::from(u32::MAX))
                        .then_some(call.second_argument as u32);
                    filesystem.set_inode_metadata(
                        ino,
                        mode,
                        uid,
                        gid,
                        None,
                        (call.file_handle != 0).then_some(call.file_handle),
                    )?;
                    Ok(0)
                }
                16 => {
                    let ino = self.handle_inode(&mut filesystem, call)?;
                    let mtime = match call.offset_bytes {
                        0 => return Ok(0),
                        1 => None,
                        2 => Some(
                            UNIX_EPOCH
                                + Duration::from_secs(call.argument)
                                + Duration::from_nanos(call.second_argument.min(999_999_999)),
                        ),
                        _ => return Err(EINVAL),
                    };
                    filesystem.set_inode_mtime(ino, mtime)?;
                    Ok(0)
                }
                17 => {
                    let kind = call.argument as u32 & u32::from(libc::S_IFMT);
                    if call.second_argument != 0 || (kind != 0 && kind != u32::from(libc::S_IFREG))
                    {
                        return Err(ENOSYS);
                    }
                    let (parent, name) = Self::parent(&mut filesystem, &Self::path(call.path)?)?;
                    filesystem.create_path(
                        parent,
                        OsStr::new(&name),
                        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                    )?;
                    Ok(0)
                }
                18 => {
                    let ino = Self::inode(&mut filesystem, &Self::path(call.path)?)?;
                    let attr = filesystem.stat_inode(ino)?;
                    if self.read_only && call.flags & libc::W_OK != 0 {
                        return Err(libc::EROFS);
                    }
                    if call.flags & libc::X_OK != 0 && attr.kind != FileType::Directory {
                        return Err(EACCES);
                    }
                    Ok(0)
                }
                19 => {
                    if call.offset_bytes < 0 || call.second_argument > i64::MAX as u64 {
                        return Err(EINVAL);
                    }
                    if call.offset_bytes != 0 || call.second_argument != 0 || call.flags != 0 {
                        return Err(ENOSYS);
                    }
                    let source = filesystem
                        .open_files
                        .get(&call.file_handle)
                        .ok_or(EBADF)?
                        .ino;
                    let destination = filesystem.open_files.get(&call.argument).ok_or(EBADF)?.ino;
                    filesystem
                        .copy_handles(
                            source,
                            call.file_handle,
                            destination,
                            call.argument,
                            call.data_len_bytes as u64,
                        )
                        .map(i64::from)
                }
                21 => {
                    if call.flags & libc::O_ACCMODE != libc::O_RDONLY {
                        return Err(EISDIR);
                    }
                    let ino = Self::inode(&mut filesystem, &Self::path(call.path)?)?;
                    if filesystem.stat_inode(ino)?.kind != FileType::Directory {
                        return Err(ENOTDIR);
                    }
                    let handle = filesystem.next_fh;
                    let next_handle = handle.checked_add(1).ok_or(EIO)?;
                    self.directory_handles
                        .lock()
                        .map_err(|_| EIO)?
                        .insert(handle, ino);
                    filesystem.next_fh = next_handle;
                    call.file_handle = handle;
                    Ok(0)
                }
                22 => {
                    self.directory_handles
                        .lock()
                        .map_err(|_| EIO)?
                        .remove(&call.file_handle)
                        .ok_or(EBADF)?;
                    Ok(0)
                }
                // Symbolic links are not part of the synchronized entry model.
                23 => Err(libc::EPERM),
                _ => Err(ENOSYS),
            }
        }
    }
}

// C guarantees valid context/call storage and bounded, terminated paths.
// No unwinding may cross the callback boundary, including mutex poisoning.
#[cfg_attr(target_os = "macos", unsafe(no_mangle))]
unsafe extern "C" fn cipherfs_native_call(context: *mut c_void, call: *mut Call) -> i64 {
    unsafe {
        if context.is_null() || call.is_null() {
            return -i64::from(EINVAL);
        }
        let context = &*(context as *const Context);
        let observed = &*call;
        let operation_code = observed.operation;
        let requested_size_bytes = observed.data_len_bytes;
        let started = tracing::enabled!(tracing::Level::DEBUG).then(std::time::Instant::now);
        if started.is_some() {
            tracing::debug!(operation_code, "Native callback started");
        }
        let audit = if observed.caller_observed == 1 {
            cipherfs::core::audit::AuditContext::os_callback(
                context.audit_daemon,
                observed.caller_uid,
                observed.caller_gid,
                (observed.caller_pid != 0).then_some(observed.caller_pid),
            )
        } else {
            cipherfs::core::audit::AuditContext::unknown(if context.audit_daemon {
                cipherfs::core::audit::AuditEntryPoint::DaemonMount
            } else {
                cipherfs::core::audit::AuditEntryPoint::Fuse
            })
        };
        let result = match catch_unwind(AssertUnwindSafe(|| {
            audit.run(|| {
                // Initialization and volume space reports name no file and return
                // no content; like the kernel adapter's statfs they stay unaudited.
                if matches!((*call).operation, 20 | 24) {
                    return context.invoke(&mut *call);
                }
                use cipherfs::core::audit::AuditOperation as O;
                let operation = match (*call).operation {
                    1 | 18 => O::Lookup,
                    2 | 3 | 17 | 21 => O::Open,
                    4 => O::Read,
                    // Native flush and fsync share this publication callback.
                    5 | 8 => O::Write,
                    6 | 14 | 15 | 16 => O::Attributes,
                    7 | 22 => O::Close,
                    19 => O::Copy,
                    23 => O::Write,
                    9 => O::CreateDirectory,
                    10 | 11 => O::Delete,
                    12 => O::Move,
                    13 => O::List,
                    _ => O::Policy,
                };
                let input = ((*call).operation == 5
                    && (!(*call).data.is_null() || (*call).data_len_bytes == 0))
                    .then_some((*call).data_len_bytes as u64);
                // Data callbacks on an open file summarize per handle; release
                // records that handle's summaries. Other callbacks merge per target.
                let handle = if matches!((*call).operation, 4 | 5 | 7 | 8) {
                    (*call).file_handle
                } else {
                    0
                };
                let callback = crate::fuse::audit::CallbackAudit::begin(
                    context.audit_vault.as_ref(),
                    operation,
                    input,
                    Some((&context.audit_coalescer, handle)),
                )?;
                let result = callback.context().run(|| context.invoke(&mut *call));
                match result {
                    Ok(count) if (*call).operation == 4 => crate::fuse::audit::output(count as u64),
                    Err(error) => crate::fuse::audit::error(error),
                    _ => {}
                }
                let finished = callback.finish();
                if (*call).operation == 7 && handle != 0 {
                    context.audit_coalescer.flush_handle(handle);
                }
                finished?;
                result
            })
        })) {
            Ok(Ok(count)) => count,
            Ok(Err(error)) => -i64::from(error),
            Err(_) => {
                context.callback_failed.store(true, Ordering::Release);
                -i64::from(EIO)
            }
        };
        if operation_code == 4 {
            let calls = context.read_calls.fetch_add(1, Ordering::Relaxed) + 1;
            let returned = context
                .returned_read_bytes
                .fetch_add(u64::try_from(result).unwrap_or(0), Ordering::Relaxed)
                + u64::try_from(result).unwrap_or(0);
            if calls.is_power_of_two() {
                tracing::info!(
                    event_code = "native_read_progress",
                    read_calls_count = calls,
                    requested_size_bytes,
                    returned_size_bytes = returned,
                    "Native read request progress"
                );
            }
        }
        if let Some(started) = started {
            tracing::debug!(
                operation_code,
                return_value = result,
                duration_ms = started.elapsed().as_millis() as u64,
                "Native callback completed"
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn invoke(
        context: &Context,
        operation: u32,
        path: &str,
        configure: impl FnOnce(&mut Call),
    ) -> (i64, Call) {
        let path = CString::new(path).unwrap();
        let mut call = Call {
            operation,
            flags: 0,
            path: path.as_ptr(),
            second_path: std::ptr::null(),
            data: std::ptr::null_mut(),
            data_len_bytes: 0,
            offset_bytes: 0,
            file_handle: 0,
            attr: std::ptr::null_mut(),
            argument: 0,
            second_argument: 0,
            emit: None,
            emit_context: std::ptr::null_mut(),
            caller_observed: 0,
            caller_uid: 0,
            caller_gid: 0,
            caller_pid: 0,
            space: std::ptr::null_mut(),
        };
        configure(&mut call);
        let result = unsafe {
            cipherfs_native_call((context as *const Context).cast_mut().cast(), &mut call)
        };
        (result, call)
    }

    #[test]
    fn cold_read_does_not_block_metadata_callbacks() {
        use cipherfs::core::{storage::CiphertextSource, vault::PendingDevice};
        use std::sync::{Condvar, mpsc};
        use std::time::Duration;

        struct SlowSource {
            inner: Arc<dyn CiphertextSource>,
            entered: mpsc::Sender<()>,
            gate: Arc<(Mutex<bool>, Condvar)>,
        }
        impl CiphertextSource for SlowSource {
            fn fetch_ciphertext(&self, hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
                let _ = self.entered.send(());
                let (lock, changed) = &*self.gate;
                let open = lock.lock().unwrap();
                let (open, _) = changed
                    .wait_timeout_while(open, Duration::from_secs(5), |open| !*open)
                    .unwrap();
                assert!(*open, "slow source was not released");
                self.inner.fetch_ciphertext(hash)
            }
        }
        let root = TempDir::new().unwrap();
        let source = Vault::create(root.path().join("source"), "password").unwrap();
        let pending = PendingDevice::new("native cold reader").unwrap();
        let bundle = source.enroll_device(&pending.request().unwrap()).unwrap();
        let reader = pending
            .complete(
                root.path().join("reader"),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
        source.write_file("slow", b"cold read body").unwrap();
        for (_, bytes) in source.export_segments_since(&[]).unwrap() {
            reader.import_segment(&bytes).unwrap();
        }
        assert!(!reader.is_content_cached("slow").unwrap());
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered, arrivals) = mpsc::channel();
        reader
            .add_content_source(Arc::new(SlowSource {
                inner: source.cached_ciphertext_source().unwrap(),
                entered,
                gate: gate.clone(),
            }))
            .unwrap();
        let context = Arc::new(Context::new(EncryptedFuse::with_vault(reader), false));
        let (opened, handle) = invoke(&context, 2, "/slow", |_| {});
        assert_eq!(opened, 0);
        let handle = handle.file_handle;
        let read_context = context.clone();
        let reading = std::thread::spawn(move || read(&read_context, handle, 0, 64));
        arrivals.recv_timeout(Duration::from_secs(5)).unwrap();
        let metadata_context = context.clone();
        let (send, receive) = mpsc::channel();
        let metadata = std::thread::spawn(move || {
            let mut attr = NativeAttr::default();
            let result = invoke(&metadata_context, 1, "/", |call| call.attr = &mut attr).0;
            send.send(result).unwrap();
        });
        let result = receive.recv_timeout(Duration::from_secs(1));
        {
            let (lock, changed) = &*gate;
            *lock.lock().unwrap() = true;
            changed.notify_all();
        }
        let bytes = reading.join().unwrap();
        metadata.join().unwrap();
        assert_eq!(result.unwrap(), 0, "metadata waited for remote ciphertext");
        assert_eq!(bytes, b"cold read body");
        assert_eq!(
            invoke(&context, 7, "/ignored", |call| call.file_handle = handle).0,
            0
        );
    }

    #[test]
    fn native_statfs_reports_the_disk_holding_the_vault() {
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        let context = Context::new(EncryptedFuse::with_shared_vault(vault), false);
        let mut space = NativeSpace::default();
        let (result, _) = invoke(&context, 24, "/", |call| call.space = &mut space);
        assert_eq!(result, 0);
        assert!(space.block_size_bytes > 0);
        assert!(space.total_blocks > 0);
        assert!(space.available_blocks <= space.free_blocks);
        assert!(space.free_blocks <= space.total_blocks);
        let (result, _) = invoke(&context, 24, "/", |_| {});
        assert_eq!(result, -i64::from(EINVAL));
    }
    #[test]
    fn native_statfs_polling_records_no_audit_events() {
        use cipherfs::core::audit::{AuditEntryPoint, AuditMode, AuditOperation};
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        let mut config = vault.audit_config().unwrap();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Fuse, AuditMode::Required);
        vault.set_audit_config(config).unwrap();
        let context = Context::new(EncryptedFuse::with_shared_vault(vault.clone()), false);
        // Decoding the stream records its own management query; count file access only.
        let access = || {
            audit_events(&vault)
                .into_iter()
                .filter(|event| {
                    !matches!(
                        event.operation,
                        AuditOperation::AuditQuery | AuditOperation::AuditControl
                    )
                })
                .count()
        };
        let before = access();
        for _ in 0..20 {
            let mut space = NativeSpace::default();
            let (result, _) = invoke(&context, 24, "/", |call| call.space = &mut space);
            assert_eq!(result, 0);
        }
        // A space report names no file; a desktop polling it must not grow the stream.
        assert_eq!(access(), before);
        let mut attr = NativeAttr::default();
        let (result, _) = invoke(&context, 1, "/", |call| call.attr = &mut attr);
        assert_eq!(result, 0);
        assert!(access() > before);
    }
    fn audit_events(vault: &Vault) -> Vec<cipherfs::core::audit::AuditEvent> {
        vault
            .local_audit_query_objects()
            .unwrap()
            .into_iter()
            .flat_map(|(_, bytes)| vault.decode_audit_segment(&bytes).unwrap().events)
            .collect()
    }

    fn access_events(vault: &Vault) -> Vec<cipherfs::core::audit::AuditEvent> {
        use cipherfs::core::audit::AuditOperation;
        vault.flush_audit().unwrap();
        audit_events(vault)
            .into_iter()
            .filter(|event| {
                !matches!(
                    event.operation,
                    AuditOperation::AuditQuery | AuditOperation::AuditControl
                )
            })
            .collect()
    }

    fn best_effort_mount(vault: &Arc<Vault>) -> Context {
        use cipherfs::core::audit::{AuditEntryPoint, AuditMode};
        let mut config = vault.audit_config().unwrap();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Fuse, AuditMode::BestEffort);
        vault.set_audit_config(config).unwrap();
        let mut context = Context::new(EncryptedFuse::with_shared_vault(vault.clone()), false);
        // A slow test host must not split one burst across summary windows.
        context.audit_coalescer =
            cipherfs::core::audit::AuditCoalescer::with_window(Duration::from_secs(600));
        context
    }

    fn observed_caller(call: &mut Call) {
        call.caller_observed = 1;
        call.caller_uid = 501;
        call.caller_gid = 20;
        call.caller_pid = 4242;
    }

    #[test]
    fn native_sequential_write_records_one_access_per_open_handle() {
        use cipherfs::core::audit::*;
        const CHUNK: usize = 1024 * 1024;
        const CHUNKS: usize = 64;
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        let context = best_effort_mount(&vault);
        let before = access_events(&vault).len();
        let (result, created) = invoke(&context, 3, "/copied", |call| {
            call.flags = libc::O_RDWR | libc::O_CREAT;
            observed_caller(call);
        });
        assert_eq!(result, 0);
        let handle = created.file_handle;
        let mut chunk = vec![0x42u8; CHUNK];
        for index in 0..CHUNKS {
            let (result, _) = invoke(&context, 5, "/unused", |call| {
                call.path = std::ptr::null();
                call.file_handle = handle;
                call.offset_bytes = (index * CHUNK) as i64;
                call.data = chunk.as_mut_ptr();
                call.data_len_bytes = CHUNK;
                observed_caller(call);
            });
            assert_eq!(result, CHUNK as i64);
            // NFS without an attribute cache asks for attributes after each write.
            let mut attr = NativeAttr::default();
            let (result, _) = invoke(&context, 1, "/copied", |call| {
                call.file_handle = handle;
                call.attr = &mut attr;
                observed_caller(call);
            });
            assert_eq!(result, 0);
        }
        for operation in [8, 7] {
            let (result, _) = invoke(&context, operation, "/unused", |call| {
                call.path = std::ptr::null();
                call.file_handle = handle;
                observed_caller(call);
            });
            assert_eq!(result, 0);
        }
        assert_eq!(vault.read_file("copied").unwrap().len(), CHUNK * CHUNKS);
        // Unmounting records every buffered summary.
        drop(context);
        let events = access_events(&vault);
        let recorded = events.len() - before;
        eprintln!("sequential 64 MiB write recorded {recorded} audit events");
        assert_eq!(vault.audit_status().unwrap().lost_events_count, 0);
        let info = vault.get_file_info("copied").unwrap();
        // Who wrote what survives coalescing: one handle summary names the
        // file, the caller and the aggregated byte count.
        let summary = events
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Write
                    && e.event_kind == AuditEventKind::OperationFinished
                    && e.input_bytes == Some((CHUNK * CHUNKS) as u64)
            })
            .expect("aggregated write summary");
        assert_eq!(summary.file_id, Some(info.file));
        assert_eq!(summary.actor.pid, Some(4242));
        // Before coalescing this recorded 795 events: Frontend start, finish and
        // handoff for every callback plus Core children for each of them.
        assert!(recorded <= 16, "64 MiB write recorded {recorded} events");
    }

    #[test]
    fn native_repeated_directory_walk_coalesces_lookups() {
        use cipherfs::core::audit::*;
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        vault.create_directory("tree").unwrap();
        for index in 0..16 {
            vault
                .write_file(&format!("tree/file{index:02}"), b"walk")
                .unwrap();
        }
        let context = best_effort_mount(&vault);
        let before = access_events(&vault).len();
        let walk = || {
            let (result, opened) = invoke(&context, 21, "/tree", observed_caller);
            assert_eq!(result, 0);
            let mut entries: Vec<(String, u64, i64)> = Vec::new();
            let (result, _) = invoke(&context, 13, "/unused", |call| {
                call.path = std::ptr::null();
                call.file_handle = opened.file_handle;
                call.emit = Some(collect_directory);
                call.emit_context = (&mut entries as *mut Vec<(String, u64, i64)>).cast();
                observed_caller(call);
            });
            assert_eq!(result, 0);
            let (result, _) = invoke(&context, 22, "/unused", |call| {
                call.path = std::ptr::null();
                call.file_handle = opened.file_handle;
                observed_caller(call);
            });
            assert_eq!(result, 0);
            for (name, _, _) in entries.iter().filter(|e| e.0.starts_with("file")) {
                let mut attr = NativeAttr::default();
                let (result, _) = invoke(&context, 1, &format!("/tree/{name}"), |call| {
                    call.attr = &mut attr;
                    observed_caller(call);
                });
                assert_eq!(result, 0);
                assert_eq!(attr.size_bytes, 4);
            }
        };
        for _ in 0..10 {
            walk();
        }
        drop(context);
        let events = access_events(&vault);
        let recorded = events.len() - before;
        eprintln!("ten directory walks recorded {recorded} audit events");
        assert_eq!(vault.audit_status().unwrap().lost_events_count, 0);
        // Every file named by the walk is still attributed to the caller.
        for index in 0..16 {
            let file = vault
                .get_file_info(&format!("tree/file{index:02}"))
                .unwrap()
                .file;
            assert!(
                events.iter().any(|e| e.file_id == Some(file)
                    && e.operation == AuditOperation::Lookup
                    && e.actor.pid == Some(4242)),
                "file{index:02} lost its lookup attribution"
            );
        }
        // Before coalescing this recorded 1,610 events; now each named file
        // appears once per summary window with its callback count.
        assert!(recorded <= 24, "ten walks recorded {recorded} events");
        assert!(
            events
                .iter()
                .filter(|e| e.operation == AuditOperation::Lookup)
                .all(|e| e.callback_count == Some(10))
        );
    }

    #[test]
    fn native_buffered_summaries_are_recorded_before_the_vault_seals() {
        use cipherfs::core::audit::*;
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        vault.write_file("sealed-walk", b"walk").unwrap();
        let file = vault.get_file_info("sealed-walk").unwrap().file;
        let context = best_effort_mount(&vault);
        for _ in 0..3 {
            let mut attr = NativeAttr::default();
            let (result, _) = invoke(&context, 1, "/sealed-walk", |call| {
                call.attr = &mut attr;
                observed_caller(call);
            });
            assert_eq!(result, 0);
        }
        // The mount is still up with its summary buffered when the owner seals.
        Vault::clone(&vault).close().unwrap();
        assert_eq!(vault.audit_operational_status().lost_events_count, 0);
        drop(context);
        drop(vault);
        let reopened = Vault::open(storage.path(), "password").unwrap();
        let events: Vec<_> = reopened
            .local_audit_query_objects()
            .unwrap()
            .into_iter()
            .flat_map(|(_, bytes)| reopened.decode_audit_segment(&bytes).unwrap().events)
            .collect();
        let summary = events
            .iter()
            .find(|e| e.operation == AuditOperation::Lookup && e.file_id == Some(file))
            .expect("buffered lookup summary survives the seal");
        assert_eq!(summary.callback_count, Some(3));
        assert_eq!(summary.actor.pid, Some(4242));
        reopened.close().unwrap();
    }

    #[test]
    fn native_best_effort_failures_and_commits_keep_their_own_attempts() {
        use cipherfs::core::audit::*;
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        let context = best_effort_mount(&vault);
        let before = access_events(&vault).len();
        let mut attr = NativeAttr::default();
        for _ in 0..3 {
            let (result, _) = invoke(&context, 1, "/missing", |call| {
                call.attr = &mut attr;
                observed_caller(call);
            });
            assert_eq!(result, -i64::from(ENOENT));
        }
        assert_eq!(invoke(&context, 9, "/made", observed_caller).0, 0);
        // Failures and commits are recorded before unmount, without waiting
        // for a summary window, and are never merged.
        let events: Vec<_> = access_events(&vault).split_off(before);
        let failed: Vec<_> = events
            .iter()
            .filter(|e| {
                e.operation == AuditOperation::Lookup
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .collect();
        assert_eq!(failed.len(), 3);
        assert!(failed.iter().all(|e| e.result == AuditResult::Failed
            && e.error_code == Some(AuditErrorCode::NotFound)
            && e.callback_count.is_none()
            && e.actor.pid == Some(4242)));
        assert!(events.iter().any(|e| e.operation == AuditOperation::Lookup
            && e.event_kind == AuditEventKind::OperationStarted));
        let created = events
            .iter()
            .find(|e| {
                e.operation == AuditOperation::CreateDirectory
                    && e.event_kind == AuditEventKind::OperationCommitted
            })
            .expect("directory creation commit fact");
        assert_eq!(created.operation_layer, AuditOperationLayer::Frontend);
        assert!(events.iter().any(|e| e.operation_id == created.operation_id
            && e.event_kind == AuditEventKind::OperationFinished
            && e.commit_state == AuditCommitState::Committed));
        drop(context);
        assert_eq!(vault.audit_status().unwrap().lost_events_count, 0);
    }

    struct DirectoryPage {
        entries: Vec<(String, NativeAttr, i64)>,
        capacity: usize,
    }

    unsafe extern "C" fn limited_directory(
        context: *mut c_void,
        name: *const c_char,
        attr: *const NativeAttr,
        next: i64,
    ) -> i32 {
        unsafe {
            let page = &mut *context.cast::<DirectoryPage>();
            if page.entries.len() == page.capacity {
                return 1;
            }
            page.entries.push((
                CStr::from_ptr(name).to_str().unwrap().to_owned(),
                *attr,
                next,
            ));
            0
        }
    }

    #[test]
    fn native_directory_pages_only_query_attributes_near_the_requested_page() {
        use cipherfs::core::audit::*;
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        vault.create_directory("many").unwrap();
        for index in 0..32 {
            vault
                .write_file(
                    &format!("many/file{index:02}"),
                    &vec![index; index as usize + 1],
                )
                .unwrap();
        }
        let mut config = vault.audit_config().unwrap();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Fuse, AuditMode::Required);
        vault.set_audit_config(config).unwrap();
        let context = Context::new(EncryptedFuse::with_shared_vault(vault.clone()), false);
        let lookups = || {
            context
                .filesystem
                .lock()
                .unwrap()
                .core_lookups
                .load(Ordering::Relaxed) as usize
        };
        for (offset, expected) in [
            (0, vec![".", ".."]),
            (2, vec!["file00", "file01"]),
            (32, vec!["file30", "file31"]),
            (34, vec![]),
        ] {
            let before = lookups();
            let mut page = DirectoryPage {
                entries: Vec::new(),
                capacity: 2,
            };
            let (result, _) = invoke(&context, 13, "/many", |call| {
                call.offset_bytes = offset;
                call.emit = Some(limited_directory);
                call.emit_context = (&mut page as *mut DirectoryPage).cast();
            });
            assert_eq!(result, 0);
            assert_eq!(
                page.entries
                    .iter()
                    .map(|e| e.0.as_str())
                    .collect::<Vec<_>>(),
                expected
            );
            for (index, (name, attr, next)) in page.entries.iter().enumerate() {
                assert_eq!(*next, offset + index as i64 + 1);
                if let Some(number) = name.strip_prefix("file") {
                    assert_eq!(attr.size_bytes, number.parse::<u64>().unwrap() + 1);
                }
            }
            // Resolve/stat the directory, then at most two accepted entries
            // and the next candidate which discovers that the buffer is full.
            let queried = lookups() - before;
            assert!(queried <= 5, "page at {offset} made {queried} lookups");
        }
        assert_eq!(vault.audit_status().unwrap().lost_events_count, 0);
    }

    #[test]
    fn native_buffered_write_is_committed_only_at_its_publication_callback() {
        use cipherfs::core::audit::*;
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        vault.write_file("file", b"before").unwrap();
        let mut config = vault.audit_config().unwrap();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Fuse, AuditMode::Required);
        vault.set_audit_config(config).unwrap();
        let context = Context::new(EncryptedFuse::with_shared_vault(vault.clone()), false);
        let (result, opened) = invoke(&context, 2, "/file", |call| call.flags = libc::O_RDWR);
        assert_eq!(result, 0);
        let mut bytes = b"after!".to_vec();
        let (result, _) = invoke(&context, 5, "/file", |call| {
            call.file_handle = opened.file_handle;
            call.data = bytes.as_mut_ptr();
            call.data_len_bytes = bytes.len();
        });
        assert_eq!(result, 6);
        assert_eq!(vault.read_file("file").unwrap(), b"before");
        let before = audit_events(&vault);
        assert!(before.iter().any(
            |event| event.operation_layer == AuditOperationLayer::Frontend
                && event.operation == AuditOperation::Write
                && event.event_kind == AuditEventKind::OperationFinished
                && event.input_bytes == Some(6)
                && event.commit_state == AuditCommitState::None
        ));
        assert!(!before.iter().any(
            |event| event.operation_layer == AuditOperationLayer::Frontend
                && event.operation == AuditOperation::Write
                && event.commit_state == AuditCommitState::Committed
        ));
        let (result, _) = invoke(&context, 8, "/file", |call| {
            call.file_handle = opened.file_handle
        });
        assert_eq!(result, 0);
        assert_eq!(vault.read_file("file").unwrap(), b"after!");
        let after = audit_events(&vault);
        assert!(after.iter().any(
            |event| event.operation_layer == AuditOperationLayer::Frontend
                && event.operation == AuditOperation::Write
                && event.event_kind == AuditEventKind::OperationFinished
                && event.input_bytes.is_none()
                && event.commit_state == AuditCommitState::Committed
        ));
        let (result, _) = invoke(&context, 7, "/file", |call| {
            call.file_handle = opened.file_handle
        });
        assert_eq!(result, 0);
    }

    #[test]
    fn native_audit_uses_actual_opcodes_and_transferred_handle_caller() {
        use cipherfs::core::audit::*;
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        vault
            .write_file("PRIVATE_NATIVE_PATH_CANARY", b"native body")
            .unwrap();
        let original = vault.get_file_info("PRIVATE_NATIVE_PATH_CANARY").unwrap();
        let mut config = vault.audit_config().unwrap();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Fuse, AuditMode::Required);
        vault.set_audit_config(config).unwrap();
        let context = Context::new(EncryptedFuse::with_shared_vault(vault.clone()), false);
        let (result, opened) = invoke(&context, 2, "/PRIVATE_NATIVE_PATH_CANARY", |c| {
            c.flags = libc::O_RDONLY;
            c.caller_observed = 1;
            c.caller_uid = 101;
            c.caller_gid = 102;
            c.caller_pid = 103;
        });
        assert_eq!(result, 0);
        let mut bytes = [0; 6];
        let (result, _) = invoke(&context, 4, "/ignored", |c| {
            c.file_handle = opened.file_handle;
            c.path = std::ptr::null();
            c.data = bytes.as_mut_ptr();
            c.data_len_bytes = bytes.len();
            c.offset_bytes = 1;
            c.caller_observed = 1;
            c.caller_uid = 201;
            c.caller_gid = 202;
            c.caller_pid = 203;
        });
        assert_eq!(result, 6);
        assert_eq!(&bytes, b"ative ");
        assert_eq!(
            invoke(&context, 4, "/missing", |_| {}).0,
            -i64::from(ENOENT)
        );
        let events = audit_events(&vault);
        let parent = events
            .iter()
            .find(|e| {
                e.operation_layer == AuditOperationLayer::Frontend
                    && e.operation == AuditOperation::Read
                    && e.event_kind == AuditEventKind::OperationFinished
                    && e.result == AuditResult::Succeeded
            })
            .unwrap();
        assert_eq!(parent.file_id, Some(original.file));
        assert_eq!(parent.version_id, Some(original.version));
        // The durable completion precedes the reply and carries the bytes placed
        // in it; a FUSE reply has no receipt, so delivery stays unknown.
        assert_eq!(parent.output_bytes, Some(6));
        assert_eq!(parent.delivery_state, AuditDeliveryState::Unknown);
        assert_eq!(parent.actor.uid, Some(201));
        assert_eq!(parent.actor.gid, Some(202));
        assert_eq!(parent.actor.pid, Some(203));
        assert_eq!(
            parent.actor.identity_assurance,
            AuditIdentityAssurance::OsObserved
        );
        // One user-visible operation: no separate handoff record and no Core child.
        assert!(!events.iter().any(|e| e.operation_id == parent.operation_id
            && e.event_kind == AuditEventKind::OperationProgress));
        assert!(
            !events
                .iter()
                .any(|e| e.operation_layer == AuditOperationLayer::Core
                    && e.operation != AuditOperation::AuditControl)
        );
        let missing = events
            .iter()
            .find(|e| {
                e.operation_layer == AuditOperationLayer::Frontend
                    && e.operation == AuditOperation::Read
                    && e.result == AuditResult::Failed
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .unwrap();
        assert_eq!(
            missing.actor.identity_assurance,
            AuditIdentityAssurance::Unknown
        );
        assert!(missing.file_id.is_none());
        assert!(!serde_json::to_string(&events).unwrap().contains("CANARY"));
    }

    fn read(context: &Context, handle: u64, offset: i64, size: usize) -> Vec<u8> {
        let mut bytes = vec![0; size];
        let (result, _) = invoke(context, 4, "/unused", |call| {
            call.file_handle = handle;
            call.offset_bytes = offset;
            call.data = bytes.as_mut_ptr();
            call.data_len_bytes = size;
        });
        assert!(result >= 0, "read errno {result}");
        bytes.truncate(result as usize);
        bytes
    }

    #[test]
    fn native_megabyte_requests_preserve_bytes_and_reject_oversized_writes() {
        const SIZE: usize = 1024 * 1024;
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        let original: Vec<u8> = (0..SIZE + 19).map(|index| index as u8).collect();
        vault.write_file("large", &original).unwrap();
        let context = Context::new(EncryptedFuse::with_shared_vault(vault.clone()), false);
        let (result, opened) = invoke(&context, 2, "/large", |call| call.flags = libc::O_RDWR);
        assert_eq!(result, 0);
        assert_eq!(
            read(&context, opened.file_handle, 0, SIZE),
            original[..SIZE]
        );
        assert_eq!(
            read(&context, opened.file_handle, SIZE as i64, SIZE),
            original[SIZE..]
        );
        let mut replacement = vec![0x5a; SIZE];
        let (result, _) = invoke(&context, 5, "/unused", |call| {
            call.file_handle = opened.file_handle;
            call.data = replacement.as_mut_ptr();
            call.data_len_bytes = SIZE;
        });
        assert_eq!(result, SIZE as i64);
        assert_eq!(
            invoke(&context, 8, "/unused", |call| call.file_handle =
                opened.file_handle)
            .0,
            0
        );
        let mut expected = replacement;
        expected.extend_from_slice(&original[SIZE..]);
        assert_eq!(vault.read_file("large").unwrap(), expected);
        assert_eq!(
            invoke(&context, 5, "/unused", |call| {
                call.file_handle = opened.file_handle;
                call.data_len_bytes = SIZE + 1;
            })
            .0,
            -i64::from(EINVAL)
        );
        assert_eq!(vault.read_file("large").unwrap(), expected);
        assert_eq!(
            invoke(&context, 7, "/unused", |call| call.file_handle =
                opened.file_handle)
            .0,
            0
        );
    }

    #[test]
    #[ignore = "manual encrypted range-read performance reproduction"]
    fn native_range_read_request_size_reproduction() {
        const SIZE: usize = 32 * 1024 * 1024;
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        let mut options = vault.write_options().unwrap();
        options.chunking = cipherfs::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 4 * 1024 * 1024,
        };
        vault.set_write_options(options).unwrap();
        let expected: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
        vault.write_file("range-repro", &expected).unwrap();
        let context = Context::new(EncryptedFuse::with_shared_vault(vault), false);
        let (result, opened) = invoke(&context, 2, "/range-repro", |_| {});
        assert_eq!(result, 0);
        for request_size_bytes in [65536, 1024 * 1024] {
            let started = std::time::Instant::now();
            let mut digest = blake3::Hasher::new();
            for offset in (0..SIZE).step_by(request_size_bytes) {
                let bytes = read(
                    &context,
                    opened.file_handle,
                    offset as i64,
                    request_size_bytes,
                );
                assert_eq!(bytes, expected[offset..offset + request_size_bytes]);
                digest.update(&bytes);
            }
            assert_eq!(digest.finalize(), blake3::hash(&expected));
            eprintln!(
                "{}",
                serde_json::json!({
                    "request_size_bytes": request_size_bytes,
                    "received_size_bytes": SIZE,
                    "elapsed_s": started.elapsed().as_secs_f64(),
                    "complete_and_hash_verified": true,
                })
            );
        }
        assert_eq!(
            invoke(&context, 7, "/range-repro", |call| {
                call.file_handle = opened.file_handle;
            })
            .0,
            0
        );
    }

    #[test]
    fn native_marker_handles_are_empty_read_only_and_support_null_paths() {
        let storage = TempDir::new().unwrap();
        let vault = Arc::new(Vault::create(storage.path(), "password").unwrap());
        let mut filesystem = EncryptedFuse::with_shared_vault(vault.clone());
        filesystem.metadata_marker = true;
        let context = Context::new(filesystem, false);
        let (result, opened) = invoke(&context, 2, metadata_guard::MARKER_PATH, |call| {
            call.flags = libc::O_RDONLY;
        });
        assert_eq!(result, 0);
        let handle = opened.file_handle;
        assert!(read(&context, handle, 0, 4096).is_empty());
        let mut attr = NativeAttr::default();
        assert_eq!(
            invoke(&context, 1, "/unused", |call| {
                call.path = std::ptr::null();
                call.file_handle = handle;
                call.attr = &mut attr;
            })
            .0,
            0
        );
        assert_eq!(attr.size_bytes, 0);
        assert_eq!(attr.mode & 0o777, 0o400);
        assert_eq!(
            invoke(&context, 5, "/unused", |call| {
                call.file_handle = handle;
            })
            .0,
            -i64::from(libc::EROFS)
        );
        assert_eq!(
            invoke(&context, 11, metadata_guard::MARKER_PATH, |_| {}).0,
            -i64::from(libc::EROFS)
        );
        for operation in [8, 7] {
            assert_eq!(
                invoke(&context, operation, "/unused", |call| {
                    call.path = std::ptr::null();
                    call.file_handle = handle;
                })
                .0,
                0
            );
        }
        assert_eq!(vault.cached_content_bytes().unwrap(), 0);
        assert!(!vault.exists(".metadata_never_index").unwrap());
        let mut filesystem = EncryptedFuse::with_shared_vault(vault);
        filesystem.metadata_marker = true;
        let context = Context::new(filesystem, true);
        assert_eq!(
            invoke(&context, 2, metadata_guard::MARKER_PATH, |call| {
                call.flags = libc::O_RDONLY;
            })
            .0,
            0
        );
        assert_eq!(
            invoke(&context, 2, metadata_guard::MARKER_PATH, |call| {
                call.flags = libc::O_WRONLY;
            })
            .0,
            -i64::from(libc::EROFS)
        );
    }

    #[test]
    fn native_attributes_keep_inode_status_time_separate_from_persistent_mtime() {
        let fuse = EncryptedFuse::new();
        let mut attr = fuse.attr(fuse.root_inode, None);
        attr.mtime = UNIX_EPOCH + Duration::new(42, 7);
        attr.ctime = UNIX_EPOCH + Duration::new(73, 123_456_789);
        let native: NativeAttr = attr.into();
        assert_eq!(native.modified_unix_secs, 42);
        assert_eq!(native.modified_nanoseconds, 7);
        assert_eq!(native.changed_unix_secs, 73);
        assert_eq!(native.changed_nanoseconds, 123_456_789);
        attr.mtime = UNIX_EPOCH - Duration::new(1, 250_000_000);
        let native: NativeAttr = attr.into();
        assert_eq!(native.modified_unix_secs, -2);
        assert_eq!(native.modified_nanoseconds, 750_000_000);
    }

    #[test]
    fn native_callbacks_preserve_orphan_identity_at_all_storage_thresholds() {
        for size in [37, 4097, 65537, 8 * 1024 * 1024 + 19] {
            let storage = TempDir::new().unwrap();
            let vault = Vault::create(storage.path(), "password").unwrap();
            let expected: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            vault.write_file("file", &expected).unwrap();
            let context = Context::new(EncryptedFuse::with_vault(vault), false);
            let (result, open) = invoke(&context, 2, "/file", |call| call.flags = libc::O_RDWR);
            assert_eq!(result, 0);
            let handle = open.file_handle;
            assert_eq!(
                read(&context, handle, (size - 19) as i64, 30),
                expected[size - 19..]
            );
            assert_eq!(invoke(&context, 11, "/file", |_| {}).0, 0);
            let (result, created) = invoke(&context, 3, "/file", |call| {
                call.flags = libc::O_RDWR | libc::O_EXCL
            });
            assert_eq!(result, 0);
            let mut patch = b"orphan".to_vec();
            assert_eq!(
                invoke(&context, 5, "/file", |call| {
                    call.file_handle = handle;
                    call.data = patch.as_mut_ptr();
                    call.data_len_bytes = patch.len();
                })
                .0,
                6
            );
            assert_eq!(read(&context, handle, 0, 6), b"orphan");
            assert!(read(&context, created.file_handle, 0, 6).is_empty());
            assert_eq!(
                invoke(&context, 6, "/file", |call| {
                    call.file_handle = handle;
                    call.offset_bytes = 3;
                })
                .0,
                0
            );
            let mut attr = NativeAttr::default();
            assert_eq!(
                invoke(&context, 1, "/file", |call| {
                    call.file_handle = handle;
                    call.attr = &mut attr;
                })
                .0,
                0
            );
            assert_eq!((attr.size_bytes, attr.link_count), (3, 0));
            assert_eq!(
                invoke(&context, 8, "/file", |call| call.file_handle = handle).0,
                0
            );
            assert_eq!(
                invoke(&context, 7, "/file", |call| call.file_handle = handle).0,
                0
            );
            assert_eq!(
                invoke(&context, 7, "/file", |call| call.file_handle =
                    created.file_handle)
                .0,
                0
            );
            drop(context);
            let vault = Vault::open(storage.path(), "password").unwrap();
            assert_eq!(vault.read_file("file").unwrap(), b"");
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn exclusive_rename_native_callback_preserves_existing_destination() {
        let storage = TempDir::new().unwrap();
        let vault = Vault::create(storage.path(), "password").unwrap();
        vault.write_file("source", b"source").unwrap();
        vault.write_file("occupied", b"destination").unwrap();
        let context = Context::new(EncryptedFuse::with_vault(vault.clone()), false);
        let rename = |destination: &str| {
            let target = CString::new(destination).unwrap();
            invoke(&context, 12, "/source", |call| {
                call.second_path = target.as_ptr();
                call.flags = libc::RENAME_EXCL as i32;
            })
            .0
        };
        assert_eq!(rename("/occupied"), -i64::from(libc::EEXIST));
        assert_eq!(vault.read_file("occupied").unwrap(), b"destination");
        let units = vault.content_units("source").unwrap();
        assert_eq!(rename("/renamed"), 0);
        assert_eq!(vault.content_units("renamed").unwrap(), units);
    }

    #[test]
    fn native_callbacks_persist_directory_rename_and_enforce_readonly() {
        let storage = TempDir::new().unwrap();
        let vault = Vault::create(storage.path(), "password").unwrap();
        let context = Context::new(EncryptedFuse::with_vault(vault), false);
        assert_eq!(invoke(&context, 9, "/empty", |_| {}).0, 0);
        // Symbolic links are refused explicitly, not left to a default.
        assert_eq!(
            invoke(&context, 23, "/link", |_| {}).0,
            -i64::from(libc::EPERM)
        );
        let target = CString::new("/renamed").unwrap();
        assert_eq!(
            invoke(&context, 12, "/empty", |call| call.second_path =
                target.as_ptr())
            .0,
            0
        );
        drop(context);
        let vault = Vault::open(storage.path(), "password").unwrap();
        assert_eq!(
            vault.get_entry_info("renamed").unwrap().kind,
            EntryKind::Directory
        );
        let context = Context::new(EncryptedFuse::with_vault(vault), true);
        for operation in [3, 5, 6, 9, 10, 11, 12, 14, 15, 16, 17, 19] {
            assert_eq!(
                invoke(&context, operation, "/renamed", |_| {}).0,
                -i64::from(libc::EROFS)
            );
        }
        assert_eq!(
            invoke(&context, 2, "/renamed", |call| call.flags = libc::O_WRONLY).0,
            -i64::from(libc::EROFS)
        );
        assert_eq!(
            invoke(&context, 23, "/link", |_| {}).0,
            -i64::from(libc::EPERM)
        );
    }

    unsafe extern "C" fn collect_directory(
        context: *mut c_void,
        name: *const c_char,
        attr: *const NativeAttr,
        next: i64,
    ) -> i32 {
        unsafe {
            let entries = &mut *(context as *mut Vec<(String, u64, i64)>);
            entries.push((
                CStr::from_ptr(name).to_str().unwrap().to_owned(),
                (*attr).inode,
                next,
            ));
            0
        }
    }

    #[test]
    fn native_directory_handles_support_null_paths_rename_and_release() {
        let storage = TempDir::new().unwrap();
        let vault = Vault::create(storage.path(), "password").unwrap();
        vault.create_directory("before").unwrap();
        vault.write_file("before/one", b"one").unwrap();
        vault.write_file("before/二", b"two").unwrap();
        let context = Context::new(EncryptedFuse::with_vault(vault), false);
        let (result, opened) = invoke(&context, 21, "/before", |_| {});
        assert_eq!(result, 0);
        let handle = opened.file_handle;
        let target = CString::new("/after").unwrap();
        assert_eq!(
            invoke(&context, 12, "/before", |call| call.second_path =
                target.as_ptr())
            .0,
            0
        );
        let mut attr = NativeAttr::default();
        assert_eq!(
            invoke(&context, 1, "/unused", |call| {
                call.path = std::ptr::null();
                call.file_handle = handle;
                call.attr = &mut attr;
            })
            .0,
            0
        );
        assert_eq!(
            attr.mode & u32::from(libc::S_IFMT),
            u32::from(libc::S_IFDIR)
        );
        let mut entries: Vec<(String, u64, i64)> = Vec::new();
        let list = |offset, entries: &mut Vec<(String, u64, i64)>| {
            invoke(&context, 13, "/unused", |call| {
                call.path = std::ptr::null();
                call.file_handle = handle;
                call.offset_bytes = offset;
                call.emit = Some(collect_directory);
                call.emit_context = (entries as *mut Vec<(String, u64, i64)>).cast();
            })
            .0
        };
        assert_eq!(list(0, &mut entries), 0);
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.0.as_str())
                .collect::<Vec<_>>(),
            [".", "..", "one", "二"]
        );
        assert_eq!(entries[0].1, attr.inode);
        let next = entries[2].2;
        entries.clear();
        assert_eq!(list(next, &mut entries), 0);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "二");
        assert_eq!(
            invoke(&context, 22, "/unused", |call| {
                call.path = std::ptr::null();
                call.file_handle = handle;
            })
            .0,
            0
        );
        assert_eq!(list(0, &mut entries), -i64::from(EBADF));
        assert_eq!(
            invoke(&context, 22, "/unused", |call| call.file_handle = handle).0,
            -i64::from(EBADF)
        );
    }

    #[test]
    fn native_callbacks_reject_paths_and_poison_without_unwinding() {
        let context = Context::new(EncryptedFuse::new(), false);
        for path in ["relative", "/a/../b", "/a//b", "/a/"] {
            assert_eq!(invoke(&context, 2, path, |_| {}).0, -i64::from(EINVAL));
        }
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = context.filesystem.lock().unwrap();
            panic!("poison fixture");
        }));
        assert_eq!(invoke(&context, 1, "/", |_| {}).0, -i64::from(EIO));
        assert_eq!(
            unsafe { cipherfs_native_call(std::ptr::null_mut(), std::ptr::null_mut()) },
            -i64::from(EINVAL)
        );
    }
}
