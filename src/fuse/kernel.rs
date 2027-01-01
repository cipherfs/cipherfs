//! Kernel FUSE adapter; native FUSE-T uses the same operations through C callbacks.
use super::*;
use fuser::{
    CopyFileRangeFlags, Errno, FileHandle, Filesystem, FopenFlags, Generation, INodeNo, LockOwner,
    Mode, OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCopyFileRange, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request,
    SecurityContext, SetAttr, TimeOrNow, WriteFlags,
};
use std::io;
use std::sync::{Mutex, MutexGuard};

// Query the core on every stat/read; another client can modify it.
const TTL: Duration = Duration::ZERO;

impl From<FileAttr> for fuser::FileAttr {
    fn from(a: FileAttr) -> Self {
        Self {
            ino: INodeNo(a.ino),
            size: a.size,
            blocks: a.blocks,
            atime: a.atime,
            mtime: a.mtime,
            ctime: a.ctime,
            crtime: a.crtime,
            kind: match a.kind {
                FileType::Directory => fuser::FileType::Directory,
                FileType::RegularFile => fuser::FileType::RegularFile,
            },
            perm: a.perm,
            nlink: a.nlink,
            uid: a.uid,
            gid: a.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
}
/// fuser calls the filesystem through `&self` from its event loop; one lock
/// serializes the operations exactly as the former single-threaded loop did.
pub(in crate::fuse) struct KernelFuse {
    // Dropped first: records buffered summaries while the vault is still open.
    audit_coalescer: cipherfs::core::audit::AuditCoalescer,
    filesystem: Mutex<EncryptedFuse>,
    audit_vault: Option<cipherfs::core::Vault>,
    audit_daemon: bool,
}

impl KernelFuse {
    pub(in crate::fuse) fn new(fs: EncryptedFuse) -> Self {
        Self {
            audit_coalescer: cipherfs::core::audit::AuditCoalescer::new(),
            audit_vault: fs
                .vault
                .as_ref()
                .and_then(|vault| vault.lock().ok().map(|v| v.clone())),
            audit_daemon: fs.audit_daemon,
            filesystem: Mutex::new(fs),
        }
    }
    fn fs(&self) -> Result<MutexGuard<'_, EncryptedFuse>, Errno> {
        self.filesystem.lock().map_err(|_| Errno::EIO)
    }
}

fn fuse_errno(code: i32) -> Errno {
    Errno::from_i32(code)
}

fn signed_offset(offset: u64) -> Result<i64, i32> {
    i64::try_from(offset).map_err(|_| EINVAL)
}

// All reply variants persist the primary completion before sending anything.
macro_rules! reply_success {
    ($reply:ident, $method:ident($($argument:expr),* $(,)?)) => {{
        match crate::fuse::audit::prepare_reply() {
            Ok(()) => $reply.$method($($argument),*),
            Err(error) => $reply.error(Errno::from_i32(error)),
        }
    }};
}
macro_rules! reply_error {
    ($reply:ident, $error:expr) => {{
        let error = $error;
        crate::fuse::audit::error(error.code());
        match crate::fuse::audit::prepare_reply() {
            Ok(()) => $reply.error(error),
            Err(error) => $reply.error(Errno::from_i32(error)),
        }
    }};
}
macro_rules! reply_data {
    ($reply:ident, $data:expr) => {{
        let data = $data;
        crate::fuse::audit::output(data.len() as u64);
        reply_success!($reply, data(data))
    }};
}
/// Run `body` on the locked filesystem, or answer EIO if the lock is poisoned.
macro_rules! with_fs {
    ($self:ident, $reply:ident, |$fs:ident| $body:block) => {
        match $self.fs() {
            Ok(mut guard) => {
                let $fs: &mut EncryptedFuse = &mut guard;
                $body
            }
            Err(error) => {
                reply_error!($reply, error)
            }
        }
    };
}

impl Filesystem for KernelFuse {
    fn init(&mut self, _req: &Request, _config: &mut fuser::KernelConfig) -> io::Result<()> {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let fs = self
                .filesystem
                .get_mut()
                .map_err(|_| io::Error::other("filesystem lock poisoned"))?;
            fs.mount_ready
                .store(true, std::sync::atomic::Ordering::Release);
            Ok(())
        })
    }
    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: Mode,
        _umask: Mode,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Open,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    match fs.create_inode(parent.0, name, flags.0) {
                        Ok((attr, fh)) => reply_success!(
                            reply,
                            created(
                                &TTL,
                                &attr.into(),
                                Generation(0),
                                FileHandle(fh),
                                FopenFlags::FOPEN_DIRECT_IO,
                            )
                        ),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn mknod(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        kind: fuser::FileType,
        _mode: Mode,
        _umask: Mode,
        rdev: u32,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Open,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                if rdev != 0 || kind != fuser::FileType::RegularFile {
                    reply_error!(reply, Errno::ENOSYS);
                    return;
                }
                with_fs!(self, reply, |fs| {
                    let result = fs
                        .create_path(
                            parent.0,
                            name,
                            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                        )
                        .and_then(|ino| fs.stat_inode(ino));
                    match result {
                        Ok(attr) => reply_success!(reply, entry(&TTL, &attr.into(), Generation(0))),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Lookup,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    let result = fs
                        .child_path(parent.0, name)
                        .and_then(|path| fs.lookup_path(&path))
                        .and_then(|ino| fs.stat_inode(ino));
                    match result {
                        Ok(attr) => reply_success!(reply, entry(&TTL, &attr.into(), Generation(0))),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        match self
            .filesystem
            .lock()
            .map_err(|_| EIO)
            .and_then(|fs| fs.space_report())
        {
            Ok(space) => reply.statfs(
                space.total_blocks,
                space.free_blocks,
                space.available_blocks,
                space.total_inodes,
                space.free_inodes,
                space.block_size_bytes,
                255,
                space.block_size_bytes,
            ),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Lookup,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    match fs.stat_inode(ino.0) {
                        Ok(attr) => reply_success!(reply, attr(&TTL, &attr.into())),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::List,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                let ino = ino.0;
                let entries = match self.fs() {
                    Ok(mut guard) => {
                        let fs: &mut EncryptedFuse = &mut guard;
                        (|| {
                            let offset = usize::try_from(offset).map_err(|_| EINVAL)?;
                            if fs.stat_inode(ino)?.kind != FileType::Directory {
                                return Err(ENOTDIR);
                            }
                            let path = fs.inode_to_path.get(&ino).ok_or(ENOENT)?.clone();
                            let parent_path = path
                                .rsplit_once('/')
                                .map(|(parent, _)| if parent.is_empty() { "/" } else { parent })
                                .unwrap_or("/");
                            let parent = fs
                                .path_to_inode
                                .get(parent_path)
                                .copied()
                                .unwrap_or(fs.root_inode);
                            let mut entries = vec![
                                (ino, FileType::Directory, ".".into()),
                                (parent, FileType::Directory, "..".into()),
                            ];
                            for entry in fs.entries(&path)? {
                                let entry_ino = fs.register_entry(&entry)?;
                                let kind = if entry.kind == EntryKind::File {
                                    FileType::RegularFile
                                } else {
                                    FileType::Directory
                                };
                                let name = entry
                                    .mounted_path
                                    .rsplit('/')
                                    .next()
                                    .ok_or(EINVAL)?
                                    .to_owned();
                                entries.push((entry_ino, kind, name));
                            }
                            Ok::<_, i32>((offset, entries))
                        })()
                        .map_err(fuse_errno)
                    }
                    Err(error) => Err(error),
                };
                match entries {
                    Ok((offset, entries)) => {
                        for (index, (ino, kind, name)) in
                            entries.into_iter().enumerate().skip(offset)
                        {
                            if crate::fuse::audit::directory_reply(reply.add(
                                INodeNo(ino),
                                index as u64 + 1,
                                match kind {
                                    FileType::Directory => fuser::FileType::Directory,
                                    FileType::RegularFile => fuser::FileType::RegularFile,
                                },
                                name,
                            )) {
                                break;
                            }
                        }
                        reply_success!(reply, ok());
                    }
                    Err(error) => reply_error!(reply, error),
                }
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Open,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    match fs.open_inode(ino.0, flags.0) {
                        // Direct I/O prevents stale kernel plaintext pages after core mutations.
                        Ok(fh) => reply_success!(
                            reply,
                            opened(FileHandle(fh), FopenFlags::FOPEN_DIRECT_IO)
                        ),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Read,
                None,
                Some((&self.audit_coalescer, fh.0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    match signed_offset(offset)
                        .and_then(|offset| fs.read_handle(ino.0, fh.0, offset, size))
                    {
                        Ok(data) => reply_data!(reply, &data),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Write,
                Some(data.len() as u64),
                Some((&self.audit_coalescer, fh.0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    match signed_offset(offset)
                        .and_then(|offset| fs.write_handle(ino.0, fh.0, offset, data))
                    {
                        Ok(count) => reply_success!(reply, written(count)),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Close,
                None,
                Some((&self.audit_coalescer, fh.0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    match fs.release_handle(ino.0, fh.0) {
                        Ok(()) => reply_success!(reply, ok()),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
            // The handle is gone: record its buffered data-callback summaries.
            self.audit_coalescer.flush_handle(fh.0);
        })
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        attr: SetAttr,
        fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Attributes,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                // Access times are not stored; the mount reports the modification time.
                let _ = attr.atime;
                if attr.ctime.is_some()
                    || attr.crtime.is_some()
                    || attr.chgtime.is_some()
                    || attr.bkuptime.is_some()
                    || attr.flags.is_some()
                {
                    reply_error!(reply, Errno::ENOSYS);
                    return;
                }
                let ino = ino.0;
                with_fs!(self, reply, |fs| {
                    let result = fs
                        .set_inode_metadata(
                            ino,
                            attr.mode.map(|mode| u32::from(mode.bits())),
                            attr.uid,
                            attr.gid,
                            attr.size,
                            fh.map(|fh| fh.0),
                        )
                        .and_then(|attr_out| match attr.mtime {
                            None => Ok(attr_out),
                            Some(TimeOrNow::Now) => fs.set_inode_mtime(ino, None),
                            Some(TimeOrNow::SpecificTime(time)) => {
                                fs.set_inode_mtime(ino, Some(time))
                            }
                        });
                    match result {
                        Ok(attr) => reply_success!(reply, attr(&TTL, &attr.into())),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Move,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                let overwrite = match super::rename_allows_overwrite(flags.bits()) {
                    Ok(overwrite) => overwrite,
                    Err(error) => {
                        reply_error!(reply, Errno::from_i32(error));
                        return;
                    }
                };
                with_fs!(self, reply, |fs| {
                    let result = fs.child_path(parent.0, name).and_then(|source| {
                        fs.child_path(newparent.0, newname).and_then(|destination| {
                            fs.rename_path(&source, &destination, overwrite)
                        })
                    });
                    match result {
                        Ok(()) => reply_success!(reply, ok()),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn copy_file_range(
        &self,
        _req: &Request,
        ino_in: INodeNo,
        fh_in: FileHandle,
        offset_in: u64,
        ino_out: INodeNo,
        fh_out: FileHandle,
        offset_out: u64,
        len: u64,
        flags: CopyFileRangeFlags,
        reply: ReplyCopyFileRange,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Copy,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                if i64::try_from(offset_in).is_err() || i64::try_from(offset_out).is_err() {
                    reply_error!(reply, Errno::EINVAL);
                    return;
                }
                if offset_in != 0 || offset_out != 0 || !flags.is_empty() {
                    reply_error!(reply, Errno::ENOSYS);
                    return;
                }
                with_fs!(self, reply, |fs| {
                    if fs
                        .open_files
                        .get(&fh_out.0)
                        .is_some_and(|handle| handle.flags & libc::O_APPEND != 0)
                    {
                        reply_error!(reply, Errno::EBADF);
                        return;
                    }
                    match fs.copy_handles(ino_in.0, fh_in.0, ino_out.0, fh_out.0, len) {
                        Ok(count) => reply_success!(reply, copied(u64::from(count))),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Delete,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    let result = fs
                        .child_path(parent.0, name)
                        .and_then(|path| fs.unlink_path(&path));
                    match result {
                        Ok(()) => reply_success!(reply, ok()),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: Mode,
        _umask: Mode,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::CreateDirectory,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    match fs.mkdir_path(parent.0, name) {
                        Ok(attr) => reply_success!(reply, entry(&TTL, &attr.into(), Generation(0))),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn symlink(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _link_name: &OsStr,
        _target: &std::path::Path,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Write,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                reply_error!(reply, Errno::EPERM);
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                cipherfs::core::audit::AuditOperation::Delete,
                None,
                Some((&self.audit_coalescer, 0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    let result = fs
                        .child_path(parent.0, name)
                        .and_then(|path| fs.rmdir_path(&path));
                    match result {
                        Ok(()) => reply_success!(reply, ok()),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn flush(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                // Flush publishes buffered writes without closing the descriptor.
                cipherfs::core::audit::AuditOperation::Write,
                None,
                Some((&self.audit_coalescer, fh.0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                // Core mutations publish after encrypted objects and the journal are durable.
                with_fs!(self, reply, |fs| {
                    match fs.flush_handle(ino.0, fh.0) {
                        Ok(()) => reply_success!(reply, ok()),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }

    fn fsync(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        cipherfs::core::audit::AuditContext::os_callback(
            self.audit_daemon,
            _req.uid(),
            _req.gid(),
            Some(_req.pid()),
        )
        .run(|| {
            let audit = match crate::fuse::audit::CallbackAudit::begin(
                self.audit_vault.as_ref(),
                // Fsync publishes the buffered body; the earlier write callback
                // only acknowledged receipt of private bytes.
                cipherfs::core::audit::AuditOperation::Write,
                None,
                Some((&self.audit_coalescer, fh.0)),
            ) {
                Ok(audit) => audit,
                Err(error) => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
            };
            audit.context().run(|| {
                with_fs!(self, reply, |fs| {
                    match fs.flush_handle(ino.0, fh.0) {
                        Ok(()) => reply_success!(reply, ok()),
                        Err(error) => reply_error!(reply, fuse_errno(error)),
                    }
                })
            });
            // Delivery has no kernel receipt; report the software handoff after replying.
            let _ = audit.finish();
        })
    }
}
