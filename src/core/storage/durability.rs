//! Directory durability after creating, renaming or removing entries.

use std::io;
use std::path::Path;

/// Flush a directory so that its entry changes are durable before success is
/// reported. Unix opens and fsyncs the directory. Windows only flushes a
/// directory handle that was opened with backup semantics and write access.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?
            .sync_all()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::DirectoryFsync,
                    1,
                )
            })
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(path)?.sync_all().inspect(|_| {
            crate::core::work_metrics::record(crate::core::work_metrics::Counter::DirectoryFsync, 1)
        })
    }
}

/// Bytes the filesystem has allocated for the file at `path`, excluding sparse
/// holes. Every reclamation and cache-size figure uses this one definition.
pub(crate) fn allocated_bytes(path: &Path) -> io::Result<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(std::fs::metadata(path)?.blocks().saturating_mul(512))
    }
    #[cfg(windows)]
    #[allow(unsafe_code)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut high = 0u32;
        // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the
        // call, and `high` is a valid out-pointer for the upper 32 bits.
        let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
        if low == INVALID_FILE_SIZE {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(error);
            }
        }
        Ok((u64::from(high) << 32) | u64::from(low))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(std::fs::metadata(path)?.len())
    }
}

/// Enable filesystem sparse ranges before sizing a new cache pack.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(in crate::core) fn mark_sparse(file: &std::fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::{IO::DeviceIoControl, Ioctl::FSCTL_SET_SPARSE};
    let mut returned = 0;
    // SAFETY: the handle remains valid throughout the synchronous call.
    let success = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
pub(in crate::core) fn mark_sparse(_: &std::fs::File) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(in crate::core) fn allocation_block_size(metadata: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.blksize().max(1)
}

#[cfg(not(unix))]
pub(in crate::core) fn allocation_block_size(_: &std::fs::Metadata) -> u64 {
    4096
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unsafe_code)]
pub(in crate::core) fn punch_pack_hole(
    file: &std::fs::File,
    offset: u64,
    length: u64,
) -> crate::core::Result<()> {
    use std::os::fd::AsRawFd;
    let offset = i64::try_from(offset)
        .map_err(|_| crate::core::Error::Corrupted("Pack offset exceeds platform limit".into()))?;
    let length = i64::try_from(length)
        .map_err(|_| crate::core::Error::Corrupted("Pack range exceeds platform limit".into()))?;
    #[cfg(target_os = "linux")]
    // SAFETY: the File owns a live descriptor; validated, nonnegative offsets
    // fit off_t. fallocate does not receive or retain any Rust memory pointer.
    let result = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            offset,
            length,
        )
    };
    #[cfg(target_os = "macos")]
    // SAFETY: this live descriptor and fully initialized fpunchhole_t remain
    // valid for the synchronous fcntl call, which does not retain the pointer.
    let result = unsafe {
        let mut hole = libc::fpunchhole_t {
            fp_flags: 0,
            reserved: 0,
            fp_offset: offset,
            fp_length: length,
        };
        libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &mut hole)
    };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error
            .raw_os_error()
            .is_some_and(|code| code == libc::EOPNOTSUPP || code == libc::ENOSYS)
        {
            return Err(crate::core::Error::Unsupported(
                "The pack filesystem does not support sparse-range reclamation".into(),
            ));
        }
        return Err(crate::core::Error::Io(error));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(in crate::core) fn punch_pack_hole(
    file: &std::fs::File,
    offset: u64,
    length: u64,
) -> crate::core::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_ZERO_DATA};
    let end = offset
        .checked_add(length)
        .ok_or_else(|| crate::core::Error::Corrupted("Pack range overflow".into()))?;
    let offset = i64::try_from(offset)
        .map_err(|_| crate::core::Error::Corrupted("Pack offset exceeds platform limit".into()))?;
    let end = i64::try_from(end)
        .map_err(|_| crate::core::Error::Corrupted("Pack range exceeds platform limit".into()))?;
    let handle = file.as_raw_handle();
    let mut returned = 0u32;
    mark_sparse(file).map_err(|error| {
        unsupported_or_io(error, &[ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED])
    })?;
    let zero = FILE_ZERO_DATA_INFORMATION {
        FileOffset: offset,
        BeyondFinalZero: end,
    };
    // SAFETY: the input buffer is exactly one fully initialized
    // FILE_ZERO_DATA_INFORMATION that outlives the synchronous call.
    let zeroed = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_ZERO_DATA,
            (&zero as *const FILE_ZERO_DATA_INFORMATION).cast(),
            std::mem::size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if zeroed == 0 {
        return Err(unsupported_or_io(
            std::io::Error::last_os_error(),
            &[ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED],
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn unsupported_or_io(error: std::io::Error, unsupported_codes: &[u32]) -> crate::core::Error {
    if error.raw_os_error().is_some_and(|code| {
        unsupported_codes
            .iter()
            .any(|&unsupported| code == unsupported as i32)
    }) {
        return crate::core::Error::Unsupported(
            "The pack filesystem does not support sparse-range reclamation".into(),
        );
    }
    crate::core::Error::Io(error)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(in crate::core) fn punch_pack_hole(
    _: &std::fs::File,
    _: u64,
    _: u64,
) -> crate::core::Result<()> {
    Err(crate::core::Error::Unsupported(
        "Sparse pack reclamation is unavailable on this platform".into(),
    ))
}

/// Release complete allocation blocks contained in one dead ciphertext range.
pub(in crate::core) fn punch_unit_range(
    file: &std::fs::File,
    offset: u64,
    length: u64,
) -> crate::core::Result<()> {
    let block = allocation_block_size(&file.metadata()?);
    let first = offset.div_ceil(block) * block;
    let end = offset
        .checked_add(length)
        .ok_or(crate::core::Error::Aborted)?
        / block
        * block;
    if end > first {
        match punch_pack_hole(file, first, end - first) {
            Ok(()) => file.sync_all()?,
            Err(crate::core::Error::Unsupported(_)) => (),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
