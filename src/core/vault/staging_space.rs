//! Reserve free staging space before a writer appends ciphertext.

use super::{Error, Result, Vault};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

#[derive(Default)]
struct State {
    reserved_bytes: u64,
    drains: usize,
    transfer_generation: u64,
    #[cfg(all(test, feature = "sync"))]
    waiting_writers: usize,
}

/// Free space kept on the staging disk: one twentieth of it, at most 16 GiB.
/// A fixed ceiling keeps a large disk from refusing writes with hundreds of
/// gigabytes still free.
const STAGING_RESERVE_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024;

fn staging_reserve_bytes(total_bytes: u64) -> u64 {
    (total_bytes / 20).min(STAGING_RESERVE_MAX_BYTES)
}

pub(super) struct StagingSpace {
    path: PathBuf,
    state: Mutex<State>,
    changed: Condvar,
    #[cfg(all(test, feature = "sync"))]
    available_bytes: Mutex<Option<u64>>,
}

pub(super) struct Reservation {
    space: Arc<StagingSpace>,
    length_bytes: u64,
}

pub(crate) struct StagingDrain(Arc<StagingSpace>);

impl StagingSpace {
    pub(super) fn new(path: &Path) -> Arc<Self> {
        Arc::new(Self {
            path: path.join("staging"),
            state: Mutex::default(),
            changed: Condvar::new(),
            #[cfg(all(test, feature = "sync"))]
            available_bytes: Mutex::default(),
        })
    }

    fn available(&self) -> Result<u64> {
        #[cfg(all(test, feature = "sync"))]
        if let Some(capacity) = *self.available_bytes.lock().map_err(|_| Error::Aborted)? {
            return Ok(capacity.saturating_sub(self.bytes()?));
        }
        let (free, total) = match filesystem_space(&self.path) {
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                filesystem_space(self.path.parent().ok_or(Error::Aborted)?)?
            }
            result => result?,
        };
        Ok(free.saturating_sub(staging_reserve_bytes(total)))
    }

    /// Whether a new buffered write may start: space remains above the reserve,
    /// or a holder is taking packs and the write may wait for it.
    pub(super) fn admits_writes(&self) -> Result<bool> {
        let state = self.state.lock().map_err(|_| Error::Aborted)?;
        Ok(state.drains != 0 || self.available()?.saturating_sub(state.reserved_bytes) != 0)
    }

    pub(super) fn reserve(self: &Arc<Self>, length_bytes: u64, wait: bool) -> Result<Reservation> {
        self.reserve_until(length_bytes, wait, None)
    }

    pub(super) fn reserve_until(
        self: &Arc<Self>,
        length_bytes: u64,
        wait: bool,
        deadline: Option<Instant>,
    ) -> Result<Reservation> {
        let mut state = self.state.lock().map_err(|_| Error::Aborted)?;
        loop {
            let available = self.available()?.saturating_sub(state.reserved_bytes);
            if length_bytes == 0 || (available != 0 && length_bytes <= available) {
                state.reserved_bytes += length_bytes;
                return Ok(Reservation {
                    space: self.clone(),
                    length_bytes,
                });
            }
            let remaining =
                deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            if !wait || remaining.map_or(state.drains == 0, |duration| duration.is_zero()) {
                return Err(Error::StorageFull);
            }
            #[cfg(all(test, feature = "sync"))]
            {
                state.waiting_writers += 1;
                self.changed.notify_all();
            }
            state = if let Some(remaining) = remaining {
                // Space also changes when other users of this filesystem remove files.
                self.changed
                    .wait_timeout(state, remaining.min(Duration::from_millis(250)))
                    .map_err(|_| Error::Aborted)?
                    .0
            } else {
                self.changed.wait(state).map_err(|_| Error::Aborted)?
            };
            #[cfg(all(test, feature = "sync"))]
            {
                state.waiting_writers -= 1;
            }
        }
    }

    /// Move already allocated ciphertext without requiring a second copy on disk.
    pub(super) fn recycle(
        self: &Arc<Self>,
        length_bytes: u64,
        release: impl FnOnce() -> Result<()>,
    ) -> Result<Reservation> {
        let mut state = self.state.lock().map_err(|_| Error::Aborted)?;
        let reserved_bytes = state
            .reserved_bytes
            .checked_add(length_bytes)
            .ok_or(Error::Aborted)?;
        release()?;
        state.reserved_bytes = reserved_bytes;
        Ok(Reservation {
            space: self.clone(),
            length_bytes,
        })
    }

    /// Retry an append-only operation after a holder releases staging space.
    /// The operation drops its vault lock before returning the capacity error.
    pub(super) fn retry<T>(&self, mut operation: impl FnMut() -> Result<T>) -> Result<T> {
        loop {
            let generation = self
                .state
                .lock()
                .map_err(|_| Error::Aborted)?
                .transfer_generation;
            let outcome = operation();
            if !matches!(outcome, Err(Error::StorageFull)) {
                return outcome;
            }
            let state = self.state.lock().map_err(|_| Error::Aborted)?;
            if state.drains == 0 && state.transfer_generation == generation {
                return outcome;
            }
            let state = self
                .changed
                .wait_while(state, |state| {
                    state.drains != 0 && state.transfer_generation == generation
                })
                .map_err(|_| Error::Aborted)?;
            if state.transfer_generation == generation {
                return outcome;
            }
        }
    }

    pub(super) fn changed(&self) {
        let _state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        self.changed.notify_all();
    }

    pub(super) fn transferred(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.transfer_generation = state.transfer_generation.wrapping_add(1);
        self.changed.notify_all();
    }

    pub(super) fn bytes(&self) -> Result<u64> {
        let entries = match std::fs::read_dir(&self.path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = 0u64;
        for entry in entries {
            match std::fs::symlink_metadata(entry?.path()) {
                Ok(metadata) if metadata.is_file() => bytes = bytes.saturating_add(metadata.len()),
                Ok(_) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(bytes)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self
            .space
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.reserved_bytes -= self.length_bytes;
        self.space.changed.notify_all();
    }
}

impl Drop for StagingDrain {
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.drains -= 1;
        self.0.changed.notify_all();
    }
}

impl Vault {
    /// Total bytes currently written to files in the vault's staging directory.
    pub fn staged_bytes(&self) -> Result<u64> {
        self.staging_space()?.bytes()
    }

    #[cfg(feature = "sync")]
    pub(crate) fn staging_at_reserve(&self) -> Result<bool> {
        let space = self.staging_space()?;
        let state = space.state.lock().map_err(|_| Error::Aborted)?;
        Ok(space.available()? <= state.reserved_bytes)
    }

    pub(super) fn staging_space(&self) -> Result<Arc<StagingSpace>> {
        let inner = self.inner.lock().map_err(|_| Error::Aborted)?;
        Ok(inner.staging_space.clone())
    }

    pub(crate) fn begin_staging_drain(&self) -> Result<StagingDrain> {
        let space = self.staging_space()?;
        space.state.lock().map_err(|_| Error::Aborted)?.drains += 1;
        Ok(StagingDrain(space))
    }

    #[cfg(all(test, feature = "sync"))]
    pub(crate) fn set_test_staging_capacity(&self, available_bytes: u64) -> Result<()> {
        let space = self.staging_space()?;
        *space.available_bytes.lock().map_err(|_| Error::Aborted)? = Some(available_bytes);
        space.changed();
        Ok(())
    }
    #[cfg(all(test, feature = "sync"))]
    pub(crate) fn wait_for_staging_writer(&self) -> Result<bool> {
        let space = self.staging_space()?;
        let state = space.state.lock().map_err(|_| Error::Aborted)?;
        let (state, _) = space
            .changed
            .wait_timeout_while(state, std::time::Duration::from_secs(10), |state| {
                state.waiting_writers == 0
            })
            .map_err(|_| Error::Aborted)?;
        Ok(state.waiting_writers > 0)
    }
}

#[cfg(unix)]
pub(crate) fn filesystem_space(path: &Path) -> Result<(u64, u64)> {
    let stat = rustix::fs::statvfs(path).map_err(std::io::Error::from)?;
    Ok((
        stat.f_bavail.saturating_mul(stat.f_frsize),
        stat.f_blocks.saturating_mul(stat.f_frsize),
    ))
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn filesystem_space(path: &Path) -> Result<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0;
    let mut total = 0;
    // SAFETY: The native path is NUL terminated and both outputs are writable u64 values.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut free,
            &mut total,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((free, total))
}

#[cfg(test)]
mod reserve_tests {
    use super::staging_reserve_bytes;

    #[test]
    fn reserve_is_a_twentieth_up_to_sixteen_gibibytes() {
        assert_eq!(staging_reserve_bytes(2 * 1024 * 1024 * 1024), 107_374_182);
        assert_eq!(
            staging_reserve_bytes(320 * 1024 * 1024 * 1024),
            16 * 1024 * 1024 * 1024
        );
        assert_eq!(
            staging_reserve_bytes(4 * 1024u64.pow(4)),
            16 * 1024 * 1024 * 1024
        );
    }
}
