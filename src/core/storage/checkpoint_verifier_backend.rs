//! Resident prefix and file-backed tail for a disposable verifier database.
use std::fs::File;
use std::io;
use std::ops::Bound;
use std::sync::{Mutex, MutexGuard};

use redb::{BackendError, StorageBackend, backends::FileBackend};

#[derive(Debug, Default)]
struct Prefix {
    bytes: Vec<u8>,
    length: u64,
}

#[derive(Debug)]
pub(super) struct VerifierBackend {
    file: FileBackend,
    prefix: Mutex<Prefix>,
    resident_limit: usize,
}

impl VerifierBackend {
    pub(super) fn new(file: File, resident_limit: usize) -> io::Result<Self> {
        if file.metadata()?.len() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Verifier spill file must start empty",
            ));
        }
        Ok(Self {
            file: FileBackend::new(file),
            prefix: Mutex::default(),
            resident_limit,
        })
    }

    fn prefix(&self) -> Result<MutexGuard<'_, Prefix>, BackendError> {
        self.prefix
            .lock()
            .map_err(|_| io::Error::other("Verifier storage lock poisoned").into())
    }

    fn resident_range(
        prefix: &Prefix,
        offset: u64,
        length: usize,
    ) -> Result<std::ops::Range<usize>, BackendError> {
        if offset
            .checked_add(length as u64)
            .is_none_or(|end| end > prefix.length)
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Verifier storage access outside its length",
            )
            .into());
        }
        let start = offset.min(prefix.bytes.len() as u64) as usize;
        let count = length.min(prefix.bytes.len() - start);
        Ok(start..start + count)
    }
}

impl StorageBackend for VerifierBackend {
    fn len(&self) -> Result<u64, BackendError> {
        Ok(self.prefix()?.length)
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        let mut prefix = self.prefix()?;
        let limit = self.resident_limit as u64;
        let resident = len.min(limit) as usize;
        let growth = resident.saturating_sub(prefix.bytes.len());
        prefix
            .bytes
            .try_reserve_exact(growth)
            .map_err(io::Error::other)?;
        if prefix.length.max(limit) != len.max(limit) {
            self.file.set_len(len.saturating_sub(limit))?;
        }
        prefix.bytes.resize(resident, 0);
        prefix.length = len;
        Ok(())
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        let prefix = self.prefix()?;
        let range = Self::resident_range(&prefix, offset, out.len())?;
        let (resident, spill) = out.split_at_mut(range.len());
        resident.copy_from_slice(&prefix.bytes[range]);
        if !spill.is_empty() {
            self.file.read(
                (offset + resident.len() as u64) - self.resident_limit as u64,
                spill,
            )?;
        }
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        let mut prefix = self.prefix()?;
        let range = Self::resident_range(&prefix, offset, data.len())?;
        let (resident, spill) = data.split_at(range.len());
        if !spill.is_empty() {
            self.file.write(
                (offset + resident.len() as u64) - self.resident_limit as u64,
                spill,
            )?;
        }
        prefix.bytes[range].copy_from_slice(resident);
        Ok(())
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        self.file.sync_data()
    }

    fn close(&self) -> Result<(), BackendError> {
        self.file.close()
    }

    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.file.try_lock_range(start, end)
    }

    fn try_lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<bool, BackendError> {
        self.file.try_lock_shared_range(start, end)
    }

    fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.file.lock_range(start, end)
    }

    fn lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.file.lock_shared_range(start, end)
    }

    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.file.unlock_range(start, end)
    }

    fn query_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.file.query_lock_range(start, end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_verifier_spill_preserves_cross_boundary_io_and_truncation()
    -> Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::tempfile()?;
        let probe = file.try_clone()?;
        let backend = VerifierBackend::new(file, 16)?;
        backend.set_len(25)?;
        assert_eq!(probe.metadata()?.len(), 9);
        backend.write(12, b"abcdefghij")?;
        let mut bytes = [0; 10];
        backend.read(12, &mut bytes)?;
        assert_eq!(&bytes, b"abcdefghij");
        backend.set_len(14)?;
        assert_eq!(probe.metadata()?.len(), 0);
        assert!(backend.read(12, &mut bytes).is_err());
        backend.set_len(25)?;
        backend.read(12, &mut bytes)?;
        assert_eq!(bytes, [b'a', b'b', 0, 0, 0, 0, 0, 0, 0, 0]);
        backend.write(20, b"tail")?;
        backend.read(20, &mut bytes[..4])?;
        assert_eq!(&bytes[..4], b"tail");
        Ok(())
    }
}
