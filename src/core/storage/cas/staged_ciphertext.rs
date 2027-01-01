//! Temporary ciphertext for an uncommitted range or file-handle write.

use crate::core::{Error, Result};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

#[derive(Default)]
pub(super) struct StagedCiphertext {
    file: Option<File>,
    ranges: BTreeMap<[u8; 32], (u64, usize)>,
}

impl StagedCiphertext {
    pub(super) fn put(&mut self, staging: &Path, hash: [u8; 32], data: &[u8]) -> Result<()> {
        if self.ranges.contains_key(&hash) {
            return Ok(());
        }
        if self.file.is_none() {
            let parent = staging.parent().ok_or(Error::Aborted)?;
            let directory = crate::core::owner::private::PrivateDirectory::vault(parent)?
                .child("staging", true)?;
            self.file = Some(tempfile::tempfile_in(directory.path())?);
        }
        let file = self.file.as_mut().ok_or(Error::Aborted)?;
        let offset = file.seek(SeekFrom::End(0))?;
        file.write_all(data)?;
        self.ranges.insert(hash, (offset, data.len()));
        Ok(())
    }

    pub(super) fn get(&mut self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let Some(&(offset, length)) = self.ranges.get(hash) else {
            return Ok(None);
        };
        let file = self.file.as_mut().ok_or(Error::Aborted)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut data = vec![0; length];
        file.read_exact(&mut data)?;
        Ok(Some(data))
    }

    pub(super) fn remove(&mut self, hash: &[u8; 32]) -> Result<()> {
        if self.ranges.remove(hash).is_none() {
            return Ok(());
        }
        if self.ranges.is_empty() {
            self.file = None;
        } else if let Some(file) = &self.file {
            let end = self
                .ranges
                .values()
                .map(|(offset, length)| offset + *length as u64)
                .max()
                .ok_or(Error::Aborted)?;
            file.set_len(end)?;
        }
        Ok(())
    }
}
