//! Anonymous, authenticated scratch for large checkpoint catalogues.
use super::*;
use crate::core::crypto::XChaCha20Cipher;
use std::io::{Read, Seek, SeekFrom, Write};
use zeroize::Zeroizing;

struct Span {
    key: [u8; 44],
    time: u64,
    offset: u64,
    len: u32,
}

pub(super) struct Spool {
    file: std::fs::File,
    key: Zeroizing<[u8; 32]>,
    end: u64,
    spans: Vec<Span>,
}

impl Spool {
    pub(super) fn new() -> Result<Self> {
        let mut key = Zeroizing::new([0; 32]);
        crate::core::crypto::fill_random(&mut *key)?;
        Ok(Self {
            file: tempfile::tempfile()?,
            key,
            end: 0,
            spans: Vec::new(),
        })
    }

    pub(super) fn append(&mut self, row: Contribution) -> Result<()> {
        let key = crate::core::helpers::try_bytes_into(row.key())?;
        let offset = self.end;
        // A new key per file and a unique authenticated offset bind each
        // ciphertext to one immutable in-memory position and commit time.
        let (nonce, sealed) = XChaCha20Cipher::new().encrypt_with_aad(
            row.value(),
            &offset.to_be_bytes(),
            &self.key,
        )?;
        let len = u32::try_from(sealed.len()).map_err(|_| Error::Aborted)?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(&nonce)?;
        self.file.write_all(&sealed)?;
        self.end = offset
            .checked_add(nonce.len() as u64 + u64::from(len))
            .ok_or(Error::Aborted)?;
        self.spans.push(Span {
            key,
            time: row.commit_time_ms(),
            offset,
            len,
        });
        Ok(())
    }

    pub(super) fn len(&self) -> usize {
        self.spans.len()
    }

    pub(super) fn key(&self, index: usize) -> &[u8] {
        &self.spans[index].key
    }

    pub(super) fn read(&self, index: usize) -> Result<Contribution> {
        let span = &self.spans[index];
        let mut file = &self.file;
        file.seek(SeekFrom::Start(span.offset))?;
        let mut nonce = [0; 24];
        file.read_exact(&mut nonce)?;
        let mut sealed = vec![0; span.len as usize];
        file.read_exact(&mut sealed)?;
        let value = XChaCha20Cipher::new().decrypt_with_aad(
            &sealed,
            &nonce,
            &span.offset.to_be_bytes(),
            &self.key,
        )?;
        Contribution::new(span.key.to_vec(), value, span.time)
    }
}

#[test]
fn swapped_and_truncated_rows_are_rejected() -> Result<()> {
    let mut spool = Spool::new()?;
    for byte in [1, 2] {
        let input = Contribution::new(vec![byte; 44], vec![byte; 100], 17)?;
        spool.append(input.clone())?;
        assert_eq!(spool.read(spool.len() - 1)?, input);
    }
    let length = spool.spans[1].offset;
    let mut copy = vec![0; length as usize];
    spool.file.rewind()?;
    spool.file.read_exact(&mut copy)?;
    spool.file.write_all(&copy)?;
    assert!(spool.read(1).is_err());
    spool.file.set_len(length - 1)?;
    assert!(spool.read(0).is_err());
    Ok(())
}
