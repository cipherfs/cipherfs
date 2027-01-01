//! Bounded encrypted temporary bodies. No plaintext file, key or upload ID survives restart.
use base64::{Engine, prelude::BASE64_STANDARD};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit},
};
use cipherfs::core::crypto::memory::LockedKey;
use futures_util::StreamExt;
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use std::collections::BTreeMap;
const CRC32: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);
const CRC32C: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISCSI);
const CRC64: crc::Crc<u64> = crc::Crc::<u64>::new(&crc::CRC_64_NVME);
use s3s::{S3Result, dto::StreamingBlob, s3_error};
use std::{
    io::{self, Read, Seek},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use zeroize::Zeroizing;
const FRAME_BYTES: usize = 64 * 1024;
pub(super) const MAX_PART_BYTES: u64 = 5 * 1024 * 1024 * 1024;

pub(super) struct Budget {
    used: AtomicU64,
    limit: u64,
}
impl Budget {
    pub fn new(limit: u64) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicU64::new(0),
            limit,
        })
    }
}
pub(super) struct Spool {
    file: tempfile::TempPath,
    key: LockedKey,
    pub size_bytes: u64,
    pub md5: String,
    checksums: BTreeMap<&'static str, String>,
    budget: Arc<Budget>,
    charged_bytes: u64,
}
impl Drop for Spool {
    fn drop(&mut self) {
        self.budget
            .used
            .fetch_sub(self.charged_bytes, Ordering::AcqRel);
    }
}
impl Spool {
    pub async fn receive(
        mut body: StreamingBlob,
        expected: Option<i64>,
        budget: Arc<Budget>,
    ) -> S3Result<Self> {
        let file = tempfile::NamedTempFile::new()
            .map_err(|_| s3_error!(InternalError))?
            .into_temp_path();
        let key_bytes = Zeroizing::new(rand::random());
        let key = LockedKey::new(&key_bytes).map_err(|_| s3_error!(ServiceUnavailable))?;
        drop(key_bytes);
        // Charge retained key pages and file bookkeeping even for empty parts.
        let retained_bytes = 64 * 1024;
        budget
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(retained_bytes)
                    .filter(|n| *n <= budget.limit)
            })
            .map_err(|_| s3_error!(SlowDown, "Temporary upload budget exhausted"))?;
        let mut result = Self {
            file,
            key,
            size_bytes: 0,
            md5: String::new(),
            checksums: Default::default(),
            budget,
            charged_bytes: retained_bytes,
        };
        let cipher = ChaCha20Poly1305::new((&*result.key).into());
        let mut writer = tokio::fs::OpenOptions::new()
            .write(true)
            .open(&result.file)
            .await
            .map_err(|_| s3_error!(InternalError))?;
        let mut hash = Md5::new();
        let mut sha256 = Sha256::new();
        let mut sha1 = Sha1::new();
        let mut crc32 = CRC32.digest();
        let mut crc32c = CRC32C.digest();
        let mut crc64 = CRC64.digest();
        use tokio::io::AsyncWriteExt;
        while let Some(chunk) = body.next().await {
            let chunk = chunk
                .map_err(|_| s3_error!(InvalidRequest, "Incomplete or invalid upload body"))?;
            super::input_accepted(chunk.len() as u64);
            for bytes in chunk.chunks(FRAME_BYTES) {
                result.size_bytes += bytes.len() as u64;
                if result.size_bytes > MAX_PART_BYTES {
                    return Err(s3_error!(EntityTooLarge));
                }
                let charge = bytes.len() as u64 + 32;
                result
                    .budget
                    .used
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                        used.checked_add(charge)
                            .filter(|n| *n <= result.budget.limit)
                    })
                    .map_err(|_| s3_error!(SlowDown, "Temporary upload budget exhausted"))?;
                result.charged_bytes += charge;
                hash.update(bytes);
                sha256.update(bytes);
                sha1.update(bytes);
                crc32.update(bytes);
                crc32c.update(bytes);
                crc64.update(bytes);
                let mut nonce = [0; 12];
                nonce[..8].copy_from_slice(&(result.size_bytes - bytes.len() as u64).to_le_bytes());
                let sealed = cipher
                    .encrypt(&Nonce::from(nonce), bytes)
                    .map_err(|_| s3_error!(InternalError))?;
                writer
                    .write_all(&(sealed.len() as u32).to_le_bytes())
                    .await
                    .map_err(|_| s3_error!(InternalError))?;
                writer
                    .write_all(&nonce)
                    .await
                    .map_err(|_| s3_error!(InternalError))?;
                writer
                    .write_all(&sealed)
                    .await
                    .map_err(|_| s3_error!(InternalError))?;
            }
        }
        writer.flush().await.map_err(|_| s3_error!(InternalError))?;
        if expected.is_some_and(|n| n < 0 || n as u64 != result.size_bytes) {
            return Err(s3_error!(IncompleteBody));
        }
        let md5 = hash.finalize();
        result.md5 = md5.iter().map(|b| format!("{b:02x}")).collect();
        result.checksums = BTreeMap::from([
            ("content-md5", BASE64_STANDARD.encode(md5)),
            ("x-amz-checksum-md5", BASE64_STANDARD.encode(md5)),
            (
                "x-amz-checksum-sha256",
                BASE64_STANDARD.encode(sha256.finalize()),
            ),
            (
                "x-amz-checksum-sha1",
                BASE64_STANDARD.encode(sha1.finalize()),
            ),
            (
                "x-amz-checksum-crc32",
                BASE64_STANDARD.encode(crc32.finalize().to_be_bytes()),
            ),
            (
                "x-amz-checksum-crc32c",
                BASE64_STANDARD.encode(crc32c.finalize().to_be_bytes()),
            ),
            (
                "x-amz-checksum-crc64nvme",
                BASE64_STANDARD.encode(crc64.finalize().to_be_bytes()),
            ),
        ]);
        Ok(result)
    }
    pub fn verify(
        &self,
        headers: &http::HeaderMap,
        trailers: Option<&s3s::TrailingHeaders>,
    ) -> S3Result<()> {
        self.verify_headers(headers)?;
        if let Some(trailers) = trailers {
            let headers = trailers.take().ok_or_else(|| s3_error!(IncompleteBody))?;
            self.verify_headers(&headers)?;
        }
        Ok(())
    }
    fn verify_headers(&self, headers: &http::HeaderMap) -> S3Result<()> {
        for (name, value) in headers {
            let name = name.as_str();
            if let Some(expected) = self.checksums.get(name) {
                if value.as_bytes() != expected.as_bytes() {
                    return Err(s3_error!(BadDigest));
                }
            } else if name.starts_with("x-amz-checksum-")
                && name != "x-amz-checksum-algorithm"
                && name != "x-amz-checksum-type"
            {
                return Err(s3_error!(NotImplemented, "Unsupported upload checksum"));
            }
        }
        Ok(())
    }
    pub fn reader(&self) -> io::Result<SpoolReader> {
        let mut file = std::fs::File::open(&self.file)?;
        file.rewind()?;
        Ok(SpoolReader {
            file,
            cipher: ChaCha20Poly1305::new((&*self.key).into()),
            remaining_bytes: self.size_bytes,
            offset_bytes: 0,
            plain: io::Cursor::new(Zeroizing::new(Vec::new())),
        })
    }
}
pub(super) struct SpoolReader {
    file: std::fs::File,
    cipher: ChaCha20Poly1305,
    remaining_bytes: u64,
    offset_bytes: u64,
    plain: io::Cursor<Zeroizing<Vec<u8>>>,
}
impl Read for SpoolReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.plain.position() < self.plain.get_ref().len() as u64 {
            return self.plain.read(out);
        }
        if self.remaining_bytes == 0 {
            return Ok(0);
        }
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "Invalid encrypted upload frame");
        let mut length = [0; 4];
        self.file.read_exact(&mut length)?;
        let length = u32::from_le_bytes(length) as usize;
        if !(17..=FRAME_BYTES + 16).contains(&length) || (length - 16) as u64 > self.remaining_bytes
        {
            return Err(invalid());
        }
        let mut nonce = [0; 12];
        self.file.read_exact(&mut nonce)?;
        let mut expected_nonce = [0; 12];
        expected_nonce[..8].copy_from_slice(&self.offset_bytes.to_le_bytes());
        if nonce != expected_nonce {
            return Err(invalid());
        }
        let mut sealed = vec![0; length];
        self.file.read_exact(&mut sealed)?;
        let plain = Zeroizing::new(
            self.cipher
                .decrypt(&Nonce::from(nonce), sealed.as_ref())
                .map_err(|_| invalid())?,
        );
        self.remaining_bytes -= plain.len() as u64;
        self.offset_bytes += plain.len() as u64;
        self.plain = io::Cursor::new(plain);
        self.plain.read(out)
    }
}
/// Sequential readers are opened lazily, keeping descriptors independent of part count.
pub(super) struct PartsReader {
    pub parts: std::vec::IntoIter<Arc<Spool>>,
    current: Option<(Arc<Spool>, SpoolReader)>,
}
impl PartsReader {
    pub fn new(parts: Vec<Arc<Spool>>) -> Self {
        Self {
            parts: parts.into_iter(),
            current: None,
        }
    }
}
impl Read for PartsReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some((_, reader)) = &mut self.current {
                let n = reader.read(out)?;
                if n != 0 {
                    return Ok(n);
                }
            }
            let Some(part) = self.parts.next() else {
                return Ok(0);
            };
            let reader = part.reader()?;
            self.current = Some((part, reader));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::io::Write;
    #[tokio::test]
    async fn disk_contains_ciphertext_and_corruption_never_yields_plaintext() {
        let budget = Budget::new(1024 * 1024);
        let plain = vec![0x52; 130000];
        let spool = Spool::receive(
            StreamingBlob::from(axum::body::Bytes::from(plain.clone())),
            None,
            budget.clone(),
        )
        .await
        .unwrap();
        let sealed = std::fs::read(&spool.file).unwrap();
        assert!(!sealed.windows(64).any(|w| w == &plain[..64]));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&spool.file)
            .unwrap();
        file.seek(io::SeekFrom::Start(16)).unwrap();
        file.write_all(&[0; 32]).unwrap();
        let mut result = Vec::new();
        assert!(spool.reader().unwrap().read_to_end(&mut result).is_err());
        assert!(result.is_empty());
        drop(spool);
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
    }
}
