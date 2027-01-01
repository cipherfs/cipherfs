//! Raw keys retain their exact bytes across all language adapters.

use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

/// Portable metadata for one selected raw-key object version.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObjectInfo {
    pub key_base64: String,
    pub file_id_hex: String,
    pub version_id: String,
    pub size_bytes: u64,
    pub content_type: String,
    /// Decimal text preserves nanosecond precision in JSON consumers.
    pub mtime_epoch_ns: String,
    pub head_version_ids: Vec<String>,
}

impl From<cipherfs::core::ObjectInfo> for ObjectInfo {
    fn from(info: cipherfs::core::ObjectInfo) -> Self {
        Self {
            key_base64: STANDARD.encode(info.key),
            file_id_hex: info.file.to_hex(),
            version_id: info.version.to_string(),
            size_bytes: info.size_bytes,
            content_type: info.content_type,
            mtime_epoch_ns: info.mtime_ns.to_string(),
            head_version_ids: info.heads.into_iter().map(|id| id.to_string()).collect(),
        }
    }
}

/// Identity of a successfully published object mutation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObjectWriteReceipt {
    pub file_id_hex: String,
    pub version_id: String,
    pub local_only: bool,
}

impl From<cipherfs::core::WriteReceipt> for ObjectWriteReceipt {
    fn from(receipt: cipherfs::core::WriteReceipt) -> Self {
        Self {
            file_id_hex: receipt.file.to_hex(),
            version_id: receipt.version.to_string(),
            local_only: receipt.local_only,
        }
    }
}

impl Client {
    /// Write arbitrary bytes; bodies up to 16 MiB retain the single-unit profile.
    pub fn put_object(&self, key: &[u8], data: &[u8]) -> Result<ObjectWriteReceipt> {
        self.put_object_from_reader(key, std::io::Cursor::new(data), Some(data.len() as u64))
    }

    /// Stream through EOF, with an advisory length for automatic chunk selection.
    pub fn put_object_from_reader<R: Read>(
        &self,
        key: &[u8],
        reader: R,
        size_hint_bytes: Option<u64>,
    ) -> Result<ObjectWriteReceipt> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let receipt =
                self.core()?
                    .put_object_from_reader_with_size_hint(key, reader, size_hint_bytes)?;
            self.changed();
            Ok(receipt.into())
        })
    }

    pub fn get_object(&self, key: &[u8]) -> Result<Vec<u8>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.get_object(key)?))
    }

    pub fn get_object_to_writer<W: Write>(&self, key: &[u8], writer: W) -> Result<u64> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.get_object_to_writer(key, writer)?))
    }

    pub fn get_object_range(
        &self,
        key: &[u8],
        offset_bytes: u64,
        length_bytes: u64,
    ) -> Result<Vec<u8>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            Ok(self
                .core()?
                .get_object_range(key, offset_bytes, length_bytes)?)
        })
    }

    pub fn get_object_range_to_writer<W: Write>(
        &self,
        key: &[u8],
        offset_bytes: u64,
        length_bytes: u64,
        writer: W,
    ) -> Result<u64> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            Ok(self
                .core()?
                .get_object_range_to_writer(key, offset_bytes, length_bytes, writer)?)
        })
    }

    pub fn head_object(&self, key: &[u8]) -> Result<ObjectInfo> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.head_object(key)?.into()))
    }

    pub fn list_objects(&self) -> Result<Vec<ObjectInfo>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            Ok(self
                .core()?
                .list_objects()?
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    pub fn delete_object(&self, key: &[u8]) -> Result<ObjectWriteReceipt> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let receipt = self.core()?.delete_object(key)?;
            self.changed();
            Ok(receipt.into())
        })
    }
}
