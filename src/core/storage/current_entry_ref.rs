//! Position-bound references to original bytes in the selected current entry.

use super::checkpoint_merge::{Original, reader};
use super::metadata_store::{Table, TxRead};
use super::{entry_sources, entry_store, local_value_pages};
use crate::core::helpers::try_bytes_into;
use crate::core::index::FileId;
use crate::core::wire::generated as shared;
use crate::core::{Error, Result};

pub(super) const ADMITTED_REFERENCE: &[u8] = b"\0CFSADMR";
pub(super) const MERGED_ADMISSION: &[u8] = b"\0CFSMADM";
pub(super) const ENTRY_VALUE_MAX_BYTES: usize = 320;
pub(super) const ENTRY_READ_MAX_BYTES: usize =
    ENTRY_VALUE_MAX_BYTES + entry_sources::MAX_READ_BYTES + 32;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

pub(super) fn selected(tx: &impl TxRead, file: &FileId, budget: usize) -> Result<Option<Original>> {
    let maximum = budget.saturating_sub(32).min(ENTRY_VALUE_MAX_BYTES);
    let Some(bytes) = tx.get_raw_budgeted(Table::Entries, &file.0, maximum)? else {
        return Ok(None);
    };
    if local_value_pages::is_page_root(&bytes) {
        return Ok(None);
    }
    let Some(entry) = entry_store::open_entry(tx, file, &bytes, budget.saturating_sub(32))? else {
        return Ok(None);
    };
    reader::current_original(tx, &entry.input).map(Some)
}

pub(super) struct AdmittedReference {
    pub(super) file: FileId,
    pub(super) digest: [u8; 32],
}

impl AdmittedReference {
    pub(super) fn open(bytes: &[u8]) -> Result<Self> {
        let fields = bytes
            .strip_prefix(ADMITTED_REFERENCE)
            .filter(|fields| fields.len() == 48)
            .ok_or_else(|| invalid("Invalid admitted current reference"))?;
        Ok(Self {
            file: FileId(try_bytes_into(&fields[..16])?),
            digest: try_bytes_into(&fields[16..48])?,
        })
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        [ADMITTED_REFERENCE, &self.file.0, &self.digest].concat()
    }

    pub(super) fn resolve(
        &self,
        tx: &impl TxRead,
        key: &[u8],
        budget: usize,
    ) -> Result<Option<Original>> {
        selected(tx, &self.file, budget)?
            .map(|original| self.check(key, original))
            .transpose()
    }

    fn check(&self, key: &[u8], mut original: Original) -> Result<Original> {
        original.eligible = false;
        if original.key() != key || original.encoded_hash() != self.digest {
            return Err(invalid(
                "Admitted reference differs from its exact current original",
            ));
        }
        Ok(original)
    }

    pub(super) fn materialize(&self, tx: &impl TxRead, key: &[u8]) -> Result<shared::IndexRecord> {
        let original = self
            .resolve(tx, key, ENTRY_READ_MAX_BYTES)?
            .ok_or_else(|| invalid("Admitted current original carrier is missing"))?;
        self.record_input(original)
    }

    /// Use the already authenticated entry while its table is held by a writer.
    pub(super) fn materialize_selected(
        &self,
        tx: &impl TxRead,
        key: &[u8],
        input: &super::metadata_store::StoredVersion,
    ) -> Result<shared::IndexRecord> {
        if input.record.file != self.file {
            return Err(invalid("Admitted current reference names another file"));
        }
        let original = self.check(key, reader::current_original(tx, input)?)?;
        self.record_input(original)
    }

    fn record_input(&self, original: Original) -> Result<shared::IndexRecord> {
        Ok(shared::IndexRecord {
            body: original.record_body.into_body(),
            committed_epoch_ms: original.time_ms,
        })
    }
}
