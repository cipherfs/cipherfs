//! Device-local value pages. Original bytes remain exact; roots and pages are
//! authenticated to their table/key/ordinal and published by one writer.
pub(in crate::core) mod replacement;
#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod replacement_tests;
use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use zeroize::Zeroizing;

pub(in crate::core) const LOCAL_VALUE_PAGE_BYTES: usize = 1024 * 1024;
pub(super) const ORIGINAL_INLINE_MAX_BYTES: usize = 64 * 1024;
const MANIFEST_PAGE_MAX_COUNT: usize = (LOCAL_VALUE_PAGE_BYTES - 256) / 34;
const PREFIX: &[u8] = b"\0CFSVPAG";

pub(super) fn is_page_root(sealed: &[u8]) -> bool {
    sealed.starts_with(PREFIX)
}

/// Conservative physical bytes for a complete point read, before copying it.
/// A manifest includes every 32-byte page hash inside its authenticated frame,
/// so frame_length/32 bounds the page count without decoding or allocating it.
pub(in crate::core) fn full_read_cost_bound(
    tx: &WriteTx<'_>,
    table: Table,
    key: &[u8],
) -> Result<usize> {
    let native = tx
        .coordinated_transaction()?
        .open_table(table.definition())
        .map_err(super::metadata_store::db_error)?;
    let row = native
        .get(table.storage_key(key).as_ref())
        .map_err(super::metadata_store::db_error)?;
    crate::core::work_metrics::metadata_point(row.is_some());
    let row = row.ok_or_else(|| Error::Corrupted("Missing point-read cost source".into()))?;
    let length = row.value().len();
    if row.value().starts_with(PREFIX) {
        (length / 32)
            .checked_mul(LOCAL_VALUE_PAGE_BYTES + 128)
            .and_then(|pages| pages.checked_add(length))
            .ok_or_else(|| Error::Corrupted("Point-read physical byte bound overflow".into()))
    } else {
        Ok(length)
    }
}

/// Shared original-page allowance for one maintenance writer. Control rows and
/// semantic decoding have separate work and are not hidden by this allowance.
pub(in crate::core) struct ByteBudget {
    returned_bytes: usize,
    decrypted_bytes: usize,
}

impl Default for ByteBudget {
    fn default() -> Self {
        Self {
            returned_bytes: 4 * LOCAL_VALUE_PAGE_BYTES,
            decrypted_bytes: 4 * LOCAL_VALUE_PAGE_BYTES,
        }
    }
}

impl ByteBudget {
    pub(in crate::core) fn limited(maximum_bytes: usize) -> Self {
        let maximum_bytes = maximum_bytes.min(4 * LOCAL_VALUE_PAGE_BYTES);
        Self {
            returned_bytes: maximum_bytes,
            decrypted_bytes: maximum_bytes,
        }
    }
    pub(in crate::core) fn used_from(&self, maximum_bytes: usize) -> usize {
        maximum_bytes.min(4 * LOCAL_VALUE_PAGE_BYTES)
            - self.returned_bytes.min(self.decrypted_bytes)
    }
    /// Fixed allowance for copying one legal original after its bounded scan.
    pub(super) fn original_copy() -> Self {
        Self {
            returned_bytes: 40 * 1024 * 1024,
            decrypted_bytes: 40 * 1024 * 1024,
        }
    }

    pub(super) fn can_copy_original(&self, length_bytes: usize) -> bool {
        length_bytes
            .checked_add(3 * LOCAL_VALUE_PAGE_BYTES + 128)
            .is_some_and(|needed| self.returned_bytes >= needed && self.decrypted_bytes >= needed)
    }

    fn can_read(&self) -> bool {
        // Reserve the worst legal physical frame before asking redb to copy it.
        self.returned_bytes >= LOCAL_VALUE_PAGE_BYTES + 128
            && self.decrypted_bytes >= LOCAL_VALUE_PAGE_BYTES + 128
    }

    fn charge(&mut self, returned_bytes: usize, decrypted_bytes: usize) -> Result<()> {
        self.returned_bytes = self
            .returned_bytes
            .checked_sub(returned_bytes)
            .ok_or_else(|| Error::Corrupted("Local byte read allowance exceeded".into()))?;
        self.decrypted_bytes = self
            .decrypted_bytes
            .checked_sub(decrypted_bytes)
            .ok_or_else(|| Error::Corrupted("Local byte decrypt allowance exceeded".into()))?;
        Ok(())
    }
}

pub(super) fn validate_scan(value: &pb::LocalValueScan) -> Result<()> {
    let fresh = value.source_fingerprint.is_empty();
    if (fresh
        && (value.next_page != 0
            || value.page_count != 0
            || !value.pending_hash.is_empty()
            || !value.hash_stack.is_empty()
            || value.complete))
        || (!fresh
            && (value.source_fingerprint.len() != 32
                || value.page_count == 0
                || value.page_count > MANIFEST_PAGE_MAX_COUNT as u64
                || value.next_page > value.page_count
                || (value.next_page == 0
                    && (!value.pending_hash.is_empty() || !value.hash_stack.is_empty()))
                || (value.next_page > 0
                    && (value.pending_hash.len() != 32
                        || value.hash_stack.len() != (value.next_page - 1).count_ones() as usize))
                || value.hash_stack.iter().any(|hash| hash.len() != 32)
                || value.complete != (value.next_page == value.page_count)))
    {
        return Err(Error::Corrupted("Invalid local value byte cursor".into()));
    }
    Ok(())
}

impl WireValue for pb::LocalValueScan {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        validate_scan(self)?;
        Ok(self.encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value = crate::core::wire::decode_message(bytes)?;
        validate_scan(&value)?;
        Ok(value)
    }
}

fn scan_page(scan: &mut pb::LocalValueScan, bytes: &[u8]) -> Result<()> {
    scan_page_mode(scan, bytes, blake3::hazmat::Mode::Hash)
}

pub(super) fn scan_page_mode(
    scan: &mut pb::LocalValueScan,
    bytes: &[u8],
    mode: blake3::hazmat::Mode<'_>,
) -> Result<()> {
    scan_subtree_parts(
        &mut scan.next_page,
        &mut scan.pending_hash,
        &mut scan.hash_stack,
        bytes,
        LOCAL_VALUE_PAGE_BYTES as u64,
        mode,
    )
}

pub(super) fn scan_subtree_parts(
    ordinal: &mut u64,
    pending: &mut Vec<u8>,
    stack: &mut Vec<Vec<u8>>,
    bytes: &[u8],
    subtree_bytes: u64,
    mode: blake3::hazmat::Mode<'_>,
) -> Result<()> {
    use blake3::hazmat::{HasherExt, Mode, merge_subtrees_non_root};
    if *ordinal != 0 {
        let mut carry = crate::core::helpers::try_bytes_into(pending)?;
        let mut count = *ordinal;
        while count & 1 == 0 {
            let left = stack
                .pop()
                .ok_or_else(|| Error::Corrupted("Local value hash stack underflow".into()))?;
            carry = merge_subtrees_non_root(
                &crate::core::helpers::try_bytes_into(&left)?,
                &carry,
                mode,
            );
            count >>= 1;
        }
        stack.push(carry.to_vec());
    }
    let mut hasher = match mode {
        Mode::Hash => blake3::Hasher::new(),
        Mode::KeyedHash(key) => blake3::Hasher::new_keyed(key),
        Mode::DeriveKeyMaterial(context) => blake3::Hasher::new_from_context_key(context),
    };
    *pending = hasher
        .set_input_offset(*ordinal * subtree_bytes)
        .update(bytes)
        .finalize_non_root()
        .to_vec();
    *ordinal += 1;
    Ok(())
}

fn scan_hash(scan: &pb::LocalValueScan) -> Result<blake3::Hash> {
    scan_hash_mode(scan, blake3::hazmat::Mode::Hash)
}

pub(super) fn scan_hash_mode(
    scan: &pb::LocalValueScan,
    mode: blake3::hazmat::Mode<'_>,
) -> Result<blake3::Hash> {
    scan_hash_parts(&scan.pending_hash, &scan.hash_stack, mode)
}

pub(super) fn scan_hash_parts(
    pending: &[u8],
    stack: &[Vec<u8>],
    mode: blake3::hazmat::Mode<'_>,
) -> Result<blake3::Hash> {
    use blake3::hazmat::{merge_subtrees_non_root, merge_subtrees_root};
    let mut right = crate::core::helpers::try_bytes_into(pending)?;
    for (index, left) in stack.iter().enumerate().rev() {
        let left = crate::core::helpers::try_bytes_into(left)?;
        if index == 0 {
            return Ok(merge_subtrees_root(&left, &right, mode));
        }
        right = merge_subtrees_non_root(&left, &right, mode);
    }
    Err(Error::Corrupted("Missing local value hash root".into()))
}

pub(super) fn source_fingerprint(
    tx: &(impl TxRead + ?Sized),
    table: Table,
    key: &[u8],
    sealed: &[u8],
) -> [u8; 32] {
    let mut identity = table.name().as_bytes().to_vec();
    identity.push(0);
    identity.extend_from_slice(&crate::core::helpers::length_u32be(key.len()));
    identity.extend_from_slice(key);
    identity.extend_from_slice(sealed);
    tx.crypto().lookup(
        crate::core::format::labels::LOCAL_VALUE_SCAN_SOURCE,
        &identity,
    )
}

/// Source-fenced positional reads with one authenticated physical page cached.
/// A yielded read returns no partial logical value and still charges its I/O.
pub(in crate::core) struct SourceReader<'a, T: TxRead> {
    tx: &'a T,
    table: Table,
    key: Vec<u8>,
    root: Option<pb::LocalValueManifest>,
    cached: Option<(u64, Zeroizing<Vec<u8>>)>,
    length_bytes: u64,
    fingerprint: [u8; 32],
    budget: &'a mut ByteBudget,
}

// Only a caller bound to one unchanged source in one transaction may reuse this.
// A new transaction must reopen/authenticate its root through open_scan.
pub(super) struct SourceCache {
    table: Table,
    key: Vec<u8>,
    root: Option<pb::LocalValueManifest>,
    cached: Option<(u64, Zeroizing<Vec<u8>>)>,
    length_bytes: u64,
    fingerprint: [u8; 32],
}

pub(super) enum OpenSource<'a, T: TxRead> {
    Yield,
    Missing,
    Present(SourceReader<'a, T>),
}

/// Distinguish absence under the same transaction, then authenticate/cache the
/// actual root once for every nested phase sharing this reader and allowance.
pub(super) fn open_optional<'a, T: TxRead>(
    tx: &'a T,
    table: Table,
    key: &[u8],
    budget: &'a mut ByteBudget,
) -> Result<OpenSource<'a, T>> {
    if !budget.can_read() {
        return Ok(OpenSource::Yield);
    }
    if tx.get_raw_prefix(table, key, 1)?.is_none() {
        return Ok(OpenSource::Missing);
    }
    Ok(
        match SourceReader::open_scan(tx, table, key, &[], budget)? {
            Some(reader) => OpenSource::Present(reader),
            None => OpenSource::Yield,
        },
    )
}

impl<'a, T: TxRead> SourceReader<'a, T> {
    pub(super) fn table(&self) -> Table {
        self.table
    }

    pub(super) fn entry_source(
        &mut self,
        key: &[u8],
    ) -> Result<Option<(crate::core::index::SegmentRef, crate::core::index::KeyEpoch)>> {
        let maximum = super::entry_sources::MAX_READ_BYTES;
        if self.budget.returned_bytes < maximum || self.budget.decrypted_bytes < maximum {
            return Ok(None);
        }
        let (source, bytes) = super::entry_sources::resolve(self.tx, key)?;
        self.budget.charge(bytes, bytes - 32)?;
        Ok(Some(source))
    }

    /// The transaction this reader reads through.
    pub(super) fn tx(&self) -> &'a T {
        self.tx
    }

    pub(super) fn version_file(&self) -> crate::core::wire::VersionFile<'_> {
        self.tx.crypto().version_file()
    }

    pub(super) fn resume(tx: &'a T, cache: SourceCache, budget: &'a mut ByteBudget) -> Self {
        Self {
            tx,
            table: cache.table,
            key: cache.key,
            root: cache.root,
            cached: cache.cached,
            length_bytes: cache.length_bytes,
            fingerprint: cache.fingerprint,
            budget,
        }
    }

    pub(super) fn suspend(self) -> SourceCache {
        SourceCache {
            table: self.table,
            key: self.key,
            root: self.root,
            cached: self.cached,
            length_bytes: self.length_bytes,
            fingerprint: self.fingerprint,
        }
    }

    pub(super) fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }
    pub(super) fn open(
        tx: &'a T,
        table: Table,
        key: &[u8],
        fingerprint: &[u8],
        budget: &'a mut ByteBudget,
    ) -> Result<Option<Self>> {
        if fingerprint.len() != 32 {
            return Err(Error::Corrupted("Invalid original source fence".into()));
        }
        Self::open_scan(tx, table, key, fingerprint, budget)
    }

    pub(super) fn open_scan(
        tx: &'a T,
        table: Table,
        key: &[u8],
        fingerprint: &[u8],
        budget: &'a mut ByteBudget,
    ) -> Result<Option<Self>> {
        Self::open_root(tx, table, key, fingerprint, budget, false, false)
    }

    pub(in crate::core) fn open_activation_scan(
        tx: &'a T,
        table: Table,
        key: &[u8],
        fingerprint: &[u8],
        budget: &'a mut ByteBudget,
    ) -> Result<Option<Self>> {
        Self::open_root(tx, table, key, fingerprint, budget, true, false)
    }

    // A replacement owns its private destination. Canonical root commitments
    // survive independent replay resealing; ordinary original proofs above
    // retain their exact physical-root fence.
    pub(super) fn open_replacement_scan(
        tx: &'a T,
        table: Table,
        key: &[u8],
        fingerprint: &[u8],
        budget: &'a mut ByteBudget,
    ) -> Result<Option<Self>> {
        Self::open_root(tx, table, key, fingerprint, budget, true, true)
    }

    fn open_root(
        tx: &'a T,
        table: Table,
        key: &[u8],
        fingerprint: &[u8],
        budget: &'a mut ByteBudget,
        allow_small_root: bool,
        canonical_root: bool,
    ) -> Result<Option<Self>> {
        if allow_small_root {
            let length = tx
                .raw_value_length(table, key, LOCAL_VALUE_PAGE_BYTES + 128)?
                .ok_or_else(|| Error::Corrupted("Original byte source is missing".into()))?;
            if length > LOCAL_VALUE_PAGE_BYTES + 128 {
                return Err(Error::Corrupted(
                    "Original root exceeds its physical limit".into(),
                ));
            }
            if length > budget.returned_bytes || length > budget.decrypted_bytes {
                return Ok(None);
            }
        } else if !budget.can_read() {
            return Ok(None);
        }
        let sealed = tx
            .get_raw_bounded(table, key, LOCAL_VALUE_PAGE_BYTES + 128)?
            .ok_or_else(|| Error::Corrupted("Original byte source is missing".into()))?;
        Self::decode_root(tx, table, key, &sealed, fingerprint, budget, canonical_root)
    }

    /// Borrow an already located native root without reopening its writer table.
    pub(super) fn open_borrowed(
        tx: &'a T,
        table: Table,
        key: &[u8],
        sealed: &[u8],
        budget: &'a mut ByteBudget,
    ) -> Result<Option<Self>> {
        if sealed.len() > LOCAL_VALUE_PAGE_BYTES + 128 {
            return Err(Error::Corrupted(
                "Original root exceeds its physical limit".into(),
            ));
        }
        if sealed.len() > budget.returned_bytes || sealed.len() > budget.decrypted_bytes {
            return Ok(None);
        }
        crate::core::work_metrics::metadata_value(sealed.len());
        Self::decode_root(tx, table, key, sealed, &[], budget, false)
    }

    fn decode_root(
        tx: &'a T,
        table: Table,
        key: &[u8],
        sealed: &[u8],
        fingerprint: &[u8],
        budget: &'a mut ByteBudget,
        canonical_root: bool,
    ) -> Result<Option<Self>> {
        let physical = source_fingerprint(tx, table, key, sealed);
        if !canonical_root && !fingerprint.is_empty() && physical != fingerprint {
            return Err(Error::Corrupted("Original byte source changed".into()));
        }
        let root = manifest(tx, table, key, sealed)?;
        budget.charge(
            sealed.len(),
            sealed.len() - if root.is_some() { PREFIX.len() } else { 0 },
        )?;
        let (length_bytes, cached) = if let Some(root) = &root {
            (root.length_bytes, None)
        } else {
            let bytes = tx.crypto().open(table.name(), key, sealed)?;
            (bytes.len() as u64, Some((0, bytes)))
        };
        let observed = if canonical_root {
            replacement_fingerprint(
                tx,
                table,
                key,
                root.as_ref(),
                cached.as_ref().map_or(&[], |(_, bytes)| bytes.as_slice()),
            )
        } else {
            physical
        };
        if canonical_root && !fingerprint.is_empty() && observed != fingerprint {
            return Err(Error::Corrupted("Replacement source changed".into()));
        }
        Ok(Some(Self {
            tx,
            table,
            key: key.to_vec(),
            root,
            cached,
            length_bytes,
            fingerprint: observed,
            budget,
        }))
    }

    pub(super) fn length_bytes(&self) -> u64 {
        self.length_bytes
    }

    pub(super) fn prepare_scan(&self, scan: &mut pb::LocalValueScan) -> Result<()> {
        validate_scan(scan)?;
        let count = self
            .root
            .as_ref()
            .map_or(1, |root| root.page_hashes.len() as u64);
        if (!scan.source_fingerprint.is_empty() && scan.source_fingerprint != self.fingerprint)
            || (scan.page_count != 0 && scan.page_count != count)
        {
            return Err(Error::Corrupted("Original raw scan source changed".into()));
        }
        scan.source_fingerprint = self.fingerprint.to_vec();
        scan.page_count = count;
        Ok(())
    }

    /// Consume each physical page once through the shared reader/cache. The
    /// callback sees authenticated exact bytes before that page advances.
    pub(in crate::core) fn advance_raw(
        &mut self,
        scan: &mut pb::LocalValueScan,
        mut consume: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<bool> {
        self.prepare_scan(scan)?;
        while scan.next_page < scan.page_count {
            let offset = scan.next_page * LOCAL_VALUE_PAGE_BYTES as u64;
            let length = (self.length_bytes - offset).min(LOCAL_VALUE_PAGE_BYTES as u64) as usize;
            let Some(bytes) = self.read(offset, length)? else {
                return Ok(false);
            };
            consume(offset, &bytes)?;
            if self.root.is_some() && scan.page_count > 1 {
                scan_page(scan, &bytes)?;
            } else {
                scan.pending_hash = blake3::hash(&bytes).as_bytes().to_vec();
                scan.next_page = 1;
            }
        }
        if let Some(root) = &self.root {
            let hash = if scan.page_count == 1 {
                blake3::Hash::from_bytes(crate::core::helpers::try_bytes_into(&scan.pending_hash)?)
            } else {
                scan_hash(scan)?
            };
            if hash.as_bytes().as_slice() != root.content_hash {
                return Err(Error::Corrupted(
                    "Local value content digest mismatch".into(),
                ));
            }
        }
        scan.complete = true;
        validate_scan(scan)?;
        Ok(true)
    }

    pub(super) fn read(
        &mut self,
        offset_bytes: u64,
        length_bytes: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if length_bytes > LOCAL_VALUE_PAGE_BYTES
            || offset_bytes
                .checked_add(length_bytes as u64)
                .is_none_or(|end| end > self.length_bytes)
        {
            return Err(Error::Corrupted("Original fragment is out of range".into()));
        }
        let mut output = Zeroizing::new(Vec::with_capacity(length_bytes));
        while output.len() < length_bytes {
            let position = offset_bytes + output.len() as u64;
            let ordinal = position / LOCAL_VALUE_PAGE_BYTES as u64;
            if self
                .cached
                .as_ref()
                .is_none_or(|(cached, _)| *cached != ordinal)
            {
                if !self.budget.can_read() {
                    return Ok(None);
                }
                let root = self
                    .root
                    .as_ref()
                    .ok_or_else(|| Error::Corrupted("Invalid inline fragment position".into()))?;
                let bytes = page_budgeted(
                    self.tx,
                    self.table,
                    &self.key,
                    root,
                    ordinal as usize,
                    Some(self.budget),
                )?;
                self.cached = Some((ordinal, bytes));
            }
            let bytes = &self
                .cached
                .as_ref()
                .ok_or_else(|| Error::Corrupted("Missing original fragment page".into()))?
                .1;
            let start = (position % LOCAL_VALUE_PAGE_BYTES as u64) as usize;
            let count = (length_bytes - output.len()).min(bytes.len() - start);
            output.extend_from_slice(&bytes[start..start + count]);
        }
        Ok(Some(output))
    }
}

pub(super) fn canonical_source_fingerprint(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    sealed: &[u8],
) -> Result<[u8; 32]> {
    if let Some(root) = manifest(tx, table, key, sealed)? {
        Ok(replacement_fingerprint(tx, table, key, Some(&root), &[]))
    } else {
        let inline = tx.crypto().open(table.name(), key, sealed)?;
        Ok(replacement_fingerprint(tx, table, key, None, &inline))
    }
}

fn replacement_fingerprint(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    root: Option<&pb::LocalValueManifest>,
    inline: &[u8],
) -> [u8; 32] {
    let mut identity = table.name().as_bytes().to_vec();
    identity.push(0);
    identity.extend_from_slice(&crate::core::helpers::length_u32be(key.len()));
    identity.extend_from_slice(key);
    identity.push(u8::from(root.is_some()));
    identity.extend_from_slice(&root.map_or_else(|| inline.to_vec(), Message::encode_to_vec));
    tx.crypto().lookup(
        crate::core::format::labels::LOCAL_VALUE_REPLACEMENT_SOURCE,
        &identity,
    )
}

/// Authenticate exact original pages without retaining the decoded original.
/// A completed byte cursor still requires semantic/source/identity validation.
/// Cursor changes are returned only on success, including a budgeted yield.
#[cfg(test)]
pub(super) fn advance_scan(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    scan: &mut pb::LocalValueScan,
    budget: &mut ByteBudget,
) -> Result<bool> {
    validate_scan(scan)?;
    let Some(mut reader) =
        SourceReader::open_scan(tx, table, key, &scan.source_fingerprint, budget)?
    else {
        return Ok(false);
    };
    let mut next = scan.clone();
    let complete = reader.advance_raw(&mut next, |_, _| Ok(()))?;
    *scan = next;
    Ok(complete)
}

fn original_table(table: Table) -> bool {
    matches!(
        table,
        Table::Entries
            | Table::Versions
            | Table::UnpublishedVersions
            | Table::Retirements
            | Table::RetirementCancels
            | Table::RetirementRejected
            | Table::CheckpointMergedOriginals
    )
}

fn root_domain(table: Table) -> String {
    format!("{}/paged-value", table.name())
}

fn page_key(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    hash: &[u8],
    ordinal: usize,
) -> Result<[u8; 68]> {
    let mut identity = table.name().as_bytes().to_vec();
    identity.push(0);
    identity.extend_from_slice(key);
    let mut output = [0; 68];
    output[..32].copy_from_slice(
        &tx.crypto()
            .lookup(crate::core::format::labels::LOCAL_VALUE_OWNER, &identity),
    );
    output[32..64].copy_from_slice(
        &tx.crypto()
            .lookup(crate::core::format::labels::LOCAL_VALUE_GENERATION, hash),
    );
    output[64..].copy_from_slice(
        &u32::try_from(ordinal)
            .map_err(|_| Error::Corrupted("Local value page ordinal overflow".into()))?
            .to_be_bytes(),
    );
    Ok(output)
}

impl WireValue for pb::LocalValueManifest {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        validate(self)?;
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value = crate::core::wire::decode_message(bytes)?;
        validate(&value)?;
        Ok(value)
    }
}

fn validate(value: &pb::LocalValueManifest) -> Result<()> {
    let count = value.length_bytes.div_ceil(LOCAL_VALUE_PAGE_BYTES as u64);
    if (if value.single_page_source {
        value.length_bytes <= ORIGINAL_INLINE_MAX_BYTES as u64
            || value.length_bytes > LOCAL_VALUE_PAGE_BYTES as u64
    } else {
        value.length_bytes <= LOCAL_VALUE_PAGE_BYTES as u64
    }) || value.content_hash.len() != 32
        || count != value.page_hashes.len() as u64
        || count > MANIFEST_PAGE_MAX_COUNT as u64
        || value.page_hashes.iter().any(|hash| hash.len() != 32)
    {
        return Err(Error::Corrupted("Invalid local value manifest".into()));
    }
    Ok(())
}

fn manifest(
    tx: &(impl TxRead + ?Sized),
    table: Table,
    key: &[u8],
    sealed: &[u8],
) -> Result<Option<pb::LocalValueManifest>> {
    let Some(ciphertext) = sealed.strip_prefix(PREFIX) else {
        return Ok(None);
    };
    if sealed.len() > LOCAL_VALUE_PAGE_BYTES + 128 {
        return Err(Error::Corrupted(
            "Local value manifest exceeds its limit".into(),
        ));
    }
    let bytes = tx.crypto().open(&root_domain(table), key, ciphertext)?;
    let root = pb::LocalValueManifest::decode_wire(&bytes)?;
    if root.single_page_source && !original_table(table) {
        return Err(Error::Corrupted(
            "Single-page source root in a non-source table".into(),
        ));
    }
    Ok(Some(root))
}

fn page(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    root: &pb::LocalValueManifest,
    ordinal: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    page_budgeted(tx, table, key, root, ordinal, None)
}

fn page_budgeted(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    root: &pb::LocalValueManifest,
    ordinal: usize,
    budget: Option<&mut ByteBudget>,
) -> Result<Zeroizing<Vec<u8>>> {
    let expected = root
        .page_hashes
        .get(ordinal)
        .ok_or_else(|| Error::Corrupted("Local value page is out of range".into()))?;
    let page_key = page_key(tx, table, key, &root.content_hash, ordinal)?;
    let sealed = tx
        .get_raw_bounded(
            Table::LocalValuePages,
            &page_key,
            LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        .ok_or_else(|| Error::Corrupted("Local value page is missing".into()))?;
    // Enforce the physical limit before decoding an injected oversized frame.
    if sealed.len() > LOCAL_VALUE_PAGE_BYTES + 128 {
        return Err(Error::Corrupted(
            "Local value page exceeds its limit".into(),
        ));
    }
    if let Some(budget) = budget {
        budget.charge(sealed.len(), sealed.len())?;
    }
    let bytes = tx
        .crypto()
        .open(Table::LocalValuePages.name(), &page_key, &sealed)?;
    let offset = ordinal as u64 * LOCAL_VALUE_PAGE_BYTES as u64;
    let length = (root.length_bytes - offset).min(LOCAL_VALUE_PAGE_BYTES as u64) as usize;
    if bytes.len() != length || blake3::hash(&bytes).as_bytes().as_slice() != expected {
        return Err(Error::Corrupted(
            "Local value page digest or length mismatch".into(),
        ));
    }
    Ok(bytes)
}

/// Full typed readers reconstruct a related value. This is intentionally not a
/// complete maintenance byte budget; bounded consumers must use page reads.
pub(in crate::core) fn read(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    read_bounded(tx, table, key, sealed, usize::MAX)
}

/// Full logical point-read charge, including all page frames. Callers may
/// inspect a bounded native root before deciding whether the full read fits.
pub(in crate::core) fn physical_read_cost(
    tx: &(impl TxRead + ?Sized),
    table: Table,
    key: &[u8],
    sealed: &[u8],
) -> Result<usize> {
    if sealed.len() > LOCAL_VALUE_PAGE_BYTES + 128 {
        return Err(Error::Corrupted(
            "Local value root exceeds its physical limit".into(),
        ));
    }
    let Some(root) = manifest(tx, table, key, sealed)? else {
        return Ok(sealed.len());
    };
    usize::try_from(root.length_bytes)
        .ok()
        .and_then(|length| {
            root.page_hashes
                .len()
                .checked_mul(128)
                .and_then(|frames| length.checked_add(frames))
        })
        .and_then(|pages| pages.checked_add(sealed.len()))
        .ok_or_else(|| Error::Corrupted("Logical point-read byte charge overflow".into()))
}

pub(super) fn read_bounded(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    sealed: &[u8],
    maximum_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let Some(root) = manifest(tx, table, key, sealed)? else {
        let mut bytes = tx.crypto().open(table.name(), key, sealed)?;
        if table == Table::IndexEvents
            && let Some(original) = super::event_originals::resolve(tx, key, &bytes)?
        {
            bytes = Zeroizing::new(original);
        }
        if bytes.len() > maximum_bytes {
            return Err(Error::Corrupted(
                "Logical metadata value exceeds its reader budget".into(),
            ));
        }
        return Ok(bytes);
    };
    let length = usize::try_from(root.length_bytes)
        .map_err(|_| Error::Corrupted("Local value length overflow".into()))?;
    if length > maximum_bytes {
        return Err(Error::Corrupted(
            "Logical metadata value exceeds its reader budget".into(),
        ));
    }
    // A forged but parseable length must not reserve the entire value before
    // even the first required page has authenticated successfully.
    let mut output = Zeroizing::new(Vec::new());
    for ordinal in 0..root.page_hashes.len() {
        output.extend_from_slice(&page(tx, table, key, &root, ordinal)?);
    }
    if output.len() != length {
        return Err(Error::Corrupted("Local value length mismatch".into()));
    }
    if blake3::hash(&output).as_bytes().as_slice() != root.content_hash {
        return Err(Error::Corrupted(
            "Local value content digest mismatch".into(),
        ));
    }
    Ok(output)
}

/// Authenticate every old page before any replacement/deletion mutation. Page
/// roots are small and bounded; old key lists do not retain original bodies.
pub(super) fn owned_pages(tx: &impl TxRead, table: Table, key: &[u8]) -> Result<Vec<[u8; 68]>> {
    if matches!(
        table,
        Table::LocalValuePages
            | Table::Segments
            | Table::SegmentMeta
            | Table::SegmentHashes
            | Table::SeenFrontier
            | Table::Unpublished
            | Table::StoreMarks
            | Table::PackLocators
            | Table::UnitIndex
            | Table::StorePacks
            | Table::ContentMarks
            | Table::SegVersions
            | Table::ContentStores
            | Table::AuthorIndex
            | Table::CarriedPages
    ) || (table == Table::Settings && key == b"schema")
    {
        return Ok(Vec::new());
    }
    if tx.get_raw_prefix(table, key, PREFIX.len())?.as_deref() != Some(PREFIX) {
        return Ok(Vec::new());
    }
    let sealed = tx
        .get_raw_bounded(table, key, LOCAL_VALUE_PAGE_BYTES + 128)?
        .ok_or_else(|| Error::Corrupted("Local value root disappeared".into()))?;
    let Some(root) = manifest(tx, table, key, &sealed)? else {
        return Ok(Vec::new());
    };
    let mut hasher = blake3::Hasher::new();
    let mut keys = Vec::with_capacity(root.page_hashes.len());
    for ordinal in 0..root.page_hashes.len() {
        hasher.update(&page(tx, table, key, &root, ordinal)?);
        keys.push(page_key(tx, table, key, &root.content_hash, ordinal)?);
    }
    if hasher.finalize().as_bytes().as_slice() != root.content_hash {
        return Err(Error::Corrupted(
            "Local value content digest mismatch".into(),
        ));
    }
    Ok(keys)
}

pub(super) fn write(tx: &WriteTx<'_>, table: Table, key: &[u8], bytes: &[u8]) -> Result<()> {
    if let Some(length) = tx.raw_value_length(table, key, LOCAL_VALUE_PAGE_BYTES + 128)? {
        // The canonical inline header needs at most 33 bytes; its final tag
        // needs 16. Changed progress rows must not require a full old-value
        // read just to discover they differ. A possible match is always opened
        // and compared byte for byte before skipping the write.
        let prefix = tx
            .get_raw_prefix(table, key, 33)?
            .ok_or_else(|| Error::Corrupted("Local value disappeared".into()))?;
        let differs = if prefix.starts_with(PREFIX) {
            false
        } else {
            let suffix = tx
                .raw_value_suffix(table, key, 16)?
                .ok_or_else(|| Error::Corrupted("Local value disappeared".into()))?;
            tx.crypto()
                .differs_from_probe(table.name(), key, bytes, &prefix, &suffix, length)?
        };
        if !differs {
            let sealed = tx
                .get_raw(table, key)?
                .ok_or_else(|| Error::Corrupted("Local value disappeared".into()))?;
            let possible_match = manifest(tx, table, key, &sealed)?.is_none_or(|root| {
                root.length_bytes == bytes.len() as u64
                    && root.content_hash == blake3::hash(bytes).as_bytes()
            });
            if possible_match && read(tx, table, key, &sealed)?.as_slice() == bytes {
                return Ok(());
            }
        }
    }
    let old = owned_pages(tx, table, key)?;
    let inline_max_bytes = if original_table(table) {
        ORIGINAL_INLINE_MAX_BYTES
    } else {
        LOCAL_VALUE_PAGE_BYTES
    };
    if bytes.len() <= inline_max_bytes {
        let sealed = tx.crypto().seal(table.name(), key, bytes)?;
        tx.insert_raw(table, key, &sealed)?;
        for page in old {
            tx.delete_raw(Table::LocalValuePages, &page)?;
        }
        return Ok(());
    }
    let root = pb::LocalValueManifest {
        single_page_source: bytes.len() <= LOCAL_VALUE_PAGE_BYTES,
        length_bytes: bytes.len() as u64,
        content_hash: blake3::hash(bytes).as_bytes().to_vec(),
        page_hashes: bytes
            .chunks(LOCAL_VALUE_PAGE_BYTES)
            .map(|chunk| blake3::hash(chunk).as_bytes().to_vec())
            .collect(),
    };
    let encoded = root.encode_wire()?;
    let mut sealed_root = PREFIX.to_vec();
    sealed_root.extend_from_slice(&tx.crypto().seal(&root_domain(table), key, &encoded)?);
    // Complete fallible validation/sealing before the first row changes.
    let mut pages = Vec::with_capacity(root.page_hashes.len());
    for (ordinal, chunk) in bytes.chunks(LOCAL_VALUE_PAGE_BYTES).enumerate() {
        let page_key = page_key(tx, table, key, &root.content_hash, ordinal)?;
        // A new private union starts without its optional root, while the
        // frozen baseline already contains previous permanent carrier pages.
        // Preserve those exact frames when the authenticated content agrees.
        if table == Table::CheckpointMergedOriginals {
            if let Some(existing) = tx.get_raw_bounded(
                Table::LocalValuePages,
                &page_key,
                LOCAL_VALUE_PAGE_BYTES + 128,
            )? {
                if tx
                    .crypto()
                    .open(Table::LocalValuePages.name(), &page_key, &existing)?
                    .as_slice()
                    != chunk
                {
                    return Err(Error::Corrupted(
                        "Frozen merged original page differs".into(),
                    ));
                }
                continue;
            }
        }
        pages.push((
            page_key,
            tx.crypto()
                .seal(Table::LocalValuePages.name(), &page_key, chunk)?,
        ));
    }
    for (page_key, ciphertext) in &pages {
        tx.insert_raw(Table::LocalValuePages, page_key, ciphertext)?;
    }
    tx.insert_raw(table, key, &sealed_root)?;
    let generation = tx.crypto().lookup(
        crate::core::format::labels::LOCAL_VALUE_GENERATION,
        &root.content_hash,
    );
    for page_key in old {
        if page_key[32..64] != generation {
            tx.delete_raw(Table::LocalValuePages, &page_key)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::metadata_store::MetadataStore;

    fn store(path: &std::path::Path) -> Result<MetadataStore> {
        let mut store = MetadataStore::create(path)?;
        store.unlock(&[7; 32], false)?;
        Ok(store)
    }

    #[test]
    fn equal_values_keep_exact_encrypted_roots_and_pages() -> Result<()> {
        for (table, length) in [
            (Table::Settings, 0),
            (Table::Settings, 127),
            (Table::Versions, ORIGINAL_INLINE_MAX_BYTES + 1),
            (Table::Settings, 2 * LOCAL_VALUE_PAGE_BYTES + 17),
        ] {
            let root = tempfile::tempdir()?;
            let store = store(&root.path().join("metadata.redb"))?;
            let bytes = vec![42; length];
            let tx = store.write()?;
            write(&tx, table, b"same", &bytes)?;
            tx.commit()?;
            let before = store.read()?;
            let encrypted_root = before.get_raw(table, b"same")?.ok_or(Error::Aborted)?;
            let encrypted_pages =
                before.range_raw(Table::LocalValuePages, &[], None, usize::MAX)?;
            drop(before);
            let tx = store.write()?;
            write(&tx, table, b"same", &bytes)?;
            assert_eq!(tx.get_raw(table, b"same")?, Some(encrypted_root.clone()));
            assert_eq!(
                tx.range_raw(Table::LocalValuePages, &[], None, usize::MAX)?,
                encrypted_pages
            );
            tx.commit()?;
            let after = store.read()?;
            assert_eq!(after.get_raw(table, b"same")?, Some(encrypted_root));
            assert_eq!(
                read(
                    &after,
                    table,
                    b"same",
                    &after.get_raw(table, b"same")?.ok_or(Error::Aborted)?
                )?
                .as_slice(),
                bytes
            );
            drop(after);
            let tx = store.write()?;
            let changed = vec![43; length + 1];
            write(&tx, table, b"same", &changed)?;
            tx.commit()?;
            let after = store.read()?;
            assert_eq!(
                read(
                    &after,
                    table,
                    b"same",
                    &after.get_raw(table, b"same")?.ok_or(Error::Aborted)?
                )?
                .as_slice(),
                changed
            );
            assert_eq!(
                after.row_count(Table::LocalValuePages)?,
                owned_pages(&after, table, b"same")?.len() as u64
            );
        }
        Ok(())
    }

    #[test]
    fn local_value_scan_resumes_exact_hash_across_reopen_without_original_scratch() -> Result<()> {
        for length in [
            0,
            1,
            1024 + 17,
            LOCAL_VALUE_PAGE_BYTES,
            LOCAL_VALUE_PAGE_BYTES + 1,
            2 * LOCAL_VALUE_PAGE_BYTES,
            3 * LOCAL_VALUE_PAGE_BYTES + 17,
            4 * LOCAL_VALUE_PAGE_BYTES,
            5 * LOCAL_VALUE_PAGE_BYTES + 1025,
            9 * LOCAL_VALUE_PAGE_BYTES + 3,
        ] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("metadata.redb");
            let data: Vec<_> = (0..length).map(|i| (i % 251) as u8).collect();
            let initial = store(&path)?;
            let tx = initial.write()?;
            write(&tx, Table::Settings, b"original", &data)?;
            tx.put_sealed(Table::Settings, b"cursor", &pb::LocalValueScan::default())?;
            tx.commit()?;
            drop(initial);
            let mut completed = false;
            for _ in 0..10 {
                // The only continuation state survives the real database close.
                let mut reopened = MetadataStore::open(&path)?;
                reopened.unlock(&[7; 32], false)?;
                let tx = reopened.write()?;
                let mut scan: pb::LocalValueScan = tx
                    .get_sealed(Table::Settings, b"cursor")?
                    .ok_or_else(|| Error::Corrupted("Missing test cursor".into()))?;
                let before = scan.next_page;
                let finished = advance_scan(
                    &tx,
                    Table::Settings,
                    b"original",
                    &mut scan,
                    &mut ByteBudget::default(),
                )?;
                assert!(scan.next_page > before);
                assert!(scan.encode_wire()?.len() < 1024);
                if finished {
                    if length > LOCAL_VALUE_PAGE_BYTES {
                        assert_eq!(scan_hash(&scan)?, blake3::hash(&data));
                    } else {
                        assert_eq!(scan.pending_hash, blake3::hash(&data).as_bytes());
                    }
                    let saved = scan.clone();
                    assert!(advance_scan(
                        &tx,
                        Table::Settings,
                        b"original",
                        &mut scan,
                        &mut ByteBudget::default(),
                    )?);
                    assert_eq!(scan, saved);
                }
                tx.put_sealed(Table::Settings, b"cursor", &scan)?;
                tx.commit()?;
                if finished {
                    completed = true;
                    break;
                }
            }
            assert!(completed, "Byte scan must make bounded forward progress");
        }
        Ok(())
    }

    #[test]
    fn local_value_scan_fences_sources_and_late_faults_without_advancing_cursor() -> Result<()> {
        for mode in [
            "missing", "tag", "digest", "hash", "source", "owner", "table",
        ] {
            let directory = tempfile::tempdir()?;
            let store = store(&directory.path().join("metadata.redb"))?;
            let tx = store.write()?;
            write(
                &tx,
                Table::Settings,
                b"original",
                &vec![11; 5 * LOCAL_VALUE_PAGE_BYTES + 17],
            )?;
            tx.commit()?;
            let tx = store.write()?;
            let mut scan = pb::LocalValueScan::default();
            assert!(!advance_scan(
                &tx,
                Table::Settings,
                b"original",
                &mut scan,
                &mut ByteBudget::default()
            )?);
            assert_eq!(scan.next_page, 3);
            tx.put_sealed(Table::Settings, b"cursor", &scan)?;
            tx.commit()?;
            let tx = store.write()?;
            let root_bytes = tx.get_raw(Table::Settings, b"original")?.unwrap();
            let root = manifest(&tx, Table::Settings, b"original", &root_bytes)?.unwrap();
            let last = page_key(&tx, Table::Settings, b"original", &root.content_hash, 5)?;
            let saved_page = tx.get_raw(Table::LocalValuePages, &last)?.unwrap();
            let mut table = Table::Settings;
            let mut key = b"original".as_slice();
            match mode {
                "missing" => tx.delete_raw(Table::LocalValuePages, &last)?,
                "tag" => {
                    let mut altered = saved_page;
                    *altered.last_mut().unwrap() ^= 1;
                    tx.insert_raw(Table::LocalValuePages, &last, &altered)?;
                }
                "digest" => {
                    let altered =
                        tx.crypto()
                            .seal(Table::LocalValuePages.name(), &last, &[12; 17])?;
                    tx.insert_raw(Table::LocalValuePages, &last, &altered)?;
                }
                "hash" => scan.pending_hash[0] ^= 1,
                "source" => write(
                    &tx,
                    Table::Settings,
                    b"original",
                    &vec![12; 5 * LOCAL_VALUE_PAGE_BYTES + 17],
                )?,
                "owner" => {
                    key = b"other";
                    tx.insert_raw(table, key, &root_bytes)?;
                }
                "table" => {
                    table = Table::Versions;
                    tx.insert_raw(table, key, &root_bytes)?;
                }
                _ => unreachable!(),
            }
            let before = scan.clone();
            assert!(
                advance_scan(&tx, table, key, &mut scan, &mut ByteBudget::default()).is_err(),
                "mode={mode}"
            );
            assert_eq!(scan, before);
            // A handled error can commit, but it cannot advance the durable owner.
            tx.commit()?;
            let tx = store.read()?;
            let saved: pb::LocalValueScan = tx.get_sealed(Table::Settings, b"cursor")?.unwrap();
            assert_eq!(saved.next_page, 3);
            assert!(!saved.complete);
        }
        Ok(())
    }

    #[test]
    fn local_value_scan_rejects_invalid_checkpoints_and_yields_before_copy() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = store(&directory.path().join("metadata.redb"))?;
        let tx = store.write()?;
        write(
            &tx,
            Table::Settings,
            b"original",
            &vec![11; LOCAL_VALUE_PAGE_BYTES + 17],
        )?;
        let mut scan = pb::LocalValueScan::default();
        let mut budget = ByteBudget {
            returned_bytes: 0,
            decrypted_bytes: 0,
        };
        assert!(!advance_scan(
            &tx,
            Table::Settings,
            b"missing",
            &mut scan,
            &mut budget
        )?);
        assert_eq!(scan, pb::LocalValueScan::default());
        for invalid in [
            pb::LocalValueScan {
                next_page: 1,
                ..Default::default()
            },
            pb::LocalValueScan {
                complete: true,
                ..Default::default()
            },
            pb::LocalValueScan {
                source_fingerprint: vec![0; 31],
                page_count: 2,
                ..Default::default()
            },
            pb::LocalValueScan {
                source_fingerprint: vec![0; 32],
                page_count: 0,
                ..Default::default()
            },
            pb::LocalValueScan {
                source_fingerprint: vec![0; 32],
                page_count: 2,
                next_page: 1,
                pending_hash: vec![0; 31],
                ..Default::default()
            },
            pb::LocalValueScan {
                source_fingerprint: vec![0; 32],
                page_count: 2,
                next_page: 2,
                pending_hash: vec![0; 32],
                complete: true,
                ..Default::default()
            },
            pb::LocalValueScan {
                source_fingerprint: vec![0; 32],
                page_count: 2,
                next_page: 1,
                pending_hash: vec![0; 32],
                complete: true,
                ..Default::default()
            },
        ] {
            assert!(invalid.encode_wire().is_err());
            assert!(pb::LocalValueScan::decode_wire(&invalid.encode_to_vec()).is_err());
        }
        Ok(())
    }

    #[test]
    fn local_value_pages_boundaries_replace_abort_delete_and_old_read_view() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let store = store(&path)?;
        for length in [
            0,
            LOCAL_VALUE_PAGE_BYTES - 1,
            LOCAL_VALUE_PAGE_BYTES,
            LOCAL_VALUE_PAGE_BYTES + 1,
            2 * LOCAL_VALUE_PAGE_BYTES + 17,
        ] {
            let data = vec![11; length];
            let tx = store.write()?;
            write(&tx, Table::Settings, b"large", &data)?;
            tx.commit()?;
            let snapshot = store.read()?;
            let original = snapshot.get_raw(Table::Settings, b"large")?.unwrap();
            assert_eq!(
                &*read(&snapshot, Table::Settings, b"large", &original)?,
                &data
            );
            assert_eq!(
                manifest(&snapshot, Table::Settings, b"large", &original)?.is_some(),
                length > LOCAL_VALUE_PAGE_BYTES
            );
            {
                let tx = store.write()?;
                write(
                    &tx,
                    Table::Settings,
                    b"large",
                    &vec![22; LOCAL_VALUE_PAGE_BYTES + 1],
                )?;
            }
            assert_eq!(
                store.read()?.get_raw(Table::Settings, b"large")?,
                Some(original.clone())
            );
            let tx = store.write()?;
            write(&tx, Table::Settings, b"large", b"small")?;
            tx.commit()?;
            let tx = store.read()?;
            let small = tx.get_raw(Table::Settings, b"large")?.unwrap();
            assert_eq!(&*read(&tx, Table::Settings, b"large", &small)?, b"small");
            assert_eq!(tx.row_count(Table::LocalValuePages)?, 0);
            assert_eq!(
                &*read(&snapshot, Table::Settings, b"large", &original)?,
                &data
            );
            drop(snapshot);
            drop(tx);
        }
        let tx = store.write()?;
        write(
            &tx,
            Table::Settings,
            b"large",
            &vec![33; LOCAL_VALUE_PAGE_BYTES + 1],
        )?;
        tx.commit()?;
        {
            let tx = store.write()?;
            tx.remove_raw(Table::Settings, b"large")?;
        }
        assert_eq!(store.read()?.row_count(Table::LocalValuePages)?, 2);
        let tx = store.write()?;
        tx.remove_raw(Table::Settings, b"large")?;
        tx.commit()?;
        assert!(store.read()?.get_raw(Table::Settings, b"large")?.is_none());
        assert_eq!(store.read()?.row_count(Table::LocalValuePages)?, 0);
        drop(store);
        let mut reopened = MetadataStore::open(&path)?;
        reopened.unlock(&[7; 32], false)?;
        assert_eq!(reopened.read()?.row_count(Table::LocalValuePages)?, 0);
        Ok(())
    }

    #[test]
    fn local_value_pages_late_corruption_blocks_replacement_and_delete_before_mutation()
    -> Result<()> {
        for mode in ["missing", "tag", "oversized"] {
            let root = tempfile::tempdir()?;
            let store = store(&root.path().join("metadata.redb"))?;
            let tx = store.write()?;
            write(
                &tx,
                Table::Settings,
                b"large",
                &vec![11; 2 * LOCAL_VALUE_PAGE_BYTES + 17],
            )?;
            tx.commit()?;
            let tx = store.read()?;
            let original = tx.get_raw(Table::Settings, b"large")?.unwrap();
            let root = manifest(&tx, Table::Settings, b"large", &original)?.unwrap();
            let last_key = page_key(&tx, Table::Settings, b"large", &root.content_hash, 2)?;
            let saved = tx.get_raw(Table::LocalValuePages, &last_key)?.unwrap();
            drop(tx);
            let tx = store.write()?;
            if mode == "missing" {
                tx.remove_raw(Table::LocalValuePages, &last_key)?;
            } else {
                let mut damaged = saved.clone();
                if mode == "tag" {
                    *damaged.last_mut().unwrap() ^= 1;
                } else {
                    damaged.resize(LOCAL_VALUE_PAGE_BYTES + 129, 0);
                }
                tx.put_raw(Table::LocalValuePages, &last_key, &damaged)?;
            }
            assert!(read(&tx, Table::Settings, b"large", &original).is_err());
            assert!(
                write(
                    &tx,
                    Table::Settings,
                    b"large",
                    &vec![44; LOCAL_VALUE_PAGE_BYTES + 1]
                )
                .is_err()
            );
            assert!(tx.remove_raw(Table::Settings, b"large").is_err());
            assert_eq!(
                tx.get_raw(Table::Settings, b"large")?,
                Some(original.clone())
            );
            assert_eq!(
                tx.row_count(Table::LocalValuePages)?,
                if mode == "missing" { 2 } else { 3 }
            );
            tx.commit()?;
            let tx = store.write()?;
            tx.put_raw(Table::LocalValuePages, &last_key, &saved)?;
            tx.commit()?;
            let tx = store.read()?;
            assert_eq!(
                read(&tx, Table::Settings, b"large", &original)?.len(),
                2 * LOCAL_VALUE_PAGE_BYTES + 17
            );
        }
        Ok(())
    }

    #[test]
    fn local_value_pages_bind_owner_generation_ordinal_hash_and_manifest_domain() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = store(&root.path().join("metadata.redb"))?;
        let tx = store.write()?;
        write(
            &tx,
            Table::Settings,
            b"first",
            &vec![11; LOCAL_VALUE_PAGE_BYTES + 17],
        )?;
        write(
            &tx,
            Table::Settings,
            b"second",
            &vec![11; LOCAL_VALUE_PAGE_BYTES + 17],
        )?;
        let first = tx.get_raw(Table::Settings, b"first")?.unwrap();
        let second = tx.get_raw(Table::Settings, b"second")?.unwrap();
        let root = manifest(&tx, Table::Settings, b"first", &first)?.unwrap();
        let other = manifest(&tx, Table::Settings, b"second", &second)?.unwrap();
        assert!(read(&tx, Table::Settings, b"second", &first).is_err());
        assert!(read(&tx, Table::Versions, b"first", &first).is_err());
        let a = page_key(&tx, Table::Settings, b"first", &root.content_hash, 0)?;
        let b = page_key(&tx, Table::Settings, b"second", &other.content_hash, 0)?;
        assert_ne!(a, b);
        assert_ne!(&a[32..64], root.content_hash.as_slice());
        let page_a = tx.get_raw(Table::LocalValuePages, &a)?.unwrap();
        tx.put_raw(Table::LocalValuePages, &b, &page_a)?;
        assert!(read(&tx, Table::Settings, b"second", &second).is_err());
        let mut altered = root.clone();
        altered.page_hashes[0][0] ^= 1;
        let mut encoded = PREFIX.to_vec();
        encoded.extend_from_slice(&tx.crypto().seal(
            &root_domain(Table::Settings),
            b"first",
            &altered.encode_wire()?,
        )?);
        assert!(read(&tx, Table::Settings, b"first", &encoded).is_err());
        for length in [0, LOCAL_VALUE_PAGE_BYTES as u64, u64::MAX] {
            altered = root.clone();
            altered.length_bytes = length;
            assert!(altered.encode_wire().is_err());
        }
        let inline = tx
            .crypto()
            .seal(Table::Settings.name(), b"first", b"inline")?;
        let mut false_root = PREFIX.to_vec();
        false_root.extend_from_slice(&inline);
        assert!(read(&tx, Table::Settings, b"first", &false_root).is_err());
        Ok(())
    }

    #[test]
    fn local_value_pages_never_interpret_a_plain_segment_hash_as_a_manifest() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = store(&directory.path().join("metadata.redb"))?;
        let mut hash = [17; 32];
        hash[..PREFIX.len()].copy_from_slice(PREFIX);
        let tx = store.write()?;
        tx.put_raw(Table::SegmentHashes, &[4; 40], &hash)?;
        tx.commit()?;
        assert_eq!(
            store.read()?.get_raw(Table::SegmentHashes, &[4; 40])?,
            Some(hash.to_vec())
        );
        let tx = store.write()?;
        tx.put_raw(Table::SegmentHashes, &[4; 40], &[18; 32])?;
        tx.commit()?;
        let tx = store.write()?;
        tx.remove_raw(Table::SegmentHashes, &[4; 40])?;
        tx.commit()?;
        assert_eq!(store.read()?.row_count(Table::LocalValuePages)?, 0);
        Ok(())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn unhex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn local_value_pages_public_fixture_uses_production_paging_and_exact_original_bytes()
    -> Result<()> {
        let mut path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/core/vectors/local-value-pages.json");
        if let Some(destination) = std::env::var_os("CIPHERFS_WRITE_LOCAL_VALUE_VECTOR") {
            let destination = std::path::PathBuf::from(destination);
            if destination.exists() {
                return Err(crate::core::Error::Other(
                    "Refusing to replace vector destination".into(),
                ));
            }
            let directory = tempfile::tempdir()?;
            let store = store(&directory.path().join("metadata.redb"))?;
            let tx = store.write()?;
            tx.put_sealed(
                Table::Settings,
                b"paged-vector",
                &vec![11u8; LOCAL_VALUE_PAGE_BYTES + 17],
            )?;
            tx.commit()?;
            let tx = store.read()?;
            let root = tx.get_raw(Table::Settings, b"paged-vector")?.unwrap();
            let plain = read(&tx, Table::Settings, b"paged-vector", &root)?;
            let pages: Vec<_> = tx
                .range_raw(Table::LocalValuePages, &[], None, 10)?
                .into_iter()
                .map(|(key, value)| serde_json::json!({"key":hex(&key),"sealed":hex(&value)}))
                .collect();
            let value = serde_json::json!({"local_key":hex(&[7;32]),"table":"settings","row_key":hex(b"paged-vector"),"sealed":hex(&root),"pages":pages,"length_bytes":plain.len(),"plaintext_hash":hex(blake3::hash(&plain).as_bytes())});
            std::fs::write(&destination, serde_json::to_vec_pretty(&value).unwrap())?;
            path = destination;
        }
        let fixture: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?).unwrap();
        let directory = tempfile::tempdir()?;
        let store = store(&directory.path().join("metadata.redb"))?;
        let tx = store.write()?;
        for page in fixture["pages"].as_array().unwrap() {
            tx.put_raw(
                Table::LocalValuePages,
                &unhex(page["key"].as_str().unwrap()),
                &unhex(page["sealed"].as_str().unwrap()),
            )?;
        }
        tx.put_raw(
            Table::Settings,
            b"paged-vector",
            &unhex(fixture["sealed"].as_str().unwrap()),
        )?;
        assert_eq!(
            tx.get_sealed::<Vec<u8>>(Table::Settings, b"paged-vector")?,
            Some(vec![11; LOCAL_VALUE_PAGE_BYTES + 17])
        );
        let root = tx.get_raw(Table::Settings, b"paged-vector")?.unwrap();
        let plain = read(&tx, Table::Settings, b"paged-vector", &root)?;
        assert_eq!(
            hex(blake3::hash(&plain).as_bytes()),
            fixture["plaintext_hash"].as_str().unwrap()
        );
        Ok(())
    }

    #[test]
    fn single_page_original_public_fixture_binds_mode_domain_and_full_content() -> Result<()> {
        let mut path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/core/vectors/local-original-page.json");
        let key = b"original-page-vector";
        let payload = vec![12u8; ORIGINAL_INLINE_MAX_BYTES + 17];
        if let Some(destination) = std::env::var_os("CIPHERFS_WRITE_ORIGINAL_PAGE_VECTOR") {
            let destination = std::path::PathBuf::from(destination);
            if destination.exists() {
                return Err(crate::core::Error::Other(
                    "Refusing to replace vector destination".into(),
                ));
            }
            let directory = tempfile::tempdir()?;
            let store = store(&directory.path().join("metadata.redb"))?;
            let tx = store.write()?;
            tx.put_sealed(Table::Versions, key, &payload)?;
            tx.commit()?;
            let tx = store.read()?;
            let root = tx.get_raw(Table::Versions, key)?.unwrap();
            let plain = read(&tx, Table::Versions, key, &root)?;
            let pages: Vec<_> = tx
                .range_raw(Table::LocalValuePages, &[], None, 10)?
                .into_iter()
                .map(|(key, value)| serde_json::json!({"key":hex(&key),"sealed":hex(&value)}))
                .collect();
            let value = serde_json::json!({"local_key":hex(&[7;32]),"table":"versions","row_key":hex(key),"sealed":hex(&root),"pages":pages,"length_bytes":plain.len(),"plaintext_hash":hex(blake3::hash(&plain).as_bytes())});
            std::fs::write(&destination, serde_json::to_vec_pretty(&value).unwrap())?;
            path = destination;
        }
        let fixture: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?).unwrap();
        let directory = tempfile::tempdir()?;
        let store = store(&directory.path().join("metadata.redb"))?;
        let tx = store.write()?;
        let pages = fixture["pages"].as_array().unwrap();
        assert_eq!(pages.len(), 1);
        let page_key = unhex(pages[0]["key"].as_str().unwrap());
        let page = unhex(pages[0]["sealed"].as_str().unwrap());
        tx.put_raw(Table::LocalValuePages, &page_key, &page)?;
        let root = unhex(fixture["sealed"].as_str().unwrap());
        tx.put_raw(Table::Versions, key, &root)?;
        assert_eq!(
            tx.get_sealed::<Vec<u8>>(Table::Versions, key)?,
            Some(payload)
        );
        let manifest = manifest(&tx, Table::Versions, key, &root)?.unwrap();
        assert!(manifest.single_page_source);
        let mut budget = ByteBudget::default();
        let mut reader =
            SourceReader::open_scan(&tx, Table::Versions, key, &[], &mut budget)?.unwrap();
        let mut scan = pb::LocalValueScan::default();
        reader.prepare_scan(&mut scan)?;
        reader.advance_raw(&mut scan, |_, _| Ok(()))?;
        assert!(scan.complete);
        assert_eq!(scan.pending_hash, manifest.content_hash);
        drop(reader);
        // A short unmarked manifest, a non-original domain and either altered
        // digest fail even when each replacement root is freshly authenticated.
        for index in 0..4 {
            let table = if index == 1 {
                Table::Settings
            } else {
                Table::Versions
            };
            let mut bad = manifest.clone();
            match index {
                0 => bad.single_page_source = false,
                2 => bad.content_hash[0] ^= 1,
                3 => bad.page_hashes[0][0] ^= 1,
                _ => {}
            }
            let mut sealed = PREFIX.to_vec();
            sealed.extend_from_slice(&tx.crypto().seal(
                &root_domain(table),
                key,
                &bad.encode_to_vec(),
            )?);
            assert!(read(&tx, table, key, &sealed).is_err());
        }
        tx.delete_raw(Table::LocalValuePages, &page_key)?;
        assert!(read(&tx, Table::Versions, key, &root).is_err());
        Ok(())
    }
}

/// Root/page deletion in a fenced private projection. The caller must commit the
/// returned cursor with its owning job; no live/public root uses this operation.
pub(super) fn validate_delete_cursor(cursor: &pb::LocalValueDeleteCursor) -> Result<()> {
    if !matches!(cursor.source_fingerprint.len(), 0 | 32)
        || cursor.next_page > cursor.page_count
        || cursor.page_count > MANIFEST_PAGE_MAX_COUNT as u64
        || (cursor.source_fingerprint.is_empty()
            && (cursor.page_count != 0 || cursor.next_page != 0))
    {
        return Err(Error::Corrupted(
            "Invalid private metadata deletion cursor".into(),
        ));
    }
    Ok(())
}

pub(super) struct DeleteResult {
    pub(super) root_removed: bool,
    pub(super) page_removed: bool,
}

/// Remove at most one physical page or root, with a shared physical-byte budget.
pub(super) fn delete_one(
    tx: &WriteTx<'_>,
    table: Table,
    key: &[u8],
    cursor: &mut pb::LocalValueDeleteCursor,
    remaining_bytes: &mut usize,
    maximum_bytes: usize,
) -> Result<Option<DeleteResult>> {
    validate_delete_cursor(cursor)?;
    let opened = tx
        .coordinated_transaction()?
        .open_table(table.definition())
        .map_err(super::metadata_store::db_error)?;
    let raw = opened
        .get(table.storage_key(key).as_ref())
        .map_err(super::metadata_store::db_error)?
        .ok_or_else(|| {
            Error::Corrupted("Private projection root disappeared before deletion".into())
        })?;
    let root_cost = key
        .len()
        .checked_add(raw.value().len())
        .and_then(|n| n.checked_add(128))
        .ok_or_else(|| Error::Corrupted("Private root deletion cost overflow".into()))?;
    if root_cost > maximum_bytes {
        return Err(Error::Corrupted(
            "Private projection root cannot fit its captured byte budget".into(),
        ));
    }
    if root_cost > *remaining_bytes {
        return Ok(None);
    }
    crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataScanRow, 1);
    crate::core::work_metrics::metadata_value_prefix(0, raw.value().len());
    let fingerprint = source_fingerprint(tx, table, key, raw.value());
    let root = manifest(tx, table, key, raw.value())?;
    let page_count = root.as_ref().map_or(0, |r| r.page_hashes.len() as u64);
    if !cursor.source_fingerprint.is_empty()
        && (cursor.source_fingerprint != fingerprint || cursor.page_count != page_count)
    {
        return Err(Error::Corrupted(
            "Private deletion root changed after capture".into(),
        ));
    }
    let page = if cursor.next_page < page_count {
        let root = root
            .as_ref()
            .ok_or_else(|| Error::Corrupted("Missing private page manifest".into()))?;
        let ordinal = usize::try_from(cursor.next_page).map_err(super::metadata_store::db_error)?;
        let page_key = page_key(tx, table, key, &root.content_hash, ordinal)?;
        let page_table = tx
            .coordinated_transaction()?
            .open_table(Table::LocalValuePages.definition())
            .map_err(super::metadata_store::db_error)?;
        let value = page_table
            .get(page_key.as_slice())
            .map_err(super::metadata_store::db_error)?
            .ok_or_else(|| {
                Error::Corrupted("Private metadata page disappeared before deletion".into())
            })?;
        if value.value().len() > LOCAL_VALUE_PAGE_BYTES + 128 {
            return Err(Error::Corrupted(
                "Private metadata page exceeds its physical bound".into(),
            ));
        }
        let cost = root_cost
            .checked_add(page_key.len())
            .and_then(|n| n.checked_add(value.value().len()))
            .ok_or_else(|| Error::Corrupted("Private page deletion cost overflow".into()))?;
        if cost > maximum_bytes {
            return Err(Error::Corrupted(
                "Private metadata page cannot fit its captured byte budget".into(),
            ));
        }
        if cost > *remaining_bytes {
            return Ok(None);
        }
        Some((page_key, ordinal, cost))
    } else {
        None
    };
    drop(raw);
    drop(opened);
    if let Some((page_key, ordinal, cost)) = page {
        // Authenticate this page before removing it; previous pages are represented by the cursor.
        page_budgeted(
            tx,
            table,
            key,
            root.as_ref()
                .ok_or_else(|| Error::Corrupted("Missing deletion manifest".into()))?,
            ordinal,
            None,
        )?;
        tx.delete_raw(Table::LocalValuePages, &page_key)?;
        cursor.source_fingerprint = fingerprint.to_vec();
        cursor.page_count = page_count;
        cursor.next_page += 1;
        *remaining_bytes -= cost;
        Ok(Some(DeleteResult {
            root_removed: false,
            page_removed: true,
        }))
    } else {
        tx.delete_raw(table, key)?;
        cursor.source_fingerprint = fingerprint.to_vec();
        cursor.page_count = page_count;
        *remaining_bytes -= root_cost;
        Ok(Some(DeleteResult {
            root_removed: true,
            page_removed: false,
        }))
    }
}

/// Source-fenced ownership keys only; this never materializes a logical body.
pub(in crate::core) fn deletion_page_keys(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    sealed: &[u8],
) -> Result<Vec<[u8; 68]>> {
    let Some(root) = manifest(tx, table, key, sealed)? else {
        return Ok(Vec::new());
    };
    (0..root.page_hashes.len())
        .map(|ordinal| page_key(tx, table, key, &root.content_hash, ordinal))
        .collect()
}
