//! Unified `CFSPAGE\n` anchor-state bitmaps, Fenwick compacted generations,
//! page-list trees and archive streams (`FORMAT.md §6.4`).

use super::*;
use crate::core::format::page_frame::{self, PageKind};
use crate::core::index::{
    EntryKind, FileId, KeyEpoch, NamespaceKind, PackId, VersionId, pack_id::PACK_ID_BYTES,
};
use crate::core::wire::{generated as pb, index as values, required};

const MAX_BYTES: usize = 1024 * 1024;
mod bitmap;
pub(in crate::core) use bitmap::Bitmap;
pub(in crate::core) mod generations;
pub(in crate::core) use generations::{Generations, PackGenerations};

/// Byte width of one entry in a `PageKind::CompactedData` (33) leaf:
/// `VersionId32 || FileId16 || u8(entry_class)`.
pub(in crate::core) const COMPACTED_ENTRY_BYTES: usize = 49;

/// Maximum compacted entries in one `PageKind::CompactedData` (33) leaf:
/// `(1_048_576 - 8) / 49 = 21_399` (`8 + 21_399 * 49 = 1_048_559 <= 1_048_576`).
pub(in crate::core) const COMPACTED_PAGE_MAX_IDS: usize = (MAX_BYTES - 8) / COMPACTED_ENTRY_BYTES;

/// Entry class encoded in each 49-byte `PageKind::CompactedData` (33) record (`FORMAT.md §6.4`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[repr(u8)]
pub(in crate::core) enum CompactedEntryClass {
    /// `NAMESPACE_KIND_PATH` regular/symlink file (`1`).
    PathFile = 1,
    /// `NAMESPACE_KIND_PATH` directory (`2`).
    PathDirectory = 2,
    /// `NAMESPACE_KIND_OBJECT` file (`3`).
    ObjectFile = 3,
}

impl CompactedEntryClass {
    pub(in crate::core) fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::PathFile),
            2 => Ok(Self::PathDirectory),
            3 => Ok(Self::ObjectFile),
            _ => Err(invalid("Invalid compacted version entry class")),
        }
    }

    pub(in crate::core) fn from_record(namespace: NamespaceKind, kind: EntryKind) -> Result<Self> {
        match (namespace, kind) {
            (NamespaceKind::Path, EntryKind::File) => Ok(Self::PathFile),
            (NamespaceKind::Path, EntryKind::Directory) => Ok(Self::PathDirectory),
            (NamespaceKind::Object, EntryKind::File) => Ok(Self::ObjectFile),
            _ => Err(invalid(
                "Unsupported namespace and entry kind for compacted version",
            )),
        }
    }

    pub(in crate::core) fn namespace_kind(self) -> NamespaceKind {
        match self {
            Self::PathFile | Self::PathDirectory => NamespaceKind::Path,
            Self::ObjectFile => NamespaceKind::Object,
        }
    }

    pub(in crate::core) fn entry_kind(self) -> EntryKind {
        match self {
            Self::PathFile | Self::ObjectFile => EntryKind::File,
            Self::PathDirectory => EntryKind::Directory,
        }
    }

    pub(in crate::core) fn is_directory(self) -> bool {
        matches!(self, Self::PathDirectory)
    }
}

/// One 49-byte compacted version record in `PageKind::CompactedData` (33):
/// `VersionId32 || FileId16 || u8(entry_class)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub(in crate::core) struct CompactedVersion {
    pub(in crate::core) id: VersionId,
    pub(in crate::core) file: FileId,
    pub(in crate::core) class: CompactedEntryClass,
}

impl CompactedVersion {
    pub(in crate::core) fn encode_value(&self) -> [u8; 17] {
        let mut out = [0u8; 17];
        out[..16].copy_from_slice(&self.file.0);
        out[16] = self.class as u8;
        out
    }

    pub(in crate::core) fn decode_value(id: VersionId, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 17 {
            return Err(invalid("Invalid compacted version metadata length"));
        }
        Ok(Self {
            id,
            file: FileId(crate::core::helpers::try_bytes_into(&bytes[..16])?),
            class: CompactedEntryClass::from_u8(bytes[16])?,
        })
    }
}

/// Maximum `PackId80`s in one `PageKind::CompactedPackData` (37) leaf:
/// `(1_048_576 - 4) / 80 = 13_107` (`4 + 13_107 * 80 = 1_048_564 <= 1_048_576`).
pub(in crate::core) const COMPACTED_PACK_PAGE_MAX_IDS: usize = (MAX_BYTES - 4) / PACK_ID_BYTES;

/// Most child `PageRef40` entries in one `PageKind::PageListBranch` (16) page.
pub(in crate::core) const PAGE_LIST_BRANCH_MAX: usize = 8_192;
/// Deepest page-list tree: a top branch of level three lists up to `8,192^3` pages.
pub(in crate::core) const PAGE_LIST_MAX_DEPTH: u8 = 3;

const HASH_ALG_BLAKE3: u32 = 1;

fn build_record_pages(
    vault: VaultId,
    epoch: KeyEpoch,
    kind: PageKind,
    key: &[u8; 32],
    records: impl IntoIterator<Item = Result<Vec<u8>>>,
    mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
) -> Result<Vec<ObjectName>> {
    let mut names = Vec::new();
    let mut page = Vec::with_capacity(MAX_BYTES);
    let mut flush = |bytes: &mut Vec<u8>| -> Result<()> {
        let (name, sealed) = seal_page(vault, epoch, kind, key, bytes)?;
        write(name, sealed)?;
        names.push(name);
        bytes.clear();
        Ok(())
    };
    for record in records {
        let bytes = record?;
        if bytes.is_empty() || bytes.len() > u32::MAX as usize {
            return Err(invalid("Invalid archive record length"));
        }
        let length = (bytes.len() as u32).to_be_bytes();
        for mut remaining in [length.as_slice(), bytes.as_slice()] {
            while !remaining.is_empty() {
                let count = remaining.len().min(MAX_BYTES - page.len());
                page.extend_from_slice(&remaining[..count]);
                remaining = &remaining[count..];
                if page.len() == MAX_BYTES {
                    flush(&mut page)?;
                }
            }
        }
    }
    if !page.is_empty() {
        flush(&mut page)?;
    }
    Ok(names)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::core) enum ArchiveKind {
    Authority,
    Anchors,
}

impl ArchiveKind {
    fn page_kind(self) -> PageKind {
        match self {
            Self::Authority => PageKind::AuthorityArchive,
            Self::Anchors => PageKind::AnchorArchive,
        }
    }

    fn maximum_record_bytes(self) -> usize {
        match self {
            Self::Authority => crate::core::index::segment::MAX_SEGMENT_BYTES,
            Self::Anchors => 32 * 1024 * 1024,
        }
    }
}

/// Frame complete originals without re-encoding their signed bytes (`PageKind = 48 / 49`).
pub(in crate::core) fn build_archive_pages(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    kind: ArchiveKind,
    records: impl IntoIterator<Item = Result<Vec<u8>>>,
    mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
) -> Result<PageList> {
    let records = records.into_iter().map(|record| {
        let bytes = record?;
        if bytes.len() > kind.maximum_record_bytes() {
            return Err(invalid("Checkpoint archive record exceeds its byte limit"));
        }
        Ok(bytes)
    });
    let leaves = build_record_pages(vault, epoch, kind.page_kind(), key, records, &mut write)?;
    build_page_list(vault, epoch, key, leaves, write)
}

/// Authenticate and stream raw originals in one archive without re-encoding.
pub(in crate::core) fn visit_archive_pages(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    kind: ArchiveKind,
    list: &PageList,
    mut fetch: impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let names = page_list_pages(vault, epoch, key, list, &mut fetch)?;
    visit_record_pages(
        vault,
        epoch,
        kind.page_kind(),
        key,
        &names,
        kind.maximum_record_bytes(),
        fetch,
        visit,
    )
}

/// Authenticate and stream raw originals in one archive without re-encoding,
/// looking up each page's header epoch in `keys`. Admission binds the branches
/// and final leaf to the signed manifest. Only full prefix leaves may be reused.
pub(in crate::core) fn visit_archive_pages_with_keys(
    vault: VaultId,
    manifest_epoch: Option<KeyEpoch>,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    kind: ArchiveKind,
    list: &PageList,
    mut fetch: impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let (_, names) = walk_page_list(vault, keys, manifest_epoch, list, &mut fetch, false)?;
    visit_record_pages_with_keys(
        vault,
        keys,
        manifest_epoch,
        kind.page_kind(),
        &names,
        kind.maximum_record_bytes(),
        fetch,
        visit,
    )
}

#[allow(clippy::too_many_arguments)]
fn visit_record_pages(
    vault: VaultId,
    epoch: KeyEpoch,
    kind: PageKind,
    key: &[u8; 32],
    names: &[ObjectName],
    maximum: usize,
    fetch: impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    visit_record_pages_with_keys(
        vault,
        &|found| (found == epoch).then_some(*key),
        Some(epoch),
        kind,
        names,
        maximum,
        fetch,
        visit,
    )
}

#[allow(clippy::too_many_arguments)]
fn visit_record_pages_with_keys(
    vault: VaultId,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    expected_epoch: Option<KeyEpoch>,
    kind: PageKind,
    names: &[ObjectName],
    maximum: usize,
    mut fetch: impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut entry = Vec::new();
    let mut length = 4;
    let mut reading_length = true;
    for (index, &name) in names.iter().enumerate() {
        let sealed =
            fetch(name)?.ok_or_else(|| Error::NotFound("Archive record page is pending".into()))?;
        if !name.matches_payload(&sealed) {
            return Err(invalid("Archive record page name differs from payload"));
        }
        let header = page_frame::peek_header(&sealed)?;
        if index + 1 == names.len() && expected_epoch.is_some_and(|e| header.key_epoch != e) {
            return Err(invalid("Invalid archive tail epoch"));
        }
        let key = keys(header.key_epoch).ok_or_else(|| {
            Error::NotFound("Archive record page epoch key is unavailable".into())
        })?;
        let page = open_page(vault, header.key_epoch, kind, &key, &sealed)?;
        if page.is_empty() || page.len() > MAX_BYTES {
            return Err(invalid("Invalid archive record page length"));
        }
        if index + 1 < names.len() && page.len() != MAX_BYTES {
            return Err(invalid(
                "Archive record stream contains a short interior page",
            ));
        }
        let mut remaining = page.as_slice();
        #[cfg(feature = "work-metrics")]
        let mut rows = 0;
        while !remaining.is_empty() {
            let consumed = remaining.len().min(length - entry.len());
            entry.extend_from_slice(&remaining[..consumed]);
            remaining = &remaining[consumed..];
            if entry.len() != length {
                continue;
            }
            if reading_length {
                length = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&entry)?) as usize;
                if length == 0 || length > maximum {
                    return Err(invalid("Invalid archive record length"));
                }
            } else {
                visit(&entry)?;
                #[cfg(feature = "work-metrics")]
                {
                    rows += 1;
                }
                length = 4;
            }
            reading_length = !reading_length;
            entry.clear();
        }
        #[cfg(feature = "work-metrics")]
        crate::core::work_metrics::checkpoint::record(name, "verify", page_class(kind), 0, rows);
    }
    if !reading_length || !entry.is_empty() {
        return Err(invalid("Truncated archive record"));
    }
    Ok(())
}

/// Encode a nonempty, strictly ascending `PageKind::CompactedData` (33) leaf:
/// `u32be(1) ‖ u32be(count: 1..=21399) ‖ count × (VersionId32 ‖ FileId16 ‖ u8(entry_class))`.
pub(in crate::core) fn compacted_page_bytes(entries: &[CompactedVersion]) -> Result<Vec<u8>> {
    if entries.is_empty()
        || entries.len() > COMPACTED_PAGE_MAX_IDS
        || entries.windows(2).any(|pair| pair[0].id >= pair[1].id)
    {
        return Err(invalid("Invalid compacted version page"));
    }
    let mut out = Vec::with_capacity(8 + entries.len() * COMPACTED_ENTRY_BYTES);
    out.extend_from_slice(&HASH_ALG_BLAKE3.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for entry in entries {
        out.extend_from_slice(&entry.id.0);
        out.extend_from_slice(&entry.file.0);
        out.push(entry.class as u8);
    }
    Ok(out)
}

/// Decode a `PageKind::CompactedData` (33) leaf.
pub(in crate::core) fn decode_compacted_page(bytes: &[u8]) -> Result<Vec<CompactedVersion>> {
    let mut reader = Reader(bytes);
    let hash_alg = reader.u32()?;
    match hash_alg {
        0 => return Err(invalid("Zero compacted page hash algorithm")),
        HASH_ALG_BLAKE3 => {}
        other => {
            return Err(Error::Unsupported(format!(
                "Unsupported compacted page hash algorithm {other}"
            )));
        }
    }
    let count = reader.u32()? as usize;
    if count == 0
        || count > COMPACTED_PAGE_MAX_IDS
        || reader.0.len() != count * COMPACTED_ENTRY_BYTES
    {
        return Err(invalid("Invalid compacted version page count"));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let id = VersionId(reader.take()?);
        let file = FileId(reader.take()?);
        let [class_byte] = reader.take::<1>()?;
        let class = CompactedEntryClass::from_u8(class_byte)?;
        if entries
            .last()
            .is_some_and(|previous: &CompactedVersion| previous.id >= id)
        {
            return Err(invalid(
                "Compacted version identities are not strictly ordered",
            ));
        }
        entries.push(CompactedVersion { id, file, class });
    }
    Ok(entries)
}

/// Write bounded `PageKind::CompactedData` (33) leaves for strictly ascending entries.
pub(in crate::core) fn build_compacted_pages(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    entries: &[CompactedVersion],
    mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
) -> Result<Vec<ObjectName>> {
    if entries.windows(2).any(|pair| pair[0].id >= pair[1].id) {
        return Err(invalid(
            "Compacted version identities are not strictly ordered",
        ));
    }
    entries
        .chunks(COMPACTED_PAGE_MAX_IDS)
        .map(|chunk| {
            let (name, bytes) = seal_page(
                vault,
                epoch,
                PageKind::CompactedData,
                key,
                &compacted_page_bytes(chunk)?,
            )?;
            write(name, bytes)?;
            Ok(name)
        })
        .collect()
}

/// Read `PageKind::CompactedData` (33) leaves in order, enforcing that every
/// nonfinal leaf in a generation is full at `COMPACTED_PAGE_MAX_IDS`.
pub(in crate::core) fn visit_compacted_pages(
    vault: VaultId,
    pages: &[ObjectName],
    epoch: KeyEpoch,
    key: &[u8; 32],
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    visit: impl FnMut(CompactedVersion) -> Result<()>,
) -> Result<()> {
    visit_compacted_pages_with_keys(
        vault,
        pages,
        &|found| (found == epoch).then_some(*key),
        Some(epoch),
        fetch,
        visit,
    )
}

/// Read `PageKind::CompactedData` (33) leaves in order, looking up each page's
/// epoch key in `keys` (optionally requiring `expected_epoch`).
pub(in crate::core) fn visit_compacted_pages_with_keys(
    vault: VaultId,
    pages: &[ObjectName],
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    expected_epoch: Option<KeyEpoch>,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    mut visit: impl FnMut(CompactedVersion) -> Result<()>,
) -> Result<()> {
    let mut last: Option<VersionId> = None;
    for (index, &name) in pages.iter().enumerate() {
        let bytes = fetch(name)?
            .ok_or_else(|| Error::NotFound("Compacted version page is pending".into()))?;
        if !name.matches_payload(&bytes) {
            return Err(invalid("Compacted version page name differs from payload"));
        }
        let header = page_frame::peek_header(&bytes)?;
        if expected_epoch.is_some_and(|epoch| header.key_epoch != epoch) {
            return Err(invalid("Compacted version page epoch differs"));
        }
        let key = keys(header.key_epoch)
            .ok_or_else(|| Error::NotFound("Compacted version page key is unavailable".into()))?;
        let page = decode_compacted_page(&open_page(
            vault,
            header.key_epoch,
            PageKind::CompactedData,
            &key,
            &bytes,
        )?)?;
        if index + 1 < pages.len() && page.len() != COMPACTED_PAGE_MAX_IDS {
            return Err(invalid("Nonfinal compacted data leaf is not full"));
        }
        if last
            .as_ref()
            .zip(page.first().map(|e| &e.id))
            .is_some_and(|(a, b)| a >= b)
        {
            return Err(invalid("Compacted version pages are not strictly ordered"));
        }
        #[cfg(feature = "work-metrics")]
        crate::core::work_metrics::checkpoint::record(name, "verify", "compacted", 0, page.len());
        last = page.last().map(|e| e.id);
        for entry in page {
            visit(entry)?;
        }
    }
    Ok(())
}

/// Open the compacted-version metadata map committed inline by an `AnchorCandidate`.
pub(in crate::core) fn compacted_version_entries_with_keys(
    vault: VaultId,
    height: u64,
    gens: &[CompactedGeneration],
    current_epoch: Option<KeyEpoch>,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<std::collections::BTreeMap<VersionId, CompactedVersion>> {
    Generations::read_with_keys(vault, height, gens, current_epoch, keys, fetch)?.union()
}

/// Open the compacted-version metadata map committed inline by an `AnchorCandidate`
/// when all generations are sealed under one key epoch.
pub(in crate::core) fn compacted_version_entries(
    vault: VaultId,
    height: u64,
    gens: &[CompactedGeneration],
    epoch: KeyEpoch,
    key: &[u8; 32],
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<std::collections::BTreeMap<VersionId, CompactedVersion>> {
    compacted_version_entries_with_keys(
        vault,
        height,
        gens,
        Some(epoch),
        &|found| (found == epoch).then_some(*key),
        fetch,
    )
}

/// Open the compacted-version ID set committed inline by an `AnchorCandidate`.
pub(in crate::core) fn compacted_versions_with_keys(
    vault: VaultId,
    height: u64,
    gens: &[CompactedGeneration],
    current_epoch: Option<KeyEpoch>,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<std::collections::BTreeSet<VersionId>> {
    Ok(
        compacted_version_entries_with_keys(vault, height, gens, current_epoch, keys, fetch)?
            .into_keys()
            .collect(),
    )
}

/// Open the compacted-version ID set committed inline by an `AnchorCandidate`
/// when all generations are sealed under one key epoch.
pub(in crate::core) fn compacted_versions(
    vault: VaultId,
    height: u64,
    gens: &[CompactedGeneration],
    epoch: KeyEpoch,
    key: &[u8; 32],
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<std::collections::BTreeSet<VersionId>> {
    Ok(
        compacted_version_entries(vault, height, gens, epoch, key, fetch)?
            .into_keys()
            .collect(),
    )
}

/// Encode a nonempty, strictly ascending `PageKind::CompactedPackData` (37) leaf:
/// `u32be(count: 1..=13107) ‖ count × PackId80`.
pub(in crate::core) fn compacted_pack_page_bytes(packs: &[PackId]) -> Result<Vec<u8>> {
    if packs.is_empty()
        || packs.len() > COMPACTED_PACK_PAGE_MAX_IDS
        || packs.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(invalid("Invalid compacted pack page"));
    }
    let mut out = Vec::with_capacity(4 + packs.len() * PACK_ID_BYTES);
    out.extend_from_slice(&(packs.len() as u32).to_be_bytes());
    for pack in packs {
        out.extend_from_slice(&pack.to_bytes());
    }
    Ok(out)
}

/// Decode a `PageKind::CompactedPackData` (37) leaf.
pub(in crate::core) fn decode_compacted_pack_page(bytes: &[u8]) -> Result<Vec<PackId>> {
    let mut reader = Reader(bytes);
    let count = reader.u32()? as usize;
    if count == 0 || count > COMPACTED_PACK_PAGE_MAX_IDS || reader.0.len() != count * PACK_ID_BYTES
    {
        return Err(invalid("Invalid compacted pack page count"));
    }
    let mut packs = Vec::with_capacity(count);
    for _ in 0..count {
        let raw = reader.take::<{ PACK_ID_BYTES }>()?;
        let pack = PackId::from_bytes(&raw)?;
        if packs.last().is_some_and(|previous| *previous >= pack) {
            return Err(invalid(
                "Compacted pack identities are not strictly ordered",
            ));
        }
        packs.push(pack);
    }
    Ok(packs)
}

/// Write bounded `PageKind::CompactedPackData` (37) leaves for strictly ascending packs.
pub(in crate::core) fn build_compacted_pack_pages(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    packs: &[PackId],
    mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
) -> Result<Vec<ObjectName>> {
    if packs.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(invalid(
            "Compacted pack identities are not strictly ordered",
        ));
    }
    packs
        .chunks(COMPACTED_PACK_PAGE_MAX_IDS)
        .map(|chunk| {
            let (name, bytes) = seal_page(
                vault,
                epoch,
                PageKind::CompactedPackData,
                key,
                &compacted_pack_page_bytes(chunk)?,
            )?;
            write(name, bytes)?;
            Ok(name)
        })
        .collect()
}

/// Read `PageKind::CompactedPackData` (37) leaves in order, enforcing that every
/// nonfinal leaf in a generation is full at `COMPACTED_PACK_PAGE_MAX_IDS`.
pub(in crate::core) fn visit_compacted_pack_pages(
    vault: VaultId,
    pages: &[ObjectName],
    epoch: KeyEpoch,
    key: &[u8; 32],
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    visit: impl FnMut(PackId) -> Result<()>,
) -> Result<()> {
    visit_compacted_pack_pages_with_keys(
        vault,
        pages,
        &|found| (found == epoch).then_some(*key),
        Some(epoch),
        fetch,
        visit,
    )
}

/// Read `PageKind::CompactedPackData` (37) leaves in order, looking up each page's
/// epoch key in `keys` (optionally requiring `expected_epoch`).
pub(in crate::core) fn visit_compacted_pack_pages_with_keys(
    vault: VaultId,
    pages: &[ObjectName],
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    expected_epoch: Option<KeyEpoch>,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    mut visit: impl FnMut(PackId) -> Result<()>,
) -> Result<()> {
    let mut last = None;
    for (index, &name) in pages.iter().enumerate() {
        let bytes =
            fetch(name)?.ok_or_else(|| Error::NotFound("Compacted pack page is pending".into()))?;
        if !name.matches_payload(&bytes) {
            return Err(invalid("Compacted pack page name differs from payload"));
        }
        let header = page_frame::peek_header(&bytes)?;
        if expected_epoch.is_some_and(|epoch| header.key_epoch != epoch) {
            return Err(invalid("Compacted pack page epoch differs"));
        }
        let key = keys(header.key_epoch)
            .ok_or_else(|| Error::NotFound("Compacted pack page key is unavailable".into()))?;
        let page = decode_compacted_pack_page(&open_page(
            vault,
            header.key_epoch,
            PageKind::CompactedPackData,
            &key,
            &bytes,
        )?)?;
        if index + 1 < pages.len() && page.len() != COMPACTED_PACK_PAGE_MAX_IDS {
            return Err(invalid("Nonfinal compacted pack data leaf is not full"));
        }
        if last.as_ref().zip(page.first()).is_some_and(|(a, b)| a >= b) {
            return Err(invalid("Compacted pack pages are not strictly ordered"));
        }
        #[cfg(feature = "work-metrics")]
        crate::core::work_metrics::checkpoint::record(
            name,
            "verify",
            "compacted_packs",
            0,
            page.len(),
        );
        last = page.last().copied();
        for pack in page {
            visit(pack)?;
        }
    }
    Ok(())
}

/// Open the compacted-pack generations committed inline by an `AnchorCandidate`.
pub(in crate::core) fn compacted_packs_with_keys(
    vault: VaultId,
    height: u64,
    gens: &[CompactedGeneration],
    current_epoch: Option<KeyEpoch>,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<std::collections::BTreeSet<PackId>> {
    PackGenerations::read_with_keys(vault, height, gens, current_epoch, keys, fetch)?.union()
}

/// Open the compacted-pack generations committed inline by an `AnchorCandidate`
/// when all generations are sealed under one key epoch.
pub(in crate::core) fn compacted_packs(
    vault: VaultId,
    height: u64,
    gens: &[CompactedGeneration],
    epoch: KeyEpoch,
    key: &[u8; 32],
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<std::collections::BTreeSet<PackId>> {
    compacted_packs_with_keys(
        vault,
        height,
        gens,
        Some(epoch),
        &|found| (found == epoch).then_some(*key),
        fetch,
    )
}

/// One inline Fenwick binary-carry generation of compacted items (`AnchorCandidate` fields 10 / 14).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompactedGeneration {
    /// Inclusive end anchor height of this generation (`>= 1`).
    pub end_height: u64,
    /// Homogeneous leaf page list (`PageKind = 33` for versions, `PageKind = 37` for packs).
    pub pages: PageList,
}

impl CompactedGeneration {
    pub(in crate::core) fn to_proto(&self) -> Result<pb::CompactedGeneration> {
        if self.end_height == 0 || self.pages.is_empty() {
            return Err(invalid("Invalid empty compacted generation"));
        }
        Ok(pb::CompactedGeneration {
            end_height: self.end_height,
            pages: self.pages.to_proto()?,
        })
    }

    pub(in crate::core) fn from_proto(message: &pb::CompactedGeneration) -> Result<Self> {
        let pages = PageList::from_proto(message.pages.as_ref())?;
        if message.end_height == 0 || pages.is_empty() {
            return Err(invalid("Invalid empty compacted generation"));
        }
        Ok(Self {
            end_height: message.end_height,
            pages,
        })
    }
}

/// One ordered list of `k/` pages, held as a tree of `PageKind::PageListBranch` (16)
/// pages so enclosing records stay fixed size however many pages there are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PageList {
    /// Number of data leaves, excluding branches.
    pub count: u64,
    /// Minimum number of branch levels (`0..=3`).
    pub depth: u8,
    /// Top branch or sole leaf, absent for an empty tree.
    pub top: Option<ObjectName>,
}

impl PageList {
    /// Whether this tree contains no leaves.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The `PageList` message, absent for an empty list.
    pub(in crate::core) fn to_proto(&self) -> Result<Option<pb::PageList>> {
        self.validate()?;
        self.top
            .map(|top| {
                Ok(pb::PageList {
                    count: self.count,
                    top: Some(values::page_ref_to_proto(&top)?),
                })
            })
            .transpose()
    }

    /// A list from its message; an absent message is the empty list.
    pub(in crate::core) fn from_proto(message: Option<&pb::PageList>) -> Result<Self> {
        let Some(message) = message else {
            return Ok(Self::default());
        };
        let top = values::page_ref_from_proto(required(message.top.as_ref(), "page list top")?)?;
        let list = Self {
            count: message.count,
            depth: Self::depth_for(message.count)?,
            top: Some(top),
        };
        list.validate()?;
        Ok(list)
    }

    fn capacity(depth: u8) -> u64 {
        (PAGE_LIST_BRANCH_MAX as u64).pow(u32::from(depth))
    }

    fn depth_for(count: u64) -> Result<u8> {
        if count <= 1 {
            return Ok(0);
        }
        (1..=PAGE_LIST_MAX_DEPTH)
            .find(|&depth| count <= Self::capacity(depth))
            .ok_or_else(|| invalid("Too many pages in page list"))
    }

    pub(in crate::core) fn validate(&self) -> Result<()> {
        if (self.count == 0) != self.top.is_none()
            || Self::depth_for(self.count)? != self.depth
            || self
                .top
                .is_some_and(|top| !matches!(top, ObjectName::CheckpointData { .. }))
        {
            return Err(invalid("Invalid page list"));
        }
        Ok(())
    }
}

/// Encode `PageKind::PageListBranch` (16) plaintext:
/// `u8(level: 1..=3) ‖ u32be(count: 1..=8192) ‖ count × PageRef40`.
pub(in crate::core) fn page_list_branch_bytes(
    level: u8,
    children: &[ObjectName],
) -> Result<Vec<u8>> {
    if !(1..=PAGE_LIST_MAX_DEPTH).contains(&level)
        || children.is_empty()
        || children.len() > PAGE_LIST_BRANCH_MAX
    {
        return Err(invalid("Invalid page-list branch"));
    }
    let mut out = Vec::with_capacity(5 + children.len() * page_frame::REFERENCE_BYTES);
    out.push(level);
    out.extend_from_slice(&(children.len() as u32).to_be_bytes());
    for child in children {
        page_frame::encode_reference(&mut out, child)?;
    }
    Ok(out)
}

/// Decode `PageKind::PageListBranch` (16) plaintext.
pub(in crate::core) fn decode_page_list_branch(bytes: &[u8]) -> Result<(u8, Vec<ObjectName>)> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid("Page-list branch exceeds 1 MiB"));
    }
    let mut reader = Reader(bytes);
    let [level] = reader.take::<1>()?;
    let count = reader.u32()? as usize;
    if !(1..=PAGE_LIST_MAX_DEPTH).contains(&level) || count == 0 || count > PAGE_LIST_BRANCH_MAX {
        return Err(invalid("Invalid page-list branch"));
    }
    let (children, rest) = page_frame::take_references(reader.0, count)?;
    if !rest.is_empty() || page_list_branch_bytes(level, &children)? != bytes {
        return Err(invalid("Noncanonical page-list branch"));
    }
    Ok((level, children))
}

/// Write `PageKind::PageListBranch` (16) branches over an ordered list of leaves.
pub(in crate::core) fn build_page_list(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    pages: Vec<ObjectName>,
    mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
) -> Result<PageList> {
    let count = pages.len() as u64;
    let depth = PageList::depth_for(count)?;
    let mut level_names = pages;
    for level in 1..=depth {
        level_names = level_names
            .chunks(PAGE_LIST_BRANCH_MAX)
            .map(|children| {
                let (name, bytes) = seal_page(
                    vault,
                    epoch,
                    PageKind::PageListBranch,
                    key,
                    &page_list_branch_bytes(level, children)?,
                )?;
                write(name, bytes)?;
                Ok(name)
            })
            .collect::<Result<_>>()?;
    }
    let list = PageList {
        count,
        depth,
        top: level_names.first().copied(),
    };
    list.validate()?;
    Ok(list)
}

/// Every name of a page list (branches and leaves) under one fixed `epoch`.
pub(in crate::core) fn page_list_names(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    list: &PageList,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    partial: bool,
) -> Result<Vec<ObjectName>> {
    Ok(walk_page_list(
        vault,
        &|found| (found == epoch).then_some(*key),
        Some(epoch),
        list,
        fetch,
        partial,
    )?
    .0)
}

/// The leaf pages of a page list in order under one fixed `epoch`.
pub(in crate::core) fn page_list_pages(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    list: &PageList,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<Vec<ObjectName>> {
    Ok(walk_page_list(
        vault,
        &|found| (found == epoch).then_some(*key),
        Some(epoch),
        list,
        fetch,
        false,
    )?
    .1)
}

/// Every name of a page list (branches and leaves), looking up each branch's
/// header epoch in `keys`.
pub(in crate::core) fn page_list_names_with_keys(
    vault: VaultId,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    list: &PageList,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    partial: bool,
) -> Result<Vec<ObjectName>> {
    Ok(walk_page_list(vault, keys, None, list, fetch, partial)?.0)
}

/// Walk a page list whose branches may carry any opened epoch key (used by reclamation plans).
/// Returns `(all_names_including_branches, leaf_pages)`.
pub(in crate::core) fn walk_page_list_with_keys(
    vault: VaultId,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    list: &PageList,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<(Vec<ObjectName>, Vec<ObjectName>)> {
    walk_page_list(vault, keys, None, list, fetch, false)
}

fn walk_page_list(
    vault: VaultId,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    expected_epoch: Option<KeyEpoch>,
    list: &PageList,
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    partial: bool,
) -> Result<(Vec<ObjectName>, Vec<ObjectName>)> {
    list.validate()?;
    let Some(top) = list.top else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut names = Vec::new();
    let mut pages = Vec::new();
    let mut complete = true;
    // (name, level, whether it is the last of its level)
    let mut stack = vec![(top, list.depth, true)];
    while let Some((name, level, last)) = stack.pop() {
        names.push(name);
        if level == 0 {
            pages.push(name);
            continue;
        }
        let Some(sealed) = fetch(name)? else {
            if partial {
                complete = false;
                continue;
            }
            return Err(Error::NotFound("Page-list branch is pending".into()));
        };
        if !name.matches_payload(&sealed) {
            return Err(invalid("Page-list branch name differs from payload"));
        }
        let header = page_frame::peek_header(&sealed)?;
        if expected_epoch.is_some_and(|epoch| header.key_epoch != epoch) {
            return Err(invalid("Page-list branch epoch differs"));
        }
        let key = keys(header.key_epoch)
            .ok_or_else(|| Error::NotFound("Page-list branch epoch key is unavailable".into()))?;
        let opened = page_frame::open_kind(vault, PageKind::PageListBranch, &sealed, &key)?;
        let (found, children) = decode_page_list_branch(&opened.plaintext)?;
        if found != level || (!last && children.len() != PAGE_LIST_BRANCH_MAX) {
            return Err(invalid("Invalid page-list branch"));
        }
        let child_count = children.len();
        for (index, child) in children.into_iter().enumerate().rev() {
            stack.push((child, level - 1, last && index + 1 == child_count));
        }
    }
    if complete && pages.len() as u64 != list.count {
        return Err(invalid("Page-list count differs"));
    }
    Ok((names, pages))
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let slice = self
            .0
            .get(..N)
            .ok_or_else(|| invalid("Truncated page body"))?;
        let result = crate::core::helpers::try_bytes_into(slice)?;
        self.0 = &self.0[N..];
        Ok(result)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take()?))
    }
}

#[cfg(feature = "work-metrics")]
fn page_class(kind: PageKind) -> &'static str {
    match kind {
        PageKind::Shard => "shard",
        PageKind::Catalogue => "catalogue",
        PageKind::PageListBranch => "branch",
        PageKind::CompactedData => "compacted",
        PageKind::CompactedPackData => "compacted_packs",
        PageKind::HeadBitmap => "head_bitmap",
        PageKind::RetiredBitmap => "retired_bitmap",
        PageKind::ReleasedBitmap => "released_bitmap",
        PageKind::AuthorityArchive => "authority_archive",
        PageKind::AnchorArchive => "anchor_archive",
        PageKind::DeadPacks | PageKind::RepackedPacks | PageKind::SupersededObjects => "plan",
    }
}

/// Seal one unified `CFSPAGE\n` object of `kind` (`<= 1 MiB` plaintext for anchor/archive/branch).
pub(in crate::core) fn seal_page(
    vault: VaultId,
    epoch: KeyEpoch,
    kind: PageKind,
    key: &[u8; 32],
    plaintext: &[u8],
) -> Result<(ObjectName, Vec<u8>)> {
    if plaintext.len() > MAX_BYTES {
        return Err(invalid("Anchor-state or archive page exceeds 1 MiB"));
    }
    let bytes = page_frame::seal_kind(vault, epoch, kind, key, plaintext, None)?;
    let name = ObjectName::checkpoint_data(&bytes)?;
    #[cfg(feature = "work-metrics")]
    crate::core::work_metrics::checkpoint::record(
        name,
        "seal",
        page_class(kind),
        plaintext.len(),
        0,
    );
    Ok((name, bytes))
}

/// Open one unified `CFSPAGE\n` object, requiring both `epoch` and `kind`.
pub(in crate::core) fn open_page(
    vault: VaultId,
    epoch: KeyEpoch,
    kind: PageKind,
    key: &[u8; 32],
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let header = page_frame::peek_header(bytes)?;
    if header.key_epoch != epoch {
        return Err(invalid("Invalid page container epoch"));
    }
    let opened = page_frame::open_kind(vault, kind, bytes, key)?;
    if opened.plaintext.len() > MAX_BYTES {
        return Err(invalid("Anchor-state or archive page exceeds 1 MiB"));
    }
    #[cfg(feature = "work-metrics")]
    crate::core::work_metrics::checkpoint::record(
        ObjectName::checkpoint_data(bytes)?,
        "open",
        page_class(kind),
        0,
        0,
    );
    Ok(opened.plaintext.to_vec())
}

/// Read the key epoch selector from a `CFSPAGE\n` header before authentication.
pub(in crate::core) fn container_epoch(bytes: &[u8]) -> Result<KeyEpoch> {
    Ok(page_frame::peek_header(bytes)?.key_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_list_round_trips_and_checks_capacity() -> Result<()> {
        let vault = VaultId([1; 16]);
        let epoch = KeyEpoch([2; 32]);
        let key = [3; 32];
        let mut store = std::collections::BTreeMap::new();
        let leaves = (0..10u8)
            .map(|i| {
                let (name, bytes) = seal_page(vault, epoch, PageKind::HeadBitmap, &key, &[i; 8])?;
                store.insert(name, bytes);
                Ok(name)
            })
            .collect::<Result<Vec<_>>>()?;
        let list = build_page_list(vault, epoch, &key, leaves.clone(), |n, b| {
            store.insert(n, b);
            Ok(())
        })?;
        assert_eq!(list.count, 10);
        assert_eq!(list.depth, 1);
        let proto = list.to_proto()?;
        assert_eq!(PageList::from_proto(proto.as_ref())?, list);
        let read = page_list_pages(vault, epoch, &key, &list, &mut |n| {
            Ok(store.get(&n).cloned())
        })?;
        assert_eq!(read, leaves);
        assert_eq!(PageList::from_proto(None)?, PageList::default());
        Ok(())
    }

    #[test]
    fn compacted_page_encodes_hash_alg_and_rejects_unknown_or_zero_alg() -> Result<()> {
        let entries = vec![
            CompactedVersion {
                id: VersionId([1; 32]),
                file: FileId([10; 16]),
                class: CompactedEntryClass::PathFile,
            },
            CompactedVersion {
                id: VersionId([2; 32]),
                file: FileId([20; 16]),
                class: CompactedEntryClass::ObjectFile,
            },
        ];
        let mut bytes = compacted_page_bytes(&entries)?;
        assert_eq!(bytes.len(), 8 + 2 * COMPACTED_ENTRY_BYTES);
        assert_eq!(&bytes[..4], &1u32.to_be_bytes());
        assert_eq!(decode_compacted_page(&bytes)?, entries);
        // Invalid entry_class byte (0 or 4) must be rejected as Corrupted.
        let mut bad_class = bytes.clone();
        bad_class[8 + 48] = 0;
        assert!(matches!(
            decode_compacted_page(&bad_class),
            Err(Error::Corrupted(_))
        ));
        bad_class[8 + 48] = 4;
        assert!(matches!(
            decode_compacted_page(&bad_class),
            Err(Error::Corrupted(_))
        ));
        bytes[..4].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            decode_compacted_page(&bytes),
            Err(Error::Corrupted(_))
        ));
        bytes[..4].copy_from_slice(&2u32.to_be_bytes());
        assert!(matches!(
            decode_compacted_page(&bytes),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }

    #[test]
    fn archive_rotation_keeps_the_full_prefix_and_binds_branches_and_tail() -> Result<()> {
        let vault = VaultId([4; 16]);
        let old = KeyEpoch([5; 32]);
        let current = KeyEpoch([6; 32]);
        let kind = ArchiveKind::Authority;
        let keys = |epoch| {
            [(old, [7; 32]), (current, [8; 32])]
                .into_iter()
                .find_map(|(id, key)| (epoch == id).then_some(key))
        };
        let mut prefix = vec![0xaa; MAX_BYTES];
        prefix[..4].copy_from_slice(&((MAX_BYTES - 4) as u32).to_be_bytes());
        let (first, bytes) = seal_page(vault, old, kind.page_kind(), &[7; 32], &prefix)?;
        let mut store = std::collections::BTreeMap::from([(first, bytes)]);
        for (branch, tail) in [(current, current), (old, current), (current, old)] {
            let (last, bytes) = seal_page(
                vault,
                tail,
                kind.page_kind(),
                &keys(tail).unwrap(),
                &[0, 0, 0, 1, 42],
            )?;
            store.insert(last, bytes);
            let list = build_page_list(
                vault,
                branch,
                &keys(branch).unwrap(),
                vec![first, last],
                |name, bytes| {
                    store.insert(name, bytes);
                    Ok(())
                },
            )?;
            let mut lengths = Vec::new();
            let result = visit_archive_pages_with_keys(
                vault,
                Some(current),
                &keys,
                kind,
                &list,
                |name| Ok(store.get(&name).cloned()),
                |bytes| {
                    lengths.push(bytes.len());
                    Ok(())
                },
            );
            if branch == current && tail == current {
                result?;
                assert_eq!(lengths, [MAX_BYTES - 4, 1]);
            } else {
                assert!(matches!(result, Err(Error::Corrupted(_))));
            }
        }
        Ok(())
    }

    #[test]
    fn archive_pages_round_trip_across_page_boundaries() -> Result<()> {
        let vault = VaultId([4; 16]);
        let epoch = KeyEpoch([5; 32]);
        let key = [6; 32];
        let records = vec![vec![0xaa; 600_000], vec![0xbb; 600_000], vec![0xcc; 10]];
        let mut store = std::collections::BTreeMap::new();
        let list = build_archive_pages(
            vault,
            epoch,
            &key,
            ArchiveKind::Authority,
            records.iter().cloned().map(Ok),
            |n, b| {
                store.insert(n, b);
                Ok(())
            },
        )?;
        assert_eq!(list.count, 2);
        let mut read = Vec::new();
        visit_archive_pages(
            vault,
            epoch,
            &key,
            ArchiveKind::Authority,
            &list,
            |n| Ok(store.get(&n).cloned()),
            |entry| {
                read.push(entry.to_vec());
                Ok(())
            },
        )?;
        assert_eq!(read, records);
        Ok(())
    }
}
