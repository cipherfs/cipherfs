//! Authenticated plaintext ranges and in-place patches without reading
//! unrelated content units.

use super::{
    CommitPreparation, ContentBody, Error, IndexRecord, LiveFile, LocalEntry, Located, Publish,
    Result, UnitKeys, UnitRef, Vault, VaultInner, VersionBody, WriteTx, read_unit, seal_owned_unit,
};
use crate::core::index::MAX_UNIT_PLAINTEXT_BYTES;
use std::io::Write;

fn range_end(offset_bytes: u64, length_bytes: u64, file_size_bytes: u64) -> Result<u64> {
    offset_bytes
        .checked_add(length_bytes)
        .map(|end| end.min(file_size_bytes))
        .ok_or_else(|| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Read range end exceeds u64",
            ))
        })
}

/// The plaintext offset at which each leaf page of a body starts. It is
/// derived from the body alone, kept only in memory, and built on the first
/// range read of a body that spans more than one leaf page, so a range read
/// finds its first page by binary search instead of walking every unit.
pub(super) struct PageOffsets(Vec<u64>);

impl PageOffsets {
    /// Offsets of a body that spans more than one leaf page; `None` for a
    /// body whose units fit in one page.
    pub(super) fn of(body: &ContentBody) -> Option<Self> {
        let page = crate::core::index::manifest::MANIFEST_LEAF_MAX_UNITS;
        if body.units.len() <= page {
            return None;
        }
        let mut starts = Vec::with_capacity(body.units.len().div_ceil(page));
        let mut offset_bytes = 0u64;
        for units in body.units.chunks(page) {
            starts.push(offset_bytes);
            offset_bytes += units
                .iter()
                .map(|unit| u64::from(unit.plain_len))
                .sum::<u64>();
        }
        Some(Self(starts))
    }

    /// The first unit of the page holding `offset_bytes`, and where it starts.
    fn page_start(&self, offset_bytes: u64) -> (usize, u64) {
        let page = self
            .0
            .partition_point(|start| *start <= offset_bytes)
            .saturating_sub(1);
        (
            page * crate::core::index::manifest::MANIFEST_LEAF_MAX_UNITS,
            self.0.get(page).copied().unwrap_or(0),
        )
    }
}

/// What a cached page table belongs to: a committed version, which fixes
/// its content root and so its unit list, checked against the body's size,
/// unit count and last unit as well.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct PageKey {
    version: crate::core::index::VersionId,
    size_bytes: u64,
    unit_count: usize,
    last_unit: [u8; 32],
}

impl PageKey {
    pub(super) fn new(version: crate::core::index::VersionId, body: &ContentBody) -> Self {
        Self {
            version,
            size_bytes: body.size,
            unit_count: body.units.len(),
            last_unit: body.units.last().map_or([0; 32], |unit| unit.id),
        }
    }
}

/// Page tables of recently read versions, so a range read of a version read
/// before walks no unit list. Tables are derived, small (8 bytes per leaf
/// page) and kept only in memory.
pub(super) struct PageOffsetCache {
    entries: std::sync::Mutex<std::collections::VecDeque<(PageKey, std::sync::Arc<PageOffsets>)>>,
    builds: std::sync::atomic::AtomicU64,
}

/// Versions whose page tables are kept.
const PAGE_OFFSET_CACHE_ENTRIES: usize = 64;

impl PageOffsetCache {
    pub(super) fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            entries: std::sync::Mutex::new(std::collections::VecDeque::new()),
            builds: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// The table of `body`, built on the version's first range read.
    pub(super) fn get(
        &self,
        key: PageKey,
        body: &ContentBody,
    ) -> Option<std::sync::Arc<PageOffsets>> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(position) = entries.iter().position(|(held, _)| *held == key) {
            let entry = entries.remove(position)?;
            let pages = entry.1.clone();
            entries.push_front(entry);
            return Some(pages);
        }
        drop(entries);
        let pages = std::sync::Arc::new(PageOffsets::of(body)?);
        self.builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.push_front((key, pages.clone()));
        entries.truncate(PAGE_OFFSET_CACHE_ENTRIES);
        Some(pages)
    }

    /// Forget every table, as sealing forgets other derived plaintext facts.
    pub(super) fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Tables built so far, for tests.
    #[cfg(test)]
    pub(super) fn builds(&self) -> u64 {
        self.builds.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Authenticate only the units of one pinned body that intersect the range.
/// With the body's page offsets the read starts at the page holding the
/// range instead of the first unit.
#[allow(clippy::too_many_arguments)]
pub(super) fn read_snapshot_range_to_writer<W: Write>(
    cas: &crate::core::ContentAddressedStorage,
    unit_cache: &super::unit_cache::UnitPlaintextCache,
    body: &ContentBody,
    pages: Option<&PageOffsets>,
    keys: &UnitKeys,
    offset_bytes: u64,
    length_bytes: u64,
    sequential: bool,
    writer: &mut W,
    check_session: impl Fn() -> Result<()>,
) -> Result<u64> {
    check_session()?;
    let end_bytes = range_end(offset_bytes, length_bytes, body.size)?;
    if offset_bytes >= end_bytes {
        return Ok(0);
    }
    if sequential {
        read_ahead(cas, body, end_bytes);
    }
    let mut written_bytes = 0u64;
    let (first, mut unit_start_bytes) =
        pages.map_or((0, 0), |pages| pages.page_start(offset_bytes));
    let mut prefetched_until = first;
    for (index, unit) in body.units.iter().enumerate().skip(first) {
        let unit_end_bytes = unit_start_bytes + u64::from(unit.plain_len);
        if unit_start_bytes >= end_bytes {
            break;
        }
        if unit_end_bytes > offset_bytes {
            if index >= prefetched_until {
                prefetched_until = prefetch_window(cas, body, index, unit_start_bytes, end_bytes);
            }
            check_session()?;
            // Keep the unit only when this read stops inside it.
            let retain = end_bytes < unit_end_bytes;
            let plaintext = unit_cache
                .get_or_decrypt(body, index, retain, || read_unit(cas, body, index, keys))?;
            check_session()?;
            let begin = (offset_bytes.saturating_sub(unit_start_bytes)) as usize;
            let end = (end_bytes.min(unit_end_bytes) - unit_start_bytes) as usize;
            writer.write_all(&plaintext[begin..end])?;
            written_bytes += (end - begin) as u64;
        }
        unit_start_bytes = unit_end_bytes;
    }
    if written_bytes != end_bytes - offset_bytes {
        return Err(Error::Corrupted("Range plaintext length mismatch".into()));
    }
    Ok(written_bytes)
}

/// Ciphertext fetched ahead per batch when units are missing locally,
/// counted by each unit's stored length bound.
const PREFETCH_WINDOW_BYTES: u64 = 32 * 1024 * 1024;

/// Plaintext after a sequential read whose missing units the stores are
/// asked to fetch in the background.
const READ_AHEAD_BYTES: u64 = 128 * 1024 * 1024;

/// How far a read may start from where the previous read on the same inode
/// ended and still count as continuing it.
pub(super) const SEQUENTIAL_SLACK_BYTES: u64 = 4 * 1024 * 1024;

/// Ask the stores, without waiting, for the missing units after `end_bytes`
/// that a reader continuing in order will want next. Requests are often only
/// one unit long, so the batch prefetch inside a request cannot overlap the
/// fetches; a store that downloads one object at a time slowly gets several
/// downloads running at once instead.
fn read_ahead(cas: &crate::core::ContentAddressedStorage, body: &ContentBody, end_bytes: u64) {
    let limit_bytes = end_bytes.saturating_add(READ_AHEAD_BYTES);
    let mut start_bytes = 0u64;
    let mut ahead = Vec::new();
    for unit in &body.units {
        let unit_end_bytes = start_bytes + u64::from(unit.plain_len);
        if start_bytes >= limit_bytes {
            break;
        }
        if unit_end_bytes > end_bytes {
            ahead.push(unit.id);
        }
        start_bytes = unit_end_bytes;
    }
    if !ahead.is_empty() {
        cas.hint_chunks(&ahead);
    }
}

/// Batch-fetch the missing units from `first` on that the range still
/// needs, up to one window; returns the first unit after the window.
fn prefetch_window(
    cas: &crate::core::ContentAddressedStorage,
    body: &ContentBody,
    first: usize,
    first_start_bytes: u64,
    end_bytes: u64,
) -> usize {
    let mut batch = Vec::new();
    let mut batch_bytes = 0u64;
    let mut start_bytes = first_start_bytes;
    let mut next = first;
    for unit in &body.units[first..] {
        // The window and each fetch are budgeted by the most a copy can
        // take; the copy a source returns may be shorter.
        let bound = unit.stored_len_bound();
        if start_bytes >= end_bytes
            || (!batch.is_empty() && batch_bytes + bound > PREFETCH_WINDOW_BYTES)
        {
            break;
        }
        batch.push((unit.id, bound));
        batch_bytes += bound;
        start_bytes += u64::from(unit.plain_len);
        next += 1;
    }
    if batch.len() > 1 {
        let performance = crate::core::performance::PREFETCH.begin();
        let result = cas.prefetch_chunks(&batch);
        performance.finish(result.is_ok(), 0);
        if let Err(_error) = result {
            tracing::debug!(
                error_code = "content_prefetch_failed",
                "Batched content prefetch failed"
            );
        }
    }
    next
}

impl Vault {
    /// Atomically create an empty file, or open an existing one.
    ///
    /// `exclusive` rejects an existing path without changing it. Otherwise an
    /// existing file is kept unless `truncate` is true.
    pub fn create_file(&self, path: &str, exclusive: bool, truncate: bool) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Write, || {
            self.create_file_with_publish(path, exclusive, truncate, Publish::Rules)
        })
    }

    /// Like [`Self::create_file`]; [`Publish::Force`] publishes a new file
    /// that the local-only rules would keep on this device.
    pub fn create_file_with_publish(
        &self,
        path: &str,
        exclusive: bool,
        truncate: bool,
        publish: Publish,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Write, || {
            let mut inner = self.lock_inner()?;
            let path = super::destination_path(&inner, path)?;
            create_file_locked(&mut inner, &path, exclusive, truncate, publish)
        })
    }

    /// Atomically append to an existing file and return the original EOF offset.
    pub fn append_file(&self, path: &str, data: &[u8]) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Append, || {
            let mut inner = self.lock_inner()?;
            let path = super::existing_path(&inner, path)?;
            let located = inner.locate_or_not_found(&path)?;
            let offset_bytes = located.body()?.size;
            let end_bytes = offset_bytes.checked_add(data.len() as u64).ok_or_else(|| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Append end exceeds u64",
                ))
            })?;
            mutate_located(
                &mut inner,
                &located,
                Some((offset_bytes, end_bytes, data)),
                None,
            )?;
            Ok(offset_bytes)
        })
    }

    /// Stream a plaintext range clipped at EOF, authenticating each
    /// overlapping unit. Unselected units are not read.
    pub fn read_range_to_writer<W: Write>(
        &self,
        path: &str,
        offset_bytes: u64,
        length_bytes: u64,
        mut writer: W,
    ) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Read, || {
            self.open_file_handle(path)?.read_range_to_writer(
                offset_bytes,
                length_bytes,
                &mut writer,
            )
        })
    }

    /// Read an authenticated range into memory, reserving only its clipped size.
    pub fn read_range(&self, path: &str, offset_bytes: u64, length_bytes: u64) -> Result<Vec<u8>> {
        self.audited_vec_read(|| {
            let result: Result<Vec<u8>> = (|| {
                let handle = self.open_file_handle(path)?;
                let snapshot = handle.read_snapshot()?;
                let end_bytes = range_end(offset_bytes, length_bytes, snapshot.size_bytes())?;
                let capacity = usize::try_from(end_bytes.saturating_sub(offset_bytes))
                    .map_err(|_| Error::Other("Read range exceeds address space".into()))?;
                let mut data = Vec::new();
                data.try_reserve_exact(capacity)
                    .map_err(|_| Error::Other("Read range does not fit in memory".into()))?;
                snapshot.read_range_to_writer(offset_bytes, length_bytes, &mut data)?;
                Ok(data)
            })();
            if result.is_err() {
                crate::core::audit::scope::output(
                    0,
                    crate::core::audit::AuditCountAccuracy::ExactAtBoundary,
                );
            }
            result
        })
    }

    /// Patch an existing file, keeping its suffix and zero-filling gaps.
    pub fn write_range(&self, path: &str, offset_bytes: u64, data: &[u8]) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Write, || {
            let end_bytes = offset_bytes.checked_add(data.len() as u64).ok_or_else(|| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Write range end exceeds u64",
                ))
            })?;
            self.staging_space()?.retry(|| {
                let mut inner = self.lock_inner()?;
                let path = super::existing_path(&inner, path)?;
                let located = inner.locate_or_not_found(&path)?;
                mutate_located(
                    &mut inner,
                    &located,
                    Some((offset_bytes, end_bytes, data)),
                    None,
                )
            })
        })
    }

    /// Truncate or zero-extend an existing file with bounded buffers.
    pub fn truncate_file(&self, path: &str, size_bytes: u64) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Truncate, || {
            self.staging_space()?.retry(|| {
                let mut inner = self.lock_inner()?;
                let path = super::existing_path(&inner, path)?;
                let located = inner.locate_or_not_found(&path)?;
                mutate_located(&mut inner, &located, None, Some(size_bytes))
            })
        })
    }
}

/// Patch a file wherever it lives.
fn mutate_located(
    inner: &mut VaultInner,
    located: &Located,
    patch: Option<(u64, u64, &[u8])>,
    truncated_size_bytes: Option<u64>,
) -> Result<()> {
    match located {
        Located::Shared(live) => mutate_range_locked(inner, live, patch, truncated_size_bytes),
        Located::Local(entry) => mutate_local_locked(inner, entry, patch, truncated_size_bytes),
    }
}

pub(super) fn create_file_locked(
    inner: &mut VaultInner,
    path: &str,
    exclusive: bool,
    truncate: bool,
    publish: Publish,
) -> Result<()> {
    if let Some(located) = inner.locate_file(path)? {
        if exclusive {
            return Err(Error::already_exists(path));
        }
        return if truncate {
            mutate_located(inner, &located, None, Some(0))
        } else {
            Ok(())
        };
    }
    let directory = super::local_entries::by_path(&inner.db.read()?, path)?
        .is_some_and(|entry| entry.is_directory());
    if directory {
        return Err(Error::IsDirectory);
    }
    let body = inner.new_body(inner.clock.now_ns(), false);
    if inner.places_local_only(path, false, publish)? {
        return inner.local_create_file(path, body).map(drop);
    }
    let record = inner.new_path_record(path.to_owned(), VersionBody::Content(body))?;
    inner.commit(vec![IndexRecord::Version(record)]).map(drop)
}

fn overlay_patch(
    plaintext: &mut [u8],
    unit_start_bytes: u64,
    patch: Option<(u64, u64, &[u8])>,
) -> bool {
    let Some((patch_start, patch_end, data)) = patch else {
        return false;
    };
    let begin = patch_start.max(unit_start_bytes);
    let end = patch_end.min(unit_start_bytes + plaintext.len() as u64);
    if begin >= end {
        return false;
    }
    let selected =
        &mut plaintext[(begin - unit_start_bytes) as usize..(end - unit_start_bytes) as usize];
    let replacement = &data[(begin - patch_start) as usize..(end - patch_start) as usize];
    let changed = selected != replacement;
    selected.copy_from_slice(replacement);
    changed
}

/// A patched body that keeps existing ordinals, so a patch never rechunks an
/// unrelated suffix.
pub(super) struct Mutation {
    pub(super) body: ContentBody,
    /// New units, held by unpublished staging pins until publication or cancellation.
    pub(super) new_units: Vec<UnitRef>,
}

fn new_size(
    previous: &ContentBody,
    patch: Option<(u64, u64, &[u8])>,
    truncated: Option<u64>,
) -> u64 {
    truncated.unwrap_or_else(|| {
        patch
            .filter(|(_, _, data)| !data.is_empty())
            .map_or(previous.size, |(_, end, _)| previous.size.max(end))
    })
}

fn is_noop(previous: &ContentBody, patch: Option<(u64, u64, &[u8])>, size: u64) -> bool {
    (patch.is_none() && size == previous.size) || patch.is_some_and(|(_, _, data)| data.is_empty())
}

/// Derive the content type and `cipherfs.*` attributes again when a mutation
/// can change the examined leading bytes, reading the window like any other
/// unit read.
fn refresh_analysis(
    inner: &VaultInner,
    previous: &ContentBody,
    body: &mut ContentBody,
    touches_head: bool,
    keys: &UnitKeys,
) -> Result<()> {
    let window = crate::core::attributes::HEAD_WINDOW_BYTES as u64;
    let touches_head = body.size < window || previous.size < window || touches_head;
    if !touches_head {
        return Ok(());
    }
    let wanted = body.size.min(window);
    let mut head = Vec::new();
    for index in 0..body.units.len() {
        if head.len() as u64 >= wanted {
            break;
        }
        head.extend_from_slice(&read_unit(&inner.cas, body, index, keys)?);
    }
    head.truncate(usize::try_from(wanted).unwrap_or(usize::MAX));
    let analysis = crate::core::attributes::analyze(&head);
    body.apply_analysis(&analysis);
    Ok(())
}

fn build_mutation(
    inner: &VaultInner,
    previous: &ContentBody,
    local: bool,
    patch: Option<(u64, u64, &[u8])>,
    size_bytes: u64,
) -> Result<Mutation> {
    build_mutations(
        inner,
        previous,
        local,
        &patch.into_iter().collect::<Vec<_>>(),
        size_bytes,
    )
}

/// Apply an ordered bounded batch, decrypting each affected old unit only once.
pub(super) fn build_mutations(
    inner: &VaultInner,
    previous: &ContentBody,
    local: bool,
    patches: &[(u64, u64, &[u8])],
    size_bytes: u64,
) -> Result<Mutation> {
    build_mutation_with(
        inner,
        previous,
        local,
        &mut SlicePatches(patches),
        size_bytes,
    )
}

/// Like [`build_mutations`], with new units growing the file up to
/// `unit_size_bytes` instead of the configured mutation unit size.
pub(super) fn build_mutations_sized(
    inner: &VaultInner,
    previous: &ContentBody,
    local: bool,
    patches: &[(u64, u64, &[u8])],
    size_bytes: u64,
    unit_size_bytes: usize,
) -> Result<Mutation> {
    let mut patches = SlicePatches(patches);
    match build_sized(
        inner,
        previous,
        local,
        &mut patches,
        size_bytes,
        unit_size_bytes,
    ) {
        Err(error)
            if super::write_options::default_growth_requires_compaction(
                &error,
                inner.write_options.storage.mutation_unit_size_bytes,
            ) =>
        {
            build_compacted(
                inner,
                previous,
                local,
                &mut patches,
                size_bytes,
                inner.write_options.storage.mutation_unit_size_bytes,
            )
        }
        result => result,
    }
}

pub(super) trait MutationPatches {
    fn intersects(&self, start_bytes: u64, end_bytes: u64) -> bool;
    fn overlay(&mut self, output: &mut [u8], start_bytes: u64) -> Result<bool>;
    fn touches_head(&self) -> bool;
}

struct SlicePatches<'a>(&'a [(u64, u64, &'a [u8])]);
impl MutationPatches for SlicePatches<'_> {
    fn intersects(&self, start_bytes: u64, end_bytes: u64) -> bool {
        self.0
            .iter()
            .any(|(start, end, _)| *start < end_bytes && *end > start_bytes)
    }
    fn overlay(&mut self, output: &mut [u8], start_bytes: u64) -> Result<bool> {
        let mut changed = false;
        for patch in self.0 {
            changed |= overlay_patch(output, start_bytes, Some(*patch));
        }
        Ok(changed)
    }
    fn touches_head(&self) -> bool {
        self.0.iter().any(|(start, _, data)| {
            !data.is_empty() && *start < crate::core::attributes::HEAD_WINDOW_BYTES as u64
        })
    }
}

pub(super) fn build_mutation_with(
    inner: &VaultInner,
    previous: &ContentBody,
    local: bool,
    patches: &mut impl MutationPatches,
    size_bytes: u64,
) -> Result<Mutation> {
    let unit_size_bytes = inner.write_options.storage.mutation_unit_size_bytes;
    match build_sized(inner, previous, local, patches, size_bytes, unit_size_bytes) {
        Err(error)
            if super::write_options::default_growth_requires_compaction(
                &error,
                unit_size_bytes,
            ) =>
        {
            build_compacted(inner, previous, local, patches, size_bytes, unit_size_bytes)
        }
        result => result,
    }
}

/// Rebuild a fragmented default layout with bounded plaintext memory. Every
/// shifted ordinal is sealed again, since it is part of the unit's AAD.
fn build_compacted(
    inner: &VaultInner,
    previous: &ContentBody,
    local: bool,
    patches: &mut impl MutationPatches,
    size_bytes: u64,
    unit_size: usize,
) -> Result<Mutation> {
    let mut preflight =
        super::write_options::ContentUnitBudget::new(inner.write_options.content_max_units);
    let mut remaining = size_bytes;
    while remaining != 0 {
        let plain_len = remaining.min(unit_size as u64) as u32;
        let example = UnitRef {
            id: [0; 32],
            plain_len: plain_len,
        };
        preflight.push(&example)?;
        remaining -= u64::from(plain_len);
    }

    let keys = inner.unit_keys(previous)?.for_local(local);
    let mut body = previous.clone();
    body.size = size_bytes;
    body.mtime_ns = inner.clock.now_ns();
    body.units.clear();
    let mut new_units = Vec::new();
    let mut old_index = 0usize;
    let mut old_start = 0u64;
    let mut old_plain = None;
    let build = (|| -> Result<()> {
        let mut offset = 0u64;
        while offset < size_bytes {
            let length = (size_bytes - offset).min(unit_size as u64) as usize;
            let mut plaintext = zeroize::Zeroizing::new(vec![0; length]);
            let end = offset + length as u64;
            let mut cursor = offset;
            while cursor < end.min(previous.size) {
                let old = previous
                    .units
                    .get(old_index)
                    .ok_or_else(|| Error::Corrupted("Compaction source unit is missing".into()))?;
                if old_plain.is_none() {
                    old_plain = Some(read_unit(&inner.cas, previous, old_index, &keys)?);
                }
                let old_end = old_start + u64::from(old.plain_len);
                let copied_end = end.min(old_end);
                let source = old_plain
                    .as_ref()
                    .ok_or_else(|| Error::Corrupted("Compaction source unit is missing".into()))?;
                plaintext[(cursor - offset) as usize..(copied_end - offset) as usize]
                    .copy_from_slice(
                        &source[(cursor - old_start) as usize..(copied_end - old_start) as usize],
                    );
                cursor = copied_end;
                if cursor == old_end {
                    old_plain = None;
                    old_index += 1;
                    old_start = old_end;
                }
            }
            patches.overlay(&mut plaintext, offset)?;
            let unit = seal_owned_unit(
                &inner.cas,
                std::mem::take(&mut *plaintext),
                &keys,
                inner.current_epoch,
            )?;
            body.units.push(unit.clone());
            new_units.push(unit);
            offset = end;
        }
        refresh_analysis(inner, previous, &mut body, patches.touches_head(), &keys)?;
        body.validate()
    })();
    if let Err(error) = build {
        if let Err(_error) = inner
            .cas
            .release_staged_chunks(&new_units.iter().map(|unit| unit.id).collect::<Vec<_>>())
        {
            tracing::warn!(
                error_code = "range_compaction_cleanup_failed",
                "Failed to release unpublished compacted units"
            );
        }
        return Err(error);
    }
    Ok(Mutation { body, new_units })
}

fn build_sized(
    inner: &VaultInner,
    previous: &ContentBody,
    local: bool,
    patches: &mut impl MutationPatches,
    size_bytes: u64,
    unit_size_bytes: usize,
) -> Result<Mutation> {
    previous.validate()?;
    let mut body = previous.clone();
    body.size = size_bytes;
    body.mtime_ns = inner.clock.now_ns();
    body.units = Vec::new();
    let keys = inner.unit_keys(previous)?.for_local(local);
    let epoch = inner.current_epoch;
    let unit_size = unit_size_bytes.clamp(1, MAX_UNIT_PLAINTEXT_BYTES as usize);
    let mut new_units = Vec::new();
    let mut budget =
        super::write_options::ContentUnitBudget::new(inner.write_options.content_max_units);
    let mut old_start = 0u64;
    let mut output_end = 0u64;
    let seal = |_body: &ContentBody, _index: usize, plaintext: &[u8]| {
        seal_owned_unit(&inner.cas, plaintext.to_vec(), &keys, epoch)
    };
    let build = (|| -> Result<()> {
        for (index, old) in previous.units.iter().enumerate() {
            let old_end = old_start + u64::from(old.plain_len);
            if old_start >= size_bytes {
                // Discarded local content still authenticates; remote content is not fetched.
                if inner.cas.has_cached_chunk(&old.id)? {
                    read_unit(&inner.cas, previous, index, &keys)?;
                }
                old_start = old_end;
                continue;
            }
            let mut length = (old_end.min(size_bytes) - old_start) as usize;
            if index + 1 == previous.units.len() && size_bytes > previous.size && length < unit_size
            {
                length = usize::try_from(size_bytes - old_start)
                    .unwrap_or(usize::MAX)
                    .min(unit_size);
            }
            let end = old_start + length as u64;
            let intersects = patches.intersects(old_start, end);
            let unit = if length != old.plain_len as usize || intersects {
                let mut plaintext = read_unit(&inner.cas, previous, index, &keys)?;
                let resized = plaintext.len() != length;
                plaintext.resize(length, 0);
                let changed = patches.overlay(&mut plaintext, old_start)?;
                if resized || changed {
                    let unit = seal(&body, index, &plaintext)?;
                    new_units.push(unit.clone());
                    unit
                } else {
                    old.clone()
                }
            } else {
                old.clone()
            };
            body.units.push(unit);
            budget.push(
                body.units
                    .last()
                    .ok_or_else(|| Error::Corrupted("Missing mutation unit".into()))?,
            )?;
            output_end = end;
            old_start = old_end;
        }
        while output_end < size_bytes {
            let length = usize::try_from(size_bytes - output_end)
                .unwrap_or(usize::MAX)
                .min(unit_size);
            let mut plaintext = zeroize::Zeroizing::new(vec![0; length]);
            patches.overlay(&mut plaintext, output_end)?;
            let unit = seal(&body, body.units.len(), &plaintext)?;
            body.units.push(unit.clone());
            new_units.push(unit);
            budget.push(
                body.units
                    .last()
                    .ok_or_else(|| Error::Corrupted("Missing mutation unit".into()))?,
            )?;
            output_end += length as u64;
        }
        refresh_analysis(inner, previous, &mut body, patches.touches_head(), &keys)?;
        body.validate()
    })();
    if let Err(error) = build {
        if let Err(_error) = inner
            .cas
            .release_staged_chunks(&new_units.iter().map(|unit| unit.id).collect::<Vec<_>>())
        {
            tracing::warn!(
                error_code = "range_staging_cleanup_failed",
                "Failed to release unpublished range units"
            );
        }
        return Err(error);
    }
    Ok(Mutation { body, new_units })
}

// A durable metadata commit disarms cancellation before fallible post-commit work.
struct RangeStaging<'a> {
    cas: std::sync::Arc<crate::core::ContentAddressedStorage>,
    hashes: &'a [[u8; 32]],
    committed: bool,
}
impl RangeStaging<'_> {
    fn publish(&mut self) {
        self.committed = true;
        if let Err(_error) = self.cas.promote_staged_chunks(self.hashes) {
            tracing::warn!(
                error_code = "range_staging_promotion_failed",
                "Committed range retains excess staging pins until reopen"
            );
        }
    }
}
impl Drop for RangeStaging<'_> {
    fn drop(&mut self) {
        if !self.committed {
            if let Err(_error) = self.cas.release_staged_chunks(self.hashes) {
                tracing::warn!(
                    error_code = "range_staging_cleanup_failed",
                    "Failed to release unpublished range units"
                );
            }
        }
    }
}

/// Patch the current version of a live file and publish the result.
pub(super) fn mutate_range_locked(
    inner: &mut VaultInner,
    live: &LiveFile,
    patch: Option<(u64, u64, &[u8])>,
    truncated_size_bytes: Option<u64>,
) -> Result<()> {
    let previous = live.body()?;
    let size_bytes = new_size(previous, patch, truncated_size_bytes);
    if is_noop(previous, patch, size_bytes) {
        return Ok(());
    }
    let mutation = build_mutation(inner, previous, false, patch, size_bytes)?;
    let hashes = mutation
        .new_units
        .iter()
        .map(|unit| unit.id)
        .collect::<Vec<_>>();
    let mut staging = RangeStaging {
        cas: inner.cas.clone(),
        hashes: &hashes,
        committed: false,
    };
    let packs = super::remote_packs::WritePackBatch::from_cached(
        inner,
        live.file,
        &mutation.body.units,
        false,
        &mutation.new_units,
    )?;
    let mut record_packs = |tx: &WriteTx<'_>| packs.record(tx);
    let preparation = CommitPreparation::AtomicLocal(&mut record_packs);
    let records = super::conflicts::content_records(
        &inner.db.read()?,
        live.file,
        &live.state.path,
        mutation.body,
        live.current.record.identity.clone(),
    )?;
    let epoch = inner.current_epoch;
    let result = if inner.write_options.publisher.publish_window_ms != 0 {
        let result = inner.queue_with_preparation(
            records,
            epoch,
            &hashes,
            || staging.publish(),
            preparation,
            false,
        );
        if result.is_ok() {
            inner.publisher_signal.request();
        }
        result
    } else {
        inner.commit_with_preparation(
            records,
            None,
            epoch,
            &hashes,
            || staging.publish(),
            preparation,
        )
    };
    packs.finish(inner, staging.committed)?;
    result.map(drop)
}

/// Patch a local-only file; its entry transaction owns the occurrence delta.
pub(super) fn mutate_local_locked(
    inner: &mut VaultInner,
    entry: &LocalEntry,
    patch: Option<(u64, u64, &[u8])>,
    truncated_size_bytes: Option<u64>,
) -> Result<()> {
    let previous = entry
        .body
        .as_ref()
        .ok_or_else(|| Error::Corrupted("A local-only file has no content".into()))?;
    let size_bytes = new_size(previous, patch, truncated_size_bytes);
    if is_noop(previous, patch, size_bytes) {
        return Ok(());
    }
    let mutation = build_mutation(inner, previous, true, patch, size_bytes)?;
    let hashes = mutation
        .new_units
        .iter()
        .map(|unit| unit.id)
        .collect::<Vec<_>>();
    let mut staging = RangeStaging {
        cas: inner.cas.clone(),
        hashes: &hashes,
        committed: false,
    };
    let packs = super::remote_packs::WritePackBatch::from_cached(
        inner,
        entry.id,
        &mutation.body.units,
        true,
        &mutation.new_units,
    )?;
    let result =
        inner.local_replace_with_publication(entry, mutation.body, &hashes, Some(&packs), || {
            staging.publish()
        });
    packs.finish(inner, staging.committed)?;
    result.map(drop)
}

/// Publish a private handle body without adding a persistent index occurrence.
pub(super) fn publish_orphan_locked(inner: &VaultInner, mutation: &Mutation) -> Result<()> {
    let hashes = mutation
        .new_units
        .iter()
        .map(|unit| unit.id)
        .collect::<Vec<_>>();
    let mut staging = RangeStaging {
        cas: inner.cas.clone(),
        hashes: &hashes,
        committed: false,
    };
    super::pin_runtime_units(&inner.cas, &mutation.body.units)?;
    let publication = (|| {
        let tx = inner.db.write()?;
        inner.cas.publish_staged_locations(&tx, &hashes)?;
        tx.commit()?;
        inner.cas.protect_private_units(&hashes)
    })();
    if let Err(error) = publication {
        super::release_runtime_units(&inner.cas, &mutation.body.units);
        return Err(error);
    }
    staging.publish();
    Ok(())
}

#[cfg(test)]
mod mutation_measurement {
    use super::*;

    #[test]
    #[ignore = "release-mode measurement for the format limit table"]
    #[allow(clippy::print_stderr)]
    fn small_range_mutation_at_large_unit_counts() -> Result<()> {
        const UNIT_BYTES: usize = 4 * 1024 * 1024;
        const SAMPLES: usize = 9;

        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_write_options(crate::core::VaultWriteOptions {
            chunking: crate::core::chunking::ChunkingStrategy::Fixed {
                chunk_size_bytes: UNIT_BYTES,
            },
            ..crate::core::VaultWriteOptions::default()
        })?;
        vault.write_file("source", &vec![0x25; UNIT_BYTES])?;
        vault.flush_pending_records()?;
        let units = vault.content_units("source")?;
        assert_eq!(units.len(), 1);
        let original = UnitRef {
            id: units[0],
            plain_len: UNIT_BYTES as u32,
        };
        let inner = vault.lock_inner()?;
        let mut previous = ContentBody {
            size: 0,
            mtime_ns: 0,
            executable: false,
            is_symlink: false,
            subtree: crate::core::index::SubtreeId::ROOT,
            units: Vec::new(),
            content_type: crate::core::attributes::OCTET_STREAM.to_owned(),
            attributes: Vec::new(),
        };
        for count in [4, 256, 16_384, 262_144, 2_097_152] {
            previous.units.resize(count, original);
            previous.size = count as u64 * UNIT_BYTES as u64;
            let patch = [(previous.size - 1, previous.size, &[0x26][..])];
            let mut timings = Vec::with_capacity(SAMPLES);
            for sample in 0..=SAMPLES {
                let start = std::time::Instant::now();
                let changed = build_mutations(&inner, &previous, false, &patch, previous.size)?;
                let elapsed = start.elapsed();
                assert_eq!(changed.new_units.len(), 1);
                let changed_hashes = [changed.new_units[0].id];
                let _changed = RangeStaging {
                    cas: inner.cas.clone(),
                    hashes: &changed_hashes,
                    committed: false,
                };
                assert_eq!(changed.body.units.len(), count);
                assert_eq!(changed.body.units[count - 2], original);
                assert_eq!(changed.body.units[count - 1], changed.new_units[0]);
                assert_ne!(changed.new_units[0].id, original.id);
                if sample != 0 {
                    timings.push(elapsed);
                }
            }
            timings.sort_unstable();
            eprintln!(
                "one-byte tail mutation: {count} units, {} bytes, median {:?}",
                previous.size,
                timings[SAMPLES / 2]
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod compaction_failure_tests {
    use super::*;
    use crate::core::{VaultWriteOptions, chunking::ChunkingStrategy};

    struct FailSecondOverlay(usize);

    impl MutationPatches for FailSecondOverlay {
        fn intersects(&self, _: u64, _: u64) -> bool {
            false
        }

        fn overlay(&mut self, _: &mut [u8], _: u64) -> Result<bool> {
            self.0 += 1;
            if self.0 == 2 {
                return Err(Error::Io(std::io::Error::other("injected staging failure")));
            }
            Ok(false)
        }

        fn touches_head(&self) -> bool {
            false
        }
    }

    #[test]
    fn staged_compaction_failure_keeps_committed_body_and_releases_pins() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let vault = Vault::create(temporary.path(), "pw")?;
        vault.set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 1024,
            },
            ..VaultWriteOptions::default()
        })?;
        let original = vec![0x56; 2 * 1024 * 1024];
        vault.write_file("file", &original)?;
        vault.flush_pending_records()?;
        let version = vault.head("file")?.version;
        {
            let inner = vault.lock_inner()?;
            let previous = inner.locate_or_not_found("file")?.body()?.clone();
            let error = build_compacted(
                &inner,
                &previous,
                false,
                &mut FailSecondOverlay(0),
                previous.size + 1,
                2 * 1024 * 1024,
            )
            .err()
            .ok_or_else(|| Error::Corrupted("Expected injected staging failure".into()))?;
            assert!(
                matches!(error, Error::Io(source) if source.to_string() == "injected staging failure")
            );
        }
        assert_eq!(vault.head("file")?.version, version);
        assert_eq!(vault.read_file("file")?, original);
        assert_eq!(vault.fsck(true)?.staged_reference_count, 0);
        let mut options = VaultWriteOptions {
            content_max_units: 95,
            ..VaultWriteOptions::default()
        };
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        vault.truncate_file("file", original.len() as u64 + 1)?;
        assert_eq!(vault.content_units("file")?.len(), 2);
        let mut expected = original;
        expected.push(0);
        assert_eq!(vault.read_file("file")?, expected);
        assert_eq!(vault.fsck(true)?.staged_reference_count, 0);
        Ok(())
    }
}

#[cfg(test)]
mod page_offset_tests {
    use super::*;
    use crate::core::index::manifest::MANIFEST_LEAF_MAX_UNITS;
    use crate::core::{VaultWriteOptions, chunking::ChunkingStrategy};

    #[test]
    fn page_offsets_start_each_leaf_page_and_find_the_page_of_an_offset() -> Result<()> {
        let body = |count: usize| ContentBody {
            size: count as u64 * 2,
            mtime_ns: 0,
            executable: false,
            is_symlink: false,
            subtree: crate::core::index::SubtreeId::ROOT,
            units: (0..count)
                .map(|index| UnitRef {
                    id: [index as u8; 32],
                    plain_len: 2,
                })
                .collect(),
            content_type: crate::core::attributes::OCTET_STREAM.to_owned(),
            attributes: Vec::new(),
        };
        // One page needs no table.
        assert!(PageOffsets::of(&body(MANIFEST_LEAF_MAX_UNITS)).is_none());
        let pages =
            PageOffsets::of(&body(2 * MANIFEST_LEAF_MAX_UNITS + 1)).ok_or(Error::Aborted)?;
        let page_bytes = MANIFEST_LEAF_MAX_UNITS as u64 * 2;
        assert_eq!(pages.0, vec![0, page_bytes, 2 * page_bytes]);
        assert_eq!(pages.page_start(0), (0, 0));
        assert_eq!(pages.page_start(page_bytes - 1), (0, 0));
        assert_eq!(
            pages.page_start(page_bytes),
            (MANIFEST_LEAF_MAX_UNITS, page_bytes)
        );
        assert_eq!(
            pages.page_start(2 * page_bytes + 1),
            (2 * MANIFEST_LEAF_MAX_UNITS, 2 * page_bytes)
        );
        Ok(())
    }

    /// Range reads of one version build its page table once, whether through
    /// one handle, through new handles, or through the vault; a new version
    /// builds its own.
    #[test]
    fn a_version_builds_its_page_table_once_across_range_reads() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let vault = Vault::create(temporary.path().join("vault"), "pw")?;
        vault.set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 2,
            },
            ..VaultWriteOptions::default()
        })?;
        let data: Vec<u8> = (0..(MANIFEST_LEAF_MAX_UNITS + 1) * 2)
            .map(|index| (index % 251) as u8)
            .collect();
        vault.write_file("file", &data)?;
        vault.flush_pending_records()?;
        let builds = || -> Result<u64> { Ok(vault.lock_inner()?.page_tables.builds()) };
        assert_eq!(builds()?, 0);
        let end = data.len() as u64;
        let handle = vault.open_file_handle("file")?;
        for (offset, length) in [(end - 3, 3), (1, 2), (end - 1, 1)] {
            let mut out = Vec::new();
            handle.read_range_to_writer(offset, length, &mut out)?;
            assert_eq!(out, data[offset as usize..(offset + length) as usize]);
        }
        assert_eq!(builds()?, 1);
        drop(handle);
        assert_eq!(
            vault.read_range("file", end - 2, 2)?,
            data[data.len() - 2..]
        );
        assert_eq!(vault.read_range("file", 0, 2)?, data[..2]);
        assert_eq!(builds()?, 1);
        let mut changed = data.clone();
        changed[0] ^= 1;
        vault.write_file("file", &changed)?;
        vault.flush_pending_records()?;
        assert_eq!(vault.read_range("file", 0, 2)?, changed[..2]);
        assert_eq!(
            vault.read_range("file", end - 2, 2)?,
            changed[changed.len() - 2..]
        );
        assert_eq!(builds()?, 2);
        Ok(())
    }

    /// Files of exactly N and N + 1 units write, read by range across the
    /// page boundary and export.
    #[test]
    fn files_of_one_full_page_and_one_unit_more_write_read_and_export() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let vault = Vault::create(temporary.path().join("vault"), "pw")?;
        vault.set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 3,
            },
            ..VaultWriteOptions::default()
        })?;
        let content =
            |units: usize| -> Vec<u8> { (0..units * 3).map(|index| (index % 251) as u8).collect() };
        for (name, units) in [
            ("full", MANIFEST_LEAF_MAX_UNITS),
            ("over", MANIFEST_LEAF_MAX_UNITS + 1),
        ] {
            let data = content(units);
            vault.write_file(name, &data)?;
            vault.flush_pending_records()?;
            assert_eq!(vault.content_units(name)?.len(), units);
            assert_eq!(vault.read_file(name)?, data);
            let boundary = (MANIFEST_LEAF_MAX_UNITS * 3) as u64;
            for (offset, length) in [
                (0, 7),
                (boundary - 4, 8),
                (boundary - 1, 4),
                (data.len() as u64 - 2, 10),
            ] {
                let start = offset.min(data.len() as u64) as usize;
                let end = (offset + length).min(data.len() as u64) as usize;
                assert_eq!(
                    vault.read_range(name, offset, length)?,
                    data[start..end],
                    "{name} at {offset}"
                );
                // A held handle builds its page table once and reuses it.
                let handle = vault.open_file_handle(name)?;
                let mut out = Vec::new();
                handle.read_range_to_writer(offset, length, &mut out)?;
                assert_eq!(out, data[start..end], "{name} handle at {offset}");
                out.clear();
                handle.read_range_to_writer(0, 5, &mut out)?;
                assert_eq!(out, data[..5]);
            }
        }
        let target = temporary.path().join("export");
        vault.export_plaintext(&target, crate::core::ExportOptions::default())?;
        assert_eq!(
            std::fs::read(target.join("full"))?,
            content(MANIFEST_LEAF_MAX_UNITS)
        );
        assert_eq!(
            std::fs::read(target.join("over"))?,
            content(MANIFEST_LEAF_MAX_UNITS + 1)
        );
        Ok(())
    }
}
