//! Exchanging segments with stores and peers.

use super::*;
mod notice;
use crate::core::index::{ImportOutcome, ObjectName, SegmentRef, StoreId};
use crate::core::storage::metadata_store::{SegmentMeta, decode_segment_key, segment_key};
use crate::core::wire::{WireValue, index as value};
use prost::Message;
use std::collections::BTreeSet;

const FORMAT_BLOCK_PREFIX: &[u8] = crate::core::format::labels::WIRE_FORMAT_BLOCK_PREFIX.as_bytes();
const MAX_FORMAT_BLOCK_BYTES: usize = 256;
/// Positions of one author's chain that one pass of a re-send scan reads at
/// most. The scan resumes where its last pass stopped, so this bounds the
/// work of a pass, not the distance between a reference and its re-send.
pub const PAGE_RESEND_SCAN_SEGMENTS_COUNT: usize = 64;

/// How far a re-send scan for one waiting segment has read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResendScanProgress {
    /// The next position the scan reads.
    pub next_seq: u64,
    /// Positions read over all passes.
    pub scanned_segments_count: u64,
    /// Bytes of those positions.
    pub scanned_bytes: u64,
    /// Passes made.
    pub passes_count: u64,
}

// A checkpoint can omit descriptors at or below its base tips. A page-only
// source has no retained record stamp either. Never infer delivery from a gap.
fn archived_interior(tx: &impl TxRead, device: DeviceId, seq: u64) -> Result<bool> {
    use crate::core::storage::anchor_archive;
    let Some(head) = anchor_archive::head(tx)? else {
        return Ok(false);
    };
    let base = anchor_archive::frontier_for_anchor(tx, head.proof.candidate.previous_anchor)?;
    Ok(base
        .iter()
        .any(|tip| tip.device == device && seq <= tip.seq))
}

thread_local! {
    /// Pages later segments of the same author carry, offered with the
    /// segment of this hash while it is imported on this thread.
    static LATER_PAGES: std::cell::RefCell<
        Option<([u8; 32], crate::core::index::manifest::PageMap)>,
    > = const { std::cell::RefCell::new(None) };
    /// The last page digest the offered pages lacked during that import.
    static MISSING_PAGE: std::cell::Cell<Option<[u8; 32]>> = const { std::cell::Cell::new(None) };
}

/// The pages offered with this segment by
/// [`Vault::import_segment_with_later`], when it is the one being imported.
pub(super) fn offered_later_pages(
    bytes: &[u8],
) -> Result<Option<crate::core::index::manifest::PageMap>> {
    let hash = segment::segment_hash(bytes);
    Ok(LATER_PAGES.with(|cell| {
        cell.borrow()
            .as_ref()
            .filter(|(offered, _)| *offered == hash)
            .map(|(_, pages)| crate::core::index::manifest::PageMap(pages.0.clone()))
    }))
}

/// Offered pages that note each digest they lack. A decode stops at the
/// first page no source holds, so the last noted digest is the one that
/// left the version unresolved.
pub(super) struct RecordingPages<'a>(pub &'a crate::core::index::manifest::PageMap);

impl crate::core::index::manifest::PageSource for RecordingPages<'_> {
    fn page(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<crate::core::index::manifest::ManifestPage>> {
        let page = crate::core::index::manifest::PageSource::page(self.0, digest)?;
        if page.is_none() {
            MISSING_PAGE.with(|cell| cell.set(Some(*digest)));
        }
        Ok(page)
    }
}

/// How a re-send carrier's reference stands for the segment waiting at `origin`.
enum ResendReference {
    /// This device holds the position.
    Held,
    /// The position follows the waiting segment, as an offered original
    /// shows; resolving the waiting segment cannot depend on it.
    Following,
    /// Not held yet.
    Missing,
    /// It contradicts the linked chain.
    Conflict,
}

fn resend_reference(
    inner: &VaultInner,
    tx: &impl TxRead,
    origin: SegmentRef,
    next_seq: u64,
    witnessed: &BTreeMap<(DeviceId, u64, [u8; 32]), &[u8]>,
    reference: &SegmentRef,
) -> Result<ResendReference> {
    use crate::core::storage::resend_scans;
    let author = origin.device;
    if reference.device == author && reference.seq >= origin.seq {
        if reference.seq >= next_seq {
            return Ok(ResendReference::Conflict);
        }
        return Ok(
            if resend_scans::position(tx, &author, origin, reference.seq)? == Some(reference.hash) {
                ResendReference::Held
            } else {
                ResendReference::Conflict
            },
        );
    }
    let applied = tx
        .frontier(&reference.device)?
        .is_some_and(|tip| reference.seq <= tip.applied_seq);
    match tx.segment_hash(&reference.device, reference.seq)? {
        Some(hash) if applied && hash == reference.hash => return Ok(ResendReference::Held),
        Some(hash) if hash != reference.hash => return Ok(ResendReference::Conflict),
        None if applied && archived_interior(tx, reference.device, reference.seq)? => {
            return Ok(ResendReference::Held);
        }
        _ => {}
    }
    if reference.device == author {
        return Ok(ResendReference::Missing);
    }
    let Some(witness) = witnessed.get(&(reference.device, reference.seq, reference.hash)) else {
        return Ok(ResendReference::Missing);
    };
    let Ok(header) = segment::authenticated_raw_header(witness) else {
        return Ok(ResendReference::Missing);
    };
    let Some(key) = inner.index_keys.get(&header.epoch) else {
        return Ok(ResendReference::Missing);
    };
    let Ok(carrier) = segment::page_carrier(witness, &key.snapshot()) else {
        return Ok(ResendReference::Missing);
    };
    if header.device != reference.device
        || header.seq != reference.seq
        || carrier.vault_id != inner.vault_id
    {
        return Ok(ResendReference::Missing);
    }
    for tip in &carrier.listed {
        if tip.device == author
            && tip.seq >= origin.seq
            && tip.seq < next_seq
            && resend_scans::position(tx, &author, origin, tip.seq)? == Some(tip.hash)
        {
            return Ok(ResendReference::Following);
        }
    }
    Ok(ResendReference::Missing)
}

/// Read one pass of the re-send scan for the segment at `origin` from the
/// offered positions of its author, and keep the result.
///
/// Every position read must continue the signed chain from the previous one
/// and be write-authorized. A position that carries pages, and every part
/// of a carrying atomic batch, must also name an admitted base anchor and
/// have each reference held, linked on this chain, or shown to follow the
/// waiting segment. A batch supplies its pages only once all its parts are
/// read. The scan stops without advancing where a position is not offered
/// or not yet acceptable, and the next pass starts there.
fn advance_resend_scan(
    inner: &VaultInner,
    tx: &WriteTx<'_>,
    origin: SegmentRef,
    own_batch: Option<crate::core::index::segment::BatchPart>,
    offered: &BTreeMap<u64, Vec<&[u8]>>,
    witnessed: &BTreeMap<(DeviceId, u64, [u8; 32]), &[u8]>,
) -> Result<crate::core::storage::resend_scans::ScanState> {
    use crate::core::storage::resend_scans::{self, ScanState};
    let author = origin.device;
    let mut state = match resend_scans::load(tx, &author, origin.seq)? {
        Some(state) if state.origin == origin.hash => state,
        stale => {
            if stale.is_some() {
                resend_scans::clear(tx, &author, origin.seq)?;
            }
            ScanState::new(origin, own_batch)
        }
    };
    let mut blockers = Vec::new();
    let mut budget = PAGE_RESEND_SCAN_SEGMENTS_COUNT;
    'scan: while budget > 0 {
        let seq = state.next_seq;
        let Some(copies) = offered.get(&seq) else {
            break;
        };
        let mut linked = None;
        for copy in copies {
            let hash = segment::segment_hash(copy);
            if tx
                .segment_meta(&author, seq)?
                .is_some_and(|known| known.hash != hash)
            {
                continue;
            }
            let header = segment::authenticated_raw_header(copy)?;
            let Some(key) = inner.index_keys.get(&header.epoch) else {
                continue;
            };
            let carrier = segment::page_carrier(copy, &key.snapshot())?;
            if carrier.vault_id == inner.vault_id && carrier.previous_hash == Some(state.previous) {
                linked = Some((hash, carrier, copy.len()));
                break;
            }
        }
        let Some((hash, carrier, length)) = linked else {
            break;
        };
        if !inner.membership.can_write_at(&author, seq) {
            break;
        }
        let part = carrier.batch_part()?;
        let collecting = match (state.batch, part) {
            (Some(_), Some(_)) => state.collecting,
            _ => true,
        };
        if collecting && (part.is_some() || !carrier.pages.0.is_empty()) {
            let crate::core::index::SourceBase::Anchor(base) = carrier.base else {
                break;
            };
            match crate::core::storage::anchor_archive::frontier_for_anchor(tx, base) {
                Ok(_) => {}
                Err(Error::Corrupted(reason))
                    if reason == "Anchor predecessor is outside the chain" =>
                {
                    break;
                }
                Err(error) => return Err(error),
            }
            for reference in &carrier.listed {
                match resend_reference(inner, tx, origin, seq, witnessed, reference)? {
                    ResendReference::Held | ResendReference::Following => {}
                    ResendReference::Missing => blockers.push(*reference),
                    ResendReference::Conflict => break 'scan,
                }
            }
            if !blockers.is_empty() {
                blockers.sort_unstable_by_key(|blocker| (blocker.device, blocker.seq));
                blockers.dedup();
                blockers.retain(|blocker| blocker.device != author);
                break;
            }
        }
        match (state.batch, part) {
            (None, None) => {
                resend_scans::put_pages(tx, &author, origin.seq, seq, &carrier.pages, false)?;
            }
            (None, Some(part)) if part.part == 1 && part.of >= 1 => {
                resend_scans::put_pages(tx, &author, origin.seq, seq, &carrier.pages, true)?;
                state.batch = Some(part);
            }
            (Some(previous), Some(part))
                if previous.of == part.of
                    && previous.part.checked_add(1) == Some(part.part)
                    && part.part <= part.of =>
            {
                if state.collecting {
                    resend_scans::put_pages(tx, &author, origin.seq, seq, &carrier.pages, true)?;
                }
                state.batch = Some(part);
            }
            _ => break,
        }
        if state.batch.is_some_and(|part| part.part == part.of) {
            if state.collecting {
                resend_scans::complete_batch(tx, &author, origin.seq)?;
            }
            state.batch = None;
            state.collecting = true;
        }
        resend_scans::put_position(tx, &author, origin.seq, seq, hash)?;
        state.previous = hash;
        state.next_seq = seq
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Segment sequence overflow".into()))?;
        state.scanned_count = state.scanned_count.saturating_add(1);
        state.scanned_bytes = state.scanned_bytes.saturating_add(length as u64);
        budget -= 1;
    }
    state.passes = state.passes.saturating_add(1);
    resend_scans::set_blockers(tx, &author, origin.seq, &blockers)?;
    resend_scans::store(tx, &author, origin.seq, &state)?;
    Ok(state)
}

/// Seek a lexical name cursor without walking metadata history. Canonical
/// device text preserves byte order; the shard and sequence are fixed-width
/// hexadecimal. Consequently segment-position prefixes have the same order as
/// the 40-byte database keys. The greatest prefix <= an arbitrary cursor is
/// the only earlier position whose hash/length suffix might still follow it.
fn segment_page_start(after: &str) -> Result<[u8; 40]> {
    let mut floor = [0u8; 40];
    for bit in 0..320 {
        let mut candidate = floor;
        candidate[bit / 8] |= 1 << (7 - bit % 8);
        let (device, seq) = decode_segment_key(&candidate)?;
        if ObjectName::segment_position_prefix(&device, seq).as_str() <= after {
            floor = candidate;
        }
    }
    Ok(floor)
}

fn held_original(tx: &impl TxRead, key: &[u8]) -> Result<Option<Vec<u8>>> {
    for table in [
        Table::Segments,
        Table::BootstrapSources,
        Table::AuthoritySegments,
    ] {
        if let Some(bytes) = tx.get_plain::<Vec<u8>>(table, key)? {
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

fn early_dormancy_key(position: SegmentRef, anchor: [u8; 32]) -> Vec<u8> {
    [
        b"early-dormancy-store-proof/v1/".as_slice(),
        anchor.as_slice(),
        position.device.0.as_slice(),
        position.seq.to_be_bytes().as_slice(),
        position.hash.as_slice(),
    ]
    .concat()
}

pub(super) fn early_dormancy_verified(
    tx: &impl TxRead,
    position: SegmentRef,
    anchor: [u8; 32],
) -> Result<bool> {
    Ok(tx.get_sealed::<u64>(Table::Settings, &early_dormancy_key(position, anchor))? == Some(1))
}

pub(super) fn validate_dormancy_declaration(
    tx: &impl TxRead,
    value: &crate::core::index::finality::MemberDormant,
    author: DeviceId,
) -> Result<()> {
    if value.validate(author).is_ok() {
        return Ok(());
    }
    value.validate_shape()?;
    value.deadline()?;
    if let Some(head) = crate::core::storage::anchor_archive::head(tx)? {
        if early_dormancy_verified(tx, value.last_position, head.proof.candidate.hash()?)? {
            return Ok(());
        }
    }
    Err(Error::Locked(
        "Early dormancy store evidence is unavailable".into(),
    ))
}

/// Local evidence of a verified, unsupported position in an authorized author's log.
#[derive(Clone, Debug)]
pub(super) struct FormatBlock {
    device: DeviceId,
    pub(super) blocked_seq: u64,
    format: u32,
    segment_hash: [u8; 32],
}

impl FormatBlock {
    fn validate_key(&self, key: &[u8]) -> Result<()> {
        if key.len() != FORMAT_BLOCK_PREFIX.len() + 32
            || !key.starts_with(FORMAT_BLOCK_PREFIX)
            || self.device.0.as_slice() != &key[FORMAT_BLOCK_PREFIX.len()..]
        {
            return Err(Error::Corrupted(
                "Invalid local format block identity".into(),
            ));
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        if self.blocked_seq == 0 || self.format == 0 {
            return Err(Error::Corrupted(
                "Invalid local format block identity".into(),
            ));
        }
        Ok(())
    }
}

impl WireValue for FormatBlock {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(crate::core::wire::metadata_generated::FormatBlock {
            device_id: value::device_to_bytes(self.device),
            blocked_sequence: self.blocked_seq,
            format: self.format,
            segment_hash: Some(value::digest_to_proto(&self.segment_hash)),
        }
        .encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_FORMAT_BLOCK_BYTES {
            return Err(Error::Corrupted(
                "Invalid local format block framing".into(),
            ));
        }
        let block = crate::core::wire::metadata_generated::FormatBlock::decode(bytes)
            .map_err(|_| Error::Corrupted("Invalid local format block encoding".into()))?;
        let device = value::device_from_bytes(&block.device_id)?;
        let block = Self {
            device,
            blocked_seq: block.blocked_sequence,
            format: block.format,
            segment_hash: value::digest_from_proto(crate::core::wire::required(
                block.segment_hash.as_ref(),
                "format block segment hash",
            )?)?,
        };
        block.validate()?;
        Ok(block)
    }
}

fn format_block_key(device: &DeviceId) -> Vec<u8> {
    let mut key = FORMAT_BLOCK_PREFIX.to_vec();
    key.extend_from_slice(&device.0);
    key
}

pub(super) const FORMAT_STOP_KEY: &[u8] = b"format-stop-required/v1";

pub(super) fn load_format_stop_required(db: &MetadataStore) -> Result<Option<u32>> {
    let tx = db.read()?;
    let Some(required) = tx.get_sealed::<u32>(Table::Settings, FORMAT_STOP_KEY)? else {
        return Ok(None);
    };
    Ok((required > crate::core::wire::LOCAL_MAX_FORMAT).then_some(required))
}

/// Load only this setting namespace; unrelated settings have different value types.
pub(super) fn load_format_blocks(db: &MetadataStore) -> Result<BTreeMap<DeviceId, FormatBlock>> {
    load_format_blocks_at_ceiling(db, crate::core::wire::LOCAL_MAX_FORMAT)
}

fn load_format_blocks_at_ceiling(
    db: &MetadataStore,
    ceiling: u32,
) -> Result<BTreeMap<DeviceId, FormatBlock>> {
    let tx = db.read()?;
    let mut blocks = BTreeMap::new();
    for (key, sealed) in tx.range_raw(
        Table::Settings,
        FORMAT_BLOCK_PREFIX,
        Some(&crate::core::helpers::prefix_end(FORMAT_BLOCK_PREFIX)),
        usize::MAX,
    )? {
        let block: FormatBlock = tx.open_sealed(Table::Settings, &key, &sealed)?;
        block.validate_key(&key)?;
        if block.format > ceiling {
            blocks.insert(block.device, block);
        }
    }
    Ok(blocks)
}

#[derive(Clone, Copy)]
pub(super) enum StoreCursorUpdate<'a> {
    Index,
    Content,
    Both(&'a BTreeMap<DeviceId, u64>),
}

fn store_mark_key(store: &StoreId, content: bool, device: &DeviceId) -> [u8; 49] {
    let mut key = [0; 49];
    key[..16].copy_from_slice(&store.0);
    key[16] = u8::from(content);
    key[17..].copy_from_slice(&device.0);
    key
}

pub(super) fn read_store_marks(
    tx: &impl TxRead,
    store: &StoreId,
    content: bool,
) -> Result<BTreeMap<DeviceId, u64>> {
    let prefix = [store.0.as_slice(), &[u8::from(content)]].concat();
    let end = [prefix.as_slice(), &[255; 33]].concat();
    tx.range_raw(Table::StoreMarks, &prefix, Some(&end), usize::MAX)?
        .into_iter()
        .map(|(key, value)| {
            if key.len() != 49 {
                return Err(Error::Corrupted("Invalid store cursor key".into()));
            }
            Ok((
                DeviceId(crate::core::helpers::try_bytes_into(&key[17..])?),
                u64::decode_wire(&value)?,
            ))
        })
        .collect()
}

impl VaultInner {
    /// Refuse publication once a later format is in force. The admitted anchor
    /// chain decides a vault-wide upgrade by itself (`FORMAT.md §6.5, §10`), so
    /// it is read here on every check, however the anchor was admitted and
    /// whatever was interrupted afterwards. A verified `u/` stop notice or
    /// archived upgrade chain records `format_stop_required`. A single peer's
    /// higher-format segment blocks importing that peer's `>= blocked_seq` log
    /// only — never local publication — except when the higher-format segment
    /// is signed by `self.device_id` itself (preventing local equivocation).
    pub(super) fn check_publication_format(&self) -> Result<()> {
        let own_block = self
            .format_blocks
            .get(&self.device_id)
            .map(|block| block.format);
        let stop = self.format_stop_required;
        let approved = self.approved_upgrade_format()?;
        match own_block.into_iter().chain(stop).chain(approved).max() {
            Some(format) => crate::core::wire::require_supported_format(format),
            None => Ok(()),
        }
    }

    /// The later format the admitted anchor chain approved, if any. Only the
    /// small head pointer is read each time; the head's candidate is decoded
    /// once per head and remembered under its hash.
    pub(super) fn approved_upgrade_format(&self) -> Result<Option<u32>> {
        let tx = self.db.read()?;
        let Some(head) = crate::core::storage::anchor_archive::head_header(&tx)? else {
            return Ok(None);
        };
        let format = match self.approved_upgrade.get() {
            Some((hash, format)) if hash == head.hash => format,
            _ => {
                let format = crate::core::storage::anchor_archive::approved_upgrade(&tx)?
                    .map_or(0, |(format, _)| format);
                self.approved_upgrade.set(Some((head.hash, format)));
                format
            }
        };
        Ok((format >= 2).then_some(format))
    }

    /// A format rejection never grants authority or advances a log position.
    pub(super) fn check_format_block(&self, device: &DeviceId, seq: u64) -> Result<()> {
        if *device == self.device_id {
            let tx = self.db.read()?;
            let own = tx.frontier(device)?;
            if own.as_ref().is_none_or(|frontier| seq > frontier.seq) {
                self.check_publication_format()?;
            }
            if let Some(own) = own {
                if seq > own.seq {
                    for (author, frontier) in tx.all_frontiers()? {
                        let Some(closed) =
                            crate::core::storage::anchor_archive::closed_position(&tx, author)?
                        else {
                            continue;
                        };
                        if frontier.applied_seq <= closed.seq {
                            continue;
                        }
                        let position = segment_key(&author, closed.seq + 1);
                        let bytes = tx
                            .get_plain::<Vec<u8>>(Table::Segments, &position)?
                            .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &position)?)
                            .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &position)?)
                            .ok_or_else(|| {
                                Error::Corrupted("Source above closure is unavailable".into())
                            })?;
                        let header = segment::verify_signature(&bytes)?;
                        let key = self.index_keys.get(&header.epoch).ok_or_else(|| {
                            Error::Corrupted("Source above closure has no index key".into())
                        })?;
                        let source = self.decode_index_segment(&bytes, key)?;
                        if matches!(source.records.first(), Some(IndexRecord::MemberActive)) {
                            crate::core::storage::finality::validate_active_records(&tx, &source)?;
                            continue;
                        }
                        if author == *device {
                            return Err(Error::Locked(
                                "Local writes depend on an abandoned member source; contact the vault owner for recovery".into(),
                            ));
                        }
                        if own.applied_seq != 0
                            && crate::core::storage::source_clocks::at(
                                &tx,
                                *device,
                                own.applied_seq,
                            )?
                            .iter()
                            .any(|past| past.device == author && past.seq > closed.seq)
                        {
                            return Err(Error::Locked(
                                "Local writes depend on an abandoned member source; contact the vault owner for recovery".into(),
                            ));
                        }
                    }
                }
            }
            if crate::core::storage::anchor_archive::closed_position(&tx, *device)?.is_some_and(
                |closed| seq > closed.seq && self.membership.dormant_at(device, closed.seq),
            ) {
                return Err(Error::Locked(
                    "This device is dormant; member return is required".into(),
                ));
            }
        }
        if let Some(block) = self.format_blocks.get(device) {
            if seq >= block.blocked_seq {
                return Err(Error::UnsupportedFormat {
                    format: block.format,
                    supported: crate::core::wire::LOCAL_MAX_FORMAT,
                });
            }
        }
        Ok(())
    }

    fn record_format_block(
        &mut self,
        header: &segment::RawSegmentHeader,
        hash: [u8; 32],
    ) -> Result<()> {
        if header.vault_id != self.vault_id
            || !self.membership.is_authorized(&header.device, header.seq)
            || self
                .format_blocks
                .get(&header.device)
                .is_some_and(|block| block.blocked_seq <= header.seq)
        {
            return Ok(());
        }
        let block = FormatBlock {
            device: header.device,
            blocked_seq: header.seq,
            format: header.format,
            segment_hash: hash,
        };
        let tx = self.db.write()?;
        tx.put_sealed(Table::Settings, &format_block_key(&header.device), &block)?;
        tx.commit()?;
        self.format_blocks.insert(header.device, block);
        self.pending_key_segments
            .retain(|(device, seq), _| *device != header.device || *seq < header.seq);
        Ok(())
    }
}

fn observe_deferred_anchor_successor(
    inner: &VaultInner,
    source: &crate::core::index::Segment,
    base: [u8; 32],
) -> Result<()> {
    use crate::core::storage::{anchor_events, anchor_locks};
    if source.vault_id != inner.vault_id
        || !inner.membership.is_authorized(&source.device, source.seq)
    {
        return Ok(());
    }
    let tx = inner.db.read()?;
    if !anchor_locks::vote_suppression(&tx, base)?
        .is_some_and(|guard| guard.required_devices.binary_search(&source.device).is_ok())
    {
        return Ok(());
    }
    let Some(event) = anchor_events::any_candidate(&tx, base)? else {
        return Err(Error::Corrupted(
            "Suppressed anchor candidate is missing".into(),
        ));
    };
    let IndexRecord::AnchorCandidate(old) = event.record else {
        return Err(Error::Corrupted(
            "Suppressed anchor candidate record differs".into(),
        ));
    };
    if old.hash()? != base {
        return Err(Error::Corrupted(
            "Suppressed anchor candidate identity differs".into(),
        ));
    }
    // The source's complete past is the candidate's cut joined with its
    // lists; it extends that cut unless its own base position is past its
    // predecessor.
    if source.causality.base != crate::core::index::SourceBase::Anchor(base)
        || crate::core::storage::anchor_archive::resolve_candidate(&tx, &old)
            .and_then(|old| crate::core::index::causality::segment_past(source, &old.cut()))
            .is_err()
    {
        return Ok(());
    }
    for record in &source.records {
        match record {
            IndexRecord::AnchorCandidate(candidate)
                if candidate.previous_anchor == base
                    && candidate.vault_id == inner.vault_id
                    && old.height.checked_add(1) == Some(candidate.height) =>
            {
                candidate.hash()?;
            }
            IndexRecord::AnchorVoteV1(vote)
                if vote.previous_anchor == base && vote.voter == source.device =>
            {
                vote.verify(inner.vault_id)?;
            }
            _ => continue,
        }
        drop(tx);
        let write = inner.db.write()?;
        anchor_locks::observe_successor_identity(&write, base, source.device)?;
        write.commit()?;
        break;
    }
    Ok(())
}

fn delivery_frontier(
    inner: &VaultInner,
    tx: &crate::core::storage::metadata_store::ReadTx<'_>,
    reference: SegmentRef,
) -> Result<Vec<SegmentRef>> {
    let mut original = held_original(tx, &segment_key(&reference.device, reference.seq))?;
    let anchored = if original.is_none() {
        crate::core::storage::source_clocks::anchored_source(tx, reference)?
    } else {
        None
    };
    if original.is_none()
        && anchored.is_none()
        && crate::core::storage::checkpoint_sources::provenance(tx, reference)?.is_none()
    {
        original = inner.archived_original_at(tx, reference.device, reference.seq)?;
    }
    let batch = if let Some(bytes) = original {
        if segment::segment_hash(&bytes) != reference.hash {
            return Err(Error::Corrupted("Delivery source identity differs".into()));
        }
        let header = segment::peek_header(&bytes)?;
        let key = inner
            .index_keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Delivery source uses an unknown key epoch".into()))?;
        let source = inner.decode_index_segment(&bytes, key)?;
        if source.device != reference.device || source.seq != reference.seq {
            return Err(Error::Corrupted("Delivery source position differs".into()));
        }
        source.batch
    } else if let Some(source) = anchored {
        crate::core::storage::source_clocks::read(tx, reference)?;
        source.batch
    } else {
        super::checkpoint_publication::active_source(inner, tx, reference)?.batch()
    };
    let end = reference
        .seq
        .checked_add(batch.map_or(0, |b| u64::from(b.of - b.part)))
        .ok_or_else(|| Error::Corrupted("Delivery batch position overflow".into()))?;
    if tx
        .frontier(&reference.device)?
        .is_none_or(|f| f.applied_seq < end)
    {
        return Err(Error::Corrupted(
            "Delivery source batch is not applied".into(),
        ));
    }
    let last = SegmentRef {
        device: reference.device,
        seq: end,
        hash: tx
            .segment_hash(&reference.device, end)?
            .ok_or_else(|| Error::Corrupted("Delivery batch hash is missing".into()))?,
    };
    let mut frontier = crate::core::storage::source_clocks::read(tx, last)?;
    frontier.retain(|p| p.device != reference.device);
    frontier.push(last);
    frontier.sort_by_key(|p| p.device);
    Ok(frontier)
}

/// Whether a source is held by the current vote lock.
/// A deferred witness's complete past, restored from candidate bytes even
/// before its base is admitted.
fn witness_past(
    tx: &impl TxRead,
    witness: &crate::core::index::Segment,
) -> Result<Option<Vec<SegmentRef>>> {
    let cut = match witness.causality.base {
        crate::core::index::SourceBase::Genesis => Default::default(),
        crate::core::index::SourceBase::Anchor(anchor) => {
            match crate::core::storage::anchor_archive::known_cut(tx, anchor)? {
                Some(cut) => cut,
                None => return Ok(None),
            }
        }
    };
    Ok(Some(
        crate::core::storage::source_clocks::complete_at(witness, &cut)?.0,
    ))
}

pub(super) fn source_is_held(
    inner: &VaultInner,
    tx: &impl TxRead,
    device: DeviceId,
    seq: u64,
    offered_witness: Option<&[u8]>,
) -> Result<bool> {
    let previous = crate::core::storage::anchor_archive::head(tx)?
        .map(|row| row.proof.candidate.hash())
        .transpose()?
        .unwrap_or(inner.trust_anchor.genesis_hash);
    if let Some(locked) = crate::core::storage::anchor_locks::locked_candidate(tx, previous)? {
        let event = crate::core::storage::anchor_events::any_candidate(tx, locked)?
            .ok_or_else(|| Error::Corrupted("Locked candidate original is unavailable".into()))?;
        let IndexRecord::AnchorCandidate(candidate) = event.record else {
            return Err(Error::Corrupted("Locked candidate source differs".into()));
        };
        if candidate.hash()? != locked || candidate.previous_anchor != previous {
            return Err(Error::Corrupted("Locked candidate identity differs".into()));
        }
        let candidate = crate::core::storage::anchor_archive::resolve_candidate(tx, &candidate)?;
        if candidate
            .frontier
            .iter()
            .find(|tip| tip.device == device)
            .is_some_and(|tip| seq > tip.seq)
        {
            let events = inner.authority_events()?;
            let boundaries = crate::core::storage::anchor_archive::boundaries(tx, None)?;
            let declarations = crate::core::index::membership::finality::effective_dormancy_at_cut(
                &inner.trust_anchor,
                &candidate.frontier,
                &events,
                &boundaries,
                Some(&mut inner.frozen_membership_cache.borrow_mut()),
            )?;
            if declarations.iter().any(|event| matches!(&event.record, IndexRecord::MemberDormant(value) if value.device == device)) {
                let (prior_frontier, prior_configuration) = if let Some(row) =
                    crate::core::storage::anchor_archive::head(tx)?
                {
                    (row.proof.candidate.frontier, row.configuration)
                } else {
                    (vec![SegmentRef {
                        device: inner.trust_anchor.genesis_device,
                        seq: 1,
                        hash: inner.trust_anchor.genesis_hash,
                    }], vec![inner.trust_anchor.genesis_device])
                };
                let (required, _) = crate::core::index::membership::finality::required_signers_with_history(
                    &inner.trust_anchor, &prior_configuration, &prior_frontier,
                    &candidate.frontier, &events, &boundaries,
                )?;
                let candidates = crate::core::storage::anchor_events::candidates_for_previous(tx, previous)?;
                let mut release = false;
                for later in candidates {
                    if !crate::core::index::finality::order::is_later(&candidate, &later)? {
                        continue;
                    }
                    let identity = later.hash()?;
                    for author in &required {
                        if crate::core::storage::anchor_events::vote(tx, locked, *author)?.is_some() {
                            continue;
                        }
                        let Some(event) = crate::core::storage::anchor_events::vote(tx, identity, *author)? else {
                            continue;
                        };
                        let IndexRecord::AnchorVoteV1(vote) = event.record else {
                            return Err(Error::Corrupted("Replacement vote source differs".into()));
                        };
                        if vote.voter == *author && vote.previous_anchor == previous && vote.candidate_hash == identity {
                            vote.verify(inner.vault_id)?;
                            release = true;
                            break;
                        }
                    }
                    if release { break; }
                }
                if !release {
                    let closed = candidate.frontier.iter().find(|tip| tip.device == device)
                        .ok_or_else(|| Error::Corrupted("Closing position is missing".into()))?;
                    // An already applied witness remains independently verifiable
                    // after restart. It is an ordinary signed source, not a stored hold.
                    for author in &required {
                        if crate::core::storage::anchor_events::vote(tx, locked, *author)?.is_some() { continue; }
                        let Some(cut) = candidate.frontier.iter().find(|tip| tip.device == *author) else { continue; };
                        let Some(frontier) = tx.frontier(author)? else { continue; };
                        for witness_seq in cut.seq.saturating_add(1)..=frontier.applied_seq {
                            let key = segment_key(author, witness_seq);
                            let Some(bytes) = tx.get_plain::<Vec<u8>>(Table::Segments, &key)? else { continue; };
                            let header = segment::verify_signature(&bytes)?;
                            let Some(index_key) = inner.index_keys.get(&header.epoch) else { continue; };
                            let witness = inner.decode_index_segment(&bytes, index_key)?;
                            if witness.device == *author && witness.seq == witness_seq && witness.vault_id == inner.vault_id
                                && witness.prev == tx.segment_hash(author, witness_seq - 1)?
                                && crate::core::storage::source_clocks::read(tx, SegmentRef { device: *author, seq: witness_seq, hash: segment::segment_hash(&bytes) })
                                    .is_ok_and(|past| past.iter().any(|point| point.device == device && point.seq > closed.seq))
                            {
                                release = true;
                                break;
                            }
                        }
                        if release { break; }
                    }
                    if !release && let Some(witness_bytes) = offered_witness {
                        if let Ok(witness_header) = segment::verify_signature(witness_bytes) {
                            if required.contains(&witness_header.device)
                                && crate::core::storage::anchor_events::vote(tx, locked, witness_header.device)?.is_none()
                            {
                                if let (Some(frontier), Some(key)) = (tx.frontier(&witness_header.device)?, inner.index_keys.get(&witness_header.epoch)) {
                                    if frontier.applied_seq == frontier.seq && frontier.seq.checked_add(1) == Some(witness_header.seq) {
                                        if let Ok(witness) = inner.decode_index_segment(witness_bytes, key) {
                                            if witness.vault_id == inner.vault_id
                                                && witness.prev == Some(frontier.hash)
                                                && witness_past(tx, &witness)
                                                    .is_ok_and(|past| past.is_some_and(|past| past.iter().any(|point| point.device == device && point.seq > closed.seq)))
                                            {
                                                release = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if !release {
                    return Ok(true);
                }
            }
        }
    }
    // Only a vault with more members than the hold threshold can fill a list.
    if device != inner.device_id
        && inner.membership.member_count()
            > crate::core::storage::source_clocks::list_hold_threshold()
        && crate::core::storage::source_clocks::holds_for_list(tx, inner.device_id, device, seq)?
    {
        return Ok(true);
    }
    Ok(false)
}

impl Vault {
    /// Reject publication after an active member authenticates a higher wire format.
    pub fn check_publication_format(&self) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            self.lock_inner()?.check_publication_format()
        })
    }

    /// The own segment that carries this device's vote for the admitted upgrade.
    /// The admission is made only after that segment is sealed, so the admitted
    /// chain and the own log answer this after any interruption.
    #[cfg(feature = "sync")]
    pub(crate) fn own_upgrade_vote(&self) -> Result<Option<(DeviceId, u64)>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let Some((_, anchor)) = crate::core::storage::anchor_archive::approved_upgrade(&tx)? else {
            return Ok(None);
        };
        let vote = crate::core::storage::anchor_events::vote(&tx, anchor, inner.device_id)?;
        Ok(vote.map(|event| (event.device, event.seq)))
    }

    /// Reject a position at or beyond a locally recorded authenticated format barrier.
    pub fn check_format_block(&self, device: &DeviceId, seq: u64) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            if crate::core::storage::anchor_archive::closed_position(&inner.db.read()?, *device)?
                .is_some_and(|position| seq > position.seq)
            {
                return Ok(());
            }
            inner.check_format_block(device, seq)
        })
    }

    /// The position at which an admitted anchor closed a member's chain.
    pub fn closed_member_position(&self, device: DeviceId) -> Result<Option<SegmentRef>> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let inner = self.lock_inner()?;
            crate::core::storage::anchor_archive::closed_position(&inner.db.read()?, device)
        })
    }

    /// Whether a verified anchor closes this device's current writing chain.
    pub fn own_dormant(&self) -> Result<bool> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        if inner.own_closed_dormant(&tx)? {
            return Ok(true);
        }
        super::policy::has_verified_dormant_replacement(&tx)
    }

    // Explicit return can discover a replacement before maintenance has checked it.
    pub(super) fn discover_dormant_replacement(
        &self,
    ) -> Result<Option<(crate::core::index::finality::AnchorCandidate, Vec<u8>)>> {
        for candidate in self.finality_historical_candidates_for_verification()? {
            let eligible = {
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                let own = inner.device_id;
                let Some(old) =
                    crate::core::storage::anchor_archive::at_height(&tx, candidate.height)?
                else {
                    continue;
                };
                let Some(closed) = candidate.frontier.iter().find(|tip| tip.device == own) else {
                    continue;
                };
                if old.proof.candidate.previous_anchor != candidate.previous_anchor
                    || !crate::core::index::finality::order::is_later(
                        &old.proof.candidate,
                        &candidate,
                    )?
                    || !old.proof.votes.iter().any(|(author, _)| *author == own)
                {
                    continue;
                }
                let Some(vote) = crate::core::storage::anchor_events::vote(
                    &tx,
                    old.proof.candidate.hash()?,
                    own,
                )?
                else {
                    continue;
                };
                if vote.seq <= closed.seq {
                    continue;
                }
                let mut boundaries = crate::core::storage::anchor_archive::boundaries(&tx, None)?;
                boundaries.truncate(candidate.height.saturating_sub(1) as usize);
                let events = inner.authority_events()?;
                let declarations =
                    crate::core::index::membership::finality::effective_dormancy_at_cut(
                        &inner.trust_anchor,
                        &candidate.frontier,
                        &events,
                        &boundaries,
                        Some(&mut inner.frozen_membership_cache.borrow_mut()),
                    )?;
                declarations.iter().any(|event| {
                    matches!(&event.record, IndexRecord::MemberDormant(value) if value.device == own)
                })
            };
            if !eligible {
                continue;
            }
            let proof = match self.complete_finality_proof(&candidate) {
                Ok(Some(proof)) => proof,
                Ok(None) | Err(Error::Locked(_) | Error::NotFound(_) | Error::Unsupported(_)) => {
                    continue;
                }
                Err(Error::Corrupted(message))
                    if super::checkpoint_publication::finality::incomplete_checkpoint(&message) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            {
                let identity = candidate.hash()?;
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                if tx.table_exists(Table::ReturnJournal)?
                    && tx.get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(Table::ReturnJournal, &[])?
                        .is_some_and(|marker| marker.phase == 1 && marker.original_record.as_slice() == identity)
                { return Ok(Some((candidate, proof))); }
            }
            match self.admit_finality_anchor(&proof) {
                Err(Error::Locked(message))
                    if message == "A verified dormant return anchor awaits rebuilding" =>
                {
                    return Ok(Some((candidate, proof)));
                }
                Err(Error::NotFound(_) | Error::Unsupported(_) | Error::PermissionDenied(_)) => {
                    continue;
                }
                Err(error) => return Err(error),
                Ok(_) => continue,
            }
        }
        Ok(None)
    }

    /// Whether a remote segment is currently deferred solely because its
    /// unanchored timestamp exceeds `max(local_now_ms, anchor_finalized_ms) +
    /// SIGNING_CLOCK_TOLERANCE_MS` (`FORMAT.md §6.1 / §7.6`).
    pub fn is_future_clock_segment(&self, bytes: &[u8]) -> Result<bool> {
        let inner = self.lock_inner()?;
        let header = match segment::peek_header(bytes) {
            Ok(header) => header,
            Err(_) => return Ok(false),
        };
        if header.device == inner.device_id {
            return Ok(false);
        }
        let Some(index_key) = inner.index_keys.get(&header.epoch) else {
            return Ok(false);
        };
        let Ok(decoded) = inner.decode_index_segment(bytes, index_key) else {
            return Ok(false);
        };
        let tolerance = crate::core::vault::checkpoint_publication::SIGNING_CLOCK_TOLERANCE_MS;
        let clock_ceiling = inner.clock.now_ms().saturating_add(tolerance);
        let in_future = decoded.time_ms > clock_ceiling
            || decoded
                .record_commits
                .iter()
                .any(|commit| commit.commit_time_ms > clock_ceiling);
        if !in_future {
            return Ok(false);
        }
        let tx = inner.db.read()?;
        let head = crate::core::storage::anchor_archive::head(&tx)?;
        let staged = if head.is_none() {
            crate::core::vault::checkpoint_publication::importer::staged_enrollment_candidate(&tx)?
        } else {
            None
        };
        let (anchored, anchor_ceiling) = if let Some(head) = head.as_ref() {
            (
                head.proof
                    .candidate
                    .frontier
                    .iter()
                    .any(|tip| tip.device == decoded.device && tip.seq >= decoded.seq),
                head.proof
                    .candidate
                    .finalized_epoch_ms
                    .saturating_add(tolerance),
            )
        } else if let Some(staged) = staged.as_ref() {
            (
                staged
                    .frontier
                    .iter()
                    .any(|tip| tip.device == decoded.device && tip.seq >= decoded.seq),
                staged.finalized_epoch_ms.saturating_add(tolerance),
            )
        } else {
            (false, 0)
        };
        let past_anchor_ceiling = decoded.time_ms > anchor_ceiling
            || decoded
                .record_commits
                .iter()
                .any(|commit| commit.commit_time_ms > anchor_ceiling);
        Ok(!anchored && past_anchor_ceiling)
    }

    /// Whether a member return was explicitly started and remains incomplete.
    pub fn return_in_progress(&self) -> Result<bool> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        if !tx.table_exists(Table::ReturnJournal)? {
            return Ok(false);
        }
        let marker = tx
            .get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                Table::ReturnJournal,
                &[],
            )?;
        Ok(marker.is_some_and(|value| (1..=3).contains(&value.phase)))
    }

    /// Expired versions and non-version operations left in the return journal.
    pub fn return_journal_status(
        &self,
    ) -> Result<(
        Vec<(String, String)>,
        Vec<(String, String)>,
        Vec<(String, String, String)>,
    )> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let mut expired = Vec::new();
        let mut not_carried_over = Vec::new();
        let mut displaced = Vec::new();
        if !tx.table_exists(Table::ReturnJournal)? {
            return Ok((expired, not_carried_over, displaced));
        }
        for (key, row) in tx
            .all_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                Table::ReturnJournal,
            )?
        {
            if key.is_empty() || (key.len() == 13 && key[12] == 255 && row.phase == 5) {
                continue;
            }
            if key.len() != 12 || row.phase != 0 {
                return Err(Error::Corrupted("Invalid return journal position".into()));
            }
            let body = crate::core::wire::HashedBytes::new(row.original_record);
            let record = crate::core::wire::records::decode_record_with_file(
                &body,
                inner.device_id,
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(&tx),
            )?;
            let item = match record {
                IndexRecord::Version(version) => {
                    if row.expired {
                        expired.push((version.path.clone(), version.id.to_string()));
                    }
                    if !row.displaced_version.is_empty() {
                        let replayed =
                            VersionId(crate::core::helpers::try_bytes_into(&row.replayed_version)?);
                        let other = VersionId(crate::core::helpers::try_bytes_into(
                            &row.displaced_version,
                        )?);
                        displaced.push((version.path, replayed.to_string(), other.to_string()));
                    }
                    continue;
                }
                IndexRecord::Manifest(_)
                | IndexRecord::AnchorCandidate(_)
                | IndexRecord::AnchorVoteV1(_)
                | IndexRecord::CheckpointAttestation(_)
                | IndexRecord::SyncPosition(_) => continue,
                IndexRecord::MemberActive => ("member_active", inner.device_id.to_string()),
                IndexRecord::MemberDormant(value) => ("member_dormant", value.device.to_string()),
                IndexRecord::ReclamationPlan(value) => {
                    ("reclamation_plan", value.store.to_string())
                }
                IndexRecord::ReclamationCompleted(value) => (
                    "reclamation_completed",
                    blake3::Hash::from(value.plan).to_hex().to_string(),
                ),
                IndexRecord::Member(value) => ("member", value.device.to_string()),
                IndexRecord::MemberUpdate { .. } => ("member_update", inner.device_id.to_string()),
                IndexRecord::Revoke { device } => ("revoke", device.to_string()),
                IndexRecord::EpochKeys { epoch, .. } => ("epoch_keys", epoch.to_string()),
                IndexRecord::EpochWrap { epoch, .. } => ("epoch_wrap", epoch.to_string()),
                IndexRecord::RecoveryRatification { introduction } => {
                    ("recovery_ratification", introduction.device.to_string())
                }
                IndexRecord::RecoveryClaim => ("recovery_claim", inner.device_id.to_string()),
                IndexRecord::RecoveryObjection { claim } => {
                    ("recovery_objection", format!("{claim:?}"))
                }
                IndexRecord::RecoveryClaimActivation { claim } => {
                    ("recovery_claim_activation", format!("{claim:?}"))
                }
                IndexRecord::RetentionPolicy(_) => ("retention_policy", inner.vault_id.to_string()),
                IndexRecord::VaultPolicy(_) => ("vault_policy", inner.vault_id.to_string()),
                IndexRecord::Retire { id, .. } => ("retire", id.to_string()),
                IndexRecord::CancelRetire { id } => ("cancel_retire", id.to_string()),
                IndexRecord::PackLocator(value) => ("pack_locator", value.pack.to_string()),
                IndexRecord::Genesis => ("genesis", inner.vault_id.to_string()),
            };
            not_carried_over.push((item.0.to_string(), item.1));
        }
        Ok((expired, not_carried_over, displaced))
    }

    /// Local source sequences that depend on a member's abandoned suffix.
    pub fn abandoned_source_writes(&self) -> Result<Vec<(DeviceId, u64)>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let mut result = Vec::new();
        let Some(own) = tx.frontier(&inner.device_id)? else {
            return Ok(result);
        };
        for (device, frontier) in tx.all_frontiers()? {
            let Some(closed) = crate::core::storage::anchor_archive::closed_position(&tx, device)?
            else {
                continue;
            };
            if frontier.applied_seq <= closed.seq {
                continue;
            }
            let key = segment_key(&device, closed.seq + 1);
            let bytes = tx
                .get_plain::<Vec<u8>>(Table::Segments, &key)?
                .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &key)?)
                .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &key)?)
                .ok_or_else(|| Error::Corrupted("Source above closure is unavailable".into()))?;
            let header = segment::verify_signature(&bytes)?;
            let secret = inner
                .index_keys
                .get(&header.epoch)
                .ok_or_else(|| Error::Corrupted("Source above closure has no index key".into()))?;
            let first = inner.decode_index_segment(&bytes, secret)?;
            if matches!(first.records.first(), Some(IndexRecord::MemberActive)) {
                crate::core::storage::finality::validate_active_records(&tx, &first)?;
                continue;
            }
            if device == inner.device_id {
                result.push((device, closed.seq + 1));
                continue;
            }
            if own.applied_seq == 0
                || !crate::core::storage::source_clocks::at(&tx, inner.device_id, own.applied_seq)?
                    .iter()
                    .any(|past| past.device == device && past.seq > closed.seq)
            {
                continue;
            }
            let (mut low, mut high) = (1, own.applied_seq);
            while low < high {
                let middle = low + (high - low) / 2;
                if crate::core::storage::source_clocks::at(&tx, inner.device_id, middle)?
                    .iter()
                    .any(|past| past.device == device && past.seq > closed.seq)
                {
                    high = middle;
                } else {
                    low = middle + 1;
                }
            }
            result.push((device, low));
        }
        Ok(result)
    }

    /// Check store originals before using an early dormancy declaration.
    #[cfg(feature = "sync")]
    pub(crate) fn observe_blocked_store_position(
        &self,
        position: SegmentRef,
        fetch: &mut impl FnMut(DeviceId, u64, Option<[u8; 32]>) -> Result<Vec<Vec<u8>>>,
    ) -> Result<bool> {
        let Some(head) = self.finality_head()? else {
            return Ok(false);
        };
        let anchor = head.hash()?;
        if early_dormancy_verified(&self.lock_inner()?.db.read()?, position, anchor)? {
            return Ok(true);
        }
        let Some(seq) = position.seq.checked_add(1) else {
            return Ok(false);
        };
        let decode = |bytes: &[u8]| -> Result<Option<segment::Segment>> {
            let inner = self.lock_inner()?;
            let header = segment::verify_signature(bytes)?;
            let Some(key) = inner.index_keys.get(&header.epoch) else {
                return Ok(None);
            };
            let source = match inner.decode_index_segment(bytes, key) {
                Ok(source) => source,
                Err(Error::NotFound(_)) => return Ok(None),
                Err(error) => return Err(error),
            };
            if source.vault_id != inner.vault_id {
                return Err(Error::Corrupted(
                    "Blocked store source belongs to another vault".into(),
                ));
            }
            Ok(Some(source))
        };
        let mut blocked = None;
        let originals = fetch(position.device, seq, None)?;
        if originals.len() > 2 {
            return Ok(false);
        }
        for original in originals {
            // An unresolved alternative cannot establish a unique successor.
            let Some(source) = decode(&original)? else {
                return Ok(false);
            };
            if source.device != position.device
                || source.seq != seq
                || source.prev != Some(position.hash)
                || source.batch.is_some_and(|batch| batch.part != 1)
                || matches!(source.records.first(), Some(IndexRecord::MemberActive))
            {
                continue;
            }
            if blocked.replace(source).is_some() {
                return Ok(false);
            }
        }
        let Some(source) = blocked else {
            return Ok(false);
        };
        for reference in source.causality.listed {
            let Some(closed) = self.closed_member_position(reference.device)? else {
                continue;
            };
            if reference.device == position.device || reference.seq <= closed.seq {
                continue;
            }
            let mut hash = reference.hash;
            let mut abandoned = false;
            for seq in (closed.seq + 1..=reference.seq).rev() {
                let mut originals = fetch(reference.device, seq, Some(hash))?;
                if originals.len() != 1 {
                    break;
                }
                let Some(original) = originals.pop() else {
                    break;
                };
                if segment::segment_hash(&original) != hash {
                    break;
                }
                let Some(dependency) = decode(&original)? else {
                    break;
                };
                if dependency.device != reference.device || dependency.seq != seq {
                    break;
                }
                let Some(previous) = dependency.prev else {
                    break;
                };
                if seq == closed.seq + 1 {
                    abandoned = previous == closed.hash
                        && !matches!(dependency.records.first(), Some(IndexRecord::MemberActive));
                }
                hash = previous;
            }
            if abandoned {
                let inner = self.lock_inner()?;
                let tx = inner.db.write()?;
                if crate::core::storage::anchor_archive::head(&tx)?
                    .is_none_or(|current| current.proof.candidate != head)
                {
                    return Ok(false);
                }
                tx.put_sealed(
                    Table::Settings,
                    &early_dormancy_key(position, anchor),
                    &1u64,
                )?;
                tx.commit()?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Early declarations above the current anchor, including sparse originals.
    #[cfg(feature = "sync")]
    pub(crate) fn pending_early_dormancy_witnesses(&self) -> Result<Vec<SegmentRef>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let Some(head) = crate::core::storage::anchor_archive::head(&tx)? else {
            return Ok(Vec::new());
        };
        let anchor = head.proof.candidate;
        let identity = anchor.hash()?;
        let mut positions = std::collections::BTreeSet::new();
        let mut result = Vec::new();
        for event in inner.authority_events()? {
            let IndexRecord::MemberDormant(value) = event.record else {
                continue;
            };
            if value.device == event.device
                || value.observed_epoch_ms >= value.deadline()?
                || anchor
                    .frontier
                    .iter()
                    .any(|tip| tip.device == event.device && tip.seq >= event.seq)
                || early_dormancy_verified(&tx, value.last_position, identity)?
            {
                continue;
            }
            if positions.insert((
                value.device,
                value.last_position.seq,
                value.last_position.hash,
            )) {
                result.push(value.last_position);
            }
        }
        Ok(result)
    }

    /// Ordinary signed positions referenced by applied `MemberDormant` records
    /// whose raw segment bytes are not yet held locally (e.g. when a peer's
    /// latest segment was learned through a pure Format-1 checkpoint rather
    /// than downloaded from `i/`).
    #[cfg(feature = "sync")]
    pub(crate) fn missing_dormancy_source_positions(&self) -> Result<Vec<SegmentRef>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let mut seen = std::collections::BTreeSet::new();
        let mut missing = Vec::new();
        tx.visit_raw(Table::AuthorityInputs, &[], None, |key, _| {
            let Some(event) = tx
                .get_sealed::<crate::core::index::apply::IndexEvent>(Table::AuthorityInputs, key)?
            else {
                return Ok(());
            };
            let IndexRecord::MemberDormant(value) = event.record else {
                return Ok(());
            };
            let observed = value.last_position;
            let pos_key = segment_key(&observed.device, observed.seq);
            let held = tx
                .get_raw_prefix(Table::AuthoritySegments, &pos_key, 0)?
                .is_some()
                || tx.get_raw_prefix(Table::Segments, &pos_key, 0)?.is_some()
                || tx
                    .get_raw_prefix(Table::BootstrapSources, &pos_key, 0)?
                    .is_some()
                || tx
                    .get_raw_prefix(
                        Table::Settings,
                        &[
                            crate::core::storage::checkpoint_attestations::ORIGINAL,
                            pos_key.as_slice(),
                        ]
                        .concat(),
                        0,
                    )?
                    .is_some();
            if !held && seen.insert((observed.device, observed.seq, observed.hash)) {
                missing.push(observed);
            }
            Ok(())
        })?;
        Ok(missing)
    }

    /// Persist a verified original signed segment referenced by a locally
    /// applied `MemberDormant` record into `Table::BootstrapSources`.
    #[cfg(feature = "sync")]
    pub(crate) fn retain_dormancy_source_original(&self, bytes: &[u8]) -> Result<bool> {
        let inner = self.lock_inner()?;
        let header = segment::verify_signature(bytes)?;
        let hash = segment::segment_hash(bytes);
        let Some(index_key) = inner.index_keys.get(&header.epoch) else {
            return Ok(false);
        };
        let decoded = inner.decode_index_segment(bytes, index_key)?;
        if decoded.vault_id != inner.vault_id
            || decoded.device != header.device
            || decoded.seq != header.seq
        {
            return Err(Error::Corrupted(
                "Dormancy source original identity differs".into(),
            ));
        }
        let tx = inner.db.write()?;
        if tx.segment_hash(&decoded.device, decoded.seq)? != Some(hash) {
            return Ok(false);
        }
        let pos_key = segment_key(&decoded.device, decoded.seq);
        if let Some(existing) = tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &pos_key)? {
            if existing.as_slice() != bytes {
                return Err(Error::Corrupted(
                    "Dormancy source original conflicts with retained bootstrap source".into(),
                ));
            }
            return Ok(false);
        }
        tx.put_plain(Table::BootstrapSources, &pos_key, &bytes.to_vec())?;
        tx.commit()?;
        Ok(true)
    }

    /// Exact predecessor positions referenced by early declarations in this source.
    #[cfg(feature = "sync")]
    pub(crate) fn early_dormancy_witnesses(&self, bytes: &[u8]) -> Result<Vec<SegmentRef>> {
        let inner = self.lock_inner()?;
        let header = segment::verify_signature(bytes)?;
        let Some(key) = inner.index_keys.get(&header.epoch) else {
            return Ok(Vec::new());
        };
        let decoded = inner.decode_index_segment(bytes, key)?;
        Ok(decoded
            .records
            .into_iter()
            .filter_map(|record| {
                let IndexRecord::MemberDormant(value) = record else {
                    return None;
                };
                (value.device != header.device
                    && value
                        .deadline()
                        .is_ok_and(|deadline| value.observed_epoch_ms < deadline))
                .then_some(value.last_position)
            })
            .collect())
    }

    /// The retained prefix is sufficient to start an abandoned-source return.
    pub(crate) fn abandoned_source_return_ready(&self) -> Result<bool> {
        let own = self.device_id()?;
        let Some(closed) = self.closed_member_position(own)? else {
            return Ok(false);
        };
        if !self.own_dormant()? {
            return Ok(false);
        }
        let blocked = self.abandoned_source_writes()?;
        Ok(blocked.iter().any(|(device, _)| *device != own)
            && blocked.iter().all(|(_, seq)| *seq > closed.seq))
    }

    /// Whether this device holds the decryption key for an epoch.
    pub fn has_epoch_key(&self, epoch: KeyEpoch) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            Ok(self.lock_inner()?.index_keys.contains_key(&epoch))
        })
    }

    /// This device's identity (its ed25519 public key and Iroh NodeId).
    pub fn device_id(&self) -> Result<DeviceId> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            Ok(self.lock_inner()?.device_id)
        })
    }

    /// This device's member name.
    pub fn device_name(&self) -> Result<String> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            Ok(self.lock_inner()?.device_name.clone())
        })
    }

    /// The vault's identity, shared by all of its devices.
    pub fn vault_id(&self) -> Result<VaultId> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            Ok(self.lock_inner()?.vault_id)
        })
    }

    /// The wire format selected for new publications by the current membership.
    pub fn write_format(&self) -> Result<u32> {
        self.lock_inner()?.membership.write_format()
    }

    /// The device secret seed, which is also the Iroh secret key. Keep it in
    /// memory only for the lifetime of a transport endpoint.
    pub fn device_secret_seed(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let inner = self.lock_inner()?;
            Ok(Zeroizing::new(*inner.device()?.seed_bytes()))
        })
    }

    /// Whether `device` is a member allowed to publish and connect.
    pub fn is_member(&self, device: &DeviceId) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let inner = self.lock_inner()?;
            Ok(inner.membership.is_authorized(device, u64::MAX))
        })
    }

    /// Whether this historical position falls within the author’s membership cutoff.
    pub fn is_authorized(&self, device: &DeviceId, seq: u64) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            Ok(self.lock_inner()?.membership.is_authorized(device, seq))
        })
    }

    /// Whether a known revocation rejects this position (unknown authors remain incomplete).
    pub fn is_revoked_position(&self, device: &DeviceId, seq: u64) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            Ok(self
                .lock_inner()?
                .membership
                .accepted_through(device)
                .is_some_and(|through| seq > through))
        })
    }

    /// Known members.
    pub fn members(&self) -> Result<Vec<MemberRecord>> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let result: Result<Vec<MemberRecord>> = (|| {
                let inner = self.lock_inner()?;
                Ok(inner.membership.members().cloned().collect())
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Highest accepted segment of every known device.
    pub fn local_frontier(&self) -> Result<Vec<SegmentRef>> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let result: Result<Vec<SegmentRef>> = (|| {
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                Ok(tx
                    .all_frontiers()?
                    .into_iter()
                    .map(|(device, entry)| SegmentRef {
                        device,
                        seq: entry.seq,
                        hash: entry.hash,
                    })
                    .collect())
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Every held segment above `frontier` (devices absent from it start at 0).
    pub fn export_segments_since(
        &self,
        frontier: &[(DeviceId, u64)],
    ) -> Result<Vec<(ObjectName, Vec<u8>)>> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source; contact the vault owner for recovery".into(),
            ));
        }
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let result: Result<Vec<(ObjectName, Vec<u8>)>> = (|| {
                let mut inner = self.lock_inner()?;
                inner.require_enrollment_anchor()?;
                inner.flush_pending_records()?;
                let tx = inner.db.read()?;
                let known: BTreeMap<DeviceId, u64> = frontier.iter().copied().collect();
                let mut output = Vec::new();
                for (device, entry) in tx.all_frontiers()? {
                    let start = known.get(&device).copied().unwrap_or(0) + 1;
                    if start > entry.seq {
                        continue;
                    }
                    let mut rows: BTreeMap<_, _> = tx
                        .range_raw(
                            Table::Segments,
                            &segment_key(&device, start),
                            Some(&segment_key(&device, entry.seq + 1)),
                            usize::MAX,
                        )?
                        .into_iter()
                        .collect();
                    for table in [Table::BootstrapSources, Table::AuthoritySegments] {
                        for (key, bytes) in tx.range_raw(
                            table,
                            &segment_key(&device, start),
                            Some(&segment_key(&device, entry.seq + 1)),
                            usize::MAX,
                        )? {
                            rows.entry(key).or_insert(bytes);
                        }
                    }
                    if let Some(anchor) = crate::core::storage::anchor_archive::head(&tx)?
                        && let Some(tip) = anchor
                            .proof
                            .candidate
                            .frontier
                            .iter()
                            .find(|tip| tip.device == device)
                    {
                        for seq in start..=tip.seq.min(entry.applied_seq) {
                            let key = segment_key(&device, seq).to_vec();
                            if !rows.contains_key(&key)
                                && let Some(bytes) = inner.archived_original_at(&tx, device, seq)?
                            {
                                rows.insert(key, bytes);
                            }
                        }
                    }
                    for (key, bytes) in rows {
                        let (device, seq) = decode_segment_key(&key)?;
                        output.push((
                            ObjectName::Segment {
                                device,
                                seq,
                                hash: segment::segment_hash(&bytes),
                                len: bytes.len() as u64,
                            },
                            bytes,
                        ));
                    }
                }
                Ok(output)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Locally held original bytes for one segment without outbound publish locks.
    pub(super) fn held_segment_bytes(
        &self,
        device: &DeviceId,
        seq: u64,
    ) -> Result<Option<Vec<u8>>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let key = segment_key(device, seq);
        match held_original(&tx, &key)? {
            Some(bytes) => Ok(Some(bytes)),
            None => inner.archived_original_at(&tx, *device, seq),
        }
    }

    /// One held segment by position.
    pub fn segment(&self, device: &DeviceId, seq: u64) -> Result<Option<(ObjectName, Vec<u8>)>> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source; contact the vault owner for recovery".into(),
            ));
        }
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let bytes = self.held_segment_bytes(device, seq)?;
            Ok(bytes.map(|bytes| {
                (
                    ObjectName::Segment {
                        device: *device,
                        seq,
                        hash: segment::segment_hash(&bytes),
                        len: bytes.len() as u64,
                    },
                    bytes,
                )
            }))
        })
    }

    /// Whether this device holds the original of one segment. Unlike
    /// [`Self::segment`] it publishes nothing, so a dormant device may ask.
    pub fn holds_segment(&self, device: &DeviceId, seq: u64) -> Result<bool> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        if held_original(&tx, &segment_key(device, seq))?.is_some() {
            return Ok(true);
        }
        Ok(inner.archived_original_at(&tx, *device, seq)?.is_some())
    }

    /// Exact applied ordinary position, including sources retained without a packet.
    /// A reference does not claim that a transport holds metadata or content.
    pub fn applied_source_reference(
        &self,
        device: DeviceId,
        seq: u64,
    ) -> Result<Option<SegmentRef>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        if seq == 0
            || tx
                .frontier(&device)?
                .is_none_or(|row| row.applied_seq < seq)
        {
            return Ok(None);
        }
        let Some(hash) = tx.segment_hash(&device, seq)? else {
            if archived_interior(&tx, device, seq)? {
                return Ok(None);
            }
            return Err(Error::Corrupted("Applied source hash is missing".into()));
        };
        Ok(Some(SegmentRef { device, seq, hash }))
    }

    /// Exact metadata cut needed to deliver a source, including its whole atomic
    /// batch and authenticated causal past. This does not confirm remote storage.
    pub fn segment_delivery_frontier(&self, reference: SegmentRef) -> Result<Vec<SegmentRef>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            delivery_frontier(&inner, &tx, reference)
        })
    }

    /// Fixed metadata cut whose entire atomic batches and authenticated causal past
    /// are confirmed. Computed once per exchange pass, independently of pack count.
    pub fn confirmed_delivery_frontier(
        &self,
        confirmed: &BTreeMap<DeviceId, u64>,
    ) -> Result<BTreeMap<DeviceId, u64>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let mut result = BTreeMap::new();
        for (device, top) in confirmed {
            let applied = tx
                .frontier(device)?
                .map_or(0, |frontier| frontier.applied_seq);
            let covered = |sequence| -> Result<bool> {
                let Some(hash) = tx.segment_hash(device, sequence)? else {
                    if archived_interior(&tx, *device, sequence)? {
                        return Ok(false);
                    }
                    return Err(Error::Corrupted("Confirmed source hash is missing".into()));
                };
                let source = SegmentRef {
                    device: *device,
                    seq: sequence,
                    hash,
                };
                Ok(delivery_frontier(&inner, &tx, source)?
                    .iter()
                    .all(|point| confirmed.get(&point.device).copied().unwrap_or(0) >= point.seq))
            };
            let mut low = 0u64;
            let mut high = (*top).min(applied);
            if high != 0 && covered(high)? {
                low = high;
            } else {
                high = high.saturating_sub(1);
                while low < high {
                    let middle = low + (high - low) / 2 + 1;
                    if covered(middle)? {
                        low = middle;
                    } else {
                        high = middle - 1;
                    }
                }
            }
            if low != 0 {
                result.insert(*device, low);
            }
        }
        Ok(result)
    }

    /// Names and lengths of held segments after `after` (exclusive,
    /// lexicographic), at most `limit`; for serving peers a LIST.
    pub fn list_segments(&self, after: Option<&str>, limit: usize) -> Result<Vec<ObjectName>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let result: Result<Vec<ObjectName>> = (|| {
                if limit == 0 {
                    return Ok(Vec::new());
                }
                let mut inner = self.lock_inner()?;
                let options = inner.write_options.publisher;
                inner.publish_pending_if_due(&options)?;
                let tx = inner.db.read()?;
                let start = after
                    .map(segment_page_start)
                    .transpose()?
                    .unwrap_or([0; 40]);
                // Include the cursor's position to compare its actual suffix.
                // At most that one row can be skipped before the requested page.
                let rows =
                    tx.range_raw(Table::SegmentMeta, &start, None, limit.saturating_add(1))?;
                let mut names = Vec::with_capacity(rows.len().min(limit));
                for (key, value) in rows {
                    let (device, seq) = decode_segment_key(&key)?;
                    let meta = SegmentMeta::decode_wire(&value)?;
                    let name = ObjectName::Segment {
                        device,
                        seq,
                        hash: meta.hash,
                        len: meta.len,
                    };
                    let text = name.to_string();
                    if after.is_none_or(|after| text.as_str() > after) {
                        names.push(name);
                        if names.len() == limit {
                            break;
                        }
                    }
                }
                Ok(names)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Bytes of one held segment named exactly by `name`.
    pub fn read_segment(&self, name: &ObjectName) -> Result<Option<Vec<u8>>> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source; contact the vault owner for recovery".into(),
            ));
        }
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let ObjectName::Segment {
                device, seq, hash, ..
            } = name
            else {
                return Ok(None);
            };
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let key = segment_key(device, *seq);
            let bytes = held_original(&tx, &key)?;
            Ok(bytes.filter(|bytes| {
                name.matches_payload(bytes) && segment::segment_hash(bytes) == *hash
            }))
        })
    }

    /// Verify and import one segment. A signature or decryption failure is
    /// `Error::Corrupted`; an authentic but unacceptable segment is `Rejected`.
    pub fn import_segment(&self, bytes: &[u8]) -> Result<ImportOutcome> {
        self.import_segment_with_limits(bytes, crate::core::LogicalArtifactLimits::default())
    }

    pub(crate) fn import_segment_with_limits(
        &self,
        bytes: &[u8],
        limits: crate::core::LogicalArtifactLimits,
    ) -> Result<ImportOutcome> {
        self.import_segment_offered(bytes, None, limits)
    }

    /// Offer a held source together with the authenticated successor that needs it.
    pub fn import_segment_with_witness(
        &self,
        bytes: &[u8],
        witness: &[u8],
    ) -> Result<ImportOutcome> {
        self.import_segment_with_witness_and_limits(
            bytes,
            witness,
            crate::core::LogicalArtifactLimits::default(),
        )
    }

    pub(crate) fn import_segment_with_witness_and_limits(
        &self,
        bytes: &[u8],
        witness: &[u8],
        limits: crate::core::LogicalArtifactLimits,
    ) -> Result<ImportOutcome> {
        self.import_segment_offered(bytes, Some(witness), limits)
    }

    /// Import a segment whose version names a page that no segment this
    /// device holds carries, offering later segments of the same author. A
    /// page its author re-sent there, after the carrying segments were
    /// compacted away, resolves the earlier version; the segment stays out
    /// until such a page arrives. Only page records of the offered segments
    /// are used; they are imported in their own turn.
    ///
    /// One call is one pass of a resumable scan: it reads at most
    /// [`PAGE_RESEND_SCAN_SEGMENTS_COUNT`] positions, starting where the last
    /// pass stopped ([`Vault::resend_scan_start`]); earlier offered positions
    /// are skipped.
    pub fn import_segment_with_later(
        &self,
        bytes: &[u8],
        later: &[Vec<u8>],
    ) -> Result<ImportOutcome> {
        self.import_segment_with_later_and_limits(
            bytes,
            later,
            crate::core::LogicalArtifactLimits::default(),
        )
    }

    pub(crate) fn import_segment_with_later_and_limits(
        &self,
        bytes: &[u8],
        later: &[Vec<u8>],
        limits: crate::core::LogicalArtifactLimits,
    ) -> Result<ImportOutcome> {
        self.import_segment_resuming(bytes, later, &[], limits)
    }

    /// As [`Vault::import_segment_with_later`], also offering originals of
    /// other authors that a carrier references and this device does not
    /// hold ([`Vault::resend_scan_blockers`]). Such an original counts only
    /// as proof that the reference follows the waiting segment.
    pub fn import_segment_with_later_and_witnesses(
        &self,
        bytes: &[u8],
        later: &[Vec<u8>],
        witnesses: &[Vec<u8>],
    ) -> Result<ImportOutcome> {
        self.import_segment_resuming(
            bytes,
            later,
            witnesses,
            crate::core::LogicalArtifactLimits::default(),
        )
    }

    pub(crate) fn import_segment_resuming(
        &self,
        bytes: &[u8],
        later: &[Vec<u8>],
        witnesses: &[Vec<u8>],
        limits: crate::core::LogicalArtifactLimits,
    ) -> Result<ImportOutcome> {
        use crate::core::storage::resend_scans;
        let header = segment::authenticated_raw_header(bytes)?;
        let origin = SegmentRef {
            device: header.device,
            seq: header.seq,
            hash: segment::segment_hash(bytes),
        };
        let mut offered: BTreeMap<u64, Vec<&[u8]>> = BTreeMap::new();
        for successor in later {
            let next = segment::authenticated_raw_header(successor)?;
            if next.device != header.device || next.seq <= header.seq {
                return Err(Error::InvalidConfig(
                    "Offered pages come from another author or an earlier segment".into(),
                ));
            }
            offered.entry(next.seq).or_default().push(successor);
        }
        let mut witnessed = BTreeMap::new();
        for witness in witnesses {
            if let Ok(claimed) = segment::peek_header(witness) {
                witnessed.insert(
                    (claimed.device, claimed.seq, segment::segment_hash(witness)),
                    witness.as_slice(),
                );
            }
        }
        let (pages, probe) = {
            let inner = self.lock_inner()?;
            let own_batch = inner
                .index_keys
                .get(&header.epoch)
                .map(|key| segment::page_carrier(bytes, &key.snapshot())?.batch_part())
                .transpose()?
                .flatten()
                .filter(|part| part.part < part.of);
            let tx = inner.db.write()?;
            resend_scans::prune(&tx, |device, seq| {
                Ok(tx
                    .frontier(device)?
                    .is_some_and(|tip| seq <= tip.applied_seq))
            })?;
            let state = advance_resend_scan(&inner, &tx, origin, own_batch, &offered, &witnessed)?;
            let probe = match state.missing {
                None => true,
                Some(digest) => resend_scans::pooled(&tx, &origin.device, origin.seq, &digest)?,
            };
            let pages = resend_scans::pool(&tx, &origin.device, origin.seq, |seq| {
                inner.membership.can_write_at(&origin.device, seq)
            })?;
            tx.commit()?;
            (pages, probe)
        };
        if !probe {
            // Nothing read in this pass supplies the page the last attempt
            // lacked: the segment keeps waiting without decoding it again.
            return Err(Error::NotFound(
                "A manifest page re-send is still pending".into(),
            ));
        }
        LATER_PAGES.with(|cell| *cell.borrow_mut() = Some((origin.hash, pages)));
        MISSING_PAGE.with(|cell| cell.set(None));
        let outcome = self.import_segment_offered(bytes, None, limits);
        LATER_PAGES.with(|cell| cell.borrow_mut().take());
        let missing = MISSING_PAGE.with(std::cell::Cell::take);
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        match &outcome {
            Err(Error::NotFound(_)) => {
                if let Some(mut state) = resend_scans::load(&tx, &origin.device, origin.seq)? {
                    state.missing = missing;
                    resend_scans::store(&tx, &origin.device, origin.seq, &state)?;
                }
            }
            Ok(_) => resend_scans::clear(&tx, &origin.device, origin.seq)?,
            Err(_) => {}
        }
        tx.commit()?;
        outcome
    }

    /// The next position of `bytes`'s author that a re-send scan for it reads.
    pub fn resend_scan_start(&self, bytes: &[u8]) -> Result<u64> {
        let header = segment::peek_header(bytes)?;
        let hash = segment::segment_hash(bytes);
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        Ok(
            crate::core::storage::resend_scans::load(&tx, &header.device, header.seq)?
                .filter(|state| state.origin == hash)
                .map_or(header.seq.saturating_add(1), |state| state.next_seq),
        )
    }

    /// Positions of other authors that hold the re-send scan for `bytes`
    /// back: a carrier references them, this device does not hold them, and
    /// no offered original showed that they follow the waiting segment.
    pub fn resend_scan_blockers(&self, bytes: &[u8]) -> Result<Vec<SegmentRef>> {
        let header = segment::peek_header(bytes)?;
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        crate::core::storage::resend_scans::blockers(&tx, &header.device, header.seq)
    }

    /// How far the re-send scan for `bytes` has read, if one is waiting.
    pub fn resend_scan_progress(&self, bytes: &[u8]) -> Result<Option<ResendScanProgress>> {
        let header = segment::peek_header(bytes)?;
        let hash = segment::segment_hash(bytes);
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        Ok(
            crate::core::storage::resend_scans::load(&tx, &header.device, header.seq)?
                .filter(|state| state.origin == hash)
                .map(|state| ResendScanProgress {
                    next_seq: state.next_seq,
                    scanned_segments_count: state.scanned_count,
                    scanned_bytes: state.scanned_bytes,
                    passes_count: state.passes,
                }),
        )
    }

    /// Import a segment from a set of authenticated originals held at once,
    /// as a rebuild or a pairing bundle holds them. A version naming a page
    /// that no imported segment carries is offered the later originals of
    /// its author in the set, one scan pass after another while the scan
    /// advances; if none re-sends the page, the segment waits: it is
    /// reported deferred with no missing position, to be offered again later.
    pub fn import_segment_from_set(&self, bytes: &[u8], set: &[Vec<u8>]) -> Result<ImportOutcome> {
        self.import_segment_from_set_with_limits(
            bytes,
            set,
            crate::core::LogicalArtifactLimits::default(),
        )
    }

    pub(crate) fn import_segment_from_set_with_limits(
        &self,
        bytes: &[u8],
        set: &[Vec<u8>],
        limits: crate::core::LogicalArtifactLimits,
    ) -> Result<ImportOutcome> {
        let mut outcome = self.import_segment_with_limits(bytes, limits);
        if !matches!(outcome, Err(Error::NotFound(_))) {
            return outcome;
        }
        let header = segment::authenticated_raw_header(bytes)?;
        let mut later = BTreeMap::new();
        for other in set {
            let next = segment::peek_header(other)?;
            if next.device == header.device && next.seq > header.seq {
                later
                    .entry(next.seq)
                    .or_insert_with(Vec::new)
                    .push(other.clone());
            }
        }
        loop {
            let start = self.resend_scan_start(bytes)?;
            let pass: Vec<Vec<u8>> = later
                .range(start..)
                .take(PAGE_RESEND_SCAN_SEGMENTS_COUNT)
                .flat_map(|(_, copies)| copies.iter().cloned())
                .collect();
            let blockers = self.resend_scan_blockers(bytes)?;
            if pass.is_empty() && blockers.is_empty() {
                break;
            }
            outcome = self.import_segment_resuming(bytes, &pass, set, limits);
            if !matches!(outcome, Err(Error::NotFound(_)))
                || self.resend_scan_start(bytes)? == start
                    && self.resend_scan_blockers(bytes)? == blockers
            {
                break;
            }
        }
        match outcome {
            Err(Error::NotFound(_)) => Ok(ImportOutcome::Deferred {
                missing: Vec::new(),
            }),
            other => other,
        }
    }

    fn import_segment_offered(
        &self,
        bytes: &[u8],
        witness: Option<&[u8]>,
        limits: crate::core::LogicalArtifactLimits,
    ) -> Result<ImportOutcome> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let header = segment::authenticated_raw_header(bytes)?;
            if header.seq == 0 {
                return Err(Error::Corrupted("Invalid segment sequence".into()));
            }
            let mut inner = self.lock_inner()?;
            if header.vault_id != inner.vault_id {
                return Ok(ImportOutcome::Rejected("segment of another vault".into()));
            }
            {
                let tx = inner.db.read()?;
                if source_is_held(&inner, &tx, header.device, header.seq, witness)? {
                    return Ok(ImportOutcome::Held);
                }
            }
            let closed = crate::core::storage::anchor_archive::closed_position(
                &inner.db.read()?,
                header.device,
            )?;
            if header.device == inner.device_id
                && closed.is_some_and(|position| {
                    header.seq > position.seq
                        && inner.membership.dormant_at(&header.device, position.seq)
                })
            {
                if let Some(block) = inner.format_blocks.get(&header.device) {
                    if header.seq >= block.blocked_seq {
                        return Err(Error::UnsupportedFormat {
                            format: block.format,
                            supported: crate::core::wire::LOCAL_MAX_FORMAT,
                        });
                    }
                }
                // An approved upgrade closes this device's Format-1 log as well.
                if let Some(format) = inner.approved_upgrade_format()? {
                    crate::core::wire::require_supported_format(format)?;
                }
            } else {
                inner.check_format_block(&header.device, header.seq)?;
            }
            let hash = segment::segment_hash(bytes);
            {
                let tx = inner.db.read()?;
                if let Some(meta) = tx.segment_meta(&header.device, header.seq)? {
                    return Ok(if meta.hash == hash {
                        ImportOutcome::Duplicate
                    } else if closed.is_some_and(|position| header.seq > position.seq) {
                        ImportOutcome::Ignored
                    } else {
                        ImportOutcome::Rejected("segment conflicts with an accepted chain".into())
                    });
                }
                if tx
                    .get_plain::<Vec<u8>>(
                        Table::BootstrapSources,
                        &segment_key(&header.device, header.seq),
                    )?
                    .is_some_and(|known| segment::segment_hash(&known) != hash)
                {
                    return Ok(
                        if closed.is_some_and(|position| header.seq > position.seq) {
                            ImportOutcome::Ignored
                        } else {
                            ImportOutcome::Rejected(
                                "segment conflicts with anchored authority".into(),
                            )
                        },
                    );
                }
            }
            if let Err(error) = crate::core::wire::require_supported_format(header.format) {
                if matches!(error, Error::UnsupportedFormat { .. }) {
                    inner.record_format_block(&header, hash)?;
                }
                return Err(error);
            }
            let header = segment::interpret_authenticated_header(header)?;
            if inner
                .pending_key_segments
                .get(&(header.device, header.seq))
                .is_some_and(|known| segment::segment_hash(known) != hash)
            {
                return Ok(
                    if closed.is_some_and(|position| header.seq > position.seq) {
                        ImportOutcome::Ignored
                    } else {
                        ImportOutcome::Rejected("segment conflicts with a pending key proof".into())
                    },
                );
            }
            // Keep signed inputs available for causal verification. Replay
            // still rejects every effect above the authenticated author cutoff.
            if !inner.index_keys.contains_key(&header.epoch)
                && inner.membership.is_authorized(&inner.device_id, u64::MAX)
            {
                inner.buffer_authority_keys(bytes, limits)?;
            }
            let Some(index_key) = inner
                .index_keys
                .get(&header.epoch)
                .map(|key| key.snapshot())
            else {
                return Ok(
                    if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
                        ImportOutcome::Rejected(
                            "Key epoch is unavailable on a revoked device".into(),
                        )
                    } else {
                        ImportOutcome::Deferred { missing: vec![] }
                    },
                );
            };
            let decoded = inner.decode_incoming_index_segment(bytes, &index_key, &self.path)?;
            if let Some(closed) = closed.filter(|position| decoded.seq > position.seq) {
                if decoded.seq == closed.seq.saturating_add(1) {
                    let tx = inner.db.read()?;
                    if decoded.prev != Some(closed.hash)
                        || !matches!(decoded.records.first(), Some(IndexRecord::MemberActive))
                        || !matches!(
                            decoded.causality.base,
                            crate::core::index::SourceBase::Anchor(_)
                        )
                        || crate::core::storage::finality::validate_active_records(&tx, &decoded)
                            .is_err()
                    {
                        return Ok(ImportOutcome::Ignored);
                    }
                } else {
                    let tx = inner.db.read()?;
                    let Some(previous) = tx.segment_meta(&decoded.device, decoded.seq - 1)? else {
                        return Ok(ImportOutcome::Deferred { missing: vec![] });
                    };
                    if decoded.prev != Some(previous.hash) {
                        return Ok(ImportOutcome::Ignored);
                    }
                }
            }
            match decoded.causality.base {
                crate::core::index::SourceBase::Anchor(base)
                    if base != inner.trust_anchor.genesis_hash =>
                {
                    decoded.causality.base.validate_source(&decoded)?;
                    let tx = inner.db.read()?;
                    // A staged recovery archive supplies the base of its own proof sources.
                    let position = SegmentRef {
                        device: decoded.device,
                        seq: decoded.seq,
                        hash,
                    };
                    match crate::core::storage::source_clocks::base_cut(
                        &tx,
                        decoded.causality.base,
                        position,
                    ) {
                        Ok(_) => {}
                        Err(Error::Corrupted(message))
                            if message == "Anchor predecessor is outside the chain" =>
                        {
                            drop(tx);
                            decoded.validate_record_bodies()?;
                            observe_deferred_anchor_successor(&inner, &decoded, base)?;
                            inner.buffer_authority_keys(bytes, limits)?;
                            return Ok(ImportOutcome::Deferred { missing: vec![] });
                        }
                        Err(error) => return Err(error),
                    }
                }
                _ => {
                    decoded
                        .causality
                        .base
                        .verify_bootstrap(&decoded, hash, &inner.trust_anchor)?
                }
            }
            if decoded.vault_id != inner.vault_id {
                return Ok(ImportOutcome::Rejected("segment of another vault".into()));
            }
            // Live synchronizing future-clock poisoning guard (`FORMAT.md §6.1 / §7.6`):
            // Defer any unanchored remote segment whose `sealed_epoch_ms` or any
            // record `committed_epoch_ms` exceeds `max(local_now_ms,
            // admitted_head_finalized_epoch_ms) + 300_000`, so a misconfigured
            // future clock isolates only that device and never enters peers'
            // frontiers or `author_list`, while a cold-joining device whose local
            // RTC lags an already-admitted unanimous anchor still imports its vote
            // suffix cleanly.
            if decoded.device != inner.device_id {
                let tolerance =
                    crate::core::vault::checkpoint_publication::SIGNING_CLOCK_TOLERANCE_MS;
                let clock_ceiling = inner.clock.now_ms().saturating_add(tolerance);
                let in_future = decoded.time_ms > clock_ceiling
                    || decoded
                        .record_commits
                        .iter()
                        .any(|commit| commit.commit_time_ms > clock_ceiling);
                if in_future {
                    let tx = inner.db.read()?;
                    let head = crate::core::storage::anchor_archive::head(&tx)?;
                    let staged = if head.is_none() {
                        crate::core::vault::checkpoint_publication::importer::staged_enrollment_candidate(&tx)?
                    } else {
                        None
                    };
                    let (anchored, anchor_ceiling) = if let Some(head) = head.as_ref() {
                        (
                            head.proof.candidate.frontier.iter().any(|tip| {
                                tip.device == decoded.device && tip.seq >= decoded.seq
                            }),
                            head.proof
                                .candidate
                                .finalized_epoch_ms
                                .saturating_add(tolerance),
                        )
                    } else if let Some(staged) = staged.as_ref() {
                        (
                            staged.frontier.iter().any(|tip| {
                                tip.device == decoded.device && tip.seq >= decoded.seq
                            }),
                            staged.finalized_epoch_ms.saturating_add(tolerance),
                        )
                    } else {
                        (false, 0)
                    };
                    let past_anchor_ceiling = decoded.time_ms > anchor_ceiling
                        || decoded
                            .record_commits
                            .iter()
                            .any(|commit| commit.commit_time_ms > anchor_ceiling);
                    if !anchored && past_anchor_ceiling {
                        return Ok(ImportOutcome::Deferred { missing: vec![] });
                    }
                }
            }
            if let Some(closed) = closed.filter(|position| decoded.seq > position.seq) {
                let tx = inner.db.read()?;
                if decoded.seq == closed.seq.saturating_add(1) {
                    if !matches!(decoded.records.first(), Some(IndexRecord::MemberActive))
                        || crate::core::storage::finality::validate_active_records(&tx, &decoded)
                            .is_err()
                    {
                        return Ok(ImportOutcome::Ignored);
                    }
                }
            }
            decoded.validate_record_bodies()?;
            for record in &decoded.records {
                if let IndexRecord::MemberDormant(value) = record {
                    validate_dormancy_declaration(&inner.db.read()?, value, decoded.device)?;
                }
            }
            inner.validate_version_identities(&decoded.records)?;
            let precheck = apply::precheck(
                &inner.db.read()?,
                &decoded,
                &hash,
                &inner.vault_id,
                &inner.membership,
            )?;
            if let Some(outcome) = precheck {
                if matches!(outcome, ImportOutcome::Deferred { .. }) {
                    inner.buffer_authority_keys(bytes, limits)?;
                }
                return Ok(outcome);
            }
            if !inner.membership.claims.is_empty()
                || decoded.records.iter().any(|record| {
                    matches!(
                        record,
                        IndexRecord::RecoveryClaim { .. }
                            | IndexRecord::RecoveryObjection { .. }
                            | IndexRecord::RecoveryClaimActivation { .. }
                    )
                })
            {
                // Precheck established the complete causal prefix. Rebuild candidate
                // authority without advancing any frontier before the activation gate.
                let mut candidate_events = inner.authority_events()?;
                let (past, authority) = crate::core::storage::source_clocks::complete(
                    &inner.db.read()?,
                    &decoded,
                    hash,
                )?;
                candidate_events.extend(
                    crate::core::index::membership::AuthorityEvent::from_source(
                        &decoded, hash, &past, &authority,
                    )?,
                );
                let candidate_view = inner.rebuild_membership(&candidate_events, None)?;
                let barriers = inner.recovery_barriers(&candidate_view)?;
                if barriers.iter().any(|barrier| {
                    decoded.device == barrier.device && decoded.seq >= barrier.seq
                        || past
                            .iter()
                            .any(|dep| dep.device == barrier.device && dep.seq >= barrier.seq)
                }) {
                    return Ok(ImportOutcome::Deferred { missing: vec![] });
                }
            }
            for version in crate::core::storage::metadata_store::version_records(&decoded.records) {
                version.validate()?;
            }
            // Local commits made before this import must not become causally
            // after it. A segment that only moves sync positions cannot shadow
            // or reorder any version, so it does not force the local tail out.
            if decoded
                .records
                .iter()
                .any(|record| !matches!(record, IndexRecord::SyncPosition(_)))
            {
                inner.flush_pending_records()?;
            }
            let mut membership = inner.membership.clone();
            let tx = inner.db.write()?;
            let mut effects = apply::accept(
                &tx,
                bytes,
                &decoded,
                hash,
                &inner.index_keys,
                &mut membership,
            )?;
            if effects.identity_replay_required {
                effects
                    .changed_files
                    .extend(inner.replay_identity_projection(&tx, &mut membership)?);
            }
            inner.stage_retirement_changes(&tx, &effects.retirement_targets)?;
            let authority_changed = effects.authority_changed;
            let discarded_local = if authority_changed {
                Vec::new()
            } else {
                inner.stage_shadowed_local(&tx, &effects.changed_files)?
            };
            let peer_update = inner
                .content_access_live
                .prepare_peer_membership(&membership)?;
            tx.commit()?;
            inner
                .pending_key_segments
                .remove(&(decoded.device, decoded.seq));
            inner.membership = membership;
            inner.finish_shadowed_local(&discarded_local);
            if authority_changed {
                // A verified enrollment/proof can already contain this exact
                // authority source. Only a changed verified context or pending
                // recovery prefix then needs another global projection replay.
                inner.refresh_authority(false)?;
                inner.reconcile_epoch()?;
            }
            peer_update.commit(&inner.membership)?;
            let authorized = inner.membership.is_authorized(&decoded.device, decoded.seq);
            let can_write = inner.membership.can_write_at(&decoded.device, decoded.seq);
            if can_write {
                for record in &decoded.records {
                    if let IndexRecord::PackLocator(locator) = record
                        && let Err(error) = inner.cas.promote_received_units(locator)
                    {
                        tracing::debug!(%error, "Received units still await their cache ranges");
                    }
                }
            }
            Ok(if !authorized {
                ImportOutcome::Rejected("segment author is not authorized at this position".into())
            } else if !can_write && decoded.records.iter().any(IndexRecord::requires_write) {
                ImportOutcome::Rejected("read-only member published file or storage changes".into())
            } else {
                ImportOutcome::Imported
            })
        })
    }

    /// Highest positively offered metadata position per author in this store.
    pub fn store_marks(&self, store: &StoreId) -> Result<BTreeMap<DeviceId, u64>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            read_store_marks(&inner.db.read()?, store, false)
        })
    }

    /// Highest independently confirmed content position per author in this store.
    pub fn store_content_marks(&self, store: &StoreId) -> Result<BTreeMap<DeviceId, u64>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            read_store_marks(&inner.db.read()?, store, true)
        })
    }

    /// Record positive index offers and acknowledge only metadata publication.
    pub fn set_store_marks(&self, store: &StoreId, marks: &BTreeMap<DeviceId, u64>) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            self.update_store_cursors(store, marks, StoreCursorUpdate::Index)
        })
    }

    /// Confirm content separately, bounded by the store's accepted index offers.
    pub fn set_store_content_marks(
        &self,
        store: &StoreId,
        marks: &BTreeMap<DeviceId, u64>,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            self.update_store_cursors(store, marks, StoreCursorUpdate::Content)
        })
    }

    /// Atomically confirm independent index offers and complete content frontiers.
    pub fn set_store_marks_and_content_marks(
        &self,
        store: &StoreId,
        index_marks: &BTreeMap<DeviceId, u64>,
        content_marks: &BTreeMap<DeviceId, u64>,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            self.update_store_cursors(store, index_marks, StoreCursorUpdate::Both(content_marks))
        })
    }

    pub(super) fn update_store_cursors(
        &self,
        store: &StoreId,
        marks: &BTreeMap<DeviceId, u64>,
        update: StoreCursorUpdate<'_>,
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        let index = !matches!(update, StoreCursorUpdate::Content);
        let content_marks = match update {
            StoreCursorUpdate::Index => None,
            StoreCursorUpdate::Content => Some(marks),
            StoreCursorUpdate::Both(content) => Some(content),
        };
        let read = inner.db.read()?;
        let mut index_changes = BTreeMap::new();
        let mut content_changes = BTreeMap::new();
        if index {
            for (device, seq) in marks {
                let current = read
                    .get_plain::<u64>(Table::StoreMarks, &store_mark_key(store, false, device))?
                    .unwrap_or(0);
                if *seq > current {
                    index_changes.insert(*device, *seq);
                }
            }
        }
        if let Some(content) = content_marks {
            for (device, seq) in content {
                let offered = read
                    .get_plain::<u64>(Table::StoreMarks, &store_mark_key(store, false, device))?
                    .unwrap_or(0)
                    .max(index_changes.get(device).copied().unwrap_or(0));
                if *seq > offered {
                    return Err(Error::InvalidConfig(
                        "Content confirmation exceeds the store index offer".into(),
                    ));
                }
                let current = read
                    .get_plain::<u64>(Table::StoreMarks, &store_mark_key(store, true, device))?
                    .unwrap_or(0);
                if *seq > current {
                    content_changes.insert(*device, *seq);
                }
            }
        }
        let register_content = content_marks.is_some()
            && read
                .get_plain::<()>(Table::ContentStores, &store.0)?
                .is_none();
        drop(read);
        if index_changes.is_empty() && content_changes.is_empty() && !register_content {
            return Ok(());
        }
        let tx = inner.db.write()?;
        for (device, seq) in &index_changes {
            tx.put_plain(
                Table::StoreMarks,
                &store_mark_key(store, false, device),
                seq,
            )?;
        }
        for (device, seq) in &content_changes {
            tx.put_plain(Table::StoreMarks, &store_mark_key(store, true, device), seq)?;
        }
        if register_content {
            tx.put_plain(Table::ContentStores, &store.0, &())?;
        }
        if let Some(own) = index_changes.get(&inner.device_id) {
            let changed = acknowledge_locked(&tx, inner.device_id, *own)?;
            inner.stage_retirement_changes(&tx, &changed)?;
        }
        tx.commit()
    }

    /// Acknowledge this device's segments through `seq` as received by a
    /// store or peer.
    pub fn mark_published(&self, seq: u64) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.write()?;
            let changed = acknowledge_locked(&tx, inner.device_id, seq)?;
            inner.stage_retirement_changes(&tx, &changed)?;
            tx.commit()
        })
    }

    /// Own unacknowledged signed segments, including one active pending tail.
    pub fn unpublished_count(&self) -> Result<usize> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let count = tx.row_count(Table::Unpublished)?;
            let pending = crate::core::storage::pending::state(&tx)?.record_count != 0;
            usize::try_from(count)
                .ok()
                .and_then(|count| count.checked_add(usize::from(pending)))
                .ok_or_else(|| Error::Corrupted("Unpublished count overflow".into()))
        })
    }
}

#[cfg(test)]
mod segment_listing_tests;

fn acknowledge_locked(tx: &WriteTx<'_>, own: DeviceId, seq: u64) -> Result<BTreeSet<VersionId>> {
    let mut changed = BTreeSet::new();
    let end = seq.checked_add(1).map(u64::to_be_bytes);
    let rows = tx.range_raw(
        Table::Unpublished,
        &[],
        end.as_ref().map(|key| key.as_slice()),
        usize::MAX,
    )?;
    for (key, value) in rows {
        <()>::decode_wire(&value)?;
        changed.extend(crate::core::storage::unpublished::acknowledge(
            tx,
            own,
            u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key)?),
        )?);
    }
    Ok(changed)
}

#[cfg(test)]
mod format_tests {
    use super::*;

    type DatabaseRows = Vec<(Table, Vec<(Vec<u8>, Vec<u8>)>)>;

    #[test]
    fn segment_listing_pages_in_canonical_order_across_raw_device_order() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path().join("vault"), "pw")?;
        let devices = [DeviceId([1; 32]), DeviceId([16; 32]), DeviceId([0; 32])];
        assert!(devices[0] < devices[1]);
        // Fixed-width base32 keeps raw byte order in the text.
        assert!(devices[0].to_string() < devices[1].to_string());
        assert!(devices[2].to_string() < devices[0].to_string());
        let mut expected = Vec::new();
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.clear(Table::SegmentMeta)?;
            for device in devices {
                for seq in 1..=4 {
                    let meta = SegmentMeta {
                        epoch: inner.genesis_key_epoch,
                        prev: None,
                        hash: [seq as u8; 32],
                        len: seq,
                        time_ms: 0,
                        deps: Vec::new(),
                        batch: None,
                        format: crate::core::wire::LOCAL_MAX_FORMAT,
                    };
                    tx.put_plain(Table::SegmentMeta, &segment_key(&device, seq), &meta)?;
                    expected.push(ObjectName::Segment {
                        device,
                        seq,
                        hash: meta.hash,
                        len: meta.len,
                    });
                }
            }
            tx.commit()?;
        }
        expected.sort_by_key(ToString::to_string);
        assert!(vault.list_segments(None, 0)?.is_empty());
        assert_eq!(vault.list_segments(None, 3)?, expected[..3]);
        let mut actual = Vec::new();
        let mut after = None;
        loop {
            let page = vault.list_segments(after.as_deref(), 2)?;
            if page.is_empty() {
                break;
            }
            after = page.last().map(ToString::to_string);
            actual.extend(page);
        }
        assert_eq!(actual, expected);
        let device = devices[1];
        let prefix = ObjectName::device_segment_prefix(&device);
        let partial_prefix = prefix
            .strip_suffix('/')
            .ok_or_else(|| Error::Corrupted("Missing fixture prefix suffix".into()))?;
        let scoped = vault.list_segments(Some(partial_prefix), 4)?;
        assert!(
            scoped
                .iter()
                .all(|name| name.to_string().starts_with(&prefix))
        );
        let cursor = ObjectName::segment_cursor_after(&device, 2);
        let expected_after: Vec<_> = expected
            .into_iter()
            .filter(|name| name.to_string() > cursor)
            .collect();
        assert_eq!(vault.list_segments(Some(&cursor), 100)?, expected_after);
        assert!(vault.list_segments(Some("j/"), 2)?.is_empty());
        Ok(())
    }

    fn rows(vault: &Vault) -> Result<DatabaseRows> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        Table::ALL
            .into_iter()
            .map(|table| Ok((table, tx.range_raw(table, &[], None, usize::MAX)?)))
            .collect()
    }

    fn paired(directory: &std::path::Path) -> Result<(Vault, Vault)> {
        let author = Vault::create(directory.join("author"), "pw")?;
        let pending = PendingDevice::new("reader")?;
        let bundle = author.enroll_device(&pending.request()?)?;
        let reader = pending.complete(
            directory.join("reader"),
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        for (_, bytes) in author.export_segments_since(&[])? {
            assert!(matches!(
                reader.import_segment(&bytes)?,
                ImportOutcome::Imported | ImportOutcome::Duplicate
            ));
        }
        Ok((author, reader))
    }

    fn signed_format(author: &Vault, original: &[u8], format: u32, seq: u64) -> Result<Vec<u8>> {
        let seed = author.device_secret_seed()?;
        let key = DeviceKey::from_seed(&seed)?;
        let mut bytes = original.to_vec();
        bytes[8..12].copy_from_slice(&format.to_be_bytes());
        bytes[64..72].copy_from_slice(&seq.to_be_bytes());
        let signed_len = bytes.len() - crate::core::crypto::SIGNATURE_BYTES;
        let signature = key.sign(&bytes[..signed_len]);
        bytes[signed_len..].copy_from_slice(&signature);
        Ok(bytes)
    }

    #[test]
    fn authenticated_format_rejection_persists_only_marker_and_survives_reopen() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (author, reader) = paired(directory.path())?;
        author.write_file("unaccepted", b"synthetic encrypted content")?;
        let (_, original) = author
            .export_segments_since(&[])?
            .pop()
            .ok_or_else(|| Error::Corrupted("Missing fixture segment".into()))?;
        let header = segment::peek_header(&original)?;
        let mut bytes = signed_format(&author, &original, 3, header.seq)?;
        // A future payload algorithm must retain the same durable barrier as
        // a higher format using algorithms this build already understands.
        bytes[80..84].copy_from_slice(&99u32.to_be_bytes());
        bytes[116..120].copy_from_slice(&99u32.to_be_bytes());
        let signer = DeviceKey::from_seed(&*author.device_secret_seed()?)?;
        let signed_len = bytes.len() - crate::core::crypto::SIGNATURE_BYTES;
        let signature = signer.sign(&bytes[..signed_len]);
        bytes[signed_len..].copy_from_slice(&signature);
        let before = rows(&reader)?;
        let frontier = reader.local_frontier()?;
        let proof = reader.export_authority_proof(crate::core::LogicalArtifactLimits::default())?;
        let members = reader.members()?;
        let mut bad_signature = bytes.clone();
        let last = bad_signature
            .last_mut()
            .ok_or_else(|| Error::Corrupted("Empty fixture".into()))?;
        *last ^= 1;
        assert!(matches!(
            reader.import_segment(&bad_signature),
            Err(Error::Corrupted(_))
        ));
        assert_eq!(rows(&reader)?, before);

        // The changed authenticated header makes AEAD invalid; format rejection must precede it.
        assert!(matches!(
            reader.import_segment(&bytes),
            Err(Error::UnsupportedFormat {
                format: 3,
                supported: 1
            })
        ));
        assert_eq!(reader.local_frontier()?, frontier);
        assert_eq!(
            reader.export_authority_proof(crate::core::LogicalArtifactLimits::default())?,
            proof
        );
        assert_eq!(reader.members()?, members);
        assert!(reader.segment(&header.device, header.seq)?.is_none());
        assert!(reader.lock_inner()?.pending_key_segments.is_empty());
        let after = rows(&reader)?;
        for ((before_table, before_rows), (after_table, after_rows)) in before.iter().zip(&after) {
            assert_eq!(before_table, after_table);
            if *before_table == Table::Settings {
                assert_eq!(after_rows.len(), before_rows.len() + 1);
                assert!(before_rows.iter().all(|row| after_rows.contains(row)));
                let marker = after_rows
                    .iter()
                    .find(|(key, _)| key == &format_block_key(&header.device))
                    .ok_or_else(|| Error::Corrupted("Missing persisted marker".into()))?;
                assert!(marker.1.len() < 1024);
            } else {
                assert_eq!(before_rows, after_rows);
            }
        }
        let block = reader
            .lock_inner()?
            .format_blocks
            .get(&header.device)
            .cloned()
            .ok_or_else(|| Error::Corrupted("Missing in-memory marker".into()))?;
        assert_eq!(block.segment_hash, segment::segment_hash(&bytes));
        drop(reader);
        let reader = Vault::open(directory.path().join("reader"), "pw")?;
        assert!(matches!(
            reader.import_segment(&original),
            Err(Error::UnsupportedFormat {
                format: 3,
                supported: 1
            })
        ));
        let successor = signed_format(&author, &original, 1, header.seq + 1)?;
        assert!(matches!(
            reader.import_segment(&successor),
            Err(Error::UnsupportedFormat {
                format: 3,
                supported: 1
            })
        ));
        assert_eq!(reader.local_frontier()?, frontier);
        assert!(reader.lock_inner()?.pending_key_segments.is_empty());
        Ok(())
    }

    #[test]
    fn markers_keep_earliest_position_without_rewriting_the_row_on_successors() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (author, reader) = paired(directory.path())?;
        author.write_file("future", b"synthetic")?;
        let (_, original) = author
            .export_segments_since(&[])?
            .pop()
            .ok_or_else(|| Error::Corrupted("Missing fixture segment".into()))?;
        let header = segment::peek_header(&original)?;
        let later = signed_format(&author, &original, 3, header.seq + 2)?;
        assert!(matches!(
            reader.import_segment(&later),
            Err(Error::UnsupportedFormat { .. })
        ));
        let first = signed_format(&author, &original, 3, header.seq)?;
        assert!(matches!(
            reader.import_segment(&first),
            Err(Error::UnsupportedFormat { .. })
        ));
        let before = rows(&reader)?;
        let successor = signed_format(&author, &original, 4, header.seq + 3)?;
        assert!(matches!(
            reader.import_segment(&successor),
            Err(Error::UnsupportedFormat { format: 3, .. })
        ));
        assert_eq!(rows(&reader)?, before);
        let inner = reader.lock_inner()?;
        let block = inner
            .format_blocks
            .get(&header.device)
            .ok_or_else(|| Error::Corrupted("Missing earliest marker".into()))?;
        assert_eq!(block.blocked_seq, header.seq);
        assert_eq!(block.segment_hash, segment::segment_hash(&first));
        Ok(())
    }

    #[test]
    fn unknown_authors_and_accepted_chain_forks_do_not_create_format_markers() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (author, reader) = paired(directory.path())?;
        let (_, original) = author
            .export_segments_since(&[])?
            .pop()
            .ok_or_else(|| Error::Corrupted("Missing fixture segment".into()))?;
        let header = segment::peek_header(&original)?;
        let before = rows(&reader)?;
        let fork = signed_format(&author, &original, 3, header.seq)?;
        assert!(matches!(
            reader.import_segment(&fork)?,
            ImportOutcome::Rejected(_)
        ));
        let stranger = DeviceKey::from_seed(&[37; 32])?;
        let mut bytes = fork.clone();
        bytes[32..64].copy_from_slice(&stranger.device_id().0);
        let signed_len = bytes.len() - crate::core::crypto::SIGNATURE_BYTES;
        let signature = stranger.sign(&bytes[..signed_len]);
        bytes[signed_len..].copy_from_slice(&signature);
        assert!(matches!(
            reader.import_segment(&bytes),
            Err(Error::UnsupportedFormat { .. })
        ));
        // An authorized member's higher-format segment carrying a different
        // vault_id in its 80 B prefix must be rejected as foreign without
        // writing a FormatBlock for this vault.
        let mut foreign_vault = signed_format(&author, &original, 3, header.seq + 1)?;
        foreign_vault[12] ^= 0xff;
        let author_key = DeviceKey::from_seed(&*author.device_secret_seed()?)?;
        let signature = author_key.sign(&foreign_vault[..signed_len]);
        foreign_vault[signed_len..].copy_from_slice(&signature);
        assert!(matches!(
            reader.import_segment(&foreign_vault)?,
            ImportOutcome::Rejected(_)
        ));
        assert_eq!(rows(&reader)?, before);
        assert!(reader.lock_inner()?.format_blocks.is_empty());
        Ok(())
    }

    #[test]
    fn local_marker_loader_checks_identity_and_ignores_other_setting_value_types() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path().join("vault"), "pw")?;
        let device = vault.device_id()?;
        let block = FormatBlock {
            device,
            blocked_seq: 2,
            format: 3,
            segment_hash: [9; 32],
        };
        let key = format_block_key(&device);
        assert!(
            block
                .validate_key(&format_block_key(&DeviceId([2; 32])))
                .is_err()
        );
        let mut malformed = crate::core::wire::metadata_generated::FormatBlock::decode(
            block.encode_wire()?.as_slice(),
        )
        .map_err(|_| Error::Corrupted("Invalid fixture marker".into()))?;
        malformed.format = 0;
        assert!(FormatBlock::decode_wire(&malformed.encode_to_vec()).is_err());
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        tx.put_sealed(
            Table::Settings,
            b"unrelated-setting",
            &"different value type".to_owned(),
        )?;
        tx.put_sealed(Table::Settings, &key, &block)?;
        tx.commit()?;
        let tx = inner.db.read()?;
        let sealed = tx
            .get_raw(Table::Settings, &key)?
            .ok_or_else(|| Error::Corrupted("Missing fixture marker".into()))?;
        assert_eq!(
            tx.crypto()
                .open(Table::Settings.name(), &key, &sealed)?
                .as_slice(),
            block.encode_wire()?.as_slice()
        );
        let loaded = load_format_blocks(&inner.db)?;
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get(&device).map(|block| block.blocked_seq), Some(2));
        assert!(load_format_blocks_at_ceiling(&inner.db, 3)?.is_empty());
        Ok(())
    }

    fn append_in(message: &[u8], path: &[u32], suffix: &[u8]) -> Vec<u8> {
        use prost::encoding::{
            DecodeContext, WireType, decode_key, decode_varint, encode_varint, skip_field,
        };
        let Some((&wanted, rest)) = path.split_first() else {
            return [message, suffix].concat();
        };
        let (mut input, mut output, mut done) = (message, Vec::new(), false);
        while !input.is_empty() {
            let start = input;
            let (tag, wire) = decode_key(&mut input).expect("field key");
            let key_len = start.len() - input.len();
            if !done && wire == WireType::LengthDelimited && (wanted == 0 || tag == wanted) {
                let len =
                    usize::try_from(decode_varint(&mut input).expect("field length")).unwrap();
                let (value, after) = input.split_at(len);
                let value = append_in(value, rest, suffix);
                output.extend_from_slice(&start[..key_len]);
                encode_varint(value.len() as u64, &mut output);
                output.extend_from_slice(&value);
                input = after;
                done = true;
            } else {
                skip_field(wire, tag, &mut input, DecodeContext::default()).expect("field value");
                output.extend_from_slice(&start[..start.len() - input.len()]);
            }
        }
        assert!(done, "field {wanted} not found");
        output
    }

    fn resigned_with_payload(author: &Vault, original: &[u8], path: &[u32]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, Payload};
        let signed_len = original.len() - crate::core::crypto::SIGNATURE_BYTES;
        let (header, ciphertext) = original[..signed_len].split_at(segment::SEGMENT_HEADER_BYTES);
        let epoch = segment::peek_header(original)?.epoch;
        let key = {
            let inner = author.lock_inner()?;
            let key: [u8; 32] = **inner
                .index_keys
                .get(&epoch)
                .ok_or_else(|| Error::Corrupted("Missing fixture index key".into()))?;
            key
        };
        let nonce = crate::core::crypto::aead_nonce(&header[120..144])?;
        let plaintext = segment::cipher(&key)?
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &header[..120],
                },
            )
            .map_err(|_| Error::Corrupted("Probe decryption failed".into()))?;
        let changed = append_in(&plaintext, path, &[0xa0, 0x06, 0x07]);
        let nonce = crate::core::crypto::aead_nonce(&header[120..144])?;
        let ciphertext = segment::cipher(&key)?
            .encrypt(
                nonce,
                Payload {
                    msg: &changed,
                    aad: &header[..120],
                },
            )
            .map_err(|_| Error::EncryptionError("Probe encryption failed".into()))?;
        let mut bytes = [header, &ciphertext].concat();
        let seed = author.device_secret_seed()?;
        let signature = DeviceKey::from_seed(&seed)?.sign(&bytes);
        bytes.extend_from_slice(&signature);
        Ok(bytes)
    }

    fn unknown_field_probe(path: &[u32]) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (author, reader) = paired(directory.path())?;
        author.write_file("probe.txt", b"probe")?;
        let mut segments = author.export_segments_since(&[])?;
        let (_, last) = segments.pop().expect("probe segment");
        for (_, bytes) in segments {
            // Earlier segments are already there; `paired` imported them.
            let _ = reader.import_segment(&bytes)?;
        }
        let probe = resigned_with_payload(&author, &last, path)?;
        assert_ne!(probe, last);
        assert_eq!(reader.import_segment(&probe)?, ImportOutcome::Imported);
        assert!(reader.exists("probe.txt")?);
        let seq = u64::from_be_bytes(probe[64..72].try_into().unwrap());
        let (_, saved) = reader
            .segment(&author.device_id()?, seq)?
            .expect("saved segment");
        assert_eq!(saved, probe);
        Ok(())
    }

    #[test]
    fn an_unknown_payload_field_is_skipped_and_kept() -> Result<()> {
        // SegmentContext (field 1 of SegmentPayload) is open in Format 1.
        unknown_field_probe(&[1])
    }

    #[test]
    fn an_unknown_record_envelope_field_is_skipped_and_kept() -> Result<()> {
        // VersionBody (inside SegmentPayload.records[2].body[1].version[1]) is open.
        unknown_field_probe(&[2, 1, 1])
    }

    #[test]
    fn an_unknown_field_inside_a_record_is_skipped_and_kept() -> Result<()> {
        // ContentBody (tag 16 inside VersionBody) is open.
        unknown_field_probe(&[2, 1, 1, 16])
    }
}

#[cfg(all(test, feature = "sync"))]
#[path = "../../../tests/sync/format_upgrade.rs"]
mod format_upgrade;
