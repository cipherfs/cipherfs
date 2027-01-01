//! Authenticated lookup hints for original candidate and vote log records.
use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::{DeviceId, IndexRecord, apply::IndexEvent, finality::AnchorCandidate};
use crate::core::{Error, Result};

const CANDIDATE_PREFIX: &[u8] = b"anchor-candidate-event/v1/";
const VOTE_PREFIX: &[u8] = b"anchor-vote-event/v1/";
const SOURCE_POSITION_PREFIX: &[u8] = b"anchor-candidate-source-position/v1/";
const SOURCE_POSITION_COUNT_KEY: &[u8] = b"anchor-candidate-source-position-count/v1";
const SOURCE_POSITION_MAX_COUNT: usize = 64;
const CHECK_PENDING_KEY: &[u8] = b"anchor-conflict-check-pending/v1";

/// An absent marker on an anchored legacy database is conservatively pending.
pub(in crate::core) fn conflict_check_pending(tx: &impl TxRead) -> Result<bool> {
    match tx.get_sealed::<u32>(Table::Settings, CHECK_PENDING_KEY)? {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        Some(_) => Err(invalid("Invalid anchor conflict check marker")),
        None => Ok(super::anchor_archive::head(tx)?.is_some()),
    }
}

pub(in crate::core) fn mark_conflict_check_pending(tx: &WriteTx<'_>) -> Result<()> {
    tx.put_sealed(Table::Settings, CHECK_PENDING_KEY, &1u32)
}

/// Only call after verifying all historical candidates at a stable horizon.
pub(in crate::core) fn mark_conflict_check_complete(tx: &WriteTx<'_>) -> Result<()> {
    tx.put_sealed(Table::Settings, CHECK_PENDING_KEY, &0u32)
}

/// The greatest height of any candidate original in the log; zero if there is none.
pub(in crate::core) fn highest_candidate_height(tx: &impl TxRead) -> Result<u64> {
    if super::source_index::no_anchor_candidates(tx)? {
        return Ok(0);
    }
    let mut positions = Vec::new();
    tx.visit_raw(Table::AuthorIndex, &[], None, |key, _| {
        if key.len() == 77 && key[44] == 30 {
            positions.push(key[..44].to_vec());
        }
        Ok(())
    })?;
    let mut highest = 0;
    for key in positions {
        let event = tx
            .get_sealed::<IndexEvent>(Table::IndexEvents, &key)?
            .ok_or_else(|| invalid("Candidate original is missing"))?;
        if let IndexRecord::AnchorCandidate(candidate) = event.record {
            highest = highest.max(candidate.height);
        }
    }
    Ok(highest)
}

/// Find candidate originals for one admitted predecessor, authenticating each
/// log position and deduplicating the same candidate carried by several authors.
pub(in crate::core) fn candidates_for_previous(
    tx: &impl TxRead,
    previous: [u8; 32],
) -> Result<Vec<crate::core::index::finality::AnchorCandidate>> {
    candidates_for_previous_set(tx, &std::collections::BTreeSet::from([previous]))
}

/// Authenticate all candidates for a set of admitted predecessors in one scan.
pub(in crate::core) fn candidates_for_previous_set(
    tx: &impl TxRead,
    previous: &std::collections::BTreeSet<[u8; 32]>,
) -> Result<Vec<crate::core::index::finality::AnchorCandidate>> {
    let mut candidates = std::collections::BTreeMap::new();
    visit_candidates(tx, previous, |hash, candidate| {
        candidates.insert(hash, candidate);
    })?;
    Ok(candidates.into_values().collect())
}

/// One bounded page of local discovery hints. Every returned original is
/// authenticated, but an omitted hint is detected by the separate exhaustive
/// check that gates destructive work.
pub(in crate::core) struct CandidateHintPage {
    pub(in crate::core) candidates: Vec<crate::core::index::finality::SignedCandidate>,
    pub(in crate::core) next: Option<Vec<u8>>,
}

pub(in crate::core) fn candidate_hint_page(
    tx: &impl TxRead,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<CandidateHintPage> {
    let key_maximum_bytes = CANDIDATE_PREFIX.len() + 64;
    let start = match after {
        Some(cursor)
            if cursor.len() == key_maximum_bytes && cursor.starts_with(CANDIDATE_PREFIX) =>
        {
            [cursor, &[0]].concat()
        }
        Some(_) => return Err(invalid("Invalid candidate hint cursor")),
        None => CANDIDATE_PREFIX.to_vec(),
    };
    let end = crate::core::helpers::prefix_end(CANDIDATE_PREFIX);
    let rows = tx.range_raw_bounded(
        Table::Settings,
        &start,
        Some(&end),
        limit,
        key_maximum_bytes,
        256,
    )?;
    let next = rows
        .last()
        .filter(|_| rows.len() == limit)
        .map(|(key, _)| key.clone());
    let mut candidates = std::collections::BTreeMap::new();
    for (key, _) in rows {
        if key.len() != key_maximum_bytes {
            return Err(invalid("Malformed candidate hint key"));
        }
        let fields = &key[CANDIDATE_PREFIX.len()..];
        let identity = crate::core::helpers::try_bytes_into(&fields[..32])?;
        let author = DeviceId(crate::core::helpers::try_bytes_into(&fields[32..])?);
        let original = candidate(tx, identity, author)?
            .ok_or_else(|| invalid("Anchor candidate hint disappeared"))?;
        let IndexRecord::AnchorCandidate(candidate) = original.record else {
            return Err(invalid("Candidate hint points to another record kind"));
        };
        candidates.insert(identity, candidate);
    }
    Ok(CandidateHintPage {
        candidates: candidates.into_values().collect(),
        next,
    })
}

/// Build the local candidate-only index from existing authenticated source counts.
pub(in crate::core) fn rebuild_candidate_sources(tx: &WriteTx<'_>) -> Result<()> {
    let mut positions = Vec::new();
    super::source_index::validate_counts_with(tx, |key| {
        if is_candidate_source(key) {
            positions.push(key.to_vec());
        }
        Ok(())
    })?;
    let end = crate::core::helpers::prefix_end(SOURCE_POSITION_PREFIX);
    loop {
        let rows = tx.range_raw_bounded(
            Table::Settings,
            SOURCE_POSITION_PREFIX,
            Some(&end),
            SOURCE_POSITION_MAX_COUNT,
            SOURCE_POSITION_PREFIX.len() + 77,
            256,
        )?;
        if rows.is_empty() {
            break;
        }
        for (key, _) in rows {
            tx.remove_raw(Table::Settings, &key)?;
        }
    }
    tx.put_sealed(Table::Settings, SOURCE_POSITION_COUNT_KEY, &0u64)?;
    for position in positions {
        note_candidate_source(tx, &position)?;
    }
    Ok(())
}

pub(in crate::core) fn candidate_sources_ready(tx: &impl TxRead) -> Result<bool> {
    Ok(tx
        .get_sealed_bounded::<u64>(Table::Settings, SOURCE_POSITION_COUNT_KEY, 128)?
        .is_some())
}

/// Exact local certification checked again under the destructive-work lock.
pub(in crate::core) fn candidate_source_fence(tx: &impl TxRead) -> Result<Option<Vec<u8>>> {
    tx.get_raw_bounded(Table::Settings, SOURCE_POSITION_COUNT_KEY, 128)
}

pub(in crate::core) fn invalidate_candidate_sources(tx: &WriteTx<'_>) -> Result<()> {
    tx.remove_raw(Table::Settings, SOURCE_POSITION_COUNT_KEY)
}

pub(super) fn note_candidate_source(tx: &WriteTx<'_>, source: &[u8]) -> Result<()> {
    if !is_candidate_source(source) {
        return Err(invalid("Invalid candidate source position"));
    }
    let Some(count) =
        tx.get_sealed_bounded::<u64>(Table::Settings, SOURCE_POSITION_COUNT_KEY, 128)?
    else {
        return Ok(());
    };
    let key = [SOURCE_POSITION_PREFIX, source].concat();
    match tx.get_sealed_bounded::<u32>(Table::Settings, &key, 256)? {
        Some(1) => return Ok(()),
        Some(_) => return Err(invalid("Invalid certified candidate source")),
        None => {}
    }
    tx.put_sealed(Table::Settings, &key, &1u32)?;
    tx.put_sealed(
        Table::Settings,
        SOURCE_POSITION_COUNT_KEY,
        &count
            .checked_add(1)
            .ok_or_else(|| invalid("Candidate source count overflow"))?,
    )
}

fn is_candidate_source(key: &[u8]) -> bool {
    key.len() == 77 && key[44] == 30
}

/// Check complete candidate source coverage, using only the candidate positions
/// after the active local generation has been audited.
pub(in crate::core) fn certified_candidates_for_previous_set(
    tx: &impl TxRead,
    previous: &std::collections::BTreeSet<[u8; 32]>,
) -> Result<Vec<AnchorCandidate>> {
    let expected = tx
        .get_sealed_bounded::<u64>(Table::Settings, SOURCE_POSITION_COUNT_KEY, 128)?
        .ok_or_else(|| invalid("Missing candidate source count"))?;
    super::source_index::validate_count_total(tx)?;
    if super::source_index::no_anchor_candidates(tx)? {
        if expected != 0 {
            return Err(invalid(
                "Certified candidates contradict empty source marker",
            ));
        }
        candidates_for_previous_set(tx, previous)?;
    }
    let end = crate::core::helpers::prefix_end(SOURCE_POSITION_PREFIX);
    let mut next = SOURCE_POSITION_PREFIX.to_vec();
    let mut seen = 0u64;
    let mut candidates = std::collections::BTreeMap::new();
    loop {
        let page = tx.range_raw_bounded(
            Table::Settings,
            &next,
            Some(&end),
            SOURCE_POSITION_MAX_COUNT,
            SOURCE_POSITION_PREFIX.len() + 77,
            256,
        )?;
        let Some((last, _)) = page.last() else { break };
        next = [last.as_slice(), &[0]].concat();
        for (key, _) in page {
            seen = seen
                .checked_add(1)
                .ok_or_else(|| invalid("Candidate source count overflow"))?;
            let source = &key[SOURCE_POSITION_PREFIX.len()..];
            if seen > expected
                || !is_candidate_source(source)
                || tx.get_sealed_bounded::<u32>(Table::Settings, &key, 256)? != Some(1)
                || tx.get_raw(Table::AuthorIndex, source)?.as_deref() != Some(&[])
            {
                return Err(invalid("Invalid certified candidate source"));
            }
            if let Some((hash, candidate)) = validate_candidate_source(tx, previous, source)? {
                candidates.insert(hash, candidate);
            }
        }
    }
    if seen != expected {
        return Err(invalid("Incomplete certified candidate sources"));
    }
    Ok(candidates.into_values().collect())
}

fn visit_candidates(
    tx: &impl TxRead,
    previous: &std::collections::BTreeSet<[u8; 32]>,
    mut visit: impl FnMut([u8; 32], AnchorCandidate),
) -> Result<()> {
    if super::source_index::no_anchor_candidates(tx)? {
        let end = crate::core::helpers::prefix_end(CANDIDATE_PREFIX);
        if !tx
            .range_raw_bounded(Table::Settings, CANDIDATE_PREFIX, Some(&end), 1, 128, 256)?
            .is_empty()
        {
            return Err(invalid("Candidate hint contradicts empty source marker"));
        }
        return Ok(());
    }
    // A write transaction cannot reopen AuthorIndex for point lookups
    // while the count audit still holds its cursor.
    let mut sources = Vec::new();
    super::source_index::validate_counts_with(tx, |key| {
        if is_candidate_source(key) {
            sources.push(key.to_vec());
        }
        Ok(())
    })?;
    for key in sources {
        if let Some((hash, candidate)) = validate_candidate_source(tx, previous, &key)? {
            visit(hash, candidate);
        }
    }
    Ok(())
}

fn validate_candidate_source(
    tx: &impl TxRead,
    previous: &std::collections::BTreeSet<[u8; 32]>,
    key: &[u8],
) -> Result<Option<([u8; 32], AnchorCandidate)>> {
    let predecessor: [u8; 32] = crate::core::helpers::try_bytes_into(&key[45..])?;
    let position = &key[..44];
    let event = tx
        .get_sealed::<IndexEvent>(Table::IndexEvents, position)?
        .ok_or_else(|| invalid("Anchor candidate original is missing"))?;
    let IndexRecord::AnchorCandidate(value) = &event.record else {
        return Err(invalid("Anchor candidate index differs from its original"));
    };
    if event.key() != position || value.previous_anchor != predecessor {
        return Err(invalid("Anchor candidate index context differs"));
    }
    if !previous.contains(&predecessor) {
        return Ok(None);
    }
    super::source_index::require_record(
        tx,
        &event.device,
        event.seq,
        event.ordinal,
        &event.record,
    )?;
    let hash = value.hash()?;
    let checked = candidate(tx, hash, event.device)?
        .ok_or_else(|| invalid("Anchor candidate authenticated hint is missing"))?;
    if checked.record != event.record {
        return Err(invalid("Anchor candidate authenticated original differs"));
    }
    Ok(Some((
        hash,
        super::anchor_archive::resolve_candidate(tx, value)?,
    )))
}

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn key(prefix: &[u8], identity: [u8; 32], author: DeviceId) -> Vec<u8> {
    [prefix, identity.as_slice(), author.0.as_slice()].concat()
}

/// Store a deterministic hint only after the original signed record is accepted.
pub(in crate::core) fn index(tx: &WriteTx<'_>, event: &IndexEvent) -> Result<()> {
    let (prefix, identity) = match &event.record {
        IndexRecord::AnchorCandidate(candidate) => (CANDIDATE_PREFIX, candidate.hash()?),
        IndexRecord::AnchorVoteV1(vote) => (VOTE_PREFIX, vote.candidate_hash),
        _ => return Err(invalid("Expected anchor candidate or vote event")),
    };
    if super::anchor_archive::head(tx)?.is_some() {
        mark_conflict_check_pending(tx)?;
    }
    let index_key = key(prefix, identity, event.device);
    let position = event.key();
    if let Some(old) = tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, &index_key, 256)? {
        if old.len() != 44 {
            return Err(invalid("Invalid anchor event hint"));
        }
        if old <= position {
            return Ok(());
        }
    }
    tx.put_sealed(Table::Settings, &index_key, &position)
}

fn lookup(
    tx: &impl TxRead,
    prefix: &[u8],
    identity: [u8; 32],
    author: DeviceId,
) -> Result<Option<IndexEvent>> {
    let Some(position) =
        tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, &key(prefix, identity, author), 256)?
    else {
        return Ok(None);
    };
    if position.len() != 44 || position[..32] != author.0 {
        return Err(invalid("Anchor event hint author differs"));
    }
    let event = tx
        .get_sealed::<IndexEvent>(Table::IndexEvents, &position)?
        .ok_or_else(|| invalid("Anchor event original is missing"))?;
    if event.key() != position || event.device != author {
        return Err(invalid("Anchor event hint position differs"));
    }
    let matches = match (&event.record, prefix == CANDIDATE_PREFIX) {
        (IndexRecord::AnchorCandidate(candidate), true) => candidate.hash()? == identity,
        (IndexRecord::AnchorVoteV1(vote), false) => {
            vote.candidate_hash == identity && vote.voter == author
        }
        _ => false,
    };
    if !matches {
        return Err(invalid("Anchor event hint identity differs"));
    }
    super::source_index::require_record(tx, &author, event.seq, event.ordinal, &event.record)?;
    let hash = tx
        .segment_hash(&author, event.seq)?
        .ok_or_else(|| invalid("Anchor event source hash is missing"))?;
    super::source_clocks::read(
        tx,
        crate::core::index::SegmentRef {
            device: author,
            seq: event.seq,
            hash,
        },
    )?;
    if tx
        .frontier(&author)?
        .is_none_or(|state| state.applied_seq < event.seq)
    {
        return Err(invalid("Anchor event source is not applied"));
    }
    Ok(Some(event))
}

#[allow(dead_code)]
pub(in crate::core) fn candidate(
    tx: &impl TxRead,
    identity: [u8; 32],
    author: DeviceId,
) -> Result<Option<IndexEvent>> {
    lookup(tx, CANDIDATE_PREFIX, identity, author)
}
#[allow(dead_code)]
pub(in crate::core) fn vote(
    tx: &impl TxRead,
    identity: [u8; 32],
    author: DeviceId,
) -> Result<Option<IndexEvent>> {
    lookup(tx, VOTE_PREFIX, identity, author)
}

/// Find any authenticated original carrier of the exact candidate identity.
#[allow(dead_code)]
pub(in crate::core) fn any_candidate(
    tx: &impl TxRead,
    identity: [u8; 32],
) -> Result<Option<IndexEvent>> {
    let prefix = [CANDIDATE_PREFIX, identity.as_slice()].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    let rows = tx.range_raw_bounded(Table::Settings, &prefix, Some(&end), 1, 128, 256)?;
    let Some((key, _)) = rows.first() else {
        return Ok(None);
    };
    if key.len() != prefix.len() + 32 {
        return Err(invalid("Malformed candidate event key"));
    }
    let author = DeviceId(crate::core::helpers::try_bytes_into(&key[prefix.len()..])?);
    candidate(tx, identity, author)
}

/// Whether a required replacement signer has already published a successor of X.
pub(in crate::core) fn successor_seen(
    tx: &impl TxRead,
    previous: [u8; 32],
    required: &[DeviceId],
) -> Result<bool> {
    super::source_index::validate_counts(tx)?;
    let mut found = false;
    for author in required {
        let end = crate::core::helpers::prefix_end(&author.0);
        tx.visit_raw(Table::AuthorIndex, &author.0, Some(&end), |key, _| {
            if key.len() != 77 || !matches!(key[44], 30 | 31) {
                return Ok(());
            }
            let event = tx
                .get_sealed::<IndexEvent>(Table::IndexEvents, &key[..44])?
                .ok_or_else(|| invalid("Successor original is missing"))?;
            let matches = match &event.record {
                IndexRecord::AnchorCandidate(candidate)
                    if candidate.previous_anchor == previous =>
                {
                    self::candidate(tx, candidate.hash()?, *author)?.is_some()
                }
                IndexRecord::AnchorVoteV1(vote) if vote.previous_anchor == previous => {
                    vote.verify(tx.identity()?.vault_id)?;
                    self::vote(tx, vote.candidate_hash, *author)?.is_some()
                }
                _ => false,
            };
            found |= matches;
            Ok(())
        })?;
    }
    Ok(found)
}
