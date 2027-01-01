//! Resumable scans for manifest pages an author re-sent after an anchor.
//!
//! A reader that lacks a page named by a version waits at that segment and
//! reads forward along the same author's signed chain, a bounded number of
//! positions per pass. Each pass continues where the previous one stopped:
//! the next position, the hash it must link to, an unfinished atomic batch,
//! the pages complete carriers supplied, and the digest the last attempt
//! still lacked. Rows live in the device-local settings table under one
//! prefix per waiting position and are removed once it is imported.

use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::manifest::{ManifestPage, PageMap};
use crate::core::index::segment::BatchPart;
use crate::core::index::{DeviceId, SegmentRef};
use crate::core::wire::WireValue;
use crate::core::{Error, Result};

const PREFIX: &[u8] = b"resend-scan/v1/";
const STATE: u8 = b's';
const POSITION: u8 = b'h';
const POOL: u8 = b'p';
const BATCH: u8 = b'q';
const BLOCKER: u8 = b'w';
const LEAF: u8 = 1;
const ROOT: u8 = 2;

/// Where one scan stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct ScanState {
    /// Hash of the waiting segment; another hash at the same position
    /// starts a new scan.
    pub origin: [u8; 32],
    /// The next position the scan reads.
    pub next_seq: u64,
    /// Hash the segment at `next_seq` must name as its predecessor.
    pub previous: [u8; 32],
    /// The atomic batch whose parts are being read, if one is open.
    pub batch: Option<BatchPart>,
    /// Whether pages of the open batch count once it completes. A later part
    /// of the waiting segment's own commit never supplies pages.
    pub collecting: bool,
    /// The page digest the last import attempt lacked, if known.
    pub missing: Option<[u8; 32]>,
    /// Positions read over all passes.
    pub scanned_count: u64,
    /// Bytes of the positions read over all passes.
    pub scanned_bytes: u64,
    /// Passes made.
    pub passes: u64,
}

impl ScanState {
    pub(in crate::core) fn new(origin: SegmentRef, batch: Option<BatchPart>) -> Self {
        Self {
            origin: origin.hash,
            next_seq: origin.seq.saturating_add(1),
            previous: origin.hash,
            batch,
            collecting: batch.is_none(),
            missing: None,
            scanned_count: 0,
            scanned_bytes: 0,
            passes: 0,
        }
    }
}

const STATE_BYTES: usize = 32 + 8 + 32 + 8 + 8 + 8 + 1 + 4 + 4 + 32;

impl WireValue for ScanState {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(STATE_BYTES);
        out.extend_from_slice(&self.origin);
        out.extend_from_slice(&self.next_seq.to_be_bytes());
        out.extend_from_slice(&self.previous);
        out.extend_from_slice(&self.scanned_count.to_be_bytes());
        out.extend_from_slice(&self.scanned_bytes.to_be_bytes());
        out.extend_from_slice(&self.passes.to_be_bytes());
        let flags = u8::from(self.batch.is_some())
            | u8::from(self.collecting) << 1
            | u8::from(self.missing.is_some()) << 2;
        out.push(flags);
        let batch = self.batch.unwrap_or(BatchPart { part: 0, of: 0 });
        out.extend_from_slice(&batch.part.to_be_bytes());
        out.extend_from_slice(&batch.of.to_be_bytes());
        out.extend_from_slice(&self.missing.unwrap_or_default());
        Ok(out)
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let invalid = || Error::Corrupted("Invalid re-send scan state".into());
        if bytes.len() != STATE_BYTES {
            return Err(invalid());
        }
        let array = |at: usize| -> [u8; 32] { bytes[at..at + 32].try_into().unwrap_or([0; 32]) };
        let number = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap_or([0; 8]));
        let word = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap_or([0; 4]));
        let flags = bytes[96];
        if flags & !0b111 != 0 {
            return Err(invalid());
        }
        let batch = (flags & 1 != 0).then(|| BatchPart {
            part: word(97),
            of: word(101),
        });
        if batch.is_some_and(|part| part.part == 0 || part.part > part.of) {
            return Err(invalid());
        }
        Ok(Self {
            origin: array(0),
            next_seq: number(32),
            previous: array(40),
            scanned_count: number(72),
            scanned_bytes: number(80),
            passes: number(88),
            batch,
            collecting: flags & 2 != 0,
            missing: (flags & 4 != 0).then(|| array(105)),
        })
    }
}

fn scan_prefix(author: &DeviceId, seq: u64) -> Vec<u8> {
    [PREFIX, author.0.as_slice(), &seq.to_be_bytes()].concat()
}

fn row(author: &DeviceId, seq: u64, kind: u8, rest: &[u8]) -> Vec<u8> {
    [scan_prefix(author, seq).as_slice(), &[kind], rest].concat()
}

fn encode_page(carrier_seq: u64, page: &ManifestPage) -> Result<Vec<u8>> {
    let kind = if page.is_root() { ROOT } else { LEAF };
    Ok([
        carrier_seq.to_be_bytes().as_slice(),
        &[kind],
        &page.canonical_bytes()?,
    ]
    .concat())
}

fn decode_page(digest: &[u8], bytes: &[u8]) -> Result<(u64, ManifestPage)> {
    let invalid = || Error::Corrupted("Invalid re-send scan page".into());
    if bytes.len() < 9 {
        return Err(invalid());
    }
    let carrier_seq = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| invalid())?);
    let page = match bytes[8] {
        LEAF => ManifestPage::decode_leaf(&bytes[9..])?,
        ROOT => ManifestPage::decode_root(&bytes[9..])?,
        _ => return Err(invalid()),
    };
    if page.digest()?.as_slice() != digest {
        return Err(invalid());
    }
    Ok((carrier_seq, page))
}

/// The scan waiting at `author`, `seq`, if one was started.
pub(in crate::core) fn load(
    tx: &(impl TxRead + ?Sized),
    author: &DeviceId,
    seq: u64,
) -> Result<Option<ScanState>> {
    tx.get_sealed(Table::Settings, &row(author, seq, STATE, &[]))
}

pub(in crate::core) fn store(
    tx: &WriteTx<'_>,
    author: &DeviceId,
    seq: u64,
    state: &ScanState,
) -> Result<()> {
    tx.put_sealed(Table::Settings, &row(author, seq, STATE, &[]), state)
}

/// Hash of a position the scan has linked, the waiting one included.
pub(in crate::core) fn position(
    tx: &(impl TxRead + ?Sized),
    author: &DeviceId,
    origin: SegmentRef,
    seq: u64,
) -> Result<Option<[u8; 32]>> {
    if seq == origin.seq {
        return Ok(Some(origin.hash));
    }
    tx.get_sealed::<Vec<u8>>(
        Table::Settings,
        &row(author, origin.seq, POSITION, &seq.to_be_bytes()),
    )?
    .map(|hash| {
        hash.try_into()
            .map_err(|_| Error::Corrupted("Invalid re-send scan position".into()))
    })
    .transpose()
}

pub(in crate::core) fn put_position(
    tx: &WriteTx<'_>,
    author: &DeviceId,
    origin_seq: u64,
    seq: u64,
    hash: [u8; 32],
) -> Result<()> {
    tx.put_sealed(
        Table::Settings,
        &row(author, origin_seq, POSITION, &seq.to_be_bytes()),
        &hash.to_vec(),
    )
}

/// Keep the pages of a carrier: usable at once, or once its batch completes.
pub(in crate::core) fn put_pages(
    tx: &WriteTx<'_>,
    author: &DeviceId,
    origin_seq: u64,
    carrier_seq: u64,
    pages: &PageMap,
    in_batch: bool,
) -> Result<()> {
    let kind = if in_batch { BATCH } else { POOL };
    for (digest, page) in &pages.0 {
        tx.put_sealed(
            Table::Settings,
            &row(author, origin_seq, kind, digest),
            &encode_page(carrier_seq, page)?,
        )?;
    }
    Ok(())
}

fn rows(
    tx: &(impl TxRead + ?Sized),
    author: &DeviceId,
    seq: u64,
    kind: u8,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let start = row(author, seq, kind, &[]);
    let end = crate::core::helpers::prefix_end(&start);
    let mut out = Vec::new();
    tx.visit_sealed::<Vec<u8>>(Table::Settings, &start, Some(&end), |key, value| {
        out.push((key[start.len()..].to_vec(), value));
        Ok(())
    })?;
    Ok(out)
}

/// Make the pages of a completed batch usable.
pub(in crate::core) fn complete_batch(
    tx: &WriteTx<'_>,
    author: &DeviceId,
    origin_seq: u64,
) -> Result<()> {
    for (digest, value) in rows(tx, author, origin_seq, BATCH)? {
        tx.remove_raw(Table::Settings, &row(author, origin_seq, BATCH, &digest))?;
        tx.put_sealed(
            Table::Settings,
            &row(author, origin_seq, POOL, &digest),
            &value,
        )?;
    }
    Ok(())
}

/// Pages complete carriers supplied whose positions `authorized` still accepts.
pub(in crate::core) fn pool(
    tx: &(impl TxRead + ?Sized),
    author: &DeviceId,
    origin_seq: u64,
    authorized: impl Fn(u64) -> bool,
) -> Result<PageMap> {
    let mut pages = PageMap::default();
    for (digest, value) in rows(tx, author, origin_seq, POOL)? {
        let (carrier_seq, page) = decode_page(&digest, &value)?;
        if authorized(carrier_seq) {
            pages.0.insert(page.digest()?, page);
        }
    }
    Ok(pages)
}

/// Whether the pool holds a page with this digest.
pub(in crate::core) fn pooled(
    tx: &(impl TxRead + ?Sized),
    author: &DeviceId,
    origin_seq: u64,
    digest: &[u8; 32],
) -> Result<bool> {
    Ok(tx
        .get_raw(Table::Settings, &row(author, origin_seq, POOL, digest))?
        .is_some())
}

/// Record the positions a carrier references that are neither held nor
/// shown to follow the waiting segment, replacing earlier ones.
pub(in crate::core) fn set_blockers(
    tx: &WriteTx<'_>,
    author: &DeviceId,
    origin_seq: u64,
    blockers: &[SegmentRef],
) -> Result<()> {
    for (key, _) in rows(tx, author, origin_seq, BLOCKER)? {
        tx.remove_raw(Table::Settings, &row(author, origin_seq, BLOCKER, &key))?;
    }
    for blocker in blockers {
        tx.put_sealed(
            Table::Settings,
            &row(
                author,
                origin_seq,
                BLOCKER,
                &[blocker.device.0.as_slice(), &blocker.seq.to_be_bytes()].concat(),
            ),
            &blocker.hash.to_vec(),
        )?;
    }
    Ok(())
}

pub(in crate::core) fn blockers(
    tx: &(impl TxRead + ?Sized),
    author: &DeviceId,
    origin_seq: u64,
) -> Result<Vec<SegmentRef>> {
    let invalid = || Error::Corrupted("Invalid re-send scan blocker".into());
    rows(tx, author, origin_seq, BLOCKER)?
        .into_iter()
        .map(|(key, hash)| {
            if key.len() != 40 {
                return Err(invalid());
            }
            Ok(SegmentRef {
                device: DeviceId(key[..32].try_into().map_err(|_| invalid())?),
                seq: u64::from_be_bytes(key[32..].try_into().map_err(|_| invalid())?),
                hash: hash.try_into().map_err(|_| invalid())?,
            })
        })
        .collect()
}

/// Remove every row of the scan waiting at `author`, `seq`.
pub(in crate::core) fn clear(tx: &WriteTx<'_>, author: &DeviceId, seq: u64) -> Result<()> {
    let start = scan_prefix(author, seq);
    let end = crate::core::helpers::prefix_end(&start);
    for (key, _) in tx.range_raw(Table::Settings, &start, Some(&end), usize::MAX)? {
        tx.remove_raw(Table::Settings, &key)?;
    }
    Ok(())
}

/// Remove scans whose waiting position `settled` reports as imported.
pub(in crate::core) fn prune(
    tx: &WriteTx<'_>,
    mut settled: impl FnMut(&DeviceId, u64) -> Result<bool>,
) -> Result<()> {
    let end = crate::core::helpers::prefix_end(PREFIX);
    let mut waiting = Vec::new();
    tx.visit_raw(Table::Settings, PREFIX, Some(&end), |key, _| {
        let rest = &key[PREFIX.len()..];
        if rest.len() == 41 && rest[40] == STATE {
            let author = DeviceId(rest[..32].try_into().unwrap_or([0; 32]));
            let seq = u64::from_be_bytes(rest[32..40].try_into().unwrap_or([0; 8]));
            waiting.push((author, seq));
        }
        Ok(())
    })?;
    for (author, seq) in waiting {
        if settled(&author, seq)? {
            clear(tx, &author, seq)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_state_round_trips() -> Result<()> {
        let state = ScanState {
            origin: [1; 32],
            next_seq: 9,
            previous: [2; 32],
            batch: Some(BatchPart { part: 2, of: 5 }),
            collecting: false,
            missing: Some([4; 32]),
            scanned_count: 7,
            scanned_bytes: 70,
            passes: 2,
        };
        assert_eq!(ScanState::decode_wire(&state.encode_wire()?)?, state);
        let fresh = ScanState::new(
            SegmentRef {
                device: DeviceId([5; 32]),
                seq: 3,
                hash: [6; 32],
            },
            None,
        );
        assert_eq!(ScanState::decode_wire(&fresh.encode_wire()?)?, fresh);
        let mut bytes = fresh.encode_wire()?;
        bytes[96] |= 8;
        assert!(ScanState::decode_wire(&bytes).is_err());
        assert!(ScanState::decode_wire(&bytes[1..]).is_err());
        Ok(())
    }
}
