//! Content-manifest pages held locally, keyed by their digest.
//!
//! A page arrives in a page record or with a checkpoint and is kept while a
//! retained version reaches it. Readers resolve a version's content root here.
//!
//! A page is also kept for a version retained before it is published. Such a
//! page is local: the store does not hold it yet, so the writer still carries
//! it in the segment that publishes the version.
//!
//! Whether a live segment still carries a published page is kept apart, in a
//! table of page digests alone. An admitted compaction clears it except for
//! the pages its checkpoint keeps, without opening or rewriting any page.

use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::manifest::{ManifestPage, PageSource};
use crate::core::wire::WireValue;
use crate::core::{Error, Result};

const LEAF: u8 = 1;
const ROOT: u8 = 2;

/// Whether a published segment carried a page. Whether one still does is
/// the [`Table::CarriedPages`] row of its digest.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Carried {
    /// Only this device holds the page, for its own retained versions.
    Local,
    /// A segment this device committed or accepted carried the page. It is
    /// set when the segment is queued or applied, before any store holds it;
    /// the author order of segments puts it before every later reference.
    /// A reader may rely on it even after a compaction removed the segment.
    Published,
}

/// A page as stored: one kind byte, one byte saying how it is carried
/// (0 local, 1 published), then its canonical bytes.
struct StoredPage {
    page: ManifestPage,
    carried: Carried,
}

impl WireValue for StoredPage {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let kind = if self.page.is_root() { ROOT } else { LEAF };
        let carried = match self.carried {
            Carried::Local => 0,
            Carried::Published => 1,
        };
        Ok([&[kind, carried][..], &self.page.canonical_bytes()?].concat())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let [kind, carried, page @ ..] = bytes else {
            return Err(Error::Corrupted("Invalid stored manifest page".into()));
        };
        let carried = match carried {
            0 => Carried::Local,
            1 => Carried::Published,
            _ => return Err(Error::Corrupted("Invalid stored manifest page".into())),
        };
        let page = match *kind {
            LEAF => ManifestPage::decode_leaf(page)?,
            ROOT => ManifestPage::decode_root(page)?,
            _ => return Err(Error::Corrupted("Invalid stored manifest page".into())),
        };
        Ok(Self { page, carried })
    }
}

fn stored<T: TxRead + ?Sized>(tx: &T, digest: &[u8; 32]) -> Result<Option<StoredPage>> {
    let Some(stored) = tx.get_sealed::<StoredPage>(Table::ManifestPages, digest)? else {
        return Ok(None);
    };
    if stored.page.digest()? != *digest {
        return Err(Error::Corrupted(
            "Stored manifest page does not match its key".into(),
        ));
    }
    Ok(Some(stored))
}

/// A digest in [`Table::CarriedPages`]; the table is created on first use.
fn carried<T: TxRead + ?Sized>(tx: &T, digest: &[u8; 32]) -> Result<bool> {
    if !tx.table_exists(Table::CarriedPages)? {
        return Ok(false);
    }
    let Some(value) = tx.get_raw(Table::CarriedPages, digest)? else {
        return Ok(false);
    };
    if !value.is_empty() {
        return Err(Error::Corrupted("Key-only row value must be empty".into()));
    }
    Ok(true)
}

fn keep(tx: &WriteTx<'_>, page: &ManifestPage, carried: Carried) -> Result<[u8; 32]> {
    let digest = hold(tx, page, carried)?;
    if carried == Carried::Published {
        tx.put_raw(Table::CarriedPages, &digest, &[])?;
    }
    Ok(digest)
}

/// Store a page without noting any carrier.
fn hold(tx: &WriteTx<'_>, page: &ManifestPage, carried: Carried) -> Result<[u8; 32]> {
    let digest = page.digest()?;
    let held = stored(tx, &digest)?;
    if held
        .as_ref()
        .is_none_or(|held| carried == Carried::Published && held.carried != Carried::Published)
    {
        let page = page.clone();
        tx.put_sealed(Table::ManifestPages, &digest, &StoredPage { page, carried })?;
    }
    Ok(digest)
}

/// Keep a page only this device holds so far. Storing a held page again
/// changes nothing.
pub(in crate::core) fn put(tx: &WriteTx<'_>, page: &ManifestPage) -> Result<[u8; 32]> {
    keep(tx, page, Carried::Local)
}

/// Keep a page that a page record or the admitted anchor's retained state
/// carries, or that a segment queued by this device will carry, and note
/// that a live carrier holds it. This is set when the segment is queued or
/// applied, not when a store confirms it.
pub(in crate::core) fn put_in_store(tx: &WriteTx<'_>, page: &ManifestPage) -> Result<[u8; 32]> {
    keep(tx, page, Carried::Published)
}

/// Keep a page a checkpoint carries. Readers may resolve through it, but it
/// notes no live carrier: a checkpoint may hold pages of versions an admitted
/// compaction has dropped, and a later own version that names such a page
/// must carry it again.
pub(in crate::core) fn put_from_checkpoint(
    tx: &WriteTx<'_>,
    page: &ManifestPage,
) -> Result<[u8; 32]> {
    hold(tx, page, Carried::Published)
}

const ANCHOR_PAGE_COMPLETE_PREFIX: &[u8] = b"manifest-anchor-pages-complete/v1/";

fn anchor_page_complete_key(anchor: &[u8; 32]) -> Vec<u8> {
    [ANCHOR_PAGE_COMPLETE_PREFIX, anchor.as_slice()].concat()
}

pub(in crate::core) fn finish_anchor_pages(tx: &WriteTx<'_>, anchor: &[u8; 32]) -> Result<()> {
    tx.put_sealed(Table::Settings, &anchor_page_complete_key(anchor), &())
}

pub(in crate::core) fn anchor_pages_complete(tx: &impl TxRead, anchor: &[u8; 32]) -> Result<bool> {
    Ok(tx
        .get_sealed::<()>(Table::Settings, &anchor_page_complete_key(anchor))?
        .is_some())
}

const ANCHOR_PAGE_PREFIX: &[u8] = b"manifest-anchor-page/v1/";

fn anchor_page_key(anchor: &[u8; 32], digest: &[u8; 32]) -> Vec<u8> {
    [ANCHOR_PAGE_PREFIX, anchor.as_slice(), digest.as_slice()].concat()
}

/// Record a page from the independently verified retained state of this anchor.
pub(in crate::core) fn put_anchor_page(
    tx: &WriteTx<'_>,
    anchor: &[u8; 32],
    page: &ManifestPage,
) -> Result<()> {
    let digest = put_in_store(tx, page)?;
    mark_anchor_page(tx, anchor, digest)
}

/// Restore a retained source without reviving its carriage in the live cut.
pub(in crate::core) fn restore_anchor_page(
    tx: &WriteTx<'_>,
    anchor: &[u8; 32],
    page: &ManifestPage,
) -> Result<()> {
    let digest = put(tx, page)?;
    mark_anchor_page(tx, anchor, digest)
}

fn mark_anchor_page(tx: &WriteTx<'_>, anchor: &[u8; 32], digest: [u8; 32]) -> Result<()> {
    let key = anchor_page_key(anchor, &digest);
    if tx.get_sealed::<()>(Table::Settings, &key)?.is_none() {
        tx.put_sealed(Table::Settings, &key, &())?;
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::AnchorPage, 1);
    }
    Ok(())
}

#[cfg(feature = "work-metrics")]
pub(in crate::core) fn anchor_page_count(tx: &impl TxRead, anchor: &[u8; 32]) -> Result<u64> {
    let prefix = [ANCHOR_PAGE_PREFIX, anchor.as_slice()].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    let mut count = 0;
    tx.visit_sealed::<()>(Table::Settings, &prefix, Some(&end), |_, _| {
        count += 1;
        Ok(())
    })?;
    Ok(count)
}

pub(in crate::core) fn has_anchor_page(
    tx: &impl TxRead,
    anchor: &[u8; 32],
    digest: &[u8; 32],
) -> Result<bool> {
    Ok(tx
        .get_sealed::<()>(Table::Settings, &anchor_page_key(anchor, digest))?
        .is_some())
}

const PAGE_SOURCE_PREFIX: &[u8] = b"manifest-page-source/v1/";

fn page_source_prefix(digest: &[u8; 32]) -> Vec<u8> {
    [PAGE_SOURCE_PREFIX, digest.as_slice()].concat()
}

fn page_source_key(digest: &[u8; 32], device: &crate::core::index::DeviceId, seq: u64) -> Vec<u8> {
    let prefix = page_source_prefix(digest);
    let position = super::metadata_store::segment_key(device, seq);
    [prefix.as_slice(), &position].concat()
}

/// Preserve a page's exact signed source independently of the held bytes.
pub(in crate::core) fn note_source(
    tx: &WriteTx<'_>,
    digest: &[u8; 32],
    device: crate::core::index::DeviceId,
    seq: u64,
) -> Result<()> {
    let hash = tx
        .segment_hash(&device, seq)?
        .ok_or_else(|| Error::Corrupted("Manifest page source has no permanent hash".into()))?;
    let key = page_source_key(digest, &device, seq);
    if tx.get_sealed::<Vec<u8>>(Table::Settings, &key)?.as_deref() == Some(hash.as_slice()) {
        return Ok(());
    }
    tx.put_sealed(Table::Settings, &key, &hash.to_vec())
}

/// Find a page's exact carrier after the admitted cut and in the reader's past.
pub(in crate::core) fn causal_source(
    tx: &impl TxRead,
    digest: &[u8; 32],
    frontier: &[crate::core::index::SegmentRef],
    admitted_cut: &[crate::core::index::SegmentRef],
    mut authorized: impl FnMut(crate::core::index::DeviceId, u64) -> bool,
) -> Result<bool> {
    let prefix = page_source_prefix(digest);
    let end = crate::core::helpers::prefix_end(&prefix);
    let mut found = false;
    tx.visit_raw_while(Table::Settings, &prefix, Some(&end), |key, value| {
        let (device, seq) = super::metadata_store::decode_segment_key(&key[prefix.len()..])?;
        let Some(tip) = frontier.iter().find(|tip| tip.device == device) else {
            return Ok(true);
        };
        if seq == 0
            || seq > tip.seq
            || admitted_cut
                .iter()
                .any(|tip| tip.device == device && seq <= tip.seq)
            || !authorized(device, seq)
            || !tx
                .frontier(&device)?
                .is_some_and(|held| seq <= held.applied_seq)
        {
            return Ok(true);
        }
        let bytes = tx.crypto().open(Table::Settings.name(), key, value)?;
        let hash = crate::core::helpers::try_bytes_into::<32>(&Vec::<u8>::decode_wire(&bytes)?)?;
        found = tx.segment_hash(&device, seq)? == Some(hash) && (seq < tip.seq || hash == tip.hash);
        Ok(!found)
    })?;
    Ok(found)
}

/// Whether a published segment carried a page, so a reader may resolve a
/// version through it (see [`PublishedPages`]).
#[cfg(test)]
pub(in crate::core) fn in_store<T: TxRead + ?Sized>(tx: &T, digest: &[u8; 32]) -> Result<bool> {
    Ok(stored(tx, digest)?.is_some_and(|stored| stored.carried != Carried::Local))
}

/// Whether a new segment may leave a page out: a segment that no admitted
/// compaction has covered since carries it, so it precedes the new one in
/// its author's order and stays readable. Reads the digest alone.
pub(in crate::core) fn still_carried<T: TxRead + ?Sized>(
    tx: &T,
    digest: &[u8; 32],
) -> Result<bool> {
    carried(tx, digest)
}

/// An admitted compaction may delete the segments that carried a page. Every
/// published page outside `kept`, the pages the anchored checkpoint keeps,
/// must be carried again by the next version that names it. A segment applied
/// or queued later that carries the page notes it carried again. Only page
/// digests are read and removed; no page is opened or rewritten.
pub(in crate::core) fn mark_compacted_except(
    tx: &WriteTx<'_>,
    kept: &std::collections::HashSet<[u8; 32]>,
) -> Result<()> {
    if !tx.table_exists(Table::CarriedPages)? {
        return Ok(());
    }
    // This device's own versions after the cut may name a page whose
    // carriers go; they travel again before any later own record.
    tx.put_sealed(Table::Settings, RESEND_DUE, &1u64)?;
    for (key, _) in tx.range_raw(Table::CarriedPages, &[], None, usize::MAX)? {
        let digest: [u8; 32] = crate::core::helpers::try_bytes_into(&key)?;
        if !kept.contains(&digest) {
            tx.remove_raw(Table::CarriedPages, &digest)?;
        }
    }
    Ok(())
}

const RESEND_DUE: &[u8] = b"manifest-resend-due/v1";

/// Whether an admitted compaction left this device's own pages to send again.
pub(in crate::core) fn resend_due<T: TxRead + ?Sized>(tx: &T) -> Result<bool> {
    Ok(tx.get_raw(Table::Settings, RESEND_DUE)?.is_some())
}

/// The pages due after a compaction have been sent again.
pub(in crate::core) fn clear_resend_due(tx: &WriteTx<'_>) -> Result<()> {
    tx.remove_raw(Table::Settings, RESEND_DUE)
}

/// The held page with this digest.
pub(in crate::core) fn get<T: TxRead + ?Sized>(
    tx: &T,
    digest: &[u8; 32],
) -> Result<Option<ManifestPage>> {
    Ok(stored(tx, digest)?.map(|stored| stored.page))
}

/// Pages held by one transaction's view of the database.
pub(in crate::core) struct TxPages<'a, T: ?Sized>(pub &'a T);

impl<T: TxRead + ?Sized> PageSource for TxPages<'_, T> {
    fn page(&self, digest: &[u8; 32]) -> Result<Option<ManifestPage>> {
        get(self.0, digest)
    }
}

/// Pages a published segment, a checkpoint or a retained-state root carried,
/// each lookup in its own read transaction. Segment decoding resolves through
/// these only: a page kept for a locally retained version, or written by this
/// device but not yet queued, is not one any other reader can resolve.
pub(in crate::core) struct PublishedPages<'a>(pub &'a super::MetadataStore);

impl PageSource for PublishedPages<'_> {
    fn page(&self, digest: &[u8; 32]) -> Result<Option<ManifestPage>> {
        published(&self.0.read()?, digest)
    }
}

/// [`PublishedPages`] in one transaction's view of the database.
pub(in crate::core) struct TxPublishedPages<'a, T: ?Sized>(pub &'a T);

impl<T: TxRead + ?Sized> PageSource for TxPublishedPages<'_, T> {
    fn page(&self, digest: &[u8; 32]) -> Result<Option<ManifestPage>> {
        published(self.0, digest)
    }
}

fn published<T: TxRead + ?Sized>(tx: &T, digest: &[u8; 32]) -> Result<Option<ManifestPage>> {
    Ok(stored(tx, digest)?
        .filter(|stored| stored.carried != Carried::Local)
        .map(|stored| stored.page))
}

/// Pages held by a store, each lookup in its own read transaction.
pub(in crate::core) struct StorePages<'a>(pub &'a super::MetadataStore);

impl PageSource for StorePages<'_> {
    fn page(&self, digest: &[u8; 32]) -> Result<Option<ManifestPage>> {
        get(&self.0.read()?, digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::UnitRef;
    use crate::core::index::manifest::{Manifest, resolve};
    use crate::core::storage::MetadataStore;

    #[test]
    fn page_source_requires_an_applied_authorized_carrier_in_the_live_cut() -> Result<()> {
        use crate::core::index::{DeviceId, SegmentRef};
        use crate::core::storage::metadata_store::{FrontierEntry, segment_key};

        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let device = DeviceId([4; 32]);
        let digest = [5; 32];
        let hash = [6; 32];
        let tip = SegmentRef {
            device,
            seq: 2,
            hash,
        };
        let tx = store.write()?;
        super::super::source_index::put_hash(&tx, &segment_key(&device, 2), &hash)?;
        note_source(&tx, &digest, device, 2)?;
        assert!(!causal_source(&tx, &digest, &[tip], &[], |_, _| true)?);
        tx.put_frontier(
            &device,
            &FrontierEntry {
                seq: 2,
                hash,
                applied_seq: 2,
                total_bytes: 0,
            },
        )?;
        assert!(!causal_source(&tx, &digest, &[], &[], |_, _| true)?);
        assert!(!causal_source(&tx, &digest, &[tip], &[], |_, _| false)?);
        assert!(!causal_source(&tx, &digest, &[tip], &[tip], |_, _| true)?);
        let other = SegmentRef {
            hash: [7; 32],
            ..tip
        };
        assert!(!causal_source(&tx, &digest, &[other], &[], |_, _| true)?);
        assert!(causal_source(&tx, &digest, &[tip], &[], |_, _| true)?);
        Ok(())
    }

    #[test]
    fn an_anchor_page_mark_only_covers_the_retained_pages_of_that_anchor() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let make_page = |seed| {
            Manifest::build(&[
                UnitRef {
                    id: [seed; 32],
                    plain_len: 1,
                },
                UnitRef {
                    id: [3; 32],
                    plain_len: 1,
                },
            ])
        };
        let retained = make_page(1)?;
        let historical = make_page(2)?;
        let tx = store.write()?;
        let (retained_id, retained_page) = &retained.pages[0];
        let historical_id = put_in_store(&tx, &historical.pages[0].1)?;
        assert_eq!(historical_id, historical.pages[0].0);
        let anchor = [8; 32];
        mark_compacted_except(&tx, &std::collections::HashSet::from([*retained_id]))?;
        put_anchor_page(&tx, &anchor, retained_page)?;
        assert!(has_anchor_page(&tx, &anchor, retained_id)?);
        assert!(!has_anchor_page(&tx, &anchor, &historical_id)?);
        assert!(!has_anchor_page(&tx, &[9; 32], retained_id)?);
        assert!(get(&tx, &historical_id)?.is_some());
        let predecessor = [7; 32];
        restore_anchor_page(&tx, &predecessor, &historical.pages[0].1)?;
        assert!(has_anchor_page(&tx, &predecessor, &historical_id)?);
        assert!(!has_anchor_page(&tx, &anchor, &historical_id)?);
        assert!(!still_carried(&tx, &historical_id)?);
        Ok(())
    }

    #[test]
    fn stored_pages_resolve_a_two_level_manifest_after_commit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let units = (0..4097u32)
            .map(|index| UnitRef {
                id: [index as u8; 32],
                plain_len: index + 1,
            })
            .collect::<Vec<_>>();
        let manifest = Manifest::build(&units)?;
        let tx = store.write()?;
        for (digest, page) in &manifest.pages {
            assert_eq!(put(&tx, page)?, *digest);
            // Storing a held page again changes nothing.
            put(&tx, page)?;
        }
        tx.commit()?;
        let read = store.read()?;
        assert_eq!(resolve(&manifest.content, &TxPages(&read))?, units);
        // Pages kept for a version this device retains are not yet in the store.
        let first = manifest.pages[0].0;
        assert!(!in_store(&read, &first)?);
        drop(read);
        let tx = store.write()?;
        put_in_store(&tx, &manifest.pages[0].1)?;
        // A later local copy does not take back what the store holds.
        put(&tx, &manifest.pages[0].1)?;
        tx.commit()?;
        let read = store.read()?;
        assert!(in_store(&read, &first)?);
        assert!(!in_store(&read, &manifest.pages[1].0)?);
        assert_eq!(resolve(&manifest.content, &TxPages(&read))?, units);
        assert_eq!(resolve(&manifest.content, &StorePages(&store))?, units);
        drop(read);
        let tx = store.write()?;
        tx.remove_raw(Table::ManifestPages, &manifest.pages[0].0)?;
        tx.commit()?;
        assert!(resolve(&manifest.content, &StorePages(&store)).is_err());
        Ok(())
    }

    #[test]
    fn a_page_a_compaction_may_have_removed_is_carried_again() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let pages = (1..=2u8)
            .map(|seed| {
                let units = (0..2u8)
                    .map(|index| UnitRef {
                        id: [seed * 10 + index; 32],
                        plain_len: 4,
                    })
                    .collect::<Vec<_>>();
                Manifest::build(&units).map(|manifest| manifest.pages[0].clone())
            })
            .collect::<Result<Vec<_>>>()?;
        let tx = store.write()?;
        for (_, page) in &pages {
            put_in_store(&tx, page)?;
        }
        tx.commit()?;
        let read = store.read()?;
        assert!(
            pages
                .iter()
                .all(|(digest, _)| still_carried(&read, digest).unwrap_or(false))
        );
        drop(read);
        // The checkpoint keeps the first page; the second may be gone.
        let tx = store.write()?;
        mark_compacted_except(&tx, &std::collections::HashSet::from([pages[0].0]))?;
        tx.commit()?;
        let read = store.read()?;
        assert!(still_carried(&read, &pages[0].0)?);
        assert!(!still_carried(&read, &pages[1].0)?);
        // A reader may still rely on it; a writer carries it again.
        assert!(in_store(&read, &pages[1].0)?);
        assert!(PublishedPages(&store).page(&pages[1].0)?.is_some());
        drop(read);
        // A checkpoint read later that still holds it is no live carrier.
        let tx = store.write()?;
        put_from_checkpoint(&tx, &pages[1].1)?;
        tx.commit()?;
        assert!(!still_carried(&store.read()?, &pages[1].0)?);
        // A later segment that carries it again marks it carried.
        let tx = store.write()?;
        put_in_store(&tx, &pages[1].1)?;
        tx.commit()?;
        assert!(still_carried(&store.read()?, &pages[1].0)?);
        Ok(())
    }

    /// Admission reads and writes page digests alone: no page row is scanned,
    /// opened or rewritten, and the pages stay readable.
    #[test]
    fn admission_leaves_page_rows_untouched() -> Result<()> {
        use crate::core::performance::metadata_scans::thread_rows;
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        // Before any page is published the table does not exist yet.
        let tx = store.write()?;
        mark_compacted_except(&tx, &std::collections::HashSet::new())?;
        assert!(!tx.table_exists(Table::CarriedPages)?);
        tx.commit()?;
        let pages = (1..=3u8)
            .map(|seed| {
                let units = (0..2u8)
                    .map(|index| UnitRef {
                        id: [seed * 10 + index; 32],
                        plain_len: 4,
                    })
                    .collect::<Vec<_>>();
                Manifest::build(&units).map(|manifest| manifest.pages[0].clone())
            })
            .collect::<Result<Vec<_>>>()?;
        let tx = store.write()?;
        put_in_store(&tx, &pages[0].1)?;
        put_in_store(&tx, &pages[1].1)?;
        // Kept only locally: never carried, so nothing to mark.
        put(&tx, &pages[2].1)?;
        tx.commit()?;
        assert!(!still_carried(&store.read()?, &pages[2].0)?);
        let rows = |store: &MetadataStore| -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
            store
                .read()?
                .range_raw(Table::ManifestPages, &[], None, usize::MAX)
        };
        let before = rows(&store)?;
        let scanned = thread_rows(Table::ManifestPages);
        let tx = store.write()?;
        mark_compacted_except(&tx, &std::collections::HashSet::from([pages[0].0]))?;
        tx.commit()?;
        assert_eq!(thread_rows(Table::ManifestPages), scanned);
        assert_eq!(rows(&store)?, before);
        let read = store.read()?;
        assert!(still_carried(&read, &pages[0].0)?);
        assert!(!still_carried(&read, &pages[1].0)?);
        assert_eq!(
            read.range_raw(Table::CarriedPages, &[], None, usize::MAX)?,
            vec![(pages[0].0.to_vec(), Vec::new())]
        );
        // The compacted page is still published for a reader.
        assert!(in_store(&read, &pages[1].0)?);
        drop(read);
        // An admission that keeps nothing empties the table only.
        let tx = store.write()?;
        mark_compacted_except(&tx, &std::collections::HashSet::new())?;
        tx.commit()?;
        assert_eq!(rows(&store)?, before);
        assert!(!still_carried(&store.read()?, &pages[0].0)?);
        Ok(())
    }

    #[test]
    fn segment_decoding_sees_only_published_pages() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let units = (0..3u32)
            .map(|index| UnitRef {
                id: [index as u8 + 1; 32],
                plain_len: 10,
            })
            .collect::<Vec<_>>();
        let manifest = Manifest::build(&units)?;
        let tx = store.write()?;
        put(&tx, &manifest.pages[0].1)?;
        tx.commit()?;
        // Kept only for a locally retained version: held, not published.
        assert_eq!(resolve(&manifest.content, &StorePages(&store))?, units);
        assert!(matches!(
            resolve(&manifest.content, &PublishedPages(&store)),
            Err(Error::NotFound(_))
        ));
        assert!(resolve(&manifest.content, &TxPublishedPages(&store.read()?)).is_err());
        let tx = store.write()?;
        put_in_store(&tx, &manifest.pages[0].1)?;
        tx.commit()?;
        assert_eq!(resolve(&manifest.content, &PublishedPages(&store))?, units);
        assert_eq!(
            resolve(&manifest.content, &TxPublishedPages(&store.read()?))?,
            units
        );
        Ok(())
    }
}
