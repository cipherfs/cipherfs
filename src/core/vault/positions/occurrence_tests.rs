//! Signed duplicate version records retain their complete occurrence count.

use super::*;
use crate::core::ImportOutcome;

fn import_signed_segments(from: &Vault, to: &Vault) -> Result<usize> {
    let frontier = to
        .local_frontier()?
        .into_iter()
        .map(|segment| (segment.device, segment.seq))
        .collect::<Vec<_>>();
    let mut imported = 0;
    for (_, bytes) in from.export_segments_since(&frontier)? {
        assert_eq!(to.import_segment(&bytes)?, ImportOutcome::Imported);
        imported += 1;
    }
    Ok(imported)
}

fn assert_complete_occurrence_pages(vault: &Vault, repeated: VersionId) -> Result<()> {
    let frontier = vault.local_frontier()?;
    let mut expected = vault.only_local_versions()?;
    assert_eq!(expected.len(), 7);
    assert_eq!(expected.iter().filter(|id| **id == repeated).count(), 6);
    expected.sort();

    for limit in [1, 2, MAX_PAGE_ENTRIES] {
        let mut continuation = None;
        let mut actual = Vec::new();
        let mut complete = false;
        for _ in 0..expected.len() + 1 {
            let page = vault.only_local_versions_page(limit, continuation.as_ref())?;
            assert_eq!(page.total_count, expected.len() as u64);
            assert!(page.entries.len() <= limit);
            if page.continuation.is_some() {
                assert!(!page.entries.is_empty());
            }
            actual.extend(page.entries);
            if let Some(next) = page.continuation {
                if let Some(previous) = &continuation {
                    assert!(next.occurrence() > previous.occurrence());
                    assert_ne!(next, *previous);
                }
                let encoded = serde_json::to_vec(&next)
                    .map_err(|_| Error::Other("Cannot encode fixture continuation".into()))?;
                let decoded: OnlyLocalContinuation = serde_json::from_slice(&encoded)
                    .map_err(|_| Error::Other("Cannot decode fixture continuation".into()))?;
                assert_eq!(decoded, next);
                continuation = Some(decoded);
            } else {
                complete = true;
                break;
            }
        }
        assert!(complete, "occurrence continuation must terminate");
        assert_eq!(actual, expected);
    }
    assert_eq!(vault.local_frontier()?, frontier);
    Ok(())
}

#[test]
fn authenticated_duplicate_versions_across_carriers_segments_and_ordinals_are_not_deduplicated()
-> Result<()> {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "password")?;
    let pending = PendingDevice::new("occurrence-page-peer")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        root.path().join("peer"),
        "password",
        &enrollment,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    source.write_file("repeated", b"public authenticated occurrence fixture")?;
    source.write_file("other", b"public distinct occurrence fixture")?;
    source.flush_pending_records()?;
    let repeated = source.head("repeated")?.version;
    let record = {
        let inner = source.lock_inner()?;
        let tx = inner.db.read()?;
        tx.version(&repeated)?
            .ok_or_else(|| Error::VersionNotFound(repeated.to_string()))?
            .record
    };
    // Normal Core commits sign and authenticate the immutable original body.
    // Two equal records in one segment require the occurrence ordinal key.
    source.lock_inner()?.commit(vec![
        IndexRecord::Version(record.clone()),
        IndexRecord::Version(record.clone()),
    ])?;
    source.flush_pending_records()?;
    // Repeating that body in a later signed segment requires the sequence key.
    source
        .lock_inner()?
        .commit(vec![IndexRecord::Version(record.clone())])?;
    source.flush_pending_records()?;
    assert!(import_signed_segments(&source, &peer)? >= 4);
    peer.add_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(peer.fetch_missing_content()?.missing_units, 0);
    // An independently authenticated carrier can repeat that same valid body.
    // Fetching content changes local marks without publishing a holder claim.
    peer.lock_inner()?.commit(vec![
        IndexRecord::Version(record.clone()),
        IndexRecord::Version(record),
    ])?;
    assert_eq!(import_signed_segments(&peer, &source)?, 1);

    for vault in [&source, &peer] {
        let history = vault.file_history("repeated")?;
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].version, repeated);
        assert_eq!(vault.head("repeated")?.version, repeated);
        assert_complete_occurrence_pages(vault, repeated)?;
    }
    Ok(())
}
