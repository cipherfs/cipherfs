//! Bounded private input/archive replacement with a durable root-switch intent.
use super::*;

pub(in crate::core) const MAX_BYTES: usize = 4096;
pub(in crate::core) const MAX_VALUE_BYTES: usize =
    crate::core::index::segment::MAX_SEGMENT_BYTES + 4096;
const MAX_KEY_BYTES: usize = 128;

pub(in crate::core) const REPLACE_VALIDATE: i32 =
    pb::LocalValueReplacementPhase::OldValidation as i32;
pub(in crate::core) const REPLACE_NEW_PAGES: i32 = pb::LocalValueReplacementPhase::NewPages as i32;
pub(in crate::core) const REPLACE_SWITCH: i32 = pb::LocalValueReplacementPhase::RootSwitch as i32;
pub(in crate::core) const REPLACE_CLEANUP: i32 = pb::LocalValueReplacementPhase::OldCleanup as i32;
pub(in crate::core) const REPLACE_COMPLETE: i32 = pb::LocalValueReplacementPhase::Complete as i32;

#[derive(Clone)]
pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalValueReplacement);
fn invalid() -> Error {
    Error::Corrupted("Original value replacement differs".into())
}

impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        let pages = if p.new_present && p.new_length_bytes > ORIGINAL_INLINE_MAX_BYTES as u64 {
            p.new_length_bytes.div_ceil(LOCAL_VALUE_PAGE_BYTES as u64)
        } else {
            0
        };
        if p.destination_key.is_empty()
            || p.destination_key.len() > MAX_KEY_BYTES
            || !(REPLACE_VALIDATE..=REPLACE_COMPLETE).contains(&p.phase)
            || p.new_length_bytes > MAX_VALUE_BYTES as u64
            || p.old_length_bytes > MAX_VALUE_BYTES as u64
            || (p.new_present && p.new_content_hash.len() != 32)
            || (!p.new_present && (p.new_length_bytes != 0 || !p.new_content_hash.is_empty()))
            || p.next_page != p.new_page_hashes.len() as u64
            || p.next_page > pages
            || p.new_page_hashes.iter().any(|h| h.len() != 32)
            || (p.phase == REPLACE_VALIDATE && (p.next_page != 0 || p.next_old_page != 0))
            || (p.phase < REPLACE_CLEANUP && p.next_old_page != 0)
            || (p.phase >= REPLACE_SWITCH && p.next_page != if p.unchanged { 0 } else { pages })
            || (!p.old_captured
                && (p.old_present
                    || p.old_source.is_some()
                    || p.old_manifest.is_some()
                    || !p.old_content_hash.is_empty()
                    || p.old_length_bytes != 0
                    || p.phase != REPLACE_VALIDATE))
            || (p.old_captured && p.old_present != p.old_source.is_some())
            || (p.old_present && p.old_content_hash.len() != 32)
            || (!p.old_present
                && (!p.old_content_hash.is_empty()
                    || p.old_length_bytes != 0
                    || p.old_manifest.is_some()))
            || (p.phase > REPLACE_VALIDATE
                && (!p.old_captured || p.old_source.as_ref().is_some_and(|s| !s.complete)))
            || (p.phase < REPLACE_CLEANUP && !p.published_fingerprint.is_empty())
            || (p.phase >= REPLACE_CLEANUP
                && p.published_fingerprint.len() != if p.new_present { 32 } else { 0 })
            || (p.unchanged
                && (!p.old_present
                    || !p.new_present
                    || p.old_content_hash != p.new_content_hash
                    || p.old_length_bytes != p.new_length_bytes))
        {
            return Err(invalid());
        }
        if let Some(scan) = &p.old_source {
            validate_scan(scan)?;
        }
        if let Some(root) = &p.old_manifest {
            validate(root)?;
            if !p.old_present
                || root.content_hash != p.old_content_hash
                || root.length_bytes != p.old_length_bytes
            {
                return Err(invalid());
            }
        }
        let old_pages = p
            .old_manifest
            .as_ref()
            .map_or(0, |r| r.page_hashes.len() as u64);
        if p.next_old_page > old_pages
            || (p.phase == REPLACE_COMPLETE && !p.unchanged && p.next_old_page != old_pages)
        {
            return Err(invalid());
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        let p = Self(crate::core::wire::decode_message(bytes)?);
        if p.encode_wire()? != bytes {
            return Err(invalid());
        }
        Ok(p)
    }
}
pub(in crate::core) fn fresh(key: &[u8], value: Option<&[u8]>) -> Result<Progress> {
    let p = Progress(pb::LocalValueReplacement {
        phase: REPLACE_VALIDATE,
        destination_key: key.to_vec(),
        new_present: value.is_some(),
        new_length_bytes: value.map_or(0, |v| v.len() as u64),
        new_content_hash: value.map_or_else(Vec::new, |v| blake3::hash(v).as_bytes().to_vec()),
        ..Default::default()
    });
    p.encode_wire()?;
    Ok(p)
}
fn require(value: Option<&[u8]>, p: &Progress) -> Result<()> {
    p.encode_wire()?;
    if value.is_some() != p.0.new_present
        || value.map_or(0, |v| v.len() as u64) != p.0.new_length_bytes
        || value.map_or_else(Vec::new, |v| blake3::hash(v).as_bytes().to_vec())
            != p.0.new_content_hash
    {
        return Err(invalid());
    }
    Ok(())
}
fn check_root(
    tx: &WriteTx<'_>,
    key: &[u8],
    present: bool,
    fingerprint: &[u8],
    budget: &mut ByteBudget,
) -> Result<bool> {
    if !present {
        if tx
            .raw_value_length(Table::Versions, key, LOCAL_VALUE_PAGE_BYTES + 128)?
            .is_some()
        {
            return Err(invalid());
        }
        return Ok(true);
    }
    Ok(
        SourceReader::open_replacement_scan(tx, Table::Versions, key, fingerprint, budget)?
            .is_some(),
    )
}
fn old_context(tx: &WriteTx<'_>, p: &Progress, budget: &mut ByteBudget) -> Result<bool> {
    check_root(
        tx,
        &p.0.destination_key,
        p.0.old_present,
        p.0.old_source
            .as_ref()
            .map_or(&[], |s| s.source_fingerprint.as_slice()),
        budget,
    )
}
fn published_context(tx: &WriteTx<'_>, p: &Progress, budget: &mut ByteBudget) -> Result<bool> {
    check_root(
        tx,
        &p.0.destination_key,
        p.0.new_present,
        &p.0.published_fingerprint,
        budget,
    )
}
fn new_manifest(value: &[u8]) -> pb::LocalValueManifest {
    pb::LocalValueManifest {
        single_page_source: value.len() <= LOCAL_VALUE_PAGE_BYTES,
        length_bytes: value.len() as u64,
        content_hash: blake3::hash(value).as_bytes().to_vec(),
        page_hashes: value
            .chunks(LOCAL_VALUE_PAGE_BYTES)
            .map(|v| blake3::hash(v).as_bytes().to_vec())
            .collect(),
    }
}

/// Bounded returned/decrypted bytes plus actual new ciphertext bytes. The
/// caller persists this cursor in the same private writer as its page effects.
pub(in crate::core) fn advance(
    tx: &WriteTx<'_>,
    value: Option<&[u8]>,
    p: &mut Progress,
    maximum_bytes: usize,
) -> Result<(usize, bool)> {
    require(value, p)?;
    if p.0.phase == REPLACE_COMPLETE {
        return Ok((0, false));
    }
    let maximum_bytes = maximum_bytes.min(4 * LOCAL_VALUE_PAGE_BYTES);
    let mut budget = ByteBudget::limited(maximum_bytes);
    let mut next = p.clone();
    let mut written = 0;
    if next.0.phase == REPLACE_VALIDATE {
        let length = tx.raw_value_length(
            Table::Versions,
            &next.0.destination_key,
            LOCAL_VALUE_PAGE_BYTES + 128,
        )?;
        if !next.0.old_captured && length.is_none() {
            next.0.old_captured = true;
            next.0.phase = REPLACE_NEW_PAGES;
        } else {
            if length.is_none() {
                return Err(invalid());
            }
            let fence: &[u8] = next
                .0
                .old_source
                .as_ref()
                .map_or(&[], |s| s.source_fingerprint.as_slice());
            let Some(mut reader) = SourceReader::open_replacement_scan(
                tx,
                Table::Versions,
                &next.0.destination_key,
                fence,
                &mut budget,
            )?
            else {
                return Ok((0, false));
            };
            if reader.length_bytes() > MAX_VALUE_BYTES as u64 {
                return Err(invalid());
            }
            if !next.0.old_captured {
                next.0.old_captured = true;
                next.0.old_present = true;
                next.0.old_length_bytes = reader.length_bytes();
                next.0.old_manifest = reader.root.clone();
                next.0.old_content_hash = if let Some(root) = &reader.root {
                    root.content_hash.clone()
                } else {
                    blake3::hash(&reader.cached.as_ref().ok_or_else(invalid)?.1)
                        .as_bytes()
                        .to_vec()
                };
                next.0.old_source = Some(Default::default());
            }
            let scan = next.0.old_source.as_mut().ok_or_else(invalid)?;
            if reader.advance_raw(scan, |_, _| Ok(()))? {
                next.0.unchanged = next.0.new_present
                    && next.0.old_length_bytes == next.0.new_length_bytes
                    && next.0.old_content_hash == next.0.new_content_hash;
                next.0.phase = REPLACE_NEW_PAGES;
            }
        }
    } else if next.0.phase <= REPLACE_SWITCH {
        if !old_context(tx, &next, &mut budget)? {
            return Ok((budget.used_from(maximum_bytes), false));
        }
        let remaining = maximum_bytes.saturating_sub(budget.used_from(maximum_bytes));
        if next.0.phase == REPLACE_NEW_PAGES {
            if next.0.unchanged
                || !next.0.new_present
                || next.0.new_length_bytes <= ORIGINAL_INLINE_MAX_BYTES as u64
            {
                next.0.phase = REPLACE_SWITCH;
            } else {
                let value = value.ok_or_else(invalid)?;
                let ordinal = usize::try_from(next.0.next_page).map_err(|_| invalid())?;
                let offset = ordinal
                    .checked_mul(LOCAL_VALUE_PAGE_BYTES)
                    .ok_or_else(invalid)?;
                let chunk = value
                    .get(offset..value.len().min(offset + LOCAL_VALUE_PAGE_BYTES))
                    .ok_or_else(invalid)?;
                if chunk.len() + 128 > remaining {
                    return Ok((budget.used_from(maximum_bytes), false));
                }
                let key = page_key(
                    tx,
                    Table::Versions,
                    &next.0.destination_key,
                    &next.0.new_content_hash,
                    ordinal,
                )?;
                let sealed = tx
                    .crypto()
                    .seal(Table::LocalValuePages.name(), &key, chunk)?;
                written = sealed.len();
                if written > remaining {
                    return Err(invalid());
                }
                tx.insert_raw(Table::LocalValuePages, &key, &sealed)?;
                next.0
                    .new_page_hashes
                    .push(blake3::hash(chunk).as_bytes().to_vec());
                next.0.next_page += 1;
                if next.0.next_page
                    == next
                        .0
                        .new_length_bytes
                        .div_ceil(LOCAL_VALUE_PAGE_BYTES as u64)
                {
                    next.0.phase = REPLACE_SWITCH;
                }
            }
        } else {
            if next.0.unchanged {
                next.0.published_fingerprint = next
                    .0
                    .old_source
                    .as_ref()
                    .ok_or_else(invalid)?
                    .source_fingerprint
                    .clone();
                next.0.phase = REPLACE_COMPLETE;
            } else if let Some(value) = value {
                let (sealed, fingerprint) = if value.len() <= ORIGINAL_INLINE_MAX_BYTES {
                    if value.len() + 128 > remaining {
                        return Ok((budget.used_from(maximum_bytes), false));
                    }
                    (
                        tx.crypto()
                            .seal(Table::Versions.name(), &next.0.destination_key, value)?,
                        replacement_fingerprint(
                            tx,
                            Table::Versions,
                            &next.0.destination_key,
                            None,
                            value,
                        ),
                    )
                } else {
                    let root = new_manifest(value);
                    if root.page_hashes != next.0.new_page_hashes {
                        return Err(invalid());
                    }
                    let encoded = root.encode_wire()?;
                    if encoded.len() + 128 > remaining {
                        return Ok((budget.used_from(maximum_bytes), false));
                    }
                    let mut sealed = PREFIX.to_vec();
                    sealed.extend_from_slice(&tx.crypto().seal(
                        &root_domain(Table::Versions),
                        &next.0.destination_key,
                        &encoded,
                    )?);
                    (
                        sealed,
                        replacement_fingerprint(
                            tx,
                            Table::Versions,
                            &next.0.destination_key,
                            Some(&root),
                            &[],
                        ),
                    )
                };
                written = sealed.len();
                if written > remaining {
                    return Err(invalid());
                }
                tx.insert_raw(Table::Versions, &next.0.destination_key, &sealed)?;
                next.0.published_fingerprint = fingerprint.to_vec();
                next.0.phase = if next.0.old_manifest.is_some() {
                    REPLACE_CLEANUP
                } else {
                    REPLACE_COMPLETE
                };
            } else {
                tx.delete_raw(Table::Versions, &next.0.destination_key)?;
                next.0.phase = if next.0.old_manifest.is_some() {
                    REPLACE_CLEANUP
                } else {
                    REPLACE_COMPLETE
                };
            }
        }
    } else {
        if !published_context(tx, &next, &mut budget)? {
            return Ok((budget.used_from(maximum_bytes), false));
        }
        let root = next.0.old_manifest.as_ref().ok_or_else(invalid)?;
        if !budget.can_read() {
            return Ok((budget.used_from(maximum_bytes), false));
        }
        let ordinal = usize::try_from(next.0.next_old_page).map_err(|_| invalid())?;
        page_budgeted(
            tx,
            Table::Versions,
            &next.0.destination_key,
            root,
            ordinal,
            Some(&mut budget),
        )?;
        let key = page_key(
            tx,
            Table::Versions,
            &next.0.destination_key,
            &root.content_hash,
            ordinal,
        )?;
        tx.delete_raw(Table::LocalValuePages, &key)?;
        next.0.next_old_page += 1;
        if next.0.next_old_page == root.page_hashes.len() as u64 {
            next.0.phase = REPLACE_COMPLETE;
        }
    }
    next.encode_wire()?;
    let changed = next.encode_wire()? != p.encode_wire()?;
    let used = budget
        .used_from(maximum_bytes)
        .checked_add(written)
        .filter(|v| *v <= maximum_bytes)
        .ok_or_else(invalid)?;
    *p = next;
    Ok((used, changed))
}

/// A historical complete cursor alone grants no storage/projection capability.
/// The consumer rechecks the exact currently published destination root.
pub(in crate::core) fn verify_complete(
    tx: &WriteTx<'_>,
    value: Option<&[u8]>,
    p: &Progress,
) -> Result<()> {
    require(value, p)?;
    if p.0.phase != REPLACE_COMPLETE {
        return Err(invalid());
    }
    let expected = value.map_or_else(Vec::new, |value| {
        if value.len() <= ORIGINAL_INLINE_MAX_BYTES {
            replacement_fingerprint(tx, Table::Versions, &p.0.destination_key, None, value).to_vec()
        } else {
            replacement_fingerprint(
                tx,
                Table::Versions,
                &p.0.destination_key,
                Some(&new_manifest(value)),
                &[],
            )
            .to_vec()
        }
    });
    if expected != p.0.published_fingerprint {
        return Err(invalid());
    }
    if !published_context(tx, p, &mut ByteBudget::default())? {
        return Err(invalid());
    }
    Ok(())
}

pub(in crate::core) fn verify_value(
    tx: &WriteTx<'_>,
    key: &[u8],
    value: Option<&[u8]>,
) -> Result<()> {
    let p = fresh(key, value)?;
    let fingerprint = value.map_or_else(Vec::new, |value| {
        if value.len() <= ORIGINAL_INLINE_MAX_BYTES {
            replacement_fingerprint(tx, Table::Versions, key, None, value).to_vec()
        } else {
            replacement_fingerprint(tx, Table::Versions, key, Some(&new_manifest(value)), &[])
                .to_vec()
        }
    });
    if !check_root(
        tx,
        key,
        p.0.new_present,
        &fingerprint,
        &mut ByteBudget::default(),
    )? {
        return Err(invalid());
    }
    Ok(())
}
