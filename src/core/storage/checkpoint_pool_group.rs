//! Inline original-pool group framing. The physical key binds the source and first row.

use super::local_crypto::LocalCrypto;
use crate::core::{Error, Result};
use zeroize::Zeroizing;

const SOURCE_BYTES: usize = 40;
const MEMBER_HEADER_BYTES: usize = 3;
pub(super) const MAX_PLAINTEXT_BYTES: usize = 944;
pub(super) const SEALED_GROUP: &[u8] = b"\0CFSPGRP";
pub(super) const SEALED_MEMBER: &[u8] = b"\0CFSPMBR";
const MAX_SEALED_BYTES: usize = MAX_PLAINTEXT_BYTES + 64;
pub(super) const MAX_PHYSICAL_BYTES: usize = MAX_SEALED_BYTES + SEALED_GROUP.len();
const MAX_ENVELOPE_OVERHEAD: usize = 64 + SEALED_GROUP.len() + SEALED_MEMBER.len() + 1 + 5;

pub(super) fn bounded_plaintext_bytes(envelope_bytes: usize) -> usize {
    envelope_bytes
        .saturating_sub(MAX_ENVELOPE_OVERHEAD)
        .min(MAX_PLAINTEXT_BYTES)
}

pub(super) struct Group {
    plaintext: Zeroizing<Vec<u8>>,
    limit: usize,
}

fn domain(table: &str) -> Result<&'static str> {
    match table {
        "checkpoint_contributions" => Ok("checkpoint_contributions/group"),
        "checkpoint_merged_originals" => Ok("checkpoint_merged_originals/group"),
        _ => Err(invalid()),
    }
}

pub(super) fn seal(
    crypto: &LocalCrypto,
    table: &str,
    first: &[u8],
    group: &Group,
) -> Result<Vec<u8>> {
    let sealed = crypto.seal(domain(table)?, first, group.plaintext())?;
    if sealed.len() > MAX_SEALED_BYTES {
        return Err(invalid());
    }
    Ok([SEALED_GROUP, &sealed].concat())
}

pub(super) fn open(
    crypto: &LocalCrypto,
    table: &str,
    first: &[u8],
    sealed: &[u8],
) -> Result<Group> {
    let sealed = sealed.strip_prefix(SEALED_GROUP).ok_or_else(invalid)?;
    if sealed.len() > MAX_SEALED_BYTES || !packable_key(table, first) {
        return Err(invalid());
    }
    let group = Group::from_plaintext(first, crypto.open(domain(table)?, first, sealed)?)?;
    let mut members = group.members();
    let first = members.next().transpose()?.ok_or_else(invalid)?;
    let class = reference_group(first.value);
    let mut count = 0;
    for member in std::iter::once(Ok(first)).chain(members) {
        let member = member?;
        if references_other_row(member.value) || reference_group(member.value) != class {
            return Err(invalid());
        }
        count += 1;
    }
    if class.is_some_and(|(_, maximum)| count > maximum) {
        return Err(invalid());
    }
    Ok(group)
}

/// Carry the same authenticated group to a logical row reader.
pub(super) fn member_envelope(first: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    let suffix = first.get(SOURCE_BYTES..).ok_or_else(invalid)?;
    if !(1..=5).contains(&suffix.len()) {
        return Err(invalid());
    }
    Ok([SEALED_MEMBER, &[suffix.len() as u8], suffix, sealed].concat())
}

pub(super) fn open_member(
    crypto: &LocalCrypto,
    table: &str,
    key: &[u8],
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (suffix_len, rest) = envelope.split_first().ok_or_else(invalid)?;
    let (first_suffix, sealed) = rest
        .split_at_checked(usize::from(*suffix_len))
        .ok_or_else(invalid)?;
    let (source, suffix) = key.split_at_checked(SOURCE_BYTES).ok_or_else(invalid)?;
    let first = [source, first_suffix].concat();
    let group = open(crypto, table, &first, sealed)?;
    for member in group.members() {
        let member = member?;
        if member.suffix == suffix {
            return Ok(Zeroizing::new(member.value.to_vec()));
        }
    }
    Err(invalid())
}

/// Limit predecessor lookups to the original's exact source.
pub(super) fn source(key: &[u8]) -> Option<&[u8]> {
    key.get(..SOURCE_BYTES)
}

pub(super) fn contains(group: &Group, key: &[u8]) -> Result<bool> {
    let suffix = key.get(SOURCE_BYTES..).ok_or_else(invalid)?;
    for member in group.members() {
        if member?.suffix == suffix {
            return Ok(true);
        }
    }
    Ok(false)
}

fn packable_key(table: &str, key: &[u8]) -> bool {
    match table {
        "checkpoint_contributions" => key.len() == SOURCE_BYTES + 5,
        "checkpoint_merged_originals" => key.len() == SOURCE_BYTES + 4,
        _ => false,
    }
}

fn references_other_row(plain: &[u8]) -> bool {
    plain.starts_with(super::checkpoint_contributions::POOL_BODY_REFERENCE)
        || plain.starts_with(super::checkpoint_merge::reader::STANDALONE_CURRENT_REFERENCE)
}

fn reference_group(plain: &[u8]) -> Option<(u8, usize)> {
    use super::current_entry_ref::{ADMITTED_REFERENCE, MERGED_ADMISSION};
    if plain.starts_with(ADMITTED_REFERENCE) {
        // The next checkpoint restores each full body into the same physical
        // group before clearing the copied current entries.
        Some((1, 3))
    } else if plain.starts_with(super::checkpoint_merge::reader::CURRENT_REFERENCE) {
        Some((2, 6))
    } else if plain.starts_with(MERGED_ADMISSION) {
        Some((3, usize::MAX))
    } else {
        None
    }
}

fn unseal_inline(
    crypto: &LocalCrypto,
    table: &str,
    key: &[u8],
    sealed: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    // Descriptor and paged roots have independent read-cost guarantees.
    if !packable_key(table, key)
        || sealed.len() > MAX_SEALED_BYTES
        || !sealed.starts_with(&[8, 1, 18, 24])
    {
        return Ok(None);
    }
    let plain = crypto.open(table, key, sealed)?;
    if references_other_row(&plain) {
        return Ok(None);
    }
    Ok(Some(plain))
}

pub(super) struct Edit {
    pub(super) replaced: Vec<u8>,
    pub(super) rows: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Repack one adjacent physical row without crossing a source or a standalone value.
/// The caller writes the complete edit atomically with its logical count updates.
pub(super) fn edit(
    crypto: &LocalCrypto,
    table: &str,
    first: &[u8],
    sealed: &[u8],
    key: &[u8],
    replacement: Option<&[u8]>,
    limit: usize,
) -> Result<Option<Edit>> {
    if source(first) != source(key)
        || (!sealed.starts_with(SEALED_GROUP) && !packable_key(table, key))
    {
        return Ok(None);
    }
    let prefix = source(key).ok_or_else(invalid)?;
    let mut members = Vec::new();
    if sealed.starts_with(SEALED_GROUP) {
        let mut group = open(crypto, table, first, sealed)?;
        group.limit = limit;
        let last = group.members().last().transpose()?.ok_or_else(invalid)?;
        if key[SOURCE_BYTES..] > *last.suffix {
            let Some(value) = replacement
                .map(|value| unseal_inline(crypto, table, key, value))
                .transpose()?
                .flatten()
            else {
                return Ok(None);
            };
            if !group.try_push(first, key, &value)? {
                return Ok(None);
            }
            return Ok(Some(Edit {
                replaced: first.to_vec(),
                rows: vec![(first.to_vec(), seal(crypto, table, first, &group)?)],
            }));
        }
        for member in group.members() {
            let member = member?;
            members.push((
                [prefix, member.suffix].concat(),
                Zeroizing::new(member.value.to_vec()),
            ));
        }
    } else if replacement.is_some() && first < key {
        let Some(value) = unseal_inline(crypto, table, first, sealed)? else {
            return Ok(None);
        };
        members.push((first.to_vec(), value));
    } else {
        return Ok(None);
    }
    let position = members.binary_search_by(|(candidate, _)| candidate.as_slice().cmp(key));
    let standalone = if let Some(replacement) = replacement {
        if let Some(value) = unseal_inline(crypto, table, key, replacement)? {
            match position {
                Ok(at) => members[at].1 = value,
                Err(at) => members.insert(at, (key.to_vec(), value)),
            }
            None
        } else {
            if let Ok(at) = position {
                members.remove(at);
            }
            Some(replacement)
        }
    } else if let Ok(at) = position {
        members.remove(at);
        None
    } else {
        return Ok(None);
    };
    let split = standalone.map_or(members.len(), |_| {
        members.partition_point(|(candidate, _)| candidate.as_slice() < key)
    });
    let mut rows = Vec::new();
    pack(crypto, table, &members[..split], limit, &mut rows)?;
    if let Some(value) = standalone {
        rows.push((key.to_vec(), value.to_vec()));
        pack(crypto, table, &members[split..], limit, &mut rows)?;
    }
    if !sealed.starts_with(SEALED_GROUP) && rows.len() != 1 {
        return Ok(None);
    }
    Ok(Some(Edit {
        replaced: first.to_vec(),
        rows,
    }))
}

fn pack(
    crypto: &LocalCrypto,
    table: &str,
    mut members: &[(Vec<u8>, Zeroizing<Vec<u8>>)],
    limit: usize,
    rows: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<()> {
    while let Some((first, value)) = members.first() {
        let mut group = Group::new(limit);
        let mut count = 0;
        for (key, value) in members {
            if !group.try_push(first, key, value)? {
                break;
            }
            count += 1;
        }
        let sealed = if count > 1 {
            seal(crypto, table, first, &group)?
        } else {
            crypto.seal(table, first, value)?
        };
        rows.push((first.clone(), sealed));
        members = &members[count.max(1)..];
    }
    Ok(())
}

impl Group {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            plaintext: Zeroizing::new(Vec::new()),
            limit,
        }
    }

    /// A row that does not fit is written by the caller in the next group.
    pub(super) fn try_push(&mut self, first: &[u8], key: &[u8], value: &[u8]) -> Result<bool> {
        let suffix = match key.strip_prefix(first.get(..SOURCE_BYTES).ok_or_else(invalid)?) {
            Some(suffix) if (1..=5).contains(&suffix.len()) => suffix,
            _ => return Ok(false),
        };
        if self.plaintext.is_empty() {
            if key != first {
                return Err(invalid());
            }
        } else if self
            .members()
            .last()
            .transpose()?
            .is_none_or(|member| member.suffix >= suffix)
        {
            return Err(invalid());
        }
        if let Some(first) = self.members().next().transpose()? {
            let class = reference_group(value);
            if reference_group(first.value) != class
                || class.is_some_and(|(_, maximum)| self.members().count() >= maximum)
            {
                return Ok(false);
            }
        }
        let overhead = MEMBER_HEADER_BYTES + suffix.len();
        let remaining = self.limit.saturating_sub(self.plaintext.len());
        if remaining < overhead || value.len() > remaining - overhead {
            return Ok(false);
        }
        let length = u16::try_from(value.len()).map_err(|_| invalid())?;
        self.plaintext.push(suffix.len() as u8);
        self.plaintext.extend_from_slice(&length.to_be_bytes());
        self.plaintext.extend_from_slice(suffix);
        self.plaintext.extend_from_slice(value);
        Ok(true)
    }

    pub(super) fn from_plaintext(first: &[u8], plaintext: Zeroizing<Vec<u8>>) -> Result<Self> {
        if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(invalid());
        }
        let group = Self {
            plaintext,
            limit: MAX_PLAINTEXT_BYTES,
        };
        let mut members = group.members();
        let first_suffix = first.get(SOURCE_BYTES..).ok_or_else(invalid)?;
        let head = members.next().transpose()?.ok_or_else(invalid)?;
        if head.suffix != first_suffix {
            return Err(invalid());
        }
        let mut previous = head.suffix;
        let mut count = 1;
        for member in members {
            let member = member?;
            if member.suffix.len() != first_suffix.len() || previous >= member.suffix {
                return Err(invalid());
            }
            previous = member.suffix;
            count += 1;
        }
        if count < 2 {
            return Err(invalid());
        }
        Ok(group)
    }

    pub(super) fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }

    pub(super) fn members(&self) -> Members<'_> {
        Members(&self.plaintext)
    }
}

pub(super) struct Member<'a> {
    pub(super) suffix: &'a [u8],
    pub(super) value: &'a [u8],
}

pub(super) struct Members<'a>(&'a [u8]);

impl<'a> Iterator for Members<'a> {
    type Item = Result<Member<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let remaining = std::mem::take(&mut self.0);
        Some(self.take_member(remaining))
    }
}

impl<'a> Members<'a> {
    fn take_member(&mut self, remaining: &'a [u8]) -> Result<Member<'a>> {
        let (header, payload) = remaining
            .split_at_checked(MEMBER_HEADER_BYTES)
            .ok_or_else(invalid)?;
        let suffix_bytes = usize::from(header[0]);
        if !(1..=5).contains(&suffix_bytes) {
            return Err(invalid());
        }
        let body_bytes = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let (suffix, payload) = payload.split_at_checked(suffix_bytes).ok_or_else(invalid)?;
        let (value, rest) = payload.split_at_checked(body_bytes).ok_or_else(invalid)?;
        self.0 = rest;
        Ok(Member { suffix, value })
    }
}

fn invalid() -> Error {
    Error::Corrupted("Invalid original pool group".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_group_selects_members_by_remaining_bytes() -> Result<()> {
        let key = |ordinal: u32| [[7; SOURCE_BYTES].as_slice(), &ordinal.to_be_bytes()].concat();
        let first = key(1);
        let overhead = MEMBER_HEADER_BYTES + 4;
        let second = [2; 7];
        let long = vec![1; MAX_PLAINTEXT_BYTES - 2 * overhead - second.len()];
        let mut group = Group::new(MAX_PLAINTEXT_BYTES);

        assert!(group.try_push(&first, &first, &long)?);
        assert!(!group.try_push(&first, &key(2), &[2; 8])?);
        assert!(group.try_push(&first, &key(2), &second)?);
        assert_eq!(group.plaintext().len(), MAX_PLAINTEXT_BYTES);
        assert!(!group.try_push(&first, &key(3), &[])?);

        let reopened = Group::from_plaintext(&first, Zeroizing::new(group.plaintext().to_vec()))?;
        let members = reopened.members().collect::<Result<Vec<_>>>()?;
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].suffix, &1u32.to_be_bytes());
        assert_eq!(members[0].value, long);
        assert_eq!(members[1].suffix, &2u32.to_be_bytes());
        assert_eq!(members[1].value, second);
        Ok(())
    }

    #[test]
    fn pool_group_rejects_mismatched_first_key_and_truncated_members() -> Result<()> {
        let first = [7; SOURCE_BYTES + 4];
        let mut other_source = first;
        other_source[0] = 8;
        let mut group = Group::new(MAX_PLAINTEXT_BYTES);
        assert!(!group.try_push(&first, &other_source, b"row")?);
        assert!(group.try_push(&first, &first, b"row")?);
        assert!(group.try_push(&first, &first, b"duplicate").is_err());

        let mut other_position = first;
        other_position[SOURCE_BYTES] = 8;
        assert!(
            Group::from_plaintext(&other_position, Zeroizing::new(group.plaintext().to_vec()))
                .is_err()
        );
        assert!(
            Group::from_plaintext(
                &first,
                Zeroizing::new(group.plaintext()[..group.plaintext().len() - 1].to_vec()),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn pool_group_authentication_binds_the_scope_and_exact_positions() -> Result<()> {
        let crypto = LocalCrypto::derive(&[3; 32])?;
        let first = [7; SOURCE_BYTES + 4];
        let mut second = first;
        second[SOURCE_BYTES + 3] = 8;
        let mut missing = first;
        missing[SOURCE_BYTES + 3] = 9;
        let table = "checkpoint_merged_originals";
        let mut group = Group::new(MAX_PLAINTEXT_BYTES);
        assert!(group.try_push(&first, &first, b"one")?);
        assert!(group.try_push(&first, &second, b"two")?);
        assert!(contains(&group, &second)?);
        assert!(!contains(&group, &missing)?);
        let sealed = seal(&crypto, table, &first, &group)?;
        let member = member_envelope(&first, &sealed)?;
        let wrapped = &member[SEALED_MEMBER.len()..];
        assert_eq!(
            open_member(&crypto, table, &second, wrapped)?.as_slice(),
            b"two"
        );
        assert!(open_member(&crypto, table, &missing, wrapped).is_err());
        assert!(open_member(&crypto, "checkpoint_contributions", &second, wrapped).is_err());
        second[0] = 8;
        assert!(open_member(&crypto, table, &second, wrapped).is_err());
        Ok(())
    }
}
