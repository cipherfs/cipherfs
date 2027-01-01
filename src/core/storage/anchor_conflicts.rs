//! Durable evidence that reclamation must stop for conflicting anchors.
use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::{DeviceId, finality::format_anchor::FormatAnchor};
use crate::core::{Error, Result};

const KEY: &[u8] = b"anchor-conflict/v1/halt";
const ACTIVE_KEY: &[u8] = b"anchor-conflict/v1/active";
const MAGIC: &[u8; 8] = b"CFSACON\n";
const MAX_BYTES: usize = 65 * 1024 * 1024;

fn invalid() -> Error {
    Error::Corrupted("Invalid anchor conflict evidence".into())
}

/// Preserve both independently verified proofs and the signers whose log order
/// runs backwards. The caller must reconstruct each required signer set first.
pub(in crate::core) fn record_verified(
    tx: &WriteTx<'_>,
    first: &FormatAnchor,
    second: &FormatAnchor,
    first_required: &[DeviceId],
    second_required: &[DeviceId],
    offenders: &[DeviceId],
) -> Result<()> {
    if first.candidate.vault_id != second.candidate.vault_id
        || first.candidate.vault_id != tx.identity()?.vault_id
    {
        return Err(invalid());
    }
    let common = first.common_signers(second, first_required, second_required)?;
    if offenders.windows(2).any(|p| p[0] >= p[1])
        || offenders.iter().any(|signer| !common.contains(signer))
    {
        return Err(invalid());
    }
    for signer in offenders {
        if !crate::core::index::finality::order::votes_against_order(
            tx,
            &first.candidate,
            &second.candidate,
            *signer,
        )? {
            return Err(invalid());
        }
    }
    let first_bytes = first.canonical_bytes()?;
    let second_bytes = second.canonical_bytes()?;
    let mut evidence = MAGIC.to_vec();
    for part in [&first_bytes, &second_bytes] {
        evidence.extend_from_slice(&(part.len() as u32).to_be_bytes());
        evidence.extend_from_slice(part);
    }
    evidence.extend_from_slice(&(offenders.len() as u32).to_be_bytes());
    for signer in offenders {
        evidence.extend_from_slice(&signer.0);
    }
    if evidence.len() > MAX_BYTES {
        return Err(invalid());
    }
    if tx.get_raw(Table::Settings, KEY)?.is_some() {
        return Err(Error::Locked("Anchor conflict is already recorded".into()));
    }
    tx.put_sealed(Table::Settings, KEY, &evidence)?;
    tx.put_sealed(Table::Settings, ACTIVE_KEY, &1u32)
}

// A mutually excluded peer may have sealed its checkpoint under an epoch
// unavailable locally. Keep the evidence separate from verified anchor pairs.
const PENDING_KEY: &[u8] = b"anchor-conflict/v1/pending-revocation";

#[cfg(feature = "sync")]
pub(in crate::core) fn defer_reclamation(
    tx: &WriteTx<'_>,
    head: [u8; 32],
    source: [u8; 32],
    manifest: [u8; 32],
) -> Result<()> {
    let evidence = [head, source, manifest].concat();
    tx.put_sealed(Table::Settings, PENDING_KEY, &evidence)
}

pub(in crate::core) fn pending_revocation(tx: &impl TxRead) -> Result<bool> {
    match tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, PENDING_KEY, 256)? {
        None => Ok(false),
        Some(bytes) if bytes.len() == 96 => Ok(true),
        Some(_) => Err(invalid()),
    }
}

/// Return the sealed, independently authenticated evidence and signer identities.
pub(in crate::core) fn read(
    tx: &impl TxRead,
) -> Result<Option<(FormatAnchor, FormatAnchor, Vec<DeviceId>)>> {
    let marker = tx.get_sealed::<u32>(Table::Settings, ACTIVE_KEY)?;
    let bytes = tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, KEY, MAX_BYTES + 256)?;
    let bytes = match (marker, bytes) {
        (None, None) => return Ok(None),
        (Some(1), Some(bytes)) => bytes,
        _ => return Err(invalid()),
    };
    let mut input = bytes.as_slice();
    fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        let (head, tail) = input.split_at_checked(n).ok_or_else(invalid)?;
        *input = tail;
        Ok(head)
    }
    fn len(input: &mut &[u8]) -> Result<usize> {
        Ok(u32::from_be_bytes(crate::core::helpers::try_bytes_into(take(input, 4)?)?) as usize)
    }
    if take(&mut input, 8)? != MAGIC {
        return Err(invalid());
    }
    let n = len(&mut input)?;
    let resolve = |signed: &crate::core::index::finality::SignedCandidate| {
        super::anchor_archive::resolve_candidate(tx, signed)
    };
    let first = FormatAnchor::from_canonical_with(take(&mut input, n)?, resolve)?;
    let n = len(&mut input)?;
    let second = FormatAnchor::from_canonical_with(take(&mut input, n)?, resolve)?;
    let n = len(&mut input)?;
    if n > input.len() / 32 || input.len() != n * 32 {
        return Err(invalid());
    }
    let mut offenders = Vec::with_capacity(n);
    for _ in 0..n {
        offenders.push(DeviceId(crate::core::helpers::try_bytes_into(take(
            &mut input, 32,
        )?)?));
    }
    if offenders.windows(2).any(|p| p[0] >= p[1]) {
        return Err(invalid());
    }
    let first_authors = first
        .votes
        .iter()
        .map(|(author, _)| *author)
        .collect::<Vec<_>>();
    let second_authors = second
        .votes
        .iter()
        .map(|(author, _)| *author)
        .collect::<Vec<_>>();
    if first.candidate.vault_id != second.candidate.vault_id
        || first.candidate.vault_id != tx.identity()?.vault_id
    {
        return Err(invalid());
    }
    let common = first.common_signers(&second, &first_authors, &second_authors)?;
    if offenders.iter().any(|signer| !common.contains(signer)) {
        return Err(invalid());
    }
    Ok(Some((first, second, offenders)))
}

/// A malformed halt marker is an error, never permission to reclaim.
pub(in crate::core) fn halted(tx: &impl TxRead) -> Result<bool> {
    match tx.get_sealed::<u32>(Table::Settings, ACTIVE_KEY)? {
        Some(1) => Ok(true),
        Some(_) => Err(invalid()),
        None if tx.get_raw(Table::Settings, KEY)?.is_some() => Err(invalid()),
        None => pending_revocation(tx),
    }
}
