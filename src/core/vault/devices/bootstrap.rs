//! Verify recovery authority from the original genesis-bound source chain.
use super::*;

pub(in crate::core::vault) fn verified_archived_authority(
    anchor: &TrustAnchor,
    originals: &[Vec<u8>],
    keys: &BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    archive: &super::super::checkpoint_publication::importer::VerifiedArchivedHead,
    limits: LogicalArtifactLimits,
) -> Result<VerifiedAuthorityMembership> {
    limits.check_proof(originals)?;
    let events = sparse_authority_with_known(
        anchor,
        originals,
        keys,
        None,
        |source| archive.chain.source_cut(source),
        |position| archive.chain.covers(position),
        |carrier, reference| Ok(archive.known_dormancy_position(carrier, reference)),
    )?;
    let membership = archive.chain.rebuild_membership(&events, None)?;
    Ok(VerifiedAuthorityMembership { events, membership })
}
