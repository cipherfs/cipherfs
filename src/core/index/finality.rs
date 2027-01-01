//! Canonical finality candidates and independently verifiable votes.
use super::{AuthorityRef, DeviceId, ObjectName, SegmentRef, VaultId};
use crate::core::crypto::verify_device_signature;
use crate::core::wire::{generated as pb, index as values, required};
use crate::core::{Error, Result};
use prost::Message;

mod activity;
mod dormancy;
#[allow(dead_code)]
pub(in crate::core) mod format_anchor;
#[allow(dead_code)]
mod format_candidate;
#[allow(dead_code)]
pub(in crate::core) mod format_vote;
#[allow(dead_code)]
pub(in crate::core) mod order;
mod reclamation;
#[allow(dead_code)]
pub(in crate::core) mod reclamation_pages;
pub use format_candidate::{AnchorCandidate, ListedCut, PlanDecision, SignedCandidate};
#[allow(dead_code)]
pub(in crate::core) mod policy;
#[allow(dead_code)]
pub(in crate::core) mod proposer;
#[allow(dead_code)]
pub(in crate::core) mod vote_preflight;
pub use activity::MemberActive;
#[allow(dead_code)]
pub(in crate::core) mod retained_state;
pub(in crate::core) mod retention;
pub use dormancy::MemberDormant;
pub(in crate::core) use dormancy::validate_dormancy_records;
pub use reclamation::{ReclamationCompleted, ReclamationPlan};

/// Maximum complete canonical candidate, independent of file/object count:
/// the 3 MiB a checkpoint shard reserves for one original record, since a
/// candidate is retained as a checkpoint original. It holds the frontier and
/// authority tips of 16,384 authors (189 bytes each at most) and
/// [`CANDIDATE_MAX_PLANS`] verdicts (80 bytes each), with the record's tag
/// and length bytes.
pub const CANDIDATE_MAX_BYTES: usize = 3 * 1024 * 1024;
/// Most plan verdicts one candidate lists. The plans it judges are taken
/// round-robin across authors; the others in its window are never accepted.
pub const CANDIDATE_MAX_PLANS: usize = 512;
/// Maximum complete canonical candidate and voter proof set.
pub const ANCHOR_MAX_BYTES: usize = 2 * CANDIDATE_MAX_BYTES;
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// Format-1 vote together with its authenticated carrying author.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AnchorVoteV1 {
    /// Candidate identity.
    pub candidate_hash: [u8; 32],
    /// Identity of the previous admitted anchor.
    pub previous_anchor: [u8; 32],
    /// The author of the carrying signed segment.
    pub voter: DeviceId,
    /// Independent Ed25519 signature.
    #[serde(with = "crate::core::crypto::text::signature")]
    pub signature: Vec<u8>,
    /// The voter read and checked every survivor of every accepted plan.
    pub survivors_verified: bool,
}
impl AnchorVoteV1 {
    pub(in crate::core) fn format_vote(&self, author: DeviceId) -> Result<format_vote::FormatVote> {
        if self.voter != author {
            return Err(invalid("Anchor vote author differs"));
        }
        Ok(format_vote::FormatVote {
            candidate: self.candidate_hash,
            previous_anchor: self.previous_anchor,
            signature: crate::core::helpers::try_bytes_into(&self.signature)?,
            survivors_verified: self.survivors_verified,
        })
    }
    pub(in crate::core) fn from_format(vote: format_vote::FormatVote, author: DeviceId) -> Self {
        Self {
            candidate_hash: vote.candidate,
            previous_anchor: vote.previous_anchor,
            voter: author,
            signature: vote.signature.to_vec(),
            survivors_verified: vote.survivors_verified,
        }
    }
    /// Verify the independent signature against this vault and carrying author.
    pub fn verify(&self, vault: VaultId) -> Result<()> {
        self.format_vote(self.voter)?.verify(vault, self.voter)
    }
}
