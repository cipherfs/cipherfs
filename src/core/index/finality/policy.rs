//! Conservative proposal timing and independently determined trigger facts.
use crate::core::index::SegmentRef;
use crate::core::{Error, Result};

pub(in crate::core) const STANDARD_INTERVAL_MS: u64 = 24 * 60 * 60 * 1000;
pub(in crate::core) const APPLICATION_INTERVAL_MS: u64 = 60 * 60 * 1000;
pub(in crate::core) const DEFAULT_CHECKPOINT_SEGMENTS_COUNT: u64 = 4096;

/// Count new signed source positions since the previous anchor's cut.
pub(in crate::core) fn checkpoint_threshold_reached(
    previous: &[SegmentRef],
    current: &[SegmentRef],
    threshold: u64,
) -> Result<bool> {
    crate::core::index::causality::validate_frontier(previous)?;
    crate::core::index::causality::validate_frontier(current)?;
    let mut count = 0u64;
    for prior in previous {
        let tip = current
            .iter()
            .find(|tip| tip.device == prior.device)
            .ok_or_else(|| Error::Corrupted("Checkpoint cut omits an anchored author".into()))?;
        if tip.seq < prior.seq || (tip.seq == prior.seq && tip.hash != prior.hash) {
            return Err(Error::Corrupted(
                "Checkpoint cut precedes its anchor".into(),
            ));
        }
    }
    for tip in current {
        let base = previous
            .iter()
            .find(|prior| prior.device == tip.device)
            .map_or(0, |prior| prior.seq);
        count = count.saturating_add(tip.seq - base);
    }
    Ok(count != 0 && count >= threshold)
}

#[derive(Clone, Copy, Debug, Default)]
pub(in crate::core) struct ProposalTriggers {
    pub retirement_ready: bool,
    pub membership_change_waiting: bool,
    pub return_waiting: bool,
    pub checkpoint_threshold_reached: bool,
    pub reclaimable_threshold_reached: bool,
    /// A reclamation plan against the head anchor waits for a verdict.
    pub plan_waiting: bool,
}

pub(in crate::core) fn require_proposal_trigger(
    previous_epoch_ms: u64,
    now_epoch_ms: u64,
    application_profile: bool,
    triggers: ProposalTriggers,
) -> Result<()> {
    let interval = if application_profile {
        APPLICATION_INTERVAL_MS
    } else {
        STANDARD_INTERVAL_MS
    };
    if now_epoch_ms
        .checked_sub(previous_epoch_ms)
        .is_none_or(|elapsed| elapsed < interval)
    {
        return Err(Error::Locked(
            "Anchor proposal interval has not elapsed".into(),
        ));
    }
    if !(triggers.retirement_ready
        || triggers.membership_change_waiting
        || triggers.return_waiting
        || triggers.checkpoint_threshold_reached
        || triggers.reclaimable_threshold_reached
        || triggers.plan_waiting)
    {
        return Err(Error::Locked(
            "No anchor proposal trigger is present".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::DeviceId;

    #[test]
    fn checkpoint_trigger_counts_since_anchor_and_rejects_regression() -> Result<()> {
        let tip = |device, seq, hash| SegmentRef {
            device: DeviceId([device; 32]),
            seq,
            hash: [hash; 32],
        };
        let previous = vec![tip(1, 5, 1)];
        assert!(!checkpoint_threshold_reached(&previous, &previous, 0)?);
        let current = vec![tip(1, 7, 2), tip(2, 3, 3)];
        assert!(checkpoint_threshold_reached(&previous, &current, 5)?);
        assert!(!checkpoint_threshold_reached(&previous, &current, 6)?);
        assert!(checkpoint_threshold_reached(&previous, &[tip(1, 4, 1)], 1).is_err());
        assert!(checkpoint_threshold_reached(&previous, &[tip(1, 5, 2)], 1).is_err());
        assert!(checkpoint_threshold_reached(&previous, &[tip(2, 3, 3)], 1).is_err());
        Ok(())
    }

    #[test]
    fn proposal_requires_interval_and_trigger() {
        let idle = ProposalTriggers::default();
        let retirement = ProposalTriggers {
            retirement_ready: true,
            ..idle
        };
        assert!(require_proposal_trigger(100, 99, false, retirement).is_err());
        assert!(
            require_proposal_trigger(100, 100 + STANDARD_INTERVAL_MS - 1, false, retirement)
                .is_err()
        );
        assert!(require_proposal_trigger(100, 100 + STANDARD_INTERVAL_MS, false, idle).is_err());
        assert!(
            require_proposal_trigger(
                100,
                100 + STANDARD_INTERVAL_MS,
                false,
                ProposalTriggers {
                    return_waiting: true,
                    ..idle
                }
            )
            .is_ok()
        );
        let waiting = ProposalTriggers {
            plan_waiting: true,
            ..idle
        };
        assert!(
            require_proposal_trigger(100, 100 + STANDARD_INTERVAL_MS - 1, false, waiting).is_err()
        );
        assert!(require_proposal_trigger(100, 100 + STANDARD_INTERVAL_MS, false, waiting).is_ok());
        assert!(
            require_proposal_trigger(100, 100 + STANDARD_INTERVAL_MS, false, retirement).is_ok()
        );
        assert!(
            require_proposal_trigger(100, 100 + APPLICATION_INTERVAL_MS, true, retirement).is_ok()
        );
        assert!(
            require_proposal_trigger(100, 100 + APPLICATION_INTERVAL_MS - 1, true, retirement)
                .is_err()
        );
    }
}
