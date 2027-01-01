//! Signed dormancy declarations, independent of receiving wall clocks.
use super::*;
use crate::core::index::Segment;

/// A declaration bound to a member's exact last observed position.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberDormant {
    /// Member whose participation changes.
    pub device: DeviceId,
    /// Exact last observed source.
    pub last_position: SegmentRef,
    /// Source segment time in Unix epoch milliseconds.
    pub last_position_epoch_ms: u64,
    /// Publisher's observation in Unix epoch milliseconds.
    pub observed_epoch_ms: u64,
    /// Policy duration in the declarer's causal past.
    pub offline_member_max_ms: u64,
}

impl MemberDormant {
    pub(in crate::core) fn validate_shape(&self) -> Result<()> {
        if self.last_position.device != self.device || self.last_position.seq == 0 {
            return Err(invalid("Dormancy position does not identify its member"));
        }
        if !(crate::core::DAY_MS..=crate::core::index::MAX_POLICY_DURATION_MS)
            .contains(&self.offline_member_max_ms)
        {
            return Err(invalid("Dormancy policy duration is out of range"));
        }
        Ok(())
    }

    pub(in crate::core) fn validate(&self, author: DeviceId) -> Result<()> {
        self.validate_shape()?;
        if author != self.device && self.observed_epoch_ms < self.deadline()? {
            return Err(invalid("Dormancy observation precedes its deadline"));
        }
        Ok(())
    }

    pub(in crate::core) fn deadline(&self) -> Result<u64> {
        self.last_position_epoch_ms
            .checked_add(self.offline_member_max_ms)
            .ok_or_else(|| invalid("Dormancy observation time overflow"))
    }
}

fn validate_records(source: &Segment, past: &[SegmentRef]) -> Result<()> {
    for record in &source.records {
        if let crate::core::index::IndexRecord::MemberDormant(value) = record {
            value.validate_shape()?;
            value.deadline()?;
            let point = past.iter().find(|p| p.device == value.device);
            if point.is_none_or(|p| {
                p.seq < value.last_position.seq
                    || (p.seq == value.last_position.seq && *p != value.last_position)
            }) || (source.device == value.device
                && (value.last_position.seq.checked_add(1) != Some(source.seq)
                    || source.prev != Some(value.last_position.hash)))
            {
                return Err(invalid(
                    "Dormancy position is outside its authenticated source past",
                ));
            }
        }
    }
    Ok(())
}

/// Each dormancy declaration names a position inside the source's complete past.
pub(in crate::core) fn validate_dormancy_records(
    source: &Segment,
    past: &[SegmentRef],
) -> Result<()> {
    validate_records(source, past)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dormancy_limit_zero_and_overflow_are_rejected() {
        let device = DeviceId([1; 32]);
        let mut declaration = MemberDormant {
            device,
            last_position: SegmentRef {
                device,
                seq: 1,
                hash: [2; 32],
            },
            last_position_epoch_ms: 100,
            observed_epoch_ms: 86_400_100,
            offline_member_max_ms: 0,
        };
        assert!(declaration.validate_shape().is_err());
        declaration.offline_member_max_ms = crate::core::DAY_MS;
        assert_eq!(declaration.deadline().unwrap(), 86_400_100);
        declaration.last_position_epoch_ms = u64::MAX;
        assert!(declaration.deadline().is_err());
        assert!(declaration.validate(DeviceId([3; 32])).is_err());
    }
}
