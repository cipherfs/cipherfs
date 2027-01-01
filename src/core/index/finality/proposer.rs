//! Deterministic default proposer for a previous admitted configuration.
use super::*;
use crate::core::index::{MembershipView, Role};

fn select(
    signers: &[DeviceId],
    mut is_full: impl FnMut(DeviceId) -> Result<bool>,
) -> Result<Option<DeviceId>> {
    if signers.is_empty() || signers.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(invalid("Anchor signer configuration is empty or unordered"));
    }
    for signer in signers {
        if is_full(*signer)? {
            return Ok(Some(*signer));
        }
    }
    Ok(None)
}

/// Select the lowest Full device in the previous configuration.
#[allow(dead_code)]
pub(in crate::core) fn default_proposer(
    signers: &[DeviceId],
    previous: &MembershipView,
) -> Result<Option<DeviceId>> {
    select(signers, |signer| {
        let member = previous
            .get(&signer)
            .ok_or_else(|| invalid("Anchor signer is absent from the previous membership"))?;
        Ok(member.role == Role::Full)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proposer_is_the_lowest_full_previous_signer() -> Result<()> {
        let a = DeviceId([1; 32]);
        let b = DeviceId([2; 32]);
        let c = DeviceId([3; 32]);
        assert_eq!(select(&[a, b, c], |id| Ok(id != a))?, Some(b));
        assert_eq!(select(&[a, b, c], |_| Ok(false))?, None);
        assert!(select(&[c, b], |_| Ok(true)).is_err());
        assert!(select(&[], |_| Ok(true)).is_err());
        Ok(())
    }
}
