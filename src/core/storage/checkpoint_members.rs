//! Restore member presentation from independent final authority, one member at a time.
use super::metadata_store::{MemberState, ReadTx, Table, TxRead, WriteTx};
use crate::core::index::{DeviceId, MembershipView};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const KEY: &[u8] = b"checkpoint-members/v1";
pub(in crate::core) const MAX_BYTES: usize = 256;
const RESERVE_BYTES: usize = 32 * 1024;
const MEMBER_MAX_BYTES: usize = 32 * 1024 * 1024;
fn invalid(s: &str) -> Error {
    Error::Corrupted(s.into())
}
pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointMembers);
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.authority_fingerprint.len() != 32
            || p.phase == pb::LocalCheckpointMembersPhase::Unspecified as i32
            || pb::LocalCheckpointMembersPhase::try_from(p.phase).is_err()
            || p.after_device.as_ref().is_some_and(|v| v.len() != 32)
            || p.after_device.is_none() != (p.installed_member_count == 0)
            || p.installed_member_count > p.member_count
            || (p.phase == pb::LocalCheckpointMembersPhase::Complete as i32
                && p.installed_member_count != p.member_count)
        {
            return Err(invalid("Invalid checkpoint member projection cursor"));
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Member projection cursor exceeds bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Member projection cursor exceeds bound"));
        }
        let p = Self(crate::core::wire::decode_message(bytes)?);
        if p.encode_wire()? != bytes {
            return Err(invalid("Noncanonical member projection cursor"));
        }
        Ok(p)
    }
}
impl Progress {
    pub(in crate::core) fn fresh(tx: &WriteTx<'_>, membership: &MembershipView) -> Result<Self> {
        if tx.row_count(Table::Members)? != 0 {
            return Err(invalid(
                "Member projection requires the completed empty root",
            ));
        }
        Ok(Self(pb::LocalCheckpointMembers {
            phase: pb::LocalCheckpointMembersPhase::Installing as i32,
            authority_fingerprint: tx
                .policy_authority()
                .ok_or_else(|| invalid("Member projection authority is not verified"))?
                .to_vec(),
            member_count: membership.member_count() as u64,
            ..Default::default()
        }))
    }
    pub(in crate::core) fn complete(&self) -> bool {
        self.0.phase == pb::LocalCheckpointMembersPhase::Complete as i32
    }
}
fn context(tx: &impl TxRead, p: &Progress) -> Result<()> {
    p.encode_wire()?;
    if tx.policy_authority().as_ref().map(|v| v.as_slice())
        != Some(p.0.authority_fingerprint.as_slice())
        || tx.row_count(Table::Members)? != p.0.installed_member_count
    {
        return Err(invalid("Member projection authority/cardinality differs"));
    }
    Ok(())
}
pub(in crate::core) fn step(
    tx: &WriteTx<'_>,
    membership: &MembershipView,
    p: &mut Progress,
    count: usize,
    bytes: usize,
) -> Result<()> {
    context(tx, p)?;
    if !(1..=4096).contains(&count) || bytes < 64 * 1024 {
        return Err(invalid("Invalid member projection bounds"));
    }
    if membership.member_count() as u64 != p.0.member_count {
        return Err(invalid("Verified membership cardinality changed"));
    }
    let maximum = bytes - RESERVE_BYTES;
    let mut remaining = maximum;
    for _ in 0..count {
        if p.complete() {
            break;
        }
        let after = if p.0.after_device.is_none() {
            None
        } else {
            Some(DeviceId(crate::core::helpers::try_bytes_into(
                p.0.after_device
                    .as_deref()
                    .ok_or_else(|| invalid("Missing member cursor"))?,
            )?))
        };
        let Some(member) = membership.next_member(after) else {
            if p.0.installed_member_count != p.0.member_count {
                return Err(invalid("Member projection prefix is incomplete"));
            }
            p.0.phase = pb::LocalCheckpointMembersPhase::Complete as i32;
            break;
        };
        let admission_body = membership
            .admission_body(&member.device)
            .ok_or_else(|| invalid("Verified member admission body is missing"))?;
        let value = MemberState {
            admission_body: admission_body.clone(),
            member: member.clone(),
        };
        let encoded = value.encode_wire()?;
        let cost = encoded
            .len()
            .checked_mul(2)
            .and_then(|v| v.checked_add(8192))
            .ok_or_else(|| invalid("Member projection byte cost overflow"))?;
        if encoded.len() > MEMBER_MAX_BYTES || cost > maximum {
            return Err(invalid(
                "One member exceeds the captured projection byte allowance",
            ));
        }
        if cost > remaining {
            break;
        }
        if tx
            .get_raw_prefix(Table::Members, &member.device.0, 1)?
            .is_some()
        {
            return Err(invalid("Unvisited member projection already exists"));
        }
        // Ordinary/rebuild admission-body validation and wire encoding are shared.
        tx.put_member(member, admission_body)?;
        p.0.after_device = Some(member.device.0.to_vec());
        p.0.installed_member_count =
            p.0.installed_member_count
                .checked_add(1)
                .ok_or_else(|| invalid("Member projection count overflow"))?;
        remaining -= cost;
    }
    context(tx, p)
}
pub(in crate::core) fn check(tx: &ReadTx<'_>, p: &Progress) -> Result<()> {
    context(tx, p)
}
/// Reconstruct the exact prefix from independent authority, not from progress alone.
pub(in crate::core) fn check_data(
    tx: &ReadTx<'_>,
    membership: &MembershipView,
    p: &Progress,
) -> Result<()> {
    context(tx, p)?;
    if membership.member_count() as u64 != p.0.member_count {
        return Err(invalid("Verified member count differs"));
    }
    let mut seen = 0u64;
    for member in membership.members() {
        if p.0.after_device.is_none()
            || member.device.0.as_slice() > p.0.after_device.as_deref().unwrap_or_default()
        {
            break;
        }
        let expected = MemberState {
            member: member.clone(),
            admission_body: membership
                .admission_body(&member.device)
                .ok_or_else(|| invalid("Verified member admission is missing"))?
                .clone(),
        };
        if tx
            .get_sealed_bounded::<MemberState>(
                Table::Members,
                &member.device.0,
                MEMBER_MAX_BYTES + 128,
            )?
            .as_ref()
            != Some(&expected)
        {
            return Err(invalid(
                "Member projection differs from independent final authority",
            ));
        }
        seen += 1;
    }
    if seen != p.0.installed_member_count
        || (!p.0.after_device.is_none()
            && membership
                .get(&DeviceId(crate::core::helpers::try_bytes_into(
                    p.0.after_device
                        .as_deref()
                        .ok_or_else(|| invalid("Missing member cursor"))?,
                )?))
                .is_none())
    {
        return Err(invalid("Member projection exact prefix differs"));
    }
    Ok(())
}

#[cfg(test)]
mod phase_zero_tests {
    use super::*;

    #[test]
    fn member_installation_rejects_unspecified_phase() -> Result<()> {
        let mut row = pb::LocalCheckpointMembers {
            authority_fingerprint: vec![1; 32],
            phase: pb::LocalCheckpointMembersPhase::Installing as i32,
            ..Default::default()
        };
        Progress(row.clone()).encode_wire()?;
        row.phase = 0;
        assert!(Progress(row).encode_wire().is_err());
        Ok(())
    }
}
