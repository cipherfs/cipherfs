//! Authenticated content-holder observations for an exact immutable version.
use super::*;
use crate::core::StoreId;
use serde::{Deserialize, Serialize};

/// The acknowledgement boundary requested by a server application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "level", rename_all = "snake_case", deny_unknown_fields)]
pub enum DurabilityRequirement {
    /// The complete content is held locally after a successful local commit.
    Local,
    /// At least one authenticated store content position covers this version.
    Store,
    /// At least N authorized Full members hold this version, including self if Full.
    FullDevices {
        /// Positive number of distinct authorized Full devices, at most 128.
        count: u32,
    },
}
impl DurabilityRequirement {
    /// Reject impossible numeric counts before a write consumes input.
    pub fn validate(&self) -> Result<()> {
        if matches!(self, Self::FullDevices { count } if !(1..=128).contains(count)) {
            return Err(Error::InvalidConfig(
                "Full device confirmation count must be 1 to 128".into(),
            ));
        }
        Ok(())
    }
}

/// One atomic view of known content holders, not a promise against later loss.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionDurability {
    /// Exact shared version whose acknowledgements were inspected.
    pub version: VersionId,
    /// Complete authenticated content is present locally.
    pub local_present: bool,
    /// Distinct stores with an accepted content confirmation.
    pub stores: Vec<StoreId>,
    /// Distinct, unrevoked Full members with accepted complete-content positions.
    pub full_devices: Vec<DeviceId>,
}
impl VersionDurability {
    /// Whether this view meets a validated application requirement.
    pub fn satisfies(&self, requirement: DurabilityRequirement) -> bool {
        match requirement {
            DurabilityRequirement::Local => self.local_present,
            DurabilityRequirement::Store => !self.stores.is_empty(),
            DurabilityRequirement::FullDevices { count } => {
                count != 0 && self.full_devices.len() >= count as usize
            }
        }
    }
}
impl Vault {
    /// Resolve accepted, authenticated holder positions under one Core lock.
    /// Catching-up, revoked and Partial members do not count as Full replicas.
    pub fn version_durability(&self, version: &VersionId) -> Result<VersionDurability> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let inner = self.lock_inner()?;
            let holders = positions::version_holders(&inner, version)?;
            let tx = inner.db.read()?;
            let mut confirmed_here = false;
            if inner.own_role() == Role::Full
                && let Some(stored) = tx.version(version)?
                && let Some(body) = stored.record.content()
            {
                confirmed_here = full_storage::contains_body(&tx, body)?
                    && full_storage::version_mirrored(&tx, &stored)?;
            }
            let mut status = VersionDurability {
                version: *version,
                local_present: false,
                stores: Vec::new(),
                full_devices: Vec::new(),
            };
            for holder in holders {
                match holder {
                    Holder::Store(store) => status.stores.push(store),
                    Holder::Device(device) => {
                        if device == inner.device_id {
                            status.local_present = true;
                        }
                        if inner.membership.is_authorized(&device, u64::MAX)
                            && (device != inner.device_id || confirmed_here)
                            && inner
                                .membership
                                .members()
                                .any(|member| member.device == device && member.role == Role::Full)
                        {
                            status.full_devices.push(device);
                        }
                    }
                }
            }
            Ok(status)
        })
    }
}
