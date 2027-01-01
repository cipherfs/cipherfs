//! Independent minimum-retention proof and an explicitly scoped external delete.
use super::*;
use crate::core::StoreId;
use crate::core::audit::{AuditOperation, VerifiedAuditSegment};
use crate::core::wire::{WireValue, metadata_generated as pb};
use prost::Message;

/// Maximum retained first-observation records, independent of unpublished journal budgets.
pub const AUDIT_RETENTION_OBSERVATION_MAX_COUNT: usize = 100_000;
const OBSERVATION_PREFIX: u8 = 3;
impl WireValue for pb::LocalAuditRetentionObservation {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        if value.encode_to_vec() != bytes {
            return Err(Error::Corrupted(
                "Noncanonical audit retention observation".into(),
            ));
        }
        Ok(value)
    }
}
fn observation_key(name: &ObjectName, store: StoreId) -> Vec<u8> {
    let mut key = vec![OBSERVATION_PREFIX];
    key.extend_from_slice(&store.0);
    key.extend_from_slice(blake3::hash(name.to_string().as_bytes()).as_bytes());
    key
}
fn scan_key(store: StoreId, device: DeviceId) -> Vec<u8> {
    let mut key = vec![5];
    key.extend_from_slice(&store.0);
    key.extend_from_slice(&device.0);
    key
}
impl WireValue for pb::LocalAuditRetentionScan {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self
            .after_object_name
            .as_deref()
            .is_some_and(|v| std::str::from_utf8(v).is_err())
        {
            return Err(Error::Corrupted("Invalid audit cursor UTF-8".into()));
        }
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        if value.encode_wire()? != bytes {
            return Err(Error::Corrupted("Noncanonical audit retention scan".into()));
        }
        Ok(value)
    }
}
/// A borrowed management attempt. It cannot escape its callback or manufacture
/// a deletion authorization from a filename, clock supplied by a caller, or raw payload.
pub struct AuditCleanupSession<'a> {
    vault: &'a Vault,
    acknowledged_count: u64,
}
impl AuditCleanupSession<'_> {
    /// Resume a bounded observation sweep. This cursor is never a stream trust anchor.
    pub fn scan_cursor(&self, store: StoreId, device: DeviceId) -> Result<Option<String>> {
        let inner = self.vault.lock_inner()?;
        if !inner.membership.is_member(&device) {
            return Err(Error::PermissionDenied(
                "Audit scan author is not admitted".into(),
            ));
        }
        let row: Option<pb::LocalAuditRetentionScan> = inner
            .db
            .read()?
            .get_sealed(Table::AuditCursor, &scan_key(store, device))?;
        row.and_then(|r| r.after_object_name)
            .map(|name| {
                String::from_utf8(name)
                    .map_err(|_| Error::Corrupted("Invalid audit cursor UTF-8".into()))
            })
            .transpose()
    }
    /// Advance only scan progress; incomplete history never becomes deletion authority.
    pub fn advance_scan(
        &self,
        store: StoreId,
        device: DeviceId,
        after: Option<String>,
    ) -> Result<()> {
        if let Some(name) = &after {
            if !matches!(ObjectName::parse_checked(name)?, ObjectName::AuditSegment { device: author, .. } if author == device)
            {
                return Err(Error::Corrupted(
                    "Audit retention scan cursor author mismatch".into(),
                ));
            }
        }
        let inner = self.vault.lock_inner()?;
        let tx = inner.db.write()?;
        tx.put_sealed(
            Table::AuditCursor,
            &scan_key(store, device),
            &pb::LocalAuditRetentionScan {
                after_object_name: after.map(String::into_bytes),
            },
        )?;
        tx.commit()
    }
    /// Persist a conservative first observation before any deletion decision.
    pub fn observe(&self, object: &VerifiedAuditSegment, store: StoreId) -> Result<bool> {
        let name = object.object_name();
        let key = observation_key(&name, store);
        let eligible = {
            let inner = self.vault.lock_inner()?;
            let segment = object.segment();
            if segment.vault_id != inner.vault_id
                || !inner.membership.is_member(&segment.header.device)
            {
                return Err(Error::PermissionDenied(
                    "Audit cleanup domain is not admitted".into(),
                ));
            }
            if !inner.db.local_stores()?.iter().any(|s| s.id == store) {
                return Err(Error::InvalidConfig(
                    "Audit cleanup requires a configured store".into(),
                ));
            }
            let tx = inner.db.write()?;
            if segment.header.device == inner.device_id
                && tx
                    .get_sealed::<pb::LocalAuditSpool>(
                        Table::AuditCursor,
                        &crate::core::audit::persistence::spool_key(segment.header.seq),
                    )?
                    .is_some()
            {
                return Ok(false);
            }
            let now = inner.clock.now_ms();
            let row: pb::LocalAuditRetentionObservation =
                match tx.get_sealed(Table::AuditCursor, &key)? {
                    Some(row) => row,
                    None => {
                        if tx
                            .range_raw(
                                Table::AuditCursor,
                                &[OBSERVATION_PREFIX],
                                Some(&[OBSERVATION_PREFIX + 1]),
                                AUDIT_RETENTION_OBSERVATION_MAX_COUNT,
                            )?
                            .len()
                            >= AUDIT_RETENTION_OBSERVATION_MAX_COUNT
                        {
                            return Err(Error::InvalidConfig(
                                "Audit retention observation budget exhausted".into(),
                            ));
                        }
                        let row = pb::LocalAuditRetentionObservation {
                            object_name: name.to_string(),
                            store_id: store.0.to_vec(),
                            first_seen_epoch_ms: now,
                        };
                        tx.put_sealed(Table::AuditCursor, &key, &row)?;
                        row
                    }
                };
            if row.object_name != name.to_string() || row.store_id != store.0 {
                return Err(Error::Corrupted(
                    "Audit retention observation identity mismatch".into(),
                ));
            }
            let newest_event = segment
                .events
                .iter()
                .map(|e| e.recorded_at_epoch_ms.max(e.started_at_epoch_ms))
                .max()
                .unwrap_or(segment.time_epoch_ms);
            let base = row
                .first_seen_epoch_ms
                .max(segment.time_epoch_ms)
                .max(newest_event);
            let retention_ms = self.vault.audit.config().audit_retention_ms;
            let eligible = base
                .checked_add(retention_ms)
                .is_some_and(|deadline| now >= deadline);
            tx.commit()?;
            eligible
        };
        Ok(eligible)
    }
    /// Delete only an authenticated retained object after a full local minimum
    /// retention interval. The backend must enforce the supplied credential's
    /// delete permission; writing credentials never gain rights through this API.
    /// No Vault mutex or metadata transaction is held during `delete`.
    pub fn delete_if_eligible(
        &mut self,
        object: &VerifiedAuditSegment,
        store: StoreId,
        delete: impl FnOnce(&ObjectName) -> Result<()>,
    ) -> Result<bool> {
        let name = object.object_name();
        let key = observation_key(&name, store);
        let eligible = self.observe(object, store)?;
        if !eligible {
            return Ok(false);
        }
        // The management scope prevents a concurrent policy change; a key
        // transition still revokes further work before submitting another delete.
        self.vault.lock_inner()?.check()?;
        delete(&name)?;
        self.acknowledged_count = self.acknowledged_count.saturating_add(1);
        crate::core::audit::scope::results(self.acknowledged_count);
        let inner = self.vault.lock_inner()?;
        let tx = inner.db.write()?;
        tx.remove_raw(Table::AuditCursor, &key)?;
        tx.commit()?;
        Ok(true)
    }
}
impl Vault {
    /// Admit an independently audited, explicitly requested cleanup. The callback
    /// receives no key material and runs outside all Vault/metadata locks.
    pub fn with_audit_cleanup<T>(
        &self,
        work: impl FnOnce(&mut AuditCleanupSession<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut audit = self.audit_scope(AuditOperation::AuditCleanup, true)?;
        let result = audit.run(|| {
            crate::core::audit::scope::results(0);
            let mut session = AuditCleanupSession {
                vault: self,
                acknowledged_count: 0,
            };
            crate::core::audit::scope::reentrant(|| work(&mut session))
        });
        audit.finish(&result)?;
        result
    }
}

#[cfg(test)]
mod cursor_wire_tests {
    use super::*;

    #[test]
    fn audit_cursor_bytes_require_utf8() -> Result<()> {
        let zero = pb::LocalAuditRetentionScan {
            after_object_name: None,
        };
        assert_eq!(
            pb::LocalAuditRetentionScan::decode_wire(&zero.encode_wire()?)?,
            zero
        );
        let present = pb::LocalAuditRetentionScan {
            after_object_name: Some(b"a/valid".to_vec()),
        };
        assert_eq!(
            pb::LocalAuditRetentionScan::decode_wire(&present.encode_wire()?)?,
            present
        );
        assert!(pb::LocalAuditRetentionScan::decode_wire(&[0x0a, 0x01, 0xff]).is_err());
        Ok(())
    }
}
