//! Authenticated query snapshots and encrypted, discardable page state.
use super::*;
use crate::core::audit::*;
use crate::core::wire::{WireValue, metadata_generated as pb};
use prost::Message;
use std::collections::BTreeMap;

impl WireValue for pb::LocalAuditQuerySnapshot {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        if value.encode_to_vec() != bytes || bytes.len() as u64 > AUDIT_QUERY_MAX_BYTES {
            return Err(Error::Corrupted("Invalid audit query snapshot".into()));
        }
        Ok(value)
    }
}
fn expired(created: u64, now: u64) -> bool {
    now < created || now.saturating_sub(created) >= AUDIT_QUERY_CACHE_TTL_MS
}
fn page(
    snapshot: &pb::LocalAuditQuerySnapshot,
    id: AuditId,
    offset: usize,
    limit: usize,
) -> Result<AuditQueryPage> {
    if !(1..=1000).contains(&limit) || offset > snapshot.events.len() {
        return Err(Error::InvalidConfig("Invalid audit query page".into()));
    }
    let end = offset.saturating_add(limit).min(snapshot.events.len());
    let events = snapshot.events[offset..end]
        .iter()
        .map(|bytes| AuditEvent::decode_wire(bytes))
        .collect::<Result<Vec<_>>>()?;
    let coverage = snapshot
        .coverage
        .iter()
        .map(|c| {
            Ok(AuditQueryCoverage {
                device_id: DeviceId(crate::core::helpers::try_bytes_into(&c.device_id)?),
                first_segment_sequence: c.first_segment_sequence,
                last_segment_sequence: c.last_segment_sequence,
                first_event_sequence: c.first_event_sequence,
                last_event_sequence: c.last_event_sequence,
                missing_prefix: c.first_segment_sequence > 1,
                remote_tail_confirmed: false,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(AuditQueryPage {
        events,
        coverage,
        next: (end < snapshot.events.len()).then_some(AuditQueryCursor {
            snapshot_id: id,
            offset_count: end,
        }),
    })
}
impl Vault {
    /// Verify all supplied immutable objects before filtering, then cache an encrypted
    /// finite snapshot. Duplicate transport copies are harmless; equivocation is rejected.
    /// Missing prefixes are explicit and never become trusted checkpoints.
    pub fn query_audit_objects(
        &self,
        query: AuditQuery,
        objects: Vec<Vec<u8>>,
    ) -> Result<AuditQueryPage> {
        query.validate()?;
        let mut audit = self.audit_scope(AuditOperation::AuditQuery, true)?;
        let result = audit.run(|| self.build_audit_query(query, objects));
        if let Ok(page) = &result {
            audit.run(|| crate::core::audit::scope::results(page.events.len() as u64));
        }
        audit.finish(&result)?;
        result
    }
    fn build_audit_query(
        &self,
        query: AuditQuery,
        objects: Vec<Vec<u8>>,
    ) -> Result<AuditQueryPage> {
        if objects.len() > AUDIT_QUERY_MAX_SEGMENTS
            || objects
                .iter()
                .try_fold(0u64, |n, b| n.checked_add(b.len() as u64))
                .is_none_or(|n| n > AUDIT_QUERY_MAX_BYTES)
        {
            return Err(Error::InvalidConfig(
                "Audit query exceeds its finite verification budget".into(),
            ));
        }
        let mut streams =
            BTreeMap::<DeviceId, BTreeMap<u64, (ObjectName, VerifiedAuditSegment)>>::new();
        for bytes in objects {
            let name = AuditSegment::object_name(&bytes)?;
            let verified = self.verify_audit_segment(&bytes)?;
            let header = verified.segment().header;
            if query.device_id.is_some_and(|id| id != header.device) {
                continue;
            }
            let stream = streams.entry(header.device).or_default();
            if let Some((old, _)) = stream.get(&header.seq) {
                if old != &name {
                    return Err(Error::Corrupted(
                        "Audit author equivocated at one sequence".into(),
                    ));
                }
            } else {
                stream.insert(header.seq, (name, verified));
            }
        }
        let now = self.lock_inner()?.clock.now_ms();
        let mut snapshot = pb::LocalAuditQuerySnapshot {
            created_epoch_ms: now,
            events: Vec::new(),
            coverage: Vec::new(),
        };
        let mut examined = 0usize;
        for (device, stream) in streams {
            let Some((_, first)) = stream.first_key_value().map(|(_, v)| v) else {
                continue;
            };
            let first_segment = first.segment().header.seq;
            let first_event = first
                .segment()
                .events
                .first()
                .ok_or(Error::Aborted)?
                .sequence;
            let mut chain = AuditChain::retained_suffix(first, AUDIT_QUERY_MAX_EVENTS)?;
            let mut last_segment = first_segment;
            let mut last_event = first_event;
            for (_, (_, verified)) in stream {
                let segment = chain.accept_verified(verified)?;
                examined = examined
                    .checked_add(segment.events.len())
                    .ok_or(Error::StorageFull)?;
                if examined > AUDIT_QUERY_MAX_EVENTS {
                    return Err(Error::InvalidConfig(
                        "Audit query event verification budget exceeded".into(),
                    ));
                }
                last_segment = segment.header.seq;
                last_event = segment.events.last().ok_or(Error::Aborted)?.sequence;
                for event in segment.events {
                    if query.matches(&event) {
                        snapshot.events.push(event.encode_wire()?);
                    }
                }
            }
            snapshot.coverage.push(pb::LocalAuditQueryCoverage {
                device_id: device.0.to_vec(),
                first_segment_sequence: first_segment,
                last_segment_sequence: last_segment,
                first_event_sequence: first_event,
                last_event_sequence: last_event,
            });
        }
        let id = AuditId::random()?;
        let page = page(&snapshot, id, 0, query.limit_count)?;
        let encoded_bytes = snapshot.encoded_len() as u64 + 1024;
        if encoded_bytes > AUDIT_QUERY_MAX_BYTES {
            return Err(Error::InvalidConfig(
                "Audit query result exceeds its cache snapshot budget".into(),
            ));
        }
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let mut retained = Vec::new();
        let mut total = encoded_bytes;
        for (key, value) in tx.range_raw(Table::AuditCache, &[], None, 9)? {
            let old: pb::LocalAuditQuerySnapshot =
                tx.open_sealed(Table::AuditCache, &key, &value)?;
            if expired(old.created_epoch_ms, now) {
                tx.remove_raw(Table::AuditCache, &key)?;
            } else {
                let size = old.encoded_len() as u64 + 1024;
                total = total.saturating_add(size);
                retained.push((old.created_epoch_ms, key, size));
            }
        }
        retained.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        let mut count = retained.len();
        for (_, key, size) in retained {
            if total <= AUDIT_QUERY_CACHE_MAX_BYTES && count < 8 {
                break;
            }
            tx.remove_raw(Table::AuditCache, &key)?;
            total = total.saturating_sub(size);
            count -= 1;
        }
        tx.put_sealed(Table::AuditCache, &id.0, &snapshot)?;
        tx.commit()?;
        Ok(page)
    }
    /// Read a page from a locally sealed, previously verified snapshot. Neither the
    /// cursor nor caller-supplied offsets are accepted as stream trust anchors.
    pub fn query_audit_page(
        &self,
        cursor: AuditQueryCursor,
        limit_count: usize,
    ) -> Result<AuditQueryPage> {
        let mut audit = self.audit_scope(AuditOperation::AuditQuery, true)?;
        let result = audit.run(|| {
            let inner = self.lock_inner()?;
            let snapshot: pb::LocalAuditQuerySnapshot = inner
                .db
                .read()?
                .get_sealed(Table::AuditCache, &cursor.snapshot_id.0)?
                .ok_or_else(|| {
                    Error::NotFound("Audit query snapshot expired or was discarded".into())
                })?;
            if expired(snapshot.created_epoch_ms, inner.clock.now_ms()) {
                return Err(Error::NotFound(
                    "Audit query snapshot expired or was discarded".into(),
                ));
            }
            let result = page(
                &snapshot,
                cursor.snapshot_id,
                cursor.offset_count,
                limit_count,
            )?;
            crate::core::audit::scope::results(result.events.len() as u64);
            Ok(result)
        });
        audit.finish(&result)?;
        result
    }
    /// Discard encrypted query cache only; immutable history and unpublished records remain.
    pub fn clear_audit_query_cache(&self) -> Result<()> {
        let mut audit = self.audit_scope(AuditOperation::AuditCleanup, true)?;
        let result = audit.run(|| {
            let inner = self.lock_inner()?;
            let tx = inner.db.write()?;
            tx.clear(Table::AuditCache)?;
            tx.commit()
        });
        audit.finish(&result)?;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn query(file: Option<FileId>, device: Option<DeviceId>) -> AuditQuery {
        AuditQuery {
            file_id: file,
            device_id: device,
            from_epoch_ms: None,
            through_epoch_ms: None,
            result: None,
            limit_count: 1,
        }
    }
    #[test]
    fn verified_file_pages_are_cached_sealed_and_query_management_is_audited() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        vault.write_file("PRIVATE_QUERY_PATH_CANARY", b"PRIVATE_QUERY_BODY_CANARY")?;
        let file = vault.get_file_info("PRIVATE_QUERY_PATH_CANARY")?.file;
        let objects = vault
            .local_audit_query_objects()?
            .into_iter()
            .map(|(_, b)| b)
            .collect();
        let mut result = vault.query_audit_objects(query(Some(file), None), objects)?;
        assert_eq!(result.coverage.len(), 1);
        assert!(!result.coverage[0].missing_prefix);
        assert!(!result.coverage[0].remote_tail_confirmed);
        let mut events = result.events;
        let mut cursor_for_clear = None;
        while let Some(cursor) = result.next {
            cursor_for_clear = Some(cursor.clone());
            result = vault.query_audit_page(cursor, 1)?;
            events.extend(result.events);
        }
        assert!(events.iter().all(|e| e.file_id == Some(file)));
        assert_eq!(
            events
                .iter()
                .filter(|e| e.event_kind == AuditEventKind::OperationCommitted
                    && e.operation == AuditOperation::Write)
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.event_kind == AuditEventKind::OperationFinished
                    && e.operation == AuditOperation::Write)
                .count(),
            1
        );
        let all = vault.local_audit_query_objects()?;
        let mut management = Vec::new();
        for (_, bytes) in all {
            management.extend(vault.decode_audit_segment(&bytes)?.events);
        }
        assert!(
            management
                .iter()
                .any(|e| e.operation == AuditOperation::AuditQuery
                    && e.event_kind == AuditEventKind::OperationFinished)
        );
        let inner = vault.lock_inner()?;
        let rows = inner
            .db
            .read()?
            .range_raw(Table::AuditCache, &[], None, 9)?;
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].1.windows(5).any(|w| w == b"actor"));
        assert!(!rows[0].1.windows(6).any(|w| w == b"CANARY"));
        drop(inner);
        vault.close()?;
        let reopened = Vault::open(tmp.path().join("v"), "pw")?;
        let inner = reopened.lock_inner()?;
        let rows = inner
            .db
            .read()?
            .range_raw(Table::AuditCache, &[], None, 9)?;
        assert_eq!(rows.len(), 1);
        let snapshot: pb::LocalAuditQuerySnapshot = inner
            .db
            .read()?
            .get_sealed(Table::AuditCache, &rows[0].0)?
            .ok_or(Error::Aborted)?;
        assert_eq!(snapshot.coverage.len(), 1);
        assert!(!snapshot.events.is_empty());
        drop(inner);
        reopened.query_audit_page(cursor_for_clear.clone().ok_or(Error::Aborted)?, 1)?;
        reopened.clear_audit_query_cache()?;
        assert!(matches!(
            reopened.query_audit_page(cursor_for_clear.ok_or(Error::Aborted)?, 1),
            Err(Error::NotFound(_))
        ));
        reopened.close()?;
        Ok(())
    }
    #[test]
    fn query_rejects_internal_gaps_tamper_and_equivocation_and_labels_missing_prefix() -> Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        for n in 0..3 {
            vault.write_file("f", &[n])?;
            vault.flush_audit()?;
        }
        let objects: Vec<_> = vault
            .local_audit_query_objects()?
            .into_iter()
            .map(|(_, b)| b)
            .collect();
        assert!(objects.len() >= 3);
        let device = vault.lock_inner()?.device_id;
        let mut gap = objects.clone();
        gap.remove(1);
        assert!(
            vault
                .query_audit_objects(query(None, Some(device)), gap)
                .is_err()
        );
        let mut bad = objects.clone();
        bad[0][128] ^= 1;
        assert!(
            vault
                .query_audit_objects(query(None, Some(device)), bad)
                .is_err()
        );
        let last = objects.last().ok_or(Error::Aborted)?.clone();
        let suffix = vault.query_audit_objects(query(None, Some(device)), vec![last.clone()])?;
        assert!(suffix.coverage[0].missing_prefix);
        let mut different = vault.decode_audit_segment(&last)?;
        different.time_epoch_ms = different.time_epoch_ms.saturating_add(1);
        let conflicting = {
            let inner = vault.lock_inner()?;
            let epoch = inner
                .epoch_keys
                .get(&different.header.epoch)
                .ok_or(Error::Aborted)?
                .snapshot();
            different.encode(&epoch, inner.device()?)?
        };
        assert!(
            vault
                .query_audit_objects(query(None, Some(device)), vec![last, conflicting])
                .is_err()
        );
        vault.close()?;
        Ok(())
    }
}
