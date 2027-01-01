//! Audit ciphertext publication is independent of index/frontier and content GC.
use crate::sync::object_store::{UploadState, UploadTarget};
use crate::sync::{Fetch, ObjectName, ObjectStore, PutResult, SyncEngineError};
use cipherfs::core::{StoreId, Vault};

/// Bounded publication work; local required durability never implies remote publication.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditPublishReport {
    /// Exact immutable audit objects positively acknowledged by this store.
    pub acknowledged_segments_count: u64,
    /// Payload bytes positively acknowledged, including existing immutable objects.
    pub acknowledged_length_bytes: u64,
    /// This round still awaits a provider or a deferred immutable write.
    pub deferred: bool,
    /// A transport/persistence error was observed; encrypted local records remain queued.
    pub failed: bool,
}
/// Publish at most 128 objects and 32 MiB per round. Retransmission is immutable and idempotent.
pub fn publish_audit_objects(
    vault: &Vault,
    store: &dyn ObjectStore,
    store_id: StoreId,
) -> Result<AuditPublishReport, SyncEngineError> {
    let mut report = AuditPublishReport::default();
    if !vault.audit_writer_initialized() || !store.carries_content() {
        return Ok(report);
    }
    for (name, bytes) in vault.pending_audit_objects(128)? {
        if !matches!(name, ObjectName::AuditSegment { .. }) {
            return Err(cipherfs::core::Error::Corrupted(
                "Non-audit object escaped audit spool".into(),
            )
            .into());
        }
        if store.put(&name, &mut bytes.as_slice())? == PutResult::Deferred {
            report.deferred = true;
            continue;
        }
        // A created/already-present response alone is insufficient for an eventual store.
        let confirmed = matches!(store.get(&name)?,Fetch::Found(ref payload)if payload==&bytes);
        let provider_confirmed = !store.requires_upload_confirmation()
            || (store.upload_state(UploadTarget::Descriptor)? == UploadState::Uploaded
                && store.upload_state(UploadTarget::Object(&name))? == UploadState::Uploaded);
        if confirmed && provider_confirmed {
            vault.acknowledge_audit_object(name, store_id)?;
            report.acknowledged_segments_count += 1;
            report.acknowledged_length_bytes += bytes.len() as u64;
        } else {
            report.deferred = true;
        }
    }
    Ok(report)
}

/// Collect a finite ciphertext snapshot from configured stores and this owner's
/// unpublished spool. Core performs membership, signature, epoch and chain checks.
/// Transport failure and budget exhaustion are errors, never truncated success.
pub fn query_audit(
    vault: &Vault,
    stores: &[crate::sync::StoreTarget],
    query: cipherfs::core::audit::AuditQuery,
) -> Result<cipherfs::core::audit::AuditQueryPage, SyncEngineError> {
    use cipherfs::core::audit::{AUDIT_QUERY_MAX_BYTES, AUDIT_QUERY_MAX_SEGMENTS};
    use std::collections::BTreeMap;
    query.validate()?;
    let mut objects = BTreeMap::new();
    let mut length_bytes = 0u64;
    let add = |objects: &mut BTreeMap<ObjectName, Vec<u8>>,
               length_bytes: &mut u64,
               name: ObjectName,
               bytes: Vec<u8>|
     -> Result<(), SyncEngineError> {
        if cipherfs::core::audit::AuditSegment::object_name(&bytes)? != name {
            return Err(cipherfs::core::Error::Corrupted(
                "Audit payload differs from its listed identity".into(),
            )
            .into());
        }
        if let std::collections::btree_map::Entry::Vacant(entry) = objects.entry(name) {
            *length_bytes = length_bytes
                .checked_add(bytes.len() as u64)
                .ok_or(cipherfs::core::Error::StorageFull)?;
            if *length_bytes > AUDIT_QUERY_MAX_BYTES {
                return Err(cipherfs::core::Error::InvalidConfig(
                    "Audit query ciphertext budget exceeded".into(),
                )
                .into());
            }
            entry.insert(bytes);
        }
        Ok(())
    };
    for (name, bytes) in vault.local_audit_query_objects()? {
        add(&mut objects, &mut length_bytes, name, bytes)?;
    }
    let prefix = query.device_id.map_or_else(
        || cipherfs::core::index::AUDIT_PREFIX.into(),
        |id| ObjectName::device_audit_prefix(&id),
    );
    // List every store first and charge both budgets by the length each audit
    // name commits to. A long stream then fails with its explicit budget error
    // after listing, before one remote body is fetched.
    let mut listed = 0usize;
    let mut named_length_bytes = length_bytes;
    let mut pending = BTreeMap::new();
    for (index, target) in stores.iter().enumerate() {
        if !target.store.carries_content() {
            continue;
        }
        let mut cursor: Option<String> = None;
        loop {
            let page = target.store.list(&prefix, cursor.as_deref(), 1000)?;
            // Empty advancing pages are still untrusted work. Charge at least
            // one unit so a store cannot keep a query alive indefinitely.
            listed = listed.saturating_add(page.entries.len().max(1));
            if listed > AUDIT_QUERY_MAX_SEGMENTS {
                return Err(cipherfs::core::Error::InvalidConfig(
                    "Audit query segment verification budget exceeded".into(),
                )
                .into());
            }
            for entry in page.entries {
                let name = ObjectName::parse_checked(&entry.name)?;
                let ObjectName::AuditSegment { len, .. } = name else {
                    return Err(cipherfs::core::Error::Corrupted(
                        "Non-audit object in audit namespace".into(),
                    )
                    .into());
                };
                if objects.contains_key(&name) || pending.contains_key(&name) {
                    continue;
                }
                named_length_bytes = named_length_bytes.saturating_add(len);
                if named_length_bytes > AUDIT_QUERY_MAX_BYTES {
                    return Err(cipherfs::core::Error::InvalidConfig(
                        "Audit query ciphertext budget exceeded".into(),
                    )
                    .into());
                }
                pending.insert(name, index);
            }
            match page.next_after {
                Some(next) if cursor.as_ref().is_none_or(|old| next > *old) => cursor = Some(next),
                Some(_) => {
                    return Err(cipherfs::core::Error::Corrupted(
                        "Audit listing cursor did not advance".into(),
                    )
                    .into());
                }
                None => break,
            }
        }
    }
    for (name, index) in pending {
        match stores[index].store.get(&name)? {
            Fetch::Found(bytes) => add(&mut objects, &mut length_bytes, name, bytes)?,
            Fetch::NotArrived => return Err(cipherfs::core::Error::ContentUnavailable.into()),
        }
    }
    Ok(vault.query_audit_objects(query, objects.into_values().collect())?)
}

/// One explicitly requested audit-retention collection round. Provider delete
/// acknowledgments do not promise released physical space or removed object versions.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AuditCleanupReport {
    /// Authenticated objects examined during observation and prefix collection.
    pub examined_segments_count: u64,
    /// Deletes positively acknowledged by the supplied backend credentials.
    pub acknowledged_deletions_count: u64,
    /// Immutable object lengths covered by those acknowledgments.
    pub acknowledged_length_bytes: u64,
    /// Examined objects retained during this round.
    pub retained_segments_count: u64,
    /// The bounded observation sweep reached the current listing end.
    pub scan_cycle_completed: bool,
}
/// Independent `a/` cleanup, never invoked by ordinary content/index GC. The
/// caller supplies an explicitly selected configured transport; backend delete
/// permission is authoritative. Every observed object waits a full local
/// retention interval even when the author stamped an old time.
pub fn cleanup_audit(
    vault: &Vault,
    store: &dyn ObjectStore,
    store_id: StoreId,
    device: cipherfs::core::DeviceId,
    limit_count: usize,
) -> Result<AuditCleanupReport, SyncEngineError> {
    use cipherfs::core::audit::{AUDIT_QUERY_MAX_BYTES, AuditChain, VerifiedAuditSegment};
    use std::collections::BTreeSet;
    if !(1..=128).contains(&limit_count) || !store.carries_content() {
        return Err(cipherfs::core::Error::InvalidConfig(
            "Invalid audit cleanup batch or transport".into(),
        )
        .into());
    }
    let mut transport_failure = None;
    let result = vault.with_audit_cleanup(|session| {
        let transport = |result: crate::sync::ObjectStoreResult<_>| result.map_err(|error| {
            cipherfs::core::Error::NetworkError(match error { crate::sync::ObjectStoreError::Io(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied => "Audit cleanup requires delete permission", _ => "Audit cleanup transport unavailable" }.into())
        });
        let descriptor = store.read_descriptor().map_err(|_| cipherfs::core::Error::PermissionDenied("Audit cleanup requires a readable store descriptor".into()))?
            .ok_or(cipherfs::core::Error::ContentUnavailable)?;
        let descriptor = cipherfs::core::format::store_descriptor::StoreDescriptor::parse(&descriptor)?;
        if descriptor.vault_id != vault.vault_id()? { return Err(cipherfs::core::Error::PermissionDenied("Audit cleanup store belongs to another vault".into())); }
        let marker = ObjectName::Store(store_id);
        if !matches!(transport(store.get(&marker))?, Fetch::Found(bytes) if bytes.is_empty()) {
            return Err(cipherfs::core::Error::PermissionDenied(
                "Audit cleanup store identity is not confirmed".into(),
            ));
        }
        let prefix = ObjectName::device_audit_prefix(&device);
        let mut total_bytes = 0u64;
        let mut examined = BTreeSet::new();
        let mut fetch_page = |after: Option<&str>| -> cipherfs::core::Result<(Vec<VerifiedAuditSegment>, Option<String>)> {
            let page = store.list(&prefix, after, limit_count).map_err(|_| cipherfs::core::Error::NetworkError("Audit cleanup listing unavailable".into()))?;
            if page.entries.len() > limit_count || page.next_after.as_deref().is_some_and(|next| after.is_some_and(|old| next <= old)) {
                return Err(cipherfs::core::Error::Corrupted("Invalid audit cleanup listing page".into()));
            }
            let mut verified = Vec::new();
            for entry in page.entries {
                let name = ObjectName::parse_checked(&entry.name)?;
                if !matches!(name, ObjectName::AuditSegment { device: author, .. } if author == device) || after.is_some_and(|old| entry.name.as_str() <= old) { return Err(cipherfs::core::Error::Corrupted("Audit cleanup listing identity mismatch".into())); }
                let bytes = match store.get(&name).map_err(|_| cipherfs::core::Error::NetworkError("Audit cleanup read unavailable".into()))? { Fetch::Found(bytes) => bytes, Fetch::NotArrived => return Err(cipherfs::core::Error::ContentUnavailable) };
                total_bytes = total_bytes.checked_add(bytes.len() as u64).ok_or(cipherfs::core::Error::StorageFull)?;
                if total_bytes > AUDIT_QUERY_MAX_BYTES { return Err(cipherfs::core::Error::InvalidConfig("Audit cleanup verification byte budget exceeded".into())); }
                let object = vault.verify_audit_segment(&bytes)?;
                if object.object_name() != name { return Err(cipherfs::core::Error::Corrupted("Audit cleanup object differs from its listed identity".into())); }
                examined.insert(name);
                verified.push(object);
            }
            verified.sort_by_key(|o| o.segment().header.seq);
            if let Some(first) = verified.first() {
                let mut chain = AuditChain::retained_suffix(first, 1_000_000)?;
                for object in &verified { chain.accept_verified(object.clone())?; }
            }
            Ok((verified, page.next_after))
        };
        let after = session.scan_cursor(store_id, device)?;
        let (observed, next) = fetch_page(after.as_deref())?;
        for object in &observed { session.observe(object, store_id)?; }
        session.advance_scan(store_id, device, next.clone())?;
        let earliest = if after.is_none() { observed } else { fetch_page(None)?.0 };
        // Observe the whole bounded prefix before deleting any part of it.
        for object in &earliest { session.observe(object, store_id)?; }
        let mut report = AuditCleanupReport { examined_segments_count: examined.len() as u64, scan_cycle_completed: next.is_none(), ..AuditCleanupReport::default() };
        for object in earliest {
            let length_bytes = object.object_name().expected_content().map_or(0, |(_, len)| len);
            if !session.delete_if_eligible(&object, store_id, |name| {
                store.delete(name).map_err(|error| {
                    let denied = matches!(&error, crate::sync::ObjectStoreError::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied) || matches!(&error, crate::sync::ObjectStoreError::HttpStatus { status_code: 401 | 403 });
                    transport_failure = Some(error);
                    if denied { cipherfs::core::Error::PermissionDenied("Audit cleanup requires delete permission".into()) } else { cipherfs::core::Error::NetworkError("Audit cleanup delete unavailable".into()) }
                })
            })? { break; }
            report.acknowledged_deletions_count += 1;
            report.acknowledged_length_bytes += length_bytes;
        }
        report.retained_segments_count = report.examined_segments_count.saturating_sub(report.acknowledged_deletions_count);
        Ok(report)
    });
    match result {
        Err(error @ cipherfs::core::Error::AuditUnavailable(_)) => Err(error.into()),
        Err(error) => match transport_failure {
            Some(transport) => Err(transport.into()),
            None => Err(error.into()),
        },
        Ok(report) => Ok(report),
    }
}
