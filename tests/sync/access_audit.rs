//! Audit objects use their own namespace, publication acknowledgments and epoch keys.
use cipherfs::core::audit::{
    AuditConfig, AuditEntryPoint, AuditEventKind, AuditMode, AuditSegment,
};
use cipherfs::core::{
    Vault,
    storage::{StoreConfig, StoreLocation},
};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
};
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn audit_query_bounds_empty_advancing_store_pages() -> TestResult {
    use cipherfs::sync::{ObjectName, ObjectPage, ObjectStoreResult, PutResult, StoreTarget};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct EmptyPages(Arc<AtomicUsize>);
    impl ObjectStore for EmptyPages {
        fn limits(&self) -> ObjectStoreLimits {
            ObjectStoreLimits::default()
        }
        fn put(&self, _: &ObjectName, _: &mut dyn std::io::Read) -> ObjectStoreResult<PutResult> {
            unreachable!("query cannot write")
        }
        fn get(&self, _: &ObjectName) -> ObjectStoreResult<Fetch> {
            unreachable!("empty page cannot fetch an object")
        }
        fn list(&self, _: &str, _: Option<&str>, _: usize) -> ObjectStoreResult<ObjectPage> {
            let page = self.0.fetch_add(1, Ordering::SeqCst);
            assert!(
                page <= cipherfs::core::audit::AUDIT_QUERY_MAX_SEGMENTS,
                "query must stop despite monotonically advancing cursors"
            );
            Ok(ObjectPage {
                entries: Vec::new(),
                next_after: Some(format!("{page:016x}")),
            })
        }
        fn delete(&self, _: &ObjectName) -> ObjectStoreResult<()> {
            unreachable!("query cannot delete")
        }
    }
    let tmp = tempfile::tempdir()?;
    let vault = Vault::create(tmp.path().join("v"), "pw")?;
    let count = Arc::new(AtomicUsize::new(0));
    let stores = [StoreTarget {
        creation_layout: None,
        name: "empty-forward-pages".into(),
        store: Arc::new(EmptyPages(count.clone())),
    }];
    let query = cipherfs::core::audit::AuditQuery {
        device_id: Some(vault.device_id()?),
        file_id: None,
        from_epoch_ms: None,
        through_epoch_ms: None,
        result: None,
        limit_count: 100,
    };
    assert!(cipherfs::sync::audit::query_audit(&vault, &stores, query).is_err());
    assert_eq!(
        count.load(Ordering::SeqCst),
        cipherfs::core::audit::AUDIT_QUERY_MAX_SEGMENTS + 1
    );
    vault.close()?;
    Ok(())
}
/// A long stream exhausts its explicit budget while listing, before any body fetch.
#[test]
fn audit_query_budget_fails_before_fetching_a_long_stream() -> TestResult {
    use cipherfs::sync::{ObjectName, ObjectPage, ObjectStoreResult, PutResult, StoreTarget};
    use std::sync::Arc;
    struct LongStream {
        device: cipherfs::core::DeviceId,
        len: u64,
    }
    impl ObjectStore for LongStream {
        fn limits(&self) -> ObjectStoreLimits {
            ObjectStoreLimits::default()
        }
        fn put(&self, _: &ObjectName, _: &mut dyn std::io::Read) -> ObjectStoreResult<PutResult> {
            unreachable!("query cannot write")
        }
        fn get(&self, _: &ObjectName) -> ObjectStoreResult<Fetch> {
            unreachable!("an exhausted listing budget fetches no body")
        }
        fn list(
            &self,
            _: &str,
            after: Option<&str>,
            limit: usize,
        ) -> ObjectStoreResult<ObjectPage> {
            let first = after.map_or(1, |after| {
                after
                    .rsplit('/')
                    .next()
                    .and_then(|leaf| u64::from_str_radix(&leaf[..16], 16).ok())
                    .unwrap_or(0)
                    + 1
            });
            let entries: Vec<_> = (first..first + limit as u64)
                .map(|seq| cipherfs::sync::ObjectEntry {
                    name: ObjectName::AuditSegment {
                        device: self.device,
                        seq,
                        hash: [7; 32],
                        len: self.len,
                    }
                    .to_string(),
                    size_bytes: self.len,
                })
                .collect();
            let next_after = entries.last().map(|e| e.name.clone());
            Ok(ObjectPage {
                entries,
                next_after,
            })
        }
        fn delete(&self, _: &ObjectName) -> ObjectStoreResult<()> {
            unreachable!("query cannot delete")
        }
    }
    let tmp = tempfile::tempdir()?;
    let vault = Vault::create(tmp.path().join("v"), "pw")?;
    let device = vault.device_id()?;
    for (len, budget) in [(1024, "segment"), (1024 * 1024, "ciphertext")] {
        let stores = [StoreTarget {
            creation_layout: None,
            name: "long-stream".into(),
            store: Arc::new(LongStream { device, len }),
        }];
        let query = cipherfs::core::audit::AuditQuery {
            device_id: Some(device),
            file_id: None,
            from_epoch_ms: None,
            through_epoch_ms: None,
            result: None,
            limit_count: 100,
        };
        let error = cipherfs::sync::audit::query_audit(&vault, &stores, query)
            .expect_err("budget exhaustion is an error")
            .to_string();
        assert!(error.contains(budget), "{error}");
    }
    vault.close()?;
    Ok(())
}
#[test]
fn all_configured_stores_confirm_audit_before_spool_removal_and_gc_does_not_touch_it() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let vault = Vault::create(tmp.path().join("v"), "pw")?;
    let a_path = tmp.path().join("a");
    let b_path = tmp.path().join("b");
    std::fs::create_dir(&a_path)?;
    std::fs::create_dir(&b_path)?;
    let a = DirectoryObjectStore::open(&a_path, ObjectStoreLimits::default())?;
    let b = DirectoryObjectStore::open(&b_path, ObjectStoreLimits::default())?;
    let a_id = VaultSyncEngine::new(&vault, &a).store_id()?;
    let b_id = VaultSyncEngine::new(&vault, &b).store_id()?;
    vault.add_store(StoreConfig::new(
        a_id,
        StoreLocation::Directory {
            path: a_path,
            cloud_folder: false,
        },
    ))?;
    vault.add_store(StoreConfig::new(
        b_id,
        StoreLocation::Directory {
            path: b_path,
            cloud_folder: false,
        },
    ))?;
    let mut config = AuditConfig::default();
    config
        .mode_overrides
        .insert(AuditEntryPoint::Core, AuditMode::Required);
    vault.set_audit_config(config)?;
    vault.write_file("PRIVATE_PATH_CANARY", b"PRIVATE_BODY_CANARY")?;
    vault.flush_audit()?;
    let before = vault.pending_audit_objects(128)?;
    assert!(!before.is_empty());
    let a_report = cipherfs::sync::audit::publish_audit_objects(&vault, &a, a_id)?;
    assert!(a_report.acknowledged_segments_count > 0);
    assert_eq!(vault.pending_audit_objects(128)?, before);
    assert_eq!(vault.audit_status()?.last_published_segment_sequence, 0);
    let b_report = cipherfs::sync::audit::publish_audit_objects(&vault, &b, b_id)?;
    assert!(b_report.acknowledged_segments_count > 0);
    assert!(vault.pending_audit_objects(128)?.is_empty());
    assert!(vault.audit_status()?.last_published_segment_sequence > 0);
    let own = vault.device_id()?;
    let mut has_commit = false;
    for (name, bytes) in &before {
        assert_eq!(a.get(name)?, Fetch::Found(bytes.clone()));
        assert_eq!(b.get(name)?, Fetch::Found(bytes.clone()));
        let decoded = vault.decode_audit_segment(bytes)?;
        assert!(decoded.events.iter().all(|e| e.actor.device == own));
        has_commit |= decoded
            .events
            .iter()
            .any(|e| e.event_kind == AuditEventKind::OperationCommitted);
        assert_eq!(AuditSegment::object_name(bytes)?, *name);
    }
    assert!(has_commit);
    VaultSyncEngine::new(&vault, &a).synchronize()?;
    for (name, bytes) in before {
        assert_eq!(a.get(&name)?, Fetch::Found(bytes));
    }
    vault.close()?;
    Ok(())
}

#[test]
fn audit_retention_waits_a_full_observed_interval_protects_spool_and_requires_delete_rights()
-> TestResult {
    use cipherfs::core::{Clock, index::retirement::DAY_MS};
    use cipherfs::sync::{
        ObjectName, ObjectPage, ObjectStoreError, ObjectStoreResult, PutResult,
        audit::{cleanup_audit, publish_audit_objects},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    struct At(AtomicU64);
    impl Clock for At {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    struct WriteOnly<'a>(&'a DirectoryObjectStore, AtomicU64);
    impl ObjectStore for WriteOnly<'_> {
        fn limits(&self) -> ObjectStoreLimits {
            self.0.limits()
        }
        fn put(
            &self,
            name: &ObjectName,
            body: &mut dyn std::io::Read,
        ) -> ObjectStoreResult<PutResult> {
            self.0.put(name, body)
        }
        fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
            self.0.get(name)
        }
        fn list(
            &self,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> ObjectStoreResult<ObjectPage> {
            self.0.list(prefix, after, limit)
        }
        fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
            self.0.read_descriptor()
        }
        fn delete(&self, _: &ObjectName) -> ObjectStoreResult<()> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Err(ObjectStoreError::HttpStatus { status_code: 403 })
        }
    }
    let tmp = tempfile::tempdir()?;
    let clock = Arc::new(At(AtomicU64::new(1_000_000)));
    let vault = Vault::create_with_clock(tmp.path().join("v"), "pw", clock.clone())?;
    let mut stores = Vec::new();
    for label in ["a", "b"] {
        let path = tmp.path().join(label);
        std::fs::create_dir(&path)?;
        let store = DirectoryObjectStore::open(&path, ObjectStoreLimits::default())?;
        let id = VaultSyncEngine::new(&vault, &store).store_id()?;
        vault.add_store(StoreConfig::new(
            id,
            StoreLocation::Directory {
                path,
                cloud_folder: false,
            },
        ))?;
        stores.push((id, store));
    }
    let mut config = AuditConfig {
        audit_retention_ms: cipherfs::core::DAY_MS,
        ..AuditConfig::default()
    };
    config
        .mode_overrides
        .insert(AuditEntryPoint::Core, AuditMode::Required);
    vault.set_audit_config(config)?;
    vault.write_file(
        "PRIVATE_RETENTION_PATH_CANARY",
        b"PRIVATE_RETENTION_BODY_CANARY",
    )?;
    let device = vault.device_id()?;
    vault.flush_audit()?;
    let original = vault.pending_audit_objects(128)?;
    assert!(!original.is_empty());
    publish_audit_objects(&vault, &stores[0].1, stores[0].0)?;
    clock.0.fetch_add(2 * DAY_MS, Ordering::SeqCst);
    assert_eq!(
        cleanup_audit(&vault, &stores[0].1, stores[0].0, device, 128)?.acknowledged_deletions_count,
        0
    );
    for (name, bytes) in &original {
        assert_eq!(stores[0].1.get(name)?, Fetch::Found(bytes.clone()));
    }
    publish_audit_objects(&vault, &stores[1].1, stores[1].0)?;
    // The author's old timestamp is insufficient: first local observation starts a new minimum.
    assert_eq!(
        cleanup_audit(&vault, &stores[0].1, stores[0].0, device, 128)?.acknowledged_deletions_count,
        0
    );
    clock.0.fetch_add(DAY_MS - 1, Ordering::SeqCst);
    assert_eq!(
        cleanup_audit(&vault, &stores[0].1, stores[0].0, device, 128)?.acknowledged_deletions_count,
        0
    );
    clock.0.fetch_add(1, Ordering::SeqCst);
    let writer = WriteOnly(&stores[0].1, AtomicU64::new(0));
    assert!(cleanup_audit(&vault, &writer, stores[0].0, device, 128).is_err());
    assert!(writer.1.load(Ordering::SeqCst) > 0);
    for (name, bytes) in &original {
        assert_eq!(stores[0].1.get(name)?, Fetch::Found(bytes.clone()));
    }
    let report = cleanup_audit(&vault, &stores[0].1, stores[0].0, device, 128)?;
    assert_eq!(report.acknowledged_deletions_count, original.len() as u64);
    for (name, bytes) in &original {
        assert_eq!(stores[0].1.get(name)?, Fetch::NotArrived);
        assert_eq!(stores[1].1.get(name)?, Fetch::Found(bytes.clone()));
    }
    // Cleanup management is independently logged; no file name, body or backend error text appears.
    let mut events = Vec::new();
    for (_, bytes) in vault.local_audit_query_objects()? {
        events.extend(vault.decode_audit_segment(&bytes)?.events);
    }
    assert!(events.iter().any(|e| e.operation
        == cipherfs::core::audit::AuditOperation::AuditCleanup
        && e.result_count == Some(report.acknowledged_deletions_count)));
    assert!(!serde_json::to_string(&events)?.contains("CANARY"));
    vault.close()?;
    Ok(())
}
