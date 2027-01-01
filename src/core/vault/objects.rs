//! Raw binary keys share authenticated versions and content storage with PATH.

use super::*;
use crate::core::index::{NamespaceKind, ObjectIdentity};

/// Maximum plaintext body for the default single-unit object profile.
pub const MAX_OBJECT_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// Current object identity, content metadata and unresolved heads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectInfo {
    /// Exact raw key, without normalization or path interpretation.
    pub key: Vec<u8>,
    /// Stable identity derived from the vault's master key and raw key.
    pub file: FileId,
    /// Selected immutable version.
    pub version: VersionId,
    /// Complete plaintext body length in bytes.
    pub size_bytes: u64,
    /// Stored content type; objects up to 16 MiB retain octet-stream.
    pub content_type: String,
    /// Signed modification time in Unix epoch nanoseconds.
    pub mtime_ns: i64,
    /// Selected head first, followed by unresolved concurrent heads.
    pub heads: Vec<VersionId>,
}

pub(super) fn object_state(
    tx: &impl TxRead,
    file: FileId,
    identity: &ObjectIdentity,
) -> Result<Option<FileState>> {
    let Some(state) = tx.file_state(&file)? else {
        return Ok(None);
    };
    let current = tx
        .version(&state.current)?
        .ok_or_else(|| Error::Corrupted("Object current version is missing".into()))?;
    if current.record.identity.object_key != identity.object_key {
        return Err(Error::Corrupted("Object identity hash collision".into()));
    }
    if state.namespace_kind != NamespaceKind::Object {
        return Err(Error::AlreadyExists(
            "Raw key belongs to the PATH namespace".into(),
        ));
    }
    Ok(Some(state))
}

impl VaultInner {
    pub(super) fn object_file_id(&self, identity: &ObjectIdentity) -> Result<FileId> {
        self.db
            .object_identity_key()
            .ok_or_else(|| Error::Corrupted("Object identity key is unavailable".into()))?
            .file_id(identity)
    }
}

fn object_info(tx: &impl TxRead, file: FileId, state: &FileState) -> Result<ObjectInfo> {
    let current = tx
        .version(&state.current)?
        .ok_or_else(|| Error::Corrupted("Object current version is missing".into()))?;
    let body = current
        .record
        .content()
        .ok_or_else(|| Error::Corrupted("Live object has no byte content".into()))?;
    let heads = apply::ordered_heads(tx, &state.heads)?
        .into_iter()
        .map(|v| v.record.id)
        .collect();
    Ok(ObjectInfo {
        key: current.record.identity.object_key.clone(),
        file,
        version: current.record.id,
        size_bytes: body.size,
        content_type: body.content_type.clone(),
        mtime_ns: body.mtime_ns,
        heads,
    })
}

impl Vault {
    /// Publish a raw-key object; up to 16 MiB uses one unit without sniffing.
    /// Every call creates a new version, including repeated identical bodies.
    pub fn put_object(&self, key: &[u8], data: &[u8]) -> Result<WriteReceipt> {
        let _admission = self.writes.admit()?;
        let staged = self
            .prepare_object_write(key)?
            .with_in_memory_body(data.len());
        self.commit_write_receipt(staged.read_from_reader(std::io::Cursor::new(data))?)
    }

    /// Consume a reader outside the vault lock and publish at EOF.
    /// Bodies larger than 16 MiB automatically stream into multiple units.
    pub fn put_object_from_reader<R: std::io::Read>(
        &self,
        key: &[u8],
        reader: R,
    ) -> Result<WriteReceipt> {
        self.put_object_from_reader_with_size_hint(key, reader, None)
    }

    /// Stream an object with an advisory length; `None` uses the active write options.
    /// The actual body length is always established by reading through EOF.
    pub fn put_object_from_reader_with_size_hint<R: std::io::Read>(
        &self,
        key: &[u8],
        reader: R,
        size_hint_bytes: Option<u64>,
    ) -> Result<WriteReceipt> {
        let _admission = self.writes.admit()?;
        let mut staged = self.prepare_object_write(key)?;
        if size_hint_bytes.is_some() {
            staged = staged.with_size_hint_bytes(size_hint_bytes);
        }
        let staged = staged.read_from_reader(reader)?;
        self.commit_write_receipt(staged)
    }

    /// Read the selected object body into memory, fetching missing units on demand.
    pub fn get_object(&self, key: &[u8]) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.get_object_to_writer(key, &mut bytes)?;
        Ok(bytes)
    }

    /// Stream a pinned object snapshot to a writer after authenticating each unit.
    pub fn get_object_to_writer<W: std::io::Write>(&self, key: &[u8], writer: W) -> Result<u64> {
        self.read_object_selected_to_writer(key, None, writer)
    }

    /// Read an object range clipped at EOF without loading the complete body.
    pub fn get_object_range(
        &self,
        key: &[u8],
        offset_bytes: u64,
        length_bytes: u64,
    ) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.get_object_range_to_writer(key, offset_bytes, length_bytes, &mut bytes)?;
        Ok(bytes)
    }

    /// Authenticate and stream only the units intersecting an object range.
    pub fn get_object_range_to_writer<W: std::io::Write>(
        &self,
        key: &[u8],
        offset_bytes: u64,
        length_bytes: u64,
        writer: W,
    ) -> Result<u64> {
        self.read_object_selected_to_writer(key, Some((offset_bytes, length_bytes)), writer)
    }

    fn read_object_selected_to_writer<W: std::io::Write>(
        &self,
        key: &[u8],
        range: Option<(u64, u64)>,
        mut writer: W,
    ) -> Result<u64> {
        let identity = ObjectIdentity::object(key)?;
        self.audited(crate::core::audit::AuditOperation::Read, || {
            let snapshot = {
                let mut inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                let file = inner.object_file_id(&identity)?;
                let state = object_state(&tx, file, &identity)?
                    .filter(|s| !s.deleted)
                    .ok_or_else(|| Error::NotFound("Object key".into()))?;
                let version = tx
                    .version(&state.current)?
                    .ok_or_else(|| Error::Corrupted("Object version is missing".into()))?;
                let body = version
                    .record
                    .content()
                    .ok_or_else(|| Error::Corrupted("Object content is missing".into()))?
                    .clone();
                crate::core::audit::scope::observe(
                    Some(file),
                    Some(version.record.id),
                    None,
                    Some(body.size),
                );
                drop(tx);
                handles::capture_read_snapshot_locked(&mut inner, &self.inner, &body)?
            };
            let (offset_bytes, length_bytes) = range.unwrap_or((0, snapshot.size_bytes()));
            snapshot.read_range_to_writer(offset_bytes, length_bytes, &mut writer)
        })
    }

    /// Inspect the live object without fetching its body.
    pub fn head_object(&self, key: &[u8]) -> Result<ObjectInfo> {
        let identity = ObjectIdentity::object(key)?;
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let file = inner.object_file_id(&identity)?;
        let state = object_state(&tx, file, &identity)?
            .filter(|s| !s.deleted)
            .ok_or_else(|| Error::NotFound("Object key".into()))?;
        object_info(&tx, file, &state)
    }

    /// Tombstone all observed heads; a later PUT keeps the same FileId and key.
    pub fn delete_object(&self, key: &[u8]) -> Result<WriteReceipt> {
        let identity = ObjectIdentity::object(key)?;
        self.audited(crate::core::audit::AuditOperation::Delete, || {
            let mut inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let file = inner.object_file_id(&identity)?;
            let state = object_state(&tx, file, &identity)?
                .filter(|s| !s.deleted)
                .ok_or_else(|| Error::NotFound("Object key".into()))?;
            let record = VersionRecord::new_with_identity(
                file,
                super::bounded_parents(&tx, state.heads)?,
                String::new(),
                VersionBody::FileTombstone,
                identity,
            )?;
            let version = record.id;
            drop(tx);
            inner.commit(vec![IndexRecord::Version(record)])?;
            Ok(WriteReceipt {
                file,
                version,
                local_only: false,
            })
        })
    }

    /// List live objects in FileId hash order; this is a complete in-memory view.
    pub fn list_objects(&self) -> Result<Vec<ObjectInfo>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        tx.all_file_states()?
            .into_iter()
            .filter(|(_, s)| s.namespace_kind == NamespaceKind::Object && !s.deleted)
            .map(|(key, state)| {
                object_info(
                    &tx,
                    FileId(crate::core::helpers::try_bytes_into(&key)?),
                    &state,
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedClock(u64);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn object_and_path_with_equal_raw_keys_remain_independent() {
        for object_first in [false, true] {
            for directory in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let base = 2_000_000_000_000;
                let a = Vault::create_with_clock(
                    root.path().join("a"),
                    "pw",
                    Arc::new(FixedClock(base)),
                )
                .unwrap();
                let pending = super::super::PendingDevice::new("kind peer").unwrap();
                let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
                let b = pending
                    .complete(
                        root.path().join("b"),
                        "pw",
                        &bundle,
                        crate::core::LogicalArtifactLimits::default(),
                    )
                    .unwrap();
                a.lock_inner().unwrap().clock = Arc::new(FixedClock(base + 1000));
                b.lock_inner().unwrap().clock =
                    Arc::new(FixedClock(base + if object_first { 500 } else { 1500 }));
                if directory {
                    a.create_directory("kind-path").unwrap();
                } else {
                    a.write_file("kind-path", b"PATH root").unwrap();
                }
                a.flush_pending_records().unwrap();
                let (file, identity) = {
                    let inner = a.lock_inner().unwrap();
                    let tx = inner.db.read().unwrap();
                    let state = tx
                        .all_file_states()
                        .unwrap()
                        .into_iter()
                        .find(|(_, s)| s.path == "kind-path")
                        .unwrap();
                    let file = FileId(crate::core::helpers::try_bytes_into(&state.0).unwrap());
                    (file, path_identity(&tx, file).unwrap())
                };
                if directory {
                    a.set_attribute("kind-path", "org.example.note", b"PATH descendant")
                        .unwrap();
                } else {
                    a.write_file("kind-path", b"PATH descendant").unwrap();
                }
                a.flush_pending_records().unwrap();
                let written = b.put_object(&identity.object_key, b"OBJECT root").unwrap();
                assert_ne!(written.file, file);
                b.delete_object(&identity.object_key).unwrap();
                b.put_object(&identity.object_key, b"OBJECT descendant")
                    .unwrap();
                b.flush_pending_records().unwrap();
                // Each device initially saw a different, independently valid root.
                assert!(a.list_objects().unwrap().is_empty());
                assert_eq!(b.list_objects().unwrap().len(), 1);
                super::super::tests::exchange(&a, &b);
                for vault in [&a, &b] {
                    assert_eq!(
                        vault.get_object(&identity.object_key).unwrap(),
                        b"OBJECT descendant"
                    );
                    if directory {
                        assert_eq!(
                            vault.list("").unwrap()[0].kind,
                            super::super::EntryKind::Directory
                        );
                    } else {
                        assert_eq!(vault.read_file("kind-path").unwrap(), b"PATH descendant");
                    }
                    let inner = vault.lock_inner().unwrap();
                    let tx = inner.db.read().unwrap();
                    assert_eq!(tx.original_versions().unwrap().len(), 5);
                    drop(tx);
                    drop(inner);
                    vault.fsck(true).unwrap();
                }
                a.close().unwrap();
                b.close().unwrap();
                for name in ["a", "b"] {
                    let reopened = Vault::open(root.path().join(name), "pw").unwrap();
                    assert_eq!(reopened.list_objects().unwrap().len(), 1);
                    assert_eq!(reopened.list("").unwrap().len(), 1);
                    reopened.fsck(false).unwrap();
                }
            }
        }
    }

    #[test]
    fn missing_parent_waits_for_a_valid_root_and_anonymous_tombstones_never_create_one() {
        for anonymous_parent in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let a = Vault::create(root.path().join("a"), "pw").unwrap();
            let pending = super::super::PendingDevice::new("orphan peer").unwrap();
            let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
            let b = pending
                .complete(
                    root.path().join("b"),
                    "pw",
                    &bundle,
                    crate::core::LogicalArtifactLimits::default(),
                )
                .unwrap();
            let initial = a.put_object(b"orphan\0key", b"root body").unwrap();
            a.flush_pending_records().unwrap();
            let identity = ObjectIdentity::object(b"orphan\0key").unwrap();
            let parent = if anonymous_parent {
                let record = VersionRecord::new_with_identity(
                    initial.file,
                    vec![],
                    String::new(),
                    VersionBody::FileTombstone,
                    identity.clone(),
                )
                .unwrap();
                let id = record.id;
                b.lock_inner()
                    .unwrap()
                    .commit(vec![IndexRecord::Version(record)])
                    .unwrap();
                b.flush_pending_records().unwrap();
                id
            } else {
                initial.version
            };
            let descendant = {
                let mut inner = b.lock_inner().unwrap();
                let body = inner.new_body(inner.clock.now_ns(), false);
                let record = VersionRecord::new_with_identity(
                    initial.file,
                    vec![parent],
                    String::new(),
                    VersionBody::Content(body),
                    identity,
                )
                .unwrap();
                let id = record.id;
                inner.commit(vec![IndexRecord::Version(record)]).unwrap();
                id
            };
            b.flush_pending_records().unwrap();
            assert!(b.list_objects().unwrap().is_empty());
            assert!(matches!(
                b.head_object(b"orphan\0key"),
                Err(Error::NotFound(_))
            ));
            if anonymous_parent {
                let root_time = a
                    .lock_inner()
                    .unwrap()
                    .db
                    .read()
                    .unwrap()
                    .version(&initial.version)
                    .unwrap()
                    .unwrap()
                    .time_ms;
                b.lock_inner().unwrap().clock = Arc::new(FixedClock(root_time + 100));
                b.put_object(b"orphan\0key", b"local valid creation")
                    .unwrap();
                assert_eq!(
                    b.get_object(b"orphan\0key").unwrap(),
                    b"local valid creation"
                );
            }
            super::super::tests::exchange(&a, &b);
            for vault in [&a, &b] {
                assert_eq!(
                    vault.get_object(b"orphan\0key").unwrap(),
                    if anonymous_parent {
                        b"local valid creation".as_slice()
                    } else {
                        b"".as_slice()
                    }
                );
                let inner = vault.lock_inner().unwrap();
                let tx = inner.db.read().unwrap();
                assert_eq!(
                    tx.version(&descendant).unwrap().is_some(),
                    !anonymous_parent
                );
                assert!(
                    tx.original_versions()
                        .unwrap()
                        .iter()
                        .any(|(_, v)| v.record.id == descendant)
                );
                drop(tx);
                drop(inner);
                vault.fsck(true).unwrap();
            }
        }
    }

    #[test]
    fn deferred_duplicate_witnesses_keep_the_minimum_comparison_source() {
        let root = tempfile::tempdir().unwrap();
        let base = 2_000_000_000_000;
        let a = Vault::create_with_clock(root.path().join("a"), "pw", Arc::new(FixedClock(base)))
            .unwrap();
        let pending = super::super::PendingDevice::new("deferred witness").unwrap();
        let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
        let b = pending
            .complete(
                root.path().join("b"),
                "pw",
                &bundle,
                crate::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
        a.lock_inner().unwrap().clock = Arc::new(FixedClock(base + 400));
        let initial = a.put_object(b"late-parent", b"root").unwrap();
        a.flush_pending_records().unwrap();
        let child = {
            let inner = b.lock_inner().unwrap();
            VersionRecord::new_with_identity(
                initial.file,
                vec![initial.version],
                String::new(),
                VersionBody::Content(inner.new_body(0, false)),
                ObjectIdentity::object(b"late-parent").unwrap(),
            )
            .unwrap()
        };
        for time in [base + 300, base + 100, base + 500] {
            let mut inner = b.lock_inner().unwrap();
            inner.clock = Arc::new(FixedClock(time));
            inner
                .commit(vec![IndexRecord::Version(child.clone())])
                .unwrap();
            inner.flush_pending_records().unwrap();
        }
        assert!(b.list_objects().unwrap().is_empty());
        a.lock_inner().unwrap().clock = Arc::new(FixedClock(base + 200));
        let contender = a.put_object(b"late-parent", b"middle contender").unwrap();
        a.flush_pending_records().unwrap();
        super::super::tests::exchange(&a, &b);
        for vault in [&a, &b] {
            assert_eq!(
                vault.head_object(b"late-parent").unwrap().version,
                contender.version
            );
            let inner = vault.lock_inner().unwrap();
            let tx = inner.db.read().unwrap();
            let version = tx.version(&child.id).unwrap().unwrap();
            assert_eq!(apply::candidate(&tx, &version).unwrap().time_ms, base + 100);
            drop(tx);
            drop(inner);
            assert_eq!(
                vault.get_object(b"late-parent").unwrap(),
                b"middle contender"
            );
            vault.fsck(true).unwrap();
        }
        a.set_role(Role::Partial).unwrap();
        super::super::tests::exchange(&a, &b);
        a.close().unwrap();
        b.close().unwrap();
        for name in ["a", "b"] {
            let vault = Vault::open(root.path().join(name), "pw").unwrap();
            assert_eq!(
                vault.head_object(b"late-parent").unwrap().version,
                contender.version
            );
            assert_eq!(
                vault.get_object(b"late-parent").unwrap(),
                b"middle contender"
            );
            vault.fsck(true).unwrap();
        }
    }

    #[test]
    fn hundred_mib_objects_stream_to_two_devices_without_a_single_unit_limit() {
        use std::io::{Read, Write};

        const SIZE_BYTES: u64 = 100 * 1024 * 1024;
        struct VerifyBytes(u64);
        impl Write for VerifyBytes {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                assert!(bytes.iter().all(|byte| *byte == 0x91));
                self.0 += bytes.len() as u64;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let pending = super::super::PendingDevice::new("large object peer").unwrap();
        let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
        let b = pending
            .complete(
                root.path().join("b"),
                "pw",
                &bundle,
                crate::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
        let key = b"\0large/object/../raw";
        let receipt = a
            .put_object_from_reader(key, std::io::repeat(0x91).take(SIZE_BYTES))
            .unwrap();
        {
            let inner = a.lock_inner().unwrap();
            let version = inner
                .db
                .read()
                .unwrap()
                .version(&receipt.version)
                .unwrap()
                .unwrap();
            let body = version.record.content().unwrap();
            assert!(body.units.len() > 1);
            assert!(
                body.units
                    .iter()
                    .all(|unit| u64::from(unit.plain_len) <= MAX_OBJECT_BODY_BYTES)
            );
        }
        super::super::tests::exchange(&a, &b);
        for vault in [&a, &b] {
            let info = vault.head_object(key).unwrap();
            assert_eq!(info.size_bytes, SIZE_BYTES);
            assert_eq!(info.file, receipt.file);
            assert_eq!(info.version, receipt.version);
            let mut full = VerifyBytes(0);
            assert_eq!(
                vault.get_object_to_writer(key, &mut full).unwrap(),
                SIZE_BYTES
            );
            assert_eq!(full.0, SIZE_BYTES);
            let mut range = VerifyBytes(0);
            assert_eq!(
                vault
                    .get_object_range_to_writer(key, SIZE_BYTES / 2 - 17, 1024 * 1024, &mut range)
                    .unwrap(),
                1024 * 1024
            );
            assert_eq!(range.0, 1024 * 1024);
            assert_eq!(vault.fsck(true).unwrap().staged_reference_count, 0);
        }
    }

    #[test]
    fn object_probe_boundary_and_reader_failure_keep_atomic_publication() {
        use std::io::{self, Read};
        struct Failure;
        impl Read for Failure {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("object source interrupted"))
            }
        }
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path().join("v"), "pw").unwrap();
        // An incorrect small hint cannot turn an actual larger body into one unit.
        let receipt = vault
            .put_object_from_reader_with_size_hint(
                b"key",
                io::repeat(0x91).take(MAX_OBJECT_BODY_BYTES + 1),
                Some(1),
            )
            .unwrap();
        let unit_count = {
            let inner = vault.lock_inner().unwrap();
            let tx = inner.db.read().unwrap();
            tx.version(&receipt.version)
                .unwrap()
                .unwrap()
                .record
                .content()
                .unwrap()
                .units
                .len()
        };
        assert!(unit_count > 1);
        assert_eq!(
            vault.head_object(b"key").unwrap().size_bytes,
            MAX_OBJECT_BODY_BYTES + 1
        );
        vault.flush_pending_records().unwrap();
        let error = vault
            .put_object_from_reader(
                b"key",
                io::repeat(0x92).take(20 * 1024 * 1024).chain(Failure),
            )
            .unwrap_err();
        assert!(
            matches!(error, Error::Io(ref source) if source.to_string() == "object source interrupted"),
            "{error:?}"
        );
        assert_eq!(vault.head_object(b"key").unwrap().version, receipt.version);
        assert_eq!(
            vault
                .get_object_range(b"key", MAX_OBJECT_BODY_BYTES, 20)
                .unwrap(),
            vec![0x91]
        );
        assert!(
            vault
                .get_object_range(b"key", u64::MAX, 0)
                .unwrap()
                .is_empty()
        );
        let report = vault.fsck(true).unwrap();
        assert_eq!(report.staged_reference_count, 0);
        assert_eq!(report.pending_record_count, 0);
    }

    #[test]
    fn object_profile_is_one_unit_without_sniffing_or_path_rows() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path().join("v"), "pw").unwrap();
        // A PNG signature must remain ordinary object bytes, without derived attributes.
        let mut bytes = vec![0; MAX_OBJECT_BODY_BYTES as usize];
        bytes[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        let receipt = vault.put_object(b"binary\0/key", &bytes).unwrap();
        let inner = vault.lock_inner().unwrap();
        let tx = inner.db.read().unwrap();
        let version = tx.version(&receipt.version).unwrap().unwrap();
        let body = version.record.content().unwrap();
        assert_eq!(body.units.len(), 1);
        assert_eq!(u64::from(body.units[0].plain_len), MAX_OBJECT_BODY_BYTES);
        assert_eq!(body.content_type, crate::core::attributes::OCTET_STREAM);
        assert!(body.attributes.is_empty());
        assert!(tx.all_paths().unwrap().is_empty());
        drop(tx);
        drop(inner);
        assert!(vault.list_trash("").unwrap().is_empty());
        assert_eq!(vault.get_object(b"binary\0/key").unwrap(), bytes);
        assert!(matches!(
            vault.open_file_id_handle(&receipt.file),
            Err(Error::NotFound(_))
        ));
    }
}
