//! Runtime write choices, independent of the layouts recorded in existing files.

use crate::core::{Error, Result, chunking::ChunkingStrategy, crypto::EncryptionAlgorithm};

/// Maximum plaintext size of one authenticated unit in the current file format.
pub(in crate::core) const FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES: usize = 16 * 1024 * 1024;

/// Writer-only record ceiling, shared by immediate and deferred publication.
/// A version names its units through a manifest, so its record stays small
/// whatever the file's length.
pub const CONTENT_RECORD_MAX_BYTES: usize = 8_388_608;

/// Most units one file holds (N × M, 2^28).
pub const CONTENT_MAX_UNITS: usize = crate::core::index::manifest::MAX_FILE_UNITS;

/// Counts a file's units against the writer's limit.
pub(super) struct ContentUnitBudget {
    unit_count: usize,
    max_units: usize,
}

impl ContentUnitBudget {
    pub(super) fn new(max_units: usize) -> Self {
        Self {
            unit_count: 0,
            max_units,
        }
    }

    pub(super) fn push(&mut self, _unit: &crate::core::index::UnitRef) -> Result<()> {
        self.unit_count += 1;
        if self.unit_count > self.max_units {
            return Err(content_unit_limit_error(self.unit_count, self.max_units));
        }
        Ok(())
    }
}

fn content_unit_limit_error(unit_count: usize, max_units: usize) -> Error {
    Error::InvalidConfig(format!(
        "Content with {unit_count} units exceeds the limit of {max_units} units; \
         write it with a larger unit size"
    ))
}

pub(super) fn default_growth_requires_compaction(error: &Error, unit_size_bytes: usize) -> bool {
    unit_size_bytes == StoragePolicy::default().mutation_unit_size_bytes
        && matches!(error, Error::InvalidConfig(message) if message.starts_with("Content with "))
}

pub(super) fn validate_content_records(
    records: &[crate::core::index::IndexRecord],
    device: crate::core::index::DeviceId,
    max_units: usize,
) -> Result<()> {
    for record in records {
        if let crate::core::index::IndexRecord::Version(version) = record {
            if let Some(body) = version.content() {
                if body.units.len() > max_units {
                    return Err(content_unit_limit_error(body.units.len(), max_units));
                }
                let encoded = crate::core::index::encode_record_body(record, device)?;
                let commit = crate::core::index::RecordCommit {
                    commit_time_ms: u64::MAX,
                };
                let length = crate::core::storage::pending::wire_length(&encoded, commit);
                if length > CONTENT_RECORD_MAX_BYTES as u64 {
                    return Err(Error::InvalidConfig(format!(
                        "Content record of {length} bytes exceeds \
                         content_record_max_bytes={CONTENT_RECORD_MAX_BYTES}"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Storage choices for future writes and newly generated mutation units.
///
/// Readers use each authenticated file's recorded layout and lengths. Changing
/// this policy neither migrates existing files nor changes their validity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePolicy {
    /// Maximum new unit size when range operations modify or extend a file.
    /// A handle written as one contiguous stream (from offset zero, or appended
    /// at its end) uses `VaultWriteOptions::chunking` boundaries instead.
    pub mutation_unit_size_bytes: usize,
}

impl Default for StoragePolicy {
    fn default() -> Self {
        Self {
            mutation_unit_size_bytes: 2 * 1024 * 1024,
        }
    }
}

impl StoragePolicy {
    /// Validate writer sizes against fixed format limits before any I/O.
    pub fn validate(&self) -> Result<()> {
        if !(1..=FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES).contains(&self.mutation_unit_size_bytes) {
            return Err(Error::InvalidConfig(format!(
                "mutation_unit_size_bytes must be in 1..={FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES}"
            )));
        }
        Ok(())
    }
}

/// Choices for future file writes; existing data retains its recorded algorithm.
///
/// These options are runtime writer policy. Readers use the stored algorithm,
/// layout and lengths, independently of their own active write choices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultWriteOptions {
    /// Optional advisory input length; each prepared write can override it.
    pub size_hint_bytes: Option<u64>,
    /// Most units one file may hold, 2 to the format's 2^28.
    pub content_max_units: usize,
    /// Maximum plaintext accumulated by one open description before CAS sealing.
    /// A description written as a stream may hold up to twice this while
    /// out-of-order writes (as an NFS client sends them) wait for a gap to fill.
    pub handle_dirty_max_bytes: usize,
    /// Maximum idle time before dirty handle bytes are sealed, without publishing.
    pub handle_dirty_max_age_ms: u64,
    /// Maximum ordinary-write coalescing window; zero publishes synchronously.
    pub publisher: super::pending::PublisherOptions,
    /// Remote content producer bounds and cross-round tail age.
    pub remote_packs: super::remote_packs::RemotePackOptions,
    /// Authenticated encryption algorithm for newly written content.
    pub encryption_algorithm: EncryptionAlgorithm,
    /// Local pack target and bounded range-growth policy.
    pub storage: StoragePolicy,
    /// Boundary selection for streaming full-file writes.
    pub chunking: ChunkingStrategy,
    /// In-memory budget for decrypted units reused by range reads of this
    /// unlock generation; zero disables it and a larger unit bypasses it.
    pub plaintext_unit_cache_max_bytes: usize,
}

impl Default for VaultWriteOptions {
    fn default() -> Self {
        Self {
            size_hint_bytes: None,
            content_max_units: CONTENT_MAX_UNITS,
            handle_dirty_max_bytes: 67_108_864,
            handle_dirty_max_age_ms: 2_000,
            publisher: super::pending::PublisherOptions::default(),
            remote_packs: super::remote_packs::RemotePackOptions::default(),
            encryption_algorithm: EncryptionAlgorithm::default(),
            storage: StoragePolicy::default(),
            chunking: ChunkingStrategy::default(),
            plaintext_unit_cache_max_bytes:
                super::unit_cache::DEFAULT_PLAINTEXT_UNIT_CACHE_MAX_BYTES,
        }
    }
}

impl VaultWriteOptions {
    /// Validate all writer options before changing the active policy.
    pub fn validate(&self) -> Result<()> {
        if self.handle_dirty_max_bytes == 0 || self.handle_dirty_max_age_ms == 0 {
            return Err(Error::InvalidConfig(
                "Handle dirty byte and age limits must be greater than zero".into(),
            ));
        }
        if !(2..=CONTENT_MAX_UNITS).contains(&self.content_max_units) {
            return Err(Error::InvalidConfig(format!(
                "content_max_units must be in 2..={CONTENT_MAX_UNITS}"
            )));
        }
        self.publisher.validate()?;
        self.remote_packs.validate()?;
        self.storage.validate()?;
        self.chunking.validate()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    use crate::core::index::UnitRef;

    #[test]
    fn a_file_holds_at_most_n_times_m_units() {
        assert_eq!(CONTENT_MAX_UNITS, 1 << 28);
        let unit = UnitRef {
            id: [0; 32],
            plain_len: 1,
        };
        let mut budget = ContentUnitBudget::new(3);
        for _ in 0..3 {
            budget.push(&unit).unwrap();
        }
        let error = budget.push(&unit).unwrap_err();
        assert!(error.to_string().contains("larger unit size"), "{error}");
        assert!(default_growth_requires_compaction(
            &error,
            StoragePolicy::default().mutation_unit_size_bytes
        ));
        // At the default 2 MiB mutation unit, the cap is half an exbibyte.
        let reach =
            CONTENT_MAX_UNITS as u128 * StoragePolicy::default().mutation_unit_size_bytes as u128;
        assert_eq!(reach, 1 << 49);
    }

    #[test]
    fn a_version_record_stays_small_whatever_its_unit_count() -> Result<()> {
        use crate::core::index::manifest::MANIFEST_LEAF_MAX_UNITS;
        use crate::core::index::{
            ContentBody, DeviceId, FileId, IndexRecord, SubtreeId, VersionBody, VersionRecord,
        };

        let record = |count: usize| -> Result<IndexRecord> {
            let units = (0..count)
                .map(|index| {
                    let mut id = [1; 32];
                    id[..8].copy_from_slice(&(index as u64).to_be_bytes());
                    UnitRef { id, plain_len: 7 }
                })
                .collect();
            Ok(IndexRecord::Version(VersionRecord::new(
                FileId([4; 16]),
                vec![],
                "large".into(),
                VersionBody::Content(ContentBody {
                    size: 7 * count as u64,
                    mtime_ns: 0,
                    executable: false,
                    is_symlink: false,
                    subtree: SubtreeId::ROOT,
                    units,
                    content_type: "application/octet-stream".into(),
                    attributes: vec![],
                }),
            )?))
        };
        let device = DeviceId([5; 32]);
        let size = |count| -> Result<usize> {
            Ok(
                crate::core::index::encode_record_body(&record(count)?, device)?
                    .body()
                    .len(),
            )
        };
        let two = size(2)?;
        assert_eq!(size(MANIFEST_LEAF_MAX_UNITS)?, two);
        assert_eq!(size(MANIFEST_LEAF_MAX_UNITS + 1)?, two);
        assert!(two < 256, "{two}");
        validate_content_records(
            &[record(MANIFEST_LEAF_MAX_UNITS + 1)?],
            device,
            CONTENT_MAX_UNITS,
        )?;
        assert!(validate_content_records(&[record(3)?], device, 2).is_err());
        Ok(())
    }

    /// The local transaction envelope holds every record that segment
    /// admission accepts: the largest admitted record body, with the shortest
    /// key and an empty commit time, is within the pending record bound.
    #[test]
    fn pending_envelope_holds_the_largest_admitted_record() {
        use crate::core::index::checkpoint::CONTRIBUTION_ADMISSION_MAX_BYTES as LIMIT;
        use prost::encoding::encoded_len_varint as varint;

        let field = |bytes: usize| 1 + varint(bytes as u64) + bytes;
        let stamp = field(16);
        let largest = (0..LIMIT)
            .rev()
            .find(|body| field(44) + field(field(*body) + field(stamp)) <= LIMIT)
            .unwrap_or_default();
        assert!(largest > 0);
        assert!(largest <= CONTENT_RECORD_MAX_BYTES);
        let envelope = crate::core::wire::metadata_generated::LocalPendingRecord {
            original_record: vec![1; largest],
            committed_epoch_ms: u64::MAX,
        };
        crate::core::wire::WireValue::encode_wire(&envelope).unwrap();
    }

    #[test]
    fn oversized_original_leaves_no_pending_or_published_record() -> Result<()> {
        use crate::core::index::checkpoint::CONTRIBUTION_ADMISSION_MAX_BYTES;
        use crate::core::index::{DeviceId, IndexRecord, SyncPosition};

        let root = tempfile::tempdir()?;
        let vault = crate::core::Vault::create(root.path(), "fixture-password")?;
        let before = vault.export_segments_since(&[])?;
        let pending = vault.pending_record_count()?;
        let device = vault.device_id()?;
        let record = IndexRecord::SyncPosition(SyncPosition {
            content: crate::core::index::PositionList {
                rest_at_base: false,
                entries: (1..=240_000u64)
                    .map(|index| {
                        let mut device = [1; 32];
                        device[..8].copy_from_slice(&index.to_be_bytes());
                        (DeviceId(device), 1)
                    })
                    .collect(),
            },
            stores: Vec::new(),
        });
        for segment_target_bytes in [256 * 1024, 16 * 1024 * 1024] {
            let mut options = vault.write_options()?;
            options.publisher.segment_target_bytes = segment_target_bytes;
            vault.set_write_options(options)?;
            let error = {
                let mut inner = vault.lock_inner()?;
                let epoch = inner.current_epoch;
                match inner.queue_with_publication(vec![record.clone()], epoch, &[], || {
                    panic!("Rejected original reached its publication callback");
                }) {
                    Err(error) => error,
                    Ok(_) => panic!("Oversized original was accepted"),
                }
            };
            let status = error.to_string();
            assert!(matches!(
                error,
                Error::OriginalContributionTooLarge {
                    device: author, record_ordinal: 0, encoded_bytes, limit_bytes,
                } if author == device && encoded_bytes > limit_bytes
                    && limit_bytes == CONTRIBUTION_ADMISSION_MAX_BYTES
            ));
            assert!(status.contains(&device.to_string()));
            assert!(status.contains("record 0"));
            assert!(status.contains(&CONTRIBUTION_ADMISSION_MAX_BYTES.to_string()));
            assert_eq!(vault.pending_record_count()?, pending);
            assert_eq!(vault.export_segments_since(&[])?, before);
        }
        vault.write_file("after", b"normal write")?;
        vault.flush_pending_records()?;
        assert_eq!(vault.read_file("after")?, b"normal write");
        assert!(vault.export_segments_since(&[])?.len() > before.len());
        Ok(())
    }

    #[test]
    fn defaults_and_expanded_thresholds_respect_fixed_format_limits() {
        let defaults = VaultWriteOptions::default();
        defaults.validate().unwrap();
        let expanded = StoragePolicy {
            mutation_unit_size_bytes: FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES,
        };
        expanded.validate().unwrap();
        StoragePolicy {
            mutation_unit_size_bytes: 1,
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn invalid_writer_sizes_fail_without_changing_the_format_limits() {
        for content_max_units in [0, 1, CONTENT_MAX_UNITS + 1] {
            assert!(
                VaultWriteOptions {
                    content_max_units,
                    ..VaultWriteOptions::default()
                }
                .validate()
                .is_err()
            );
        }
        for storage in [
            StoragePolicy {
                mutation_unit_size_bytes: 0,
            },
            StoragePolicy {
                mutation_unit_size_bytes: FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES + 1,
            },
        ] {
            assert!(matches!(storage.validate(), Err(Error::InvalidConfig(_))));
        }
        let options = VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 0,
            },
            ..VaultWriteOptions::default()
        };
        assert!(options.validate().is_err());
    }
}
