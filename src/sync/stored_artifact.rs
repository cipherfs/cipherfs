//! Store references for exact original Core artifacts. Transport commitments
//! locate bytes only; Core decides their authority and authenticated coverage.

use crate::sync::{Fetch, ObjectName, ObjectStore, PutResult};
use cipherfs::core::LogicalArtifactLimits;
use std::collections::HashSet;

#[derive(Debug, thiserror::Error)]
pub(in crate::sync) enum StoredArtifactError {
    #[error("artifact exceeds the local logical size limit")]
    LimitExceeded,
    #[error("invalid object listing")]
    InvalidListing,
    #[error("artifact is incomplete or not yet readable")]
    Incomplete,
    #[error("artifact bytes do not match their commitment")]
    Integrity,
    #[error("artifact object storage failed: {0}")]
    Store(#[from] crate::sync::ObjectStoreError),
}
type StoredArtifactResult<T> = Result<T, StoredArtifactError>;

pub(in crate::sync) struct StoredArtifactBytes {
    name: ObjectName,
    bytes: Vec<u8>,
}
impl StoredArtifactBytes {
    pub(in crate::sync) fn into_core_candidate(self) -> (ObjectName, Vec<u8>) {
        (self.name, self.bytes)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::sync) enum ArtifactKind {
    Recovery,
}

impl ArtifactKind {
    fn matches(self, name: ObjectName) -> bool {
        matches!((self, name), (Self::Recovery, ObjectName::Recovery { .. }))
    }
    fn prefix(self) -> &'static str {
        match self {
            Self::Recovery => "r/",
        }
    }
}

/// Keep the physical reference separate from the logical Core identity. Only
/// the latter may key authenticated Core observations after full verification.
#[derive(Clone)]
pub(in crate::sync) struct StoredArtifact {
    physical_name: ObjectName,
    logical_name: ObjectName,
}

impl StoredArtifact {
    pub(in crate::sync) fn logical_name(&self) -> ObjectName {
        self.logical_name
    }

    pub(in crate::sync) fn logical_size_bytes(&self) -> u64 {
        self.logical_name
            .expected_content()
            .map_or(0, |(_, len)| len)
    }
    pub(in crate::sync) fn read(
        &self,
        store: &dyn ObjectStore,
        limits: LogicalArtifactLimits,
    ) -> StoredArtifactResult<StoredArtifactBytes> {
        store.limits().validate()?;
        if self.logical_size_bytes() > limits.max_wire_size_bytes() as u64 {
            return Err(StoredArtifactError::LimitExceeded);
        }
        if self.logical_size_bytes() > store.limits().max_object_size_bytes {
            return Err(crate::sync::ObjectStoreError::ObjectTooLarge {
                max_object_size_bytes: store.limits().max_object_size_bytes,
            }
            .into());
        }
        // Single objects remain within the unchanged physical object ceiling.
        let Fetch::Found(bytes) = store.get(&self.physical_name)? else {
            return Err(StoredArtifactError::Incomplete);
        };
        if !self.logical_name.matches_payload(&bytes) {
            return Err(StoredArtifactError::Integrity);
        }
        Ok(StoredArtifactBytes {
            name: self.logical_name,
            bytes,
        })
    }
}

/// Page through single recovery objects; unrelated transport namespaces do not
/// participate in a recovery join.
pub(in crate::sync) fn list_artifacts(
    store: &dyn ObjectStore,
    kind: ArtifactKind,
    limits: LogicalArtifactLimits,
) -> StoredArtifactResult<Vec<StoredArtifact>> {
    store.limits().validate()?;
    let _ = limits;
    let mut artifacts = Vec::new();
    let mut seen = HashSet::new();
    for name in listed_names(store, kind.prefix())? {
        if kind.matches(name) && seen.insert((name, name)) {
            artifacts.push(StoredArtifact {
                physical_name: name,
                logical_name: name,
            });
        }
    }
    Ok(artifacts)
}

pub(in crate::sync) fn listed_names(
    store: &dyn ObjectStore,
    prefix: &str,
) -> StoredArtifactResult<Vec<ObjectName>> {
    let mut output = Vec::new();
    let mut after = None;
    loop {
        let page = store.list(
            prefix,
            after.as_deref(),
            crate::sync::object_store::MAX_LIST_PAGE_ENTRIES,
        )?;
        for entry in page.entries {
            match ObjectName::parse_checked(&entry.name) {
                Ok(name) => output.push(name),
                Err(_) => {}
            }
        }
        match page.next_after {
            Some(next) if after.as_ref().is_none_or(|old| next > *old) => after = Some(next),
            Some(_) => return Err(StoredArtifactError::InvalidListing),
            None => return Ok(output),
        }
    }
}

pub(in crate::sync) struct StoredArtifactPublication {
    pub(in crate::sync) result: PutResult,
    pub(in crate::sync) uploaded_size_bytes: u64,
}

/// Original producers choose the logical name. Small objects keep their
/// names and bytes; an oversized envelope fails before publication.
pub(in crate::sync) fn publish_stored_artifact(
    store: &dyn ObjectStore,
    logical_name: ObjectName,
    bytes: &[u8],
    limits: LogicalArtifactLimits,
) -> StoredArtifactResult<StoredArtifactPublication> {
    let physical = store.limits().validate()?.max_object_size_bytes;
    if !matches!(logical_name, ObjectName::Recovery { .. }) || !logical_name.matches_payload(bytes)
    {
        return Err(StoredArtifactError::Integrity);
    }
    store.limits().validate()?;
    if bytes.len() as u64 > limits.max_wire_size_bytes() as u64 {
        return Err(StoredArtifactError::LimitExceeded);
    }
    if bytes.len() as u64 > physical {
        return Err(crate::sync::ObjectStoreError::ObjectTooLarge {
            max_object_size_bytes: physical,
        }
        .into());
    }
    // A local copy cannot confirm provider uploads. For ordinary stores,
    // skip an idempotent PUT only after observing the exact envelope bytes.
    let result = if !store.requires_upload_confirmation()
        && matches!(store.get(&logical_name), Ok(Fetch::Found(existing)) if existing == bytes)
    {
        PutResult::AlreadyPresent
    } else {
        store.put(&logical_name, &mut &bytes[..])?
    };
    Ok(StoredArtifactPublication {
        result,
        uploaded_size_bytes: if result == PutResult::Created {
            bytes.len() as u64
        } else {
            0
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{DirectoryObjectStore, ObjectStoreLimits};

    #[test]
    fn existing_envelope_is_rechecked_after_removal() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let store = DirectoryObjectStore::open(root.path(), Default::default())?;
        let bytes = [7u8; 101];
        let name = ObjectName::Recovery {
            hash: *blake3::hash(&bytes).as_bytes(),
            len: bytes.len() as u64,
        };
        let publish = || publish_stored_artifact(&store, name, &bytes, Default::default());
        assert_eq!(publish()?.result, PutResult::Created);
        assert_eq!(publish()?.result, PutResult::AlreadyPresent);
        store.delete(&name)?;
        assert_eq!(publish()?.result, PutResult::Created);
        assert!(matches!(store.get(&name)?, Fetch::Found(wire) if wire == bytes));
        Ok(())
    }

    #[test]
    fn oversized_recovery_envelope_publishes_nothing() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        std::fs::create_dir(directory.path().join("store"))?;
        let store = DirectoryObjectStore::open(
            directory.path().join("store"),
            ObjectStoreLimits {
                max_object_size_bytes: 100,
            },
        )?;
        let bytes = vec![7u8; 101];
        let name = ObjectName::Recovery {
            hash: *blake3::hash(&bytes).as_bytes(),
            len: bytes.len() as u64,
        };
        let result =
            publish_stored_artifact(&store, name, &bytes, LogicalArtifactLimits::default());
        assert!(matches!(
            result,
            Err(StoredArtifactError::Store(
                crate::sync::ObjectStoreError::ObjectTooLarge { .. }
            ))
        ));
        assert!(store.list("r/", None, 1000)?.entries.is_empty());
        assert!(store.list("m/", None, 1000)?.entries.is_empty());
        assert!(store.list("f/", None, 1000)?.entries.is_empty());
        Ok(())
    }
}
