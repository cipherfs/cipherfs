//! The macOS mount view exposes a read-only indexing marker only when Core has
//! no real entry at that name. Ordinary adapters keep the unmodified namespace.

use super::*;

pub(super) const MARKER_PATH: &str = "/.metadata_never_index";

impl EncryptedFuse {
    pub(super) fn missing_metadata_marker(&self) -> Result<bool, i32> {
        if !self.metadata_marker {
            return Ok(false);
        }
        match self
            .vault()?
            .get_entry_info(MARKER_PATH.trim_start_matches('/'))
        {
            Ok(_) => Ok(false),
            Err(Error::NotFound(_)) => Ok(true),
            Err(error) => Err(errno(error)),
        }
    }

    pub(super) fn metadata_marker_entry() -> Entry {
        Entry {
            mounted_path: MARKER_PATH.into(),
            stored_path: None,
            kind: EntryKind::File,
            head: None,
        }
    }

    pub(super) fn metadata_marker_attr(&self, ino: u64) -> Result<FileAttr, i32> {
        let mut attr = self.attr(ino, Some((0, 0, false)));
        attr.perm = 0o400;
        self.observe_attr(attr)
    }
}
