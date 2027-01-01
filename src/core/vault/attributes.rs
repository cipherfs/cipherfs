//! Reading and editing the open attributes of files and directories.
//!
//! Setting an attribute publishes a new version of the entry that keeps its
//! content and path, so like a move it adds no history or trash entry of its
//! own. Concurrent edits from different devices become conflict heads.

use super::directories::{live_dirs_at, shown_directory};
use super::*;
use crate::core::attributes::{
    get_attribute, is_reserved, remove_attribute, set_attribute, validate_attribute_key,
    validate_attributes_for_write,
};
use crate::core::storage::namespace_index;

/// Where the attributes of a path live.
enum Target {
    File(Located),
    /// A directory shown by files below it or by a local-only entry only.
    Implicit,
    LocalDirectory,
    /// Explicit directory entries at the path.
    Explicit,
}

fn checked(key: &str, reserved_ok: bool) -> Result<()> {
    validate_attribute_key(key).map_err(|_| {
        Error::InvalidConfig("An attribute key has 1 to 255 bytes and contains a dot".into())
    })?;
    if !reserved_ok && is_reserved(key) {
        return Err(Error::InvalidConfig(
            "The cipherfs namespace is reserved for attributes derived from content".into(),
        ));
    }
    Ok(())
}

impl VaultInner {
    fn attribute_target(&self, path: &str) -> Result<Target> {
        let tx = self.db.read()?;
        if namespace_index::dir_exists(&tx, path)? {
            super::directories::note_scope(&tx, path)?;
            return Ok(if live_dirs_at(&tx, path)?.is_empty() {
                Target::Implicit
            } else {
                Target::Explicit
            });
        }
        if local_entries::by_path(&tx, path)?.is_some_and(|entry| entry.is_directory()) {
            super::directories::note_scope(&tx, path)?;
            return Ok(Target::LocalDirectory);
        }
        drop(tx);
        self.locate_file(path)?
            .map(Target::File)
            .ok_or_else(|| Error::not_found(path))
    }

    fn attributes_at(&self, path: &str) -> Result<Vec<Attribute>> {
        Ok(match self.attribute_target(path)? {
            Target::File(located) => located.body()?.attributes.clone(),
            Target::Explicit => {
                let tx = self.db.read()?;
                shown_directory(&tx, path)?.map_or_else(Vec::new, |(_, _, body)| body.attributes)
            }
            Target::Implicit | Target::LocalDirectory => Vec::new(),
        })
    }

    /// Apply `edit` to the attributes of every version that shows at `path`
    /// and publish the changed ones; whether anything changed.
    fn edit_attributes(
        &mut self,
        path: &str,
        edit: &mut dyn FnMut(&mut Vec<Attribute>) -> bool,
    ) -> Result<bool> {
        let verify = |attributes: &[Attribute]| {
            validate_attributes_for_write(attributes)
                .map_err(|_| Error::InvalidConfig("Attributes exceed 4096 bytes".into()))
        };
        match self.attribute_target(path)? {
            Target::File(located) => {
                let mut body = located.body()?.clone();
                if !edit(&mut body.attributes) {
                    return Ok(false);
                }
                verify(&body.attributes)?;
                match located {
                    Located::Shared(live) => self.republish(&live, path, body)?,
                    Located::Local(entry) => {
                        self.local_replace_body(&entry, body)?;
                    }
                }
                Ok(true)
            }
            Target::Explicit => {
                let mut records = Vec::new();
                {
                    let tx = self.db.read()?;
                    for (file, state) in live_dirs_at(&tx, path)? {
                        let mut body = match tx.version(&state.current)?.map(|v| v.record.body) {
                            Some(VersionBody::Directory(body)) => body,
                            _ => {
                                return Err(Error::Corrupted(
                                    "A directory entry shows a version of another kind".into(),
                                ));
                            }
                        };
                        if edit(&mut body.attributes) {
                            verify(&body.attributes)?;
                            records.push(IndexRecord::Version(path_version(
                                &self.db.read()?,
                                file,
                                state.heads,
                                path.to_owned(),
                                VersionBody::Directory(body),
                            )?));
                        }
                    }
                }
                let changed = !records.is_empty();
                self.commit(records)?;
                Ok(changed)
            }
            Target::Implicit => {
                let mut body = DirectoryBody::default();
                if !edit(&mut body.attributes) {
                    return Ok(false);
                }
                verify(&body.attributes)?;
                let record = self.new_path_record(path.to_owned(), VersionBody::Directory(body))?;
                self.commit(vec![IndexRecord::Version(record)])?;
                Ok(true)
            }
            Target::LocalDirectory => Err(Error::Unsupported(
                "A local-only directory carries no attributes".into(),
            )),
        }
    }
}

impl Vault {
    /// The open attributes of the file or directory at `path`, sorted by key.
    /// A directory without an explicit entry has none.
    pub fn attributes(&self, path: &str) -> Result<Vec<Attribute>> {
        self.audited(crate::core::audit::AuditOperation::Attributes, || {
            let result: Result<Vec<Attribute>> = (|| {
                let inner = self.lock_inner()?;
                let path = existing_path(&inner, path)?;
                inner.attributes_at(&path)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// The value of one attribute.
    pub fn attribute(&self, path: &str, key: &str) -> Result<Option<Vec<u8>>> {
        self.audited(crate::core::audit::AuditOperation::Attributes, || {
            let inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let attributes = inner.attributes_at(&path)?;
            Ok(get_attribute(&attributes, key).map(<[u8]>::to_vec))
        })
    }

    /// Set an attribute and publish the new version. Keys of the reserved
    /// `cipherfs` namespace are derived from content and cannot be set. A
    /// directory without an explicit entry gets one.
    pub fn set_attribute(&self, path: &str, key: &str, value: &[u8]) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Attributes, || {
            checked(key, false)?;
            let mut inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            inner
                .edit_attributes(&path, &mut |attributes| {
                    if get_attribute(attributes, key) == Some(value) {
                        return false;
                    }
                    set_attribute(attributes, key, value.to_vec());
                    true
                })
                .map(drop)
        })
    }

    /// Remove an attribute; whether it existed. Keys of the reserved
    /// `cipherfs` namespace cannot be removed.
    pub fn remove_attribute(&self, path: &str, key: &str) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Attributes, || {
            checked(key, false)?;
            let mut inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            inner.edit_attributes(&path, &mut |attributes| remove_attribute(attributes, key))
        })
    }
}
