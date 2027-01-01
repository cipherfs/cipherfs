//! Transaction-local replay inputs. Only the authenticated original can
//! reconstruct a projection after its old database tables have been cleared.
use super::*;
use crate::core::index::positions::Positions;
use crate::core::storage::entry_store::VersionInput;
use crate::core::wire::WireValue;
use std::io::{Read, Seek, SeekFrom, Write};

type Position = (DeviceId, u64, u32);
type Versions = BTreeMap<Position, StoredVersion>;
const DOMAIN: &str = "replay-scratch/v1";

#[derive(Clone, Copy)]
struct Span {
    offset: u64,
    length: usize,
}

struct Scratch {
    file: std::fs::File,
    context: [u8; 32],
    end: u64,
}

impl Scratch {
    fn new() -> Result<Self> {
        let mut context = [0; 32];
        crate::core::crypto::fill_random(&mut context)?;
        Ok(Self {
            file: tempfile::tempfile()?,
            context,
            end: 0,
        })
    }

    fn key(&self, offset: u64) -> [u8; 40] {
        let mut key = [0; 40];
        key[..32].copy_from_slice(&self.context);
        key[32..].copy_from_slice(&offset.to_be_bytes());
        key
    }

    fn append(&mut self, tx: &impl TxRead, input: StoredVersion) -> Result<Span> {
        let bytes = VersionInput(input).encode_wire()?;
        let sealed = tx.crypto().seal(DOMAIN, &self.key(self.end), &bytes)?;
        let span = Span {
            offset: self.end,
            length: sealed.len(),
        };
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.write_all(&sealed)?;
        self.end = self
            .end
            .checked_add(sealed.len() as u64)
            .ok_or(Error::Aborted)?;
        Ok(span)
    }

    fn read(&mut self, tx: &impl TxRead, span: Span) -> Result<StoredVersion> {
        let mut sealed = vec![0; span.length];
        self.file.seek(SeekFrom::Start(span.offset))?;
        self.file.read_exact(&mut sealed)?;
        let bytes = tx.crypto().open(DOMAIN, &self.key(span.offset), &sealed)?;
        Ok(VersionInput::decode_wire_with_file(&bytes, tx.crypto().version_file())?.0)
    }
}

#[derive(Default)]
pub(super) struct Sources {
    memory: Versions,
    preferred: Vec<StoredVersion>,
    disk: Option<Spool>,
}

pub(super) struct Spool {
    scratch: Scratch,
    by_position: Positions<Span>,
    preferred: Vec<Span>,
}

impl Sources {
    pub(super) fn new(stream: bool) -> Result<Self> {
        let mut result = Self::default();
        if stream {
            result.disk = Some(Spool {
                scratch: Scratch::new()?,
                by_position: Positions::new(),
                preferred: Vec::new(),
            });
        }
        Ok(result)
    }

    pub(super) fn add(
        &mut self,
        tx: &impl TxRead,
        version: StoredVersion,
        preferred: bool,
        conflict: &'static str,
    ) -> Result<()> {
        let position = (version.device, version.seq, version.ordinal);
        if let Some(disk) = &mut self.disk {
            let mut input = Some(version);
            let (&span, inserted) = disk.by_position.get_or_insert(position, || {
                disk.scratch.append(tx, input.take().ok_or(Error::Aborted)?)
            })?;
            if !inserted && disk.scratch.read(tx, span)? != input.ok_or(Error::Aborted)? {
                return Err(Error::Corrupted(conflict.into()));
            }
            if preferred {
                disk.preferred.push(span);
            }
        } else {
            if preferred {
                self.preferred.push(version.clone());
            }
            if let Some(previous) = self.memory.get(&position) {
                if *previous != version {
                    return Err(Error::Corrupted(conflict.into()));
                }
            } else {
                self.memory.insert(position, version);
            }
        }
        Ok(())
    }

    pub(super) fn finish(
        self,
        tx: &impl TxRead,
        membership: &MembershipView,
        key: &crate::core::index::ObjectIdentityKey,
    ) -> Result<(Vec<StoredVersion>, Vec<StoredVersion>, Option<Spool>)> {
        let Some(mut disk) = self.disk else {
            return Ok((self.memory.into_values().collect(), self.preferred, None));
        };
        if disk.independent(tx, membership, key)? {
            return Ok((Vec::new(), Vec::new(), Some(disk)));
        }
        let versions = disk
            .by_position
            .into_values()
            .map(|span| disk.scratch.read(tx, span))
            .collect::<Result<_>>()?;
        let preferred = disk
            .preferred
            .into_iter()
            .map(|span| disk.scratch.read(tx, span))
            .collect::<Result<_>>()?;
        Ok((versions, preferred, None))
    }
}

// Distinct prefixes prove distinct IDs. Equal prefixes say nothing about
// equality, so always compare complete values in that case.
fn prefix(id: &[u8]) -> [u8; 8] {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&id[..8]);
    bytes
}

fn distinct<T: Ord>(mut values: Vec<T>) -> bool {
    values.sort_unstable();
    !values.windows(2).any(|pair| pair[0] == pair[1])
}

fn verify_distinct<T: Ord>(
    unique_prefixes: bool,
    read: impl FnOnce() -> Result<Vec<T>>,
) -> Result<bool> {
    Ok(unique_prefixes || distinct(read()?))
}

impl Spool {
    fn full_values<T>(
        &mut self,
        tx: &impl TxRead,
        select: impl Fn(&StoredVersion) -> T,
    ) -> Result<Vec<T>> {
        self.by_position
            .values()
            .map(|&span| Ok(select(&self.scratch.read(tx, span)?)))
            .collect()
    }

    // With exactly one distinct eligible creation per file there is no
    // competing identity, omitted parent, or deferred child. Graph selection
    // would select every input. All other histories use the ordinary graph.
    fn independent(
        &mut self,
        tx: &impl TxRead,
        membership: &MembershipView,
        key: &crate::core::index::ObjectIdentityKey,
    ) -> Result<bool> {
        let mut files = Vec::with_capacity(self.by_position.len());
        let mut ids = Vec::with_capacity(self.by_position.len());
        for &span in self.by_position.values() {
            let v = self.scratch.read(tx, span)?;
            key.verify(&v.record.identity, v.record.file)?;
            if !v.record.parents.is_empty()
                || v.record.is_tombstone()
                || !membership.can_write_at(&v.device, v.seq)
                || !tx
                    .frontier(&v.device)?
                    .is_some_and(|f| v.seq <= f.applied_seq)
                || tx.segment_hash(&v.device, v.seq)?.is_none()
            {
                return Ok(false);
            }
            files.push(prefix(&v.record.file.0));
            ids.push(prefix(&v.record.id.0));
        }
        let files_unique = distinct(files);
        let ids_unique = distinct(ids);
        Ok(
            verify_distinct(files_unique, || self.full_values(tx, |v| v.record.file))?
                && verify_distinct(ids_unique, || self.full_values(tx, |v| v.record.id))?,
        )
    }

    pub(super) fn retain(&mut self, tx: &WriteTx<'_>) -> Result<()> {
        for &span in self.by_position.values() {
            tx.retain_version_input(&self.scratch.read(tx, span)?)?;
        }
        Ok(())
    }

    pub(super) fn segment(
        &mut self,
        tx: &impl TxRead,
        device: DeviceId,
        seq: u64,
    ) -> Result<Vec<StoredVersion>> {
        self.by_position
            .segment(device, seq)
            .map(|span| self.scratch.read(tx, *span))
            .collect()
    }

    pub(super) fn restore(
        mut self,
        tx: &WriteTx<'_>,
        mut apply: impl FnMut(&StoredVersion) -> Result<()>,
    ) -> Result<()> {
        for span in self.preferred {
            apply(&self.scratch.read(tx, span)?)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_collisions_require_exact_comparisons() -> Result<()> {
        fn check<const N: usize>() -> Result<()> {
            let a = [7; N];
            let mut b = a;
            b[N - 1] = 8;
            let c = [9; N];
            let unique = distinct(vec![prefix(&a), prefix(&c)]);
            let collision = distinct(vec![prefix(&a), prefix(&b)]);
            let fail = || -> Result<Vec<[u8; N]>> { Err(Error::Aborted) };
            assert!(verify_distinct(distinct(Vec::<[u8; 8]>::new()), fail)?);
            assert!(verify_distinct(unique, fail)?);
            assert!(verify_distinct(collision, || Ok(vec![a, b]))?);
            assert!(!verify_distinct(
                distinct(vec![prefix(&a), prefix(&c), prefix(&a)]),
                || Ok(vec![a, c, a])
            )?);
            assert!(verify_distinct(collision, fail).is_err());
            Ok(())
        }
        check::<16>()?;
        check::<32>()?;
        Ok(())
    }

    #[test]
    fn scratch_rejects_swapped_truncated_and_foreign_inputs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.write_file("one", b"a")?;
        vault.write_file("two", b"b")?;
        vault.flush_pending_records()?;
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        let versions = tx.original_versions()?;
        assert_eq!(versions.len(), 2);
        let mut scratch = Scratch::new()?;
        let first = scratch.append(&tx, versions[0].1.clone())?;
        let second = scratch.append(&tx, versions[1].1.clone())?;
        assert_eq!(scratch.read(&tx, first)?, versions[0].1);
        assert_eq!(scratch.read(&tx, second)?, versions[1].1);
        scratch.context[0] ^= 1;
        assert!(scratch.read(&tx, first).is_err());
        scratch.context[0] ^= 1;
        let mut bytes = vec![0; first.length];
        scratch.file.seek(SeekFrom::Start(first.offset))?;
        scratch.file.read_exact(&mut bytes)?;
        scratch.file.seek(SeekFrom::Start(second.offset))?;
        scratch.file.write_all(&bytes)?;
        assert!(
            scratch
                .read(
                    &tx,
                    Span {
                        offset: second.offset,
                        length: first.length
                    }
                )
                .is_err()
        );
        scratch.file.set_len(0)?;
        assert!(scratch.read(&tx, first).is_err());
        Ok(())
    }
}
