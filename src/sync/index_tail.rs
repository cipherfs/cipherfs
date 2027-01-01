//! Appendable index tails of a local directory store.
//!
//! The newest, unsealed part of one author's index lives in one file
//! `i/<device>/<shard>/.open-<first>` (`CFSSCTR\n` bytes). Writers take an
//! exclusive file lock, repair a torn end, append whole segments and `sync_data`;
//! a tail that reaches the target size is renamed to its content name.

use crate::sync::object_store::{
    DirectoryObjectStore, Fetch, IndexAppendReport, IndexTail, ObjectStore, ObjectStoreError,
    ObjectStoreResult,
};
use crate::sync::volumes::metrics::{self, CountedIo, Stage, VolumeMetrics};
use cipherfs::core::index::container::{
    self, CONTAINER_HEADER_BYTES, CONTAINER_MAX_BYTES, CONTAINER_MAX_SEGMENTS_COUNT, Residue, Scan,
};
use cipherfs::core::index::segment;
use cipherfs::core::index::{DeviceId, ObjectName};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const OPEN_PREFIX: &str = ".open-";
#[cfg(any(unix, windows))]
const TEMPORARY_DIRECTORY: &str = "tmp";
/// Concurrent-writer retries before giving up on one call.
const CONTENTION_ATTEMPTS: usize = 3;
/// Consecutive sealed containers that may fail the read-back check before the
/// directory is reported as damaged.
const INVALID_CONTAINERS_LIMIT: usize = 3;

pub(super) const EXCLUSIVE_TAIL_RENAME_AVAILABLE: bool = cfg!(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    windows
));

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
pub(super) fn rename_index_tail(source: &Path, destination: &Path) -> io::Result<()> {
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        source,
        rustix::fs::CWD,
        destination,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(io::Error::from)
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(super) fn rename_index_tail(source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    let source: Vec<u16> = source.as_os_str().encode_wide().chain([0]).collect();
    let destination: Vec<u16> = destination.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: Both paths are NUL terminated and remain valid through the call.
    // Zero flags leave an existing destination intact.
    let renamed = unsafe {
        windows_sys::Win32::Storage::FileSystem::MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            0,
        )
    };
    if renamed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    windows
)))]
pub(super) fn rename_index_tail(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Sealed containers this process has already read back or written itself.
fn verified_containers() -> std::sync::MutexGuard<'static, std::collections::HashSet<PathBuf>> {
    static VERIFIED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> =
        std::sync::OnceLock::new();
    VERIFIED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn remember_verified(path: PathBuf) {
    verified_containers().insert(path);
}

pub(in crate::sync) type SegmentSource<'a> =
    dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>> + 'a;

/// One directory root and the metrics its I/O is attributed to.
pub(in crate::sync) struct TailDirectory<'a> {
    pub store: &'a DirectoryObjectStore,
    pub root: &'a Path,
    pub metrics: &'a Option<Arc<VolumeMetrics>>,
}

struct TailFile {
    first: u64,
    path: PathBuf,
}

/// A sealed container found by name in a shard directory.
struct SealedFile {
    name: ObjectName,
    path: PathBuf,
}

impl SealedFile {
    fn first(&self) -> u64 {
        match self.name {
            ObjectName::SegmentContainer { first, .. } => first,
            _ => 0,
        }
    }

    fn last(&self) -> u64 {
        match self.name {
            ObjectName::SegmentContainer { last, .. } => last,
            _ => 0,
        }
    }
}

struct AuthorState {
    sealed_last: u64,
    tail: Option<TailFile>,
}

enum Step {
    /// Another writer changed the layout under us; list again.
    Retry,
    /// Progress was made (a seal or a new tail); run the whole procedure again.
    Continue,
    Done,
}

fn integrity() -> ObjectStoreError {
    ObjectStoreError::Integrity
}

fn parse_open(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(OPEN_PREFIX)?;
    if digits.len() != 16
        || !digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

fn shard_names(directory: &Path) -> io::Result<Vec<String>> {
    let mut shards = Vec::new();
    match std::fs::read_dir(directory) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    if let Some(name) = entry.file_name().to_str() {
                        shards.push(name.to_owned());
                    }
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    shards.sort();
    Ok(shards)
}

impl TailDirectory<'_> {
    fn author_dir(&self, device: &DeviceId) -> PathBuf {
        self.root.join("i").join(device.to_string())
    }

    fn fsync_dir(&self, path: &Path) -> io::Result<()> {
        metrics::observe(self.metrics, Stage::Fsync, || {
            cipherfs::core::storage::sync_directory(path)
        })
    }

    fn create_dirs(&self, directory: &Path) -> io::Result<()> {
        let relative = directory
            .strip_prefix(self.root)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path outside store"))?;
        let mut current = self.root.to_path_buf();
        for component in relative.components() {
            current.push(component);
            match std::fs::create_dir(&current) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Highest sealed sequence of `device` and its newest tail file. Only the
    /// shards from the highest one holding a container upward can matter. The
    /// container that sets the mark is read back and checked against its name;
    /// one that fails is ignored together with every container that starts at
    /// or after its `first`, and the next highest is tried.
    fn author_state(
        &self,
        device: &DeviceId,
        return_start: Option<u64>,
        compacted_through: u64,
        segment_source: &mut SegmentSource<'_>,
    ) -> ObjectStoreResult<AuthorState> {
        let author = self.author_dir(device);
        if let Some(start) = return_start {
            if start == 0 {
                return Err(integrity());
            }
            let mut intervals = Vec::new();
            let mut tail: Option<TailFile> = None;
            for shard in shard_names(&author)? {
                for entry in std::fs::read_dir(author.join(&shard))? {
                    let entry = entry?;
                    let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if let Some(first) = parse_open(&name) {
                        if tail.as_ref().is_none_or(|old| first > old.first) {
                            tail = Some(TailFile {
                                first,
                                path: entry.path(),
                            });
                        }
                        continue;
                    }
                    let Some(
                        object @ ObjectName::SegmentContainer {
                            device: named,
                            first,
                            last,
                            ..
                        },
                    ) = self
                        .store
                        .layout()?
                        .name_of(&format!("i/{device}/{shard}/{name}"))
                        .and_then(|text| ObjectName::parse(&text))
                    else {
                        continue;
                    };
                    if named != *device || first < start {
                        continue;
                    }
                    let bytes = match std::fs::read(entry.path()) {
                        Ok(bytes) => bytes,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(error.into()),
                    };
                    if !object.matches_payload(&bytes) {
                        continue;
                    }
                    let entries = match container::decode_sealed(&bytes) {
                        Ok(value) => value,
                        Err(_) => continue,
                    };
                    if !entries
                        .first()
                        .is_some_and(|entry| entry.device == *device && entry.seq == first)
                        || !entries.last().is_some_and(|entry| entry.seq == last)
                    {
                        continue;
                    }
                    let mut matches = true;
                    for item in &entries {
                        let local = segment_source(item.seq)?;
                        if local.as_deref() != Some(&bytes[item.offset..item.offset + item.len]) {
                            matches = false;
                            break;
                        }
                    }
                    if matches {
                        intervals.push((first, last));
                    }
                }
            }
            intervals.sort_unstable();
            let mut sealed_last = start - 1;
            for (first, last) in intervals {
                if first <= sealed_last.saturating_add(1) {
                    sealed_last = sealed_last.max(last);
                }
            }
            return Ok(AuthorState { sealed_last, tail });
        }
        let mut shards = shard_names(&author)?;
        let mut tail: Option<TailFile> = None;
        let mut candidates: Vec<SealedFile> = Vec::new();
        let mut failures = 0;
        let sealed_last = loop {
            if candidates.is_empty() {
                let Some(shard) = shards.pop() else {
                    break 0;
                };
                let entries = match std::fs::read_dir(author.join(&shard)) {
                    Ok(entries) => entries,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                };
                for entry in entries {
                    let entry = entry?;
                    let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if let Some(first) = parse_open(&name) {
                        if tail.as_ref().is_none_or(|current| first > current.first) {
                            tail = Some(TailFile {
                                first,
                                path: entry.path(),
                            });
                        }
                    } else if let Some(
                        sealed @ ObjectName::SegmentContainer { device: named, .. },
                    ) = self
                        .store
                        .layout()?
                        .name_of(&format!("i/{device}/{shard}/{name}"))
                        .and_then(|text| ObjectName::parse(&text))
                    {
                        if named == *device {
                            candidates.push(SealedFile {
                                name: sealed,
                                path: entry.path(),
                            });
                        }
                    }
                }
                candidates.sort_by_key(|file| file.last());
                continue;
            }
            let Some(best) = candidates.pop() else {
                continue;
            };
            if self.sealed_is_valid(device, &best)? {
                break best.last();
            }
            tracing::warn!(
                event = "invalid_index_container",
                object = %best.name,
                "ignoring an index container whose bytes do not match its name"
            );
            failures += 1;
            if failures >= INVALID_CONTAINERS_LIMIT {
                return Err(integrity());
            }
            let ignored_from = best.first();
            // When nothing is left the shard scan resumes one shard lower.
            candidates.retain(|file| file.first() < ignored_from);
        };
        let tail = tail.filter(|tail| tail.first > sealed_last);
        let sealed_last = match &tail {
            Some(tail) if tail.first > sealed_last.saturating_add(1) => {
                let missing_through = tail.first - 1;
                if missing_through > compacted_through {
                    return Err(integrity());
                }
                missing_through
            }
            Some(_) => sealed_last,
            None => sealed_last.max(compacted_through),
        };
        Ok(AuthorState { sealed_last, tail })
    }

    /// Read the container back and compare it with everything its name claims.
    fn sealed_is_valid(&self, device: &DeviceId, file: &SealedFile) -> ObjectStoreResult<bool> {
        if verified_containers().contains(&file.path) {
            return Ok(true);
        }
        let ObjectName::SegmentContainer {
            first, last, len, ..
        } = file.name
        else {
            return Ok(false);
        };
        let mut bytes = Vec::new();
        match std::fs::File::open(&file.path) {
            Ok(mut handle) => {
                wait_for_index_writer(&handle)?;
                CountedIo(&mut handle, self.counter(Stage::MetadataRead))
                    .read_to_end(&mut bytes)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        let valid = bytes.len() as u64 == len
            && file.name.matches_payload(&bytes)
            && container::decode_sealed(&bytes).is_ok_and(|entries| {
                entries
                    .first()
                    .is_some_and(|entry| entry.device == *device && entry.seq == first)
                    && entries.last().is_some_and(|entry| entry.seq == last)
            });
        if valid {
            remember_verified(file.path.clone());
        }
        Ok(valid)
    }

    fn seal(
        &self,
        device: &DeviceId,
        file: &mut std::fs::File,
        tail: &TailFile,
        return_start: Option<u64>,
    ) -> ObjectStoreResult<ObjectName> {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        CountedIo(&mut *file, self.counter(Stage::MetadataRead)).read_to_end(&mut bytes)?;
        let scan = container::scan(&bytes).map_err(|_| integrity())?;
        let entries = scan.entries;
        let last = entries.last().ok_or_else(integrity)?;
        if scan.residue != Residue::None
            && !(scan.residue == Residue::Torn
                && return_start.is_some_and(|start| last.seq >= start - 1))
        {
            return Err(integrity());
        }
        let (first, last) = (entries[0].seq, entries[entries.len() - 1].seq);
        if first != tail.first || entries[0].device != *device {
            return Err(integrity());
        }
        let name =
            ObjectName::segment_container(*device, first, last, &bytes).map_err(|_| integrity())?;
        let destination = self.root.join(
            self.store
                .layout()?
                .path_of(&name.to_string())
                .ok_or(ObjectStoreError::Integrity)?,
        );
        if let Some(parent) = destination.parent() {
            self.create_dirs(parent)?;
        }
        rename_index_tail(&tail.path, &destination)?;
        remember_verified(destination.clone());
        if let Some(parent) = destination.parent() {
            self.fsync_dir(parent)?;
        }
        Ok(name)
    }

    fn counter(&self, stage: Stage) -> Option<&cipherfs::core::performance::OperationMetrics> {
        self.metrics
            .as_ref()
            .map(|metrics| metrics.operation(stage))
    }

    fn append_step(
        &self,
        device: &DeviceId,
        through_seq: u64,
        target_bytes: u64,
        base: (Option<u64>, u64),
        segment_source: &mut SegmentSource<'_>,
        report: &mut IndexAppendReport,
    ) -> ObjectStoreResult<Step> {
        let (return_start, compacted_through) = base;
        let state = self.author_state(device, return_start, compacted_through, segment_source)?;
        report.stored_through_seq = report.stored_through_seq.max(state.sealed_last);
        let Some(tail) = state.tail else {
            if state.sealed_last >= through_seq {
                report.tail = None;
                return Ok(Step::Done);
            }
            return self.create_tail(device, state.sealed_last + 1);
        };
        let mut file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tail.path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Step::Retry),
            Err(error) => return Err(error.into()),
        };
        file.lock()?;
        if !same_file(&file, &tail.path)? {
            return Ok(Step::Retry);
        }
        let mut bytes = Vec::new();
        CountedIo(&mut file, self.counter(Stage::MetadataRead)).read_to_end(&mut bytes)?;
        let Scan {
            entries,
            valid_len,
            residue,
        } = container::scan(&bytes).map_err(|_| integrity())?;
        if let Some(start) = return_start {
            let returned = entries.iter().find(|entry| entry.seq == start);
            let differs = if let Some(entry) = returned {
                segment_source(start)?.as_deref()
                    != Some(&bytes[entry.offset..entry.offset + entry.len])
            } else {
                false
            };
            if tail.first < start || tail.first != state.sealed_last.saturating_add(1) || differs {
                let name = self.seal(device, &mut file, &tail, Some(start))?;
                report.sealed.push(name);
                report.tail = None;
                return Ok(Step::Continue);
            }
        }
        match residue {
            Residue::Corrupt => return Err(integrity()),
            Residue::Torn => {
                file.set_len(valid_len as u64)?;
                metrics::observe(self.metrics, Stage::Fsync, || file.sync_data())?;
            }
            Residue::None => {}
        }
        if let Some(first) = entries.first() {
            if first.seq != tail.first || first.device != *device {
                return Err(integrity());
            }
        }
        if compacted_through != 0
            && let Some(first_uncovered) = entries
                .iter()
                .find(|entry| entry.seq > compacted_through && entry.seq <= through_seq)
        {
            let local = segment_source(first_uncovered.seq)?.ok_or_else(integrity)?;
            if local.as_slice()
                != &bytes[first_uncovered.offset..first_uncovered.offset + first_uncovered.len]
            {
                return Err(integrity());
            }
        }
        let held_last = entries.last().map(|entry| entry.seq);
        report.stored_through_seq = report.stored_through_seq.max(held_last.unwrap_or(0));
        if held_last.is_some_and(|last| last > through_seq) {
            if let Some(entry) = entries.iter().find(|entry| entry.seq == through_seq) {
                let local = segment_source(through_seq)?.ok_or_else(integrity)?;
                if bytes[entry.offset..entry.offset + entry.len] != local {
                    return Err(integrity());
                }
            }
        }
        if let Some(last) = held_last {
            if last <= through_seq {
                if let Some(local) = segment_source(last)? {
                    let stored = &bytes[entries[entries.len() - 1].offset
                        ..entries[entries.len() - 1].offset + entries[entries.len() - 1].len];
                    if stored != local.as_slice() {
                        return Err(integrity());
                    }
                }
            }
        }
        let mut size = valid_len.max(CONTAINER_HEADER_BYTES) as u64;
        let mut count = entries.len();
        if valid_len >= CONTAINER_HEADER_BYTES && size >= target_bytes {
            let name = self.seal(device, &mut file, &tail, None)?;
            report.sealed.push(name);
            report.tail = None;
            report.stored_through_seq = report.stored_through_seq.max(held_last.unwrap_or(0));
            return Ok(Step::Continue);
        }
        let mut next = held_last.map_or(tail.first, |last| last + 1);
        let mut batch: Vec<u8> = Vec::new();
        if valid_len < CONTAINER_HEADER_BYTES {
            batch.extend_from_slice(&container::header());
            file.set_len(0)?;
            size = CONTAINER_HEADER_BYTES as u64;
        }
        let mut appended = 0u64;
        let mut capped = false;
        while next <= through_seq {
            let Some(segment_bytes) = segment_source(next)? else {
                break;
            };
            let header = segment::peek_header(&segment_bytes).map_err(|_| integrity())?;
            if header.device != *device || header.seq != next {
                return Err(integrity());
            }
            let entry_bytes = 4 + segment_bytes.len() as u64;
            if count >= CONTAINER_MAX_SEGMENTS_COUNT
                || size + batch_payload(&batch, valid_len) + entry_bytes
                    > CONTAINER_MAX_BYTES as u64
            {
                capped = true;
                // This segment is asked again after the tail is sealed.
                break;
            }
            container::append_entry(&mut batch, &segment_bytes);
            count += 1;
            appended += 1;
            next += 1;
            // Sealing at the first entry boundary past the target makes the
            // container boundaries independent of how calls were batched, so
            // replicas that caught up differently still seal identical bytes.
            if size + batch_payload(&batch, valid_len) >= target_bytes {
                break;
            }
        }
        if !batch.is_empty() {
            file.seek(SeekFrom::Start(if valid_len < CONTAINER_HEADER_BYTES {
                0
            } else {
                valid_len as u64
            }))?;
            CountedIo(&mut file, self.counter(Stage::MetadataWrite)).write_all(&batch)?;
            metrics::observe(self.metrics, Stage::Fsync, || file.sync_data())?;
            size = if valid_len < CONTAINER_HEADER_BYTES {
                batch.len() as u64
            } else {
                valid_len as u64 + batch.len() as u64
            };
            report.appended_segments_count += appended;
            report.appended_bytes += batch.len() as u64
                - if valid_len < CONTAINER_HEADER_BYTES {
                    CONTAINER_HEADER_BYTES as u64
                } else {
                    0
                };
            report.stored_through_seq = report.stored_through_seq.max(next - 1);
        }
        if count > 0 && (size >= target_bytes || capped) {
            let name = self.seal(device, &mut file, &tail, None)?;
            report.sealed.push(name);
            report.tail = None;
            return Ok(if next <= through_seq {
                Step::Continue
            } else {
                Step::Done
            });
        }
        report.tail = Some(IndexTail {
            device: *device,
            first_seq: tail.first,
            size_bytes: size,
        });
        Ok(Step::Done)
    }

    fn create_tail(&self, device: &DeviceId, first: u64) -> ObjectStoreResult<Step> {
        let name = ObjectName::index_tail_path(device, first);
        let path = self.root.join(
            self.store
                .layout()?
                .path_of(&name)
                .ok_or(ObjectStoreError::Integrity)?,
        );
        if let Some(parent) = path.parent() {
            self.create_dirs(parent)?;
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                metrics::observe(self.metrics, Stage::Fsync, || file.sync_all())?;
                drop(file);
                if let Some(parent) = path.parent() {
                    self.fsync_dir(parent)?;
                }
                Ok(Step::Continue)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(Step::Retry),
            Err(error) => Err(error.into()),
        }
    }

    /// See [`crate::sync::ObjectStore::append_index`].
    pub(in crate::sync) fn append(
        &self,
        device: &DeviceId,
        through_seq: u64,
        target_bytes: u64,
        return_start: Option<u64>,
        compacted_through: u64,
        segment_source: &mut SegmentSource<'_>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        let mut report = IndexAppendReport {
            stored_through_seq: 0,
            appended_segments_count: 0,
            appended_bytes: 0,
            sealed: Vec::new(),
            tail: None,
        };
        let mut retries = 0;
        // Every `Continue` seals a tail or creates one, so the loop is bounded
        // by the number of containers the requested range can fill.
        loop {
            match self.append_step(
                device,
                through_seq,
                target_bytes,
                (return_start, compacted_through),
                segment_source,
                &mut report,
            )? {
                Step::Done => return Ok(report),
                Step::Continue => retries = 0,
                Step::Retry => {
                    retries += 1;
                    if retries >= CONTENTION_ATTEMPTS {
                        return Err(ObjectStoreError::Transport(
                            "index tail changed during append",
                        ));
                    }
                }
            }
        }
    }

    /// Every unsealed tail file below `i/`.
    pub(in crate::sync) fn list_tails(&self) -> ObjectStoreResult<Vec<IndexTail>> {
        let mut tails = Vec::new();
        let index = self.root.join("i");
        let authors = match std::fs::read_dir(&index) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(tails),
            Err(error) => return Err(error.into()),
        };
        for author in authors {
            let author = author?;
            let Some(device) = author
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<DeviceId>().ok())
            else {
                continue;
            };
            for shard in shard_names(&author.path())? {
                let Ok(entries) = std::fs::read_dir(author.path().join(shard)) else {
                    continue;
                };
                for entry in entries {
                    let entry = entry?;
                    let Some(first) = entry.file_name().to_str().and_then(parse_open) else {
                        continue;
                    };
                    if let Ok(metadata) = entry.metadata() {
                        tails.push(IndexTail {
                            device,
                            first_seq: first,
                            size_bytes: metadata.len(),
                        });
                    }
                }
            }
        }
        tails.sort_by(|a, b| (a.device, a.first_seq).cmp(&(b.device, b.first_seq)));
        Ok(tails)
    }

    /// The whole content of one tail file.
    pub(in crate::sync) fn read_tail(&self, tail: &IndexTail) -> ObjectStoreResult<Fetch> {
        let name = ObjectName::index_tail_path(&tail.device, tail.first_seq);
        let path = self.root.join(
            self.store
                .layout()?
                .path_of(&name)
                .ok_or(ObjectStoreError::Integrity)?,
        );
        match std::fs::File::open(&path) {
            Ok(mut file) => {
                wait_for_index_writer(&file)?;
                let mut bytes = Vec::new();
                CountedIo(&mut file, self.counter(Stage::MetadataRead)).read_to_end(&mut bytes)?;
                Ok(Fetch::Found(bytes))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Fetch::NotArrived),
            Err(error) => Err(error.into()),
        }
    }
}

/// Bytes already queued after the surviving prefix, header excluded.
fn batch_payload(batch: &[u8], valid_len: usize) -> u64 {
    if valid_len < CONTAINER_HEADER_BYTES {
        batch.len().saturating_sub(CONTAINER_HEADER_BYTES) as u64
    } else {
        batch.len() as u64
    }
}

#[cfg(unix)]
fn same_file(file: &std::fs::File, path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(path) {
        Ok(on_disk) => {
            let open = file.metadata()?;
            Ok(on_disk.dev() == open.dev() && on_disk.ino() == open.ino())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
fn same_file(file: &std::fs::File, path: &Path) -> io::Result<bool> {
    match std::fs::File::open(path) {
        Ok(on_disk) => {
            let open = winapi_util::file::information(file)?;
            let on_disk = winapi_util::file::information(&on_disk)?;
            Ok(
                open.volume_serial_number() == on_disk.volume_serial_number()
                    && open.file_index() == on_disk.file_index(),
            )
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(not(any(unix, windows)))]
fn same_file(_file: &std::fs::File, path: &Path) -> io::Result<bool> {
    Ok(path.exists())
}

/// Wait until no writer holds an index file before reading it.
///
/// Windows byte-range locks are mandatory, and a writer keeps its exclusive
/// lock on a tail until just after sealing renames it into a container, so a
/// plain read there could fail. Unix locks are advisory; readers never wait.
pub(in crate::sync) fn wait_for_index_writer(file: &std::fs::File) -> io::Result<()> {
    #[cfg(windows)]
    file.lock_shared()?;
    #[cfg(not(windows))]
    let _ = file;
    Ok(())
}

/// Whether `root` positively supports in-place tail appends: a local, known
/// filesystem on which a probe in `tmp/` succeeds.
pub(in crate::sync) fn probe_appendable(root: &Path) -> bool {
    #[cfg(any(unix, windows))]
    {
        local_filesystem(root) && probe(root).is_ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = root;
        false
    }
}

/// Name of the filesystem type of `root` for diagnostics; empty if unknown.
#[cfg(windows)]
pub(in crate::sync) fn filesystem_description(root: &Path) -> String {
    windows_volume(root)
        .map(|(name, drive_type)| format!("{name} drive_type={drive_type}"))
        .unwrap_or_default()
}

/// The filesystem name and drive type of the volume holding `root`.
#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_volume(root: &Path) -> io::Result<(String, u32)> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, GetDriveTypeW, GetVolumeInformationByHandleW,
        GetVolumePathNameW,
    };
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)?;
    let mut name = [0u16; 64];
    // SAFETY: the handle stays open for the call; the name buffer's length is
    // passed with it, and every other output is optional and null.
    let named = unsafe {
        GetVolumeInformationByHandleW(
            directory.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if named == 0 {
        return Err(io::Error::last_os_error());
    }
    let wide: Vec<u16> = root.as_os_str().encode_wide().chain([0]).collect();
    let mut volume = vec![0u16; wide.len().max(64)];
    // SAFETY: the path is NUL terminated and the buffer's length is passed.
    if unsafe { GetVolumePathNameW(wide.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: GetVolumePathNameW wrote a NUL-terminated path into the buffer.
    let drive_type = unsafe { GetDriveTypeW(volume.as_ptr()) };
    let end = name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(name.len());
    Ok((String::from_utf16_lossy(&name[..end]), drive_type))
}

/// A fixed local NTFS or ReFS volume; removable, network and other
/// filesystems are not appended to.
#[cfg(windows)]
fn local_filesystem(root: &Path) -> bool {
    const DRIVE_FIXED: u32 = 3;
    windows_volume(root).is_ok_and(|(name, drive_type)| {
        drive_type == DRIVE_FIXED && matches!(name.as_str(), "NTFS" | "ReFS")
    })
}

/// Name of the filesystem type of `root` for diagnostics; empty if unknown.
#[cfg(unix)]
pub(in crate::sync) fn filesystem_description(root: &Path) -> String {
    match rustix::fs::statfs(root) {
        Ok(stat) => describe(&stat),
        Err(_) => String::new(),
    }
}

#[cfg(target_os = "macos")]
fn describe(stat: &rustix::fs::StatFs) -> String {
    let name: Vec<u8> = stat
        .f_fstypename
        .iter()
        .map(|byte| *byte as u8)
        .take_while(|byte| *byte != 0)
        .collect();
    format!(
        "{} flags={:#x}",
        String::from_utf8_lossy(&name),
        stat.f_flags
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
fn describe(stat: &rustix::fs::StatFs) -> String {
    format!("type={:#x}", stat.f_type as u64)
}

#[cfg(target_os = "macos")]
fn local_filesystem(root: &Path) -> bool {
    const MNT_LOCAL: u32 = 0x0000_1000;
    let Ok(stat) = rustix::fs::statfs(root) else {
        return false;
    };
    let name: Vec<u8> = stat
        .f_fstypename
        .iter()
        .map(|byte| *byte as u8)
        .take_while(|byte| *byte != 0)
        .collect();
    matches!(name.as_slice(), b"apfs" | b"hfs") && stat.f_flags & MNT_LOCAL != 0
}

#[cfg(all(unix, target_os = "linux"))]
fn local_filesystem(root: &Path) -> bool {
    const EXT: u64 = 0xEF53;
    const XFS: u64 = 0x5846_5342;
    const BTRFS: u64 = 0x9123_683E;
    const ZFS: u64 = 0x2FC1_2FC1;
    const TMPFS: u64 = 0x0102_1994;
    const OVERLAYFS: u64 = 0x794C_7630;
    let Ok(stat) = rustix::fs::statfs(root) else {
        return false;
    };
    // `f_type` is signed on some targets; only the low 32 bits are the magic.
    let magic = (stat.f_type as u64) & 0xFFFF_FFFF;
    matches!(magic, EXT | XFS | BTRFS | ZFS | TMPFS | OVERLAYFS)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn local_filesystem(_root: &Path) -> bool {
    false
}

#[cfg(any(unix, windows))]
fn probe(root: &Path) -> io::Result<()> {
    let directory = root.join(TEMPORARY_DIRECTORY);
    let path = directory.join(format!(".probe-{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        file.lock()?;
        file.write_all(b"probe-one")?;
        file.write_all(b"probe-two")?;
        file.sync_data()?;
        let renamed = directory.join(format!(".probe-{}", uuid::Uuid::new_v4()));
        std::fs::rename(&path, &renamed)?;
        cipherfs::core::storage::sync_directory(&directory)?;
        std::fs::remove_file(&renamed)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&path);
    }
    result
}
