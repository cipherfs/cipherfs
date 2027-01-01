//! Best-effort release of provider-local copies of immutable objects that the
//! provider reports uploaded. CipherFS keeps hot bodies in its own bounded
//! cache, so the provider's copy is a duplicate outside the read-cache limit.
//!
//! One bounded queue is drained by at most three workers. Each worker holds a
//! metadata permit that is never the last one and, per file, checks for local
//! blocks, asks the provider whether the item is uploaded and evicts it, so
//! probes and evictions for three files proceed in parallel. The queue is fed
//! by:
//! - a reconciler over this device's own sharded object directories (`p/`,
//!   `i/`, `a/`, `c/` below the own device ID). Every round first walks the
//!   newest shard of each directory, the live write front, then spends a
//!   bounded slice on older shards from a resumable cursor. Rounds repeat
//!   every two seconds while backlog remains or uploads are confirmed;
//! - copies CipherFS hydrated by reading a placeholder, once idle.
//! Refused releases retry after one minute with exponential backoff capped at
//! thirty minutes. Retry hints are bounded; overflowing own objects return to
//! the backlog walk, while foreign hydrated copies have bounded tracking only.
//!
//! Nothing is dropped: a full queue makes the live walk wait and ends the
//! backlog slice at its cursor; an own object not yet uploaded, or an own
//! hydrated copy that overflows tracking, rewinds the backlog cursor to its
//! shard. Other devices' objects and the descriptor are released only when
//! CipherFS itself hydrated them. No outcome reaches confirmation or reads.
use super::{ReadPermit, ReadPool};
use cipherfs::core::{
    format::{STORE_DESCRIPTOR_NAME, StoreDescriptor},
    index::store_layout::StoreLayout,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// Why the provider refused to drop a local copy, without any path text.
#[derive(Clone, Copy, Debug)]
pub(in crate::sync) struct EvictionFailure {
    pub(super) error_domain: &'static str,
    pub(super) os_error_code: isize,
}

/// Evict a checked file; returns its size in bytes.
pub(super) type Evict = fn(&Path) -> Result<u64, EvictionFailure>;

const PENDING_MAX_COUNT: usize = 1024;
/// The backlog slice stops adding work once this much is queued, so the
/// next round's live walk finds room.
const BACKLOG_PENDING_MAX_COUNT: usize = 256;
/// Files the backlog slice may inspect per round.
const BACKLOG_VISITS_MAX_COUNT: usize = 8192;
const WORKERS_MAX_COUNT: usize = 3;
const FAILED_MAX_COUNT: usize = 4096;
const RELEASE_RETRY_MIN: Duration = Duration::from_secs(60);
const RELEASE_RETRY_MAX: Duration = Duration::from_secs(30 * 60);
const RETRIES_PER_SWEEP_MAX_COUNT: usize = 16;
const REPORT_INTERVAL: Duration = Duration::from_secs(60);
/// Range reads of one pack arrive as separate calls; a copy CipherFS
/// hydrated is released only after it has not been read for this long.
pub(super) const HYDRATED_IDLE: Duration = Duration::from_secs(20);
const HYDRATED_MAX_COUNT: usize = 4096;
const HYDRATED_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const ROUND_INTERVAL: Duration = Duration::from_secs(2);
#[cfg(target_os = "macos")]
const ROOTS_MAX_COUNT: usize = 64;
#[cfg(target_os = "macos")]
const DEVICES_MAX_COUNT: usize = 16;
const RETRY_INTERVAL: Duration = Duration::from_millis(50);
/// Device-scoped, sequence-sharded object kinds: `<kind>/<device>/<shard>/`.
const OWN_KINDS: [&str; 4] = ["p", "i", "a", "c"];

fn root_layout(root: &Path) -> Option<StoreLayout> {
    match std::fs::read(root.join(STORE_DESCRIPTOR_NAME)) {
        Ok(bytes) => StoreDescriptor::parse(&bytes)
            .ok()
            .map(|descriptor| descriptor.layout()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(StoreLayout::default()),
        Err(_) => None,
    }
}

/// Next backlog position: shards at or below `shard`, and within `shard`
/// only names after `after`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Cursor {
    shard: String,
    after: Option<String>,
}

#[derive(Default)]
struct Directory {
    newest: Option<String>,
    /// `None` once every older shard has been walked.
    cursor: Option<Cursor>,
    backlog_shards_count: usize,
}

impl Directory {
    /// Revisit `shard` and everything older; the newest shard is walked
    /// every round anyway.
    fn rewind(&mut self, shard: &str) {
        if self.newest.as_deref().is_some_and(|newest| shard >= newest) {
            return;
        }
        if self
            .cursor
            .as_ref()
            .is_none_or(|cursor| cursor.shard.as_str() < shard)
        {
            self.cursor = Some(Cursor {
                shard: shard.to_owned(),
                after: None,
            });
        }
    }
}

#[derive(Default)]
struct Root {
    dirty: bool,
    directories: BTreeMap<PathBuf, Directory>,
}

#[derive(Clone, Copy)]
struct Retry {
    failures_count: u32,
    after: Instant,
}

impl Retry {
    fn refused(previous: Option<Self>, now: Instant) -> Self {
        let failures_count = previous.map_or(1, |retry| retry.failures_count.saturating_add(1));
        let delay = RELEASE_RETRY_MIN
            .saturating_mul(1 << failures_count.saturating_sub(1).min(16))
            .min(RELEASE_RETRY_MAX);
        Self {
            failures_count,
            after: now + delay,
        }
    }
}

struct State {
    pending: VecDeque<PathBuf>,
    /// Waiting or in progress; a repeated request is ignored.
    queued: BTreeSet<PathBuf>,
    /// Bounded retry hints; own objects that overflow return to reconciliation.
    failed: BTreeMap<PathBuf, Retry>,
    /// Placeholders this process hydrated, with their last read.
    hydrated: BTreeMap<PathBuf, Instant>,
    roots: BTreeMap<PathBuf, Root>,
    devices: BTreeSet<String>,
    workers_count: usize,
    sweeper: bool,
    reconciler: bool,
    released_count: u64,
    released_size_bytes: u64,
    last_progress_report: Option<Instant>,
    unreported_failures_count: u64,
    last_failure_report: Option<Instant>,
}

pub(super) struct Releaser {
    state: Mutex<State>,
    pool: &'static ReadPool,
    evict: Evict,
    /// A regular file with local blocks, not a dataless placeholder.
    materialized: fn(&Path) -> bool,
    /// The provider reports the item uploaded and not uploading.
    uploaded: fn(&Path) -> bool,
}

/// Where an own object lives: its root, `<kind>/<device>` directory and shard.
struct Placement {
    root: PathBuf,
    directory: PathBuf,
    shard: String,
}

impl Releaser {
    pub(super) const fn new(
        pool: &'static ReadPool,
        evict: Evict,
        materialized: fn(&Path) -> bool,
        uploaded: fn(&Path) -> bool,
    ) -> Self {
        Self {
            state: Mutex::new(State {
                pending: VecDeque::new(),
                queued: BTreeSet::new(),
                failed: BTreeMap::new(),
                hydrated: BTreeMap::new(),
                roots: BTreeMap::new(),
                devices: BTreeSet::new(),
                workers_count: 0,
                sweeper: false,
                reconciler: false,
                released_count: 0,
                released_size_bytes: 0,
                last_progress_report: None,
                unreported_failures_count: 0,
                last_failure_report: None,
            }),
            pool,
            evict,
            materialized,
            uploaded,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn permit(&self) -> ReadPermit {
        loop {
            match ReadPermit::try_prefetch(self.pool) {
                Some(permit) => return permit,
                None => std::thread::sleep(RETRY_INTERVAL),
            }
        }
    }

    /// Queue a release; false only when `limit` items are already waiting.
    fn try_enqueue(&'static self, state: &mut State, path: PathBuf, limit: usize) -> bool {
        if state.queued.contains(&path)
            || state
                .failed
                .get(&path)
                .is_some_and(|retry| Instant::now() < retry.after)
        {
            return true;
        }
        if state.pending.len() >= limit {
            return false;
        }
        state.hydrated.remove(&path);
        state.queued.insert(path.clone());
        state.pending.push_back(path);
        if state.workers_count < WORKERS_MAX_COUNT && state.workers_count < state.pending.len() {
            state.workers_count += 1;
            let spawned = std::thread::Builder::new()
                .name("cipherfs-cloud-release".into())
                .spawn(move || self.work());
            if let Err(error) = spawned {
                // Queued work stays; the next request retries the worker.
                state.workers_count -= 1;
                tracing::debug!(
                    error_code = "cloud_release_spawn_failed",
                    io_error_kind = ?error.kind(),
                    os_errno = error.raw_os_error(),
                    "Provider local-copy release worker was not started"
                );
            }
        }
        true
    }

    fn work(&'static self) {
        loop {
            let Some(path) = ({
                let mut state = self.lock();
                let next = state.pending.pop_front();
                if next.is_none() {
                    state.workers_count -= 1;
                }
                next
            }) else {
                return;
            };
            let permit = self.permit();
            let outcome = if !(self.materialized)(&path) {
                Ok(None)
            } else if !(self.uploaded)(&path) {
                Err(None)
            } else {
                (self.evict)(&path).map(Some).map_err(Some)
            };
            drop(permit);
            let mut state = self.lock();
            state.queued.remove(&path);
            match outcome {
                Ok(None) => {
                    state.failed.remove(&path);
                }
                Ok(Some(size_bytes)) => {
                    state.failed.remove(&path);
                    state.released_count += 1;
                    state.released_size_bytes += size_bytes;
                    let now = Instant::now();
                    if state
                        .last_progress_report
                        .is_none_or(|last| now.duration_since(last) >= REPORT_INTERVAL)
                    {
                        report_progress(&state);
                        state.last_progress_report = Some(now);
                    }
                }
                // Not uploaded yet: an own object's shard is walked again.
                Err(None) => {
                    if let Some(retry) = state.failed.get_mut(&path) {
                        retry.after = Instant::now() + RELEASE_RETRY_MIN;
                    }
                    self.rewind_path(&mut state, &path);
                }
                Err(Some(failure)) => {
                    let now = Instant::now();
                    let retry = Retry::refused(state.failed.get(&path).copied(), now);
                    if state.failed.len() >= FAILED_MAX_COUNT && !state.failed.contains_key(&path) {
                        let oldest = state
                            .failed
                            .iter()
                            .min_by_key(|(_, retry)| retry.after)
                            .map(|(path, _)| path.clone());
                        if let Some(oldest) = oldest {
                            state.failed.remove(&oldest);
                            self.rewind_path(&mut state, &oldest);
                        }
                    }
                    state.failed.insert(path, retry);
                    self.start_sweeper(&mut state);
                    state.unreported_failures_count += 1;
                    if state
                        .last_failure_report
                        .is_none_or(|last| now.duration_since(last) >= REPORT_INTERVAL)
                    {
                        tracing::warn!(
                            error_code = "cloud_eviction_failed",
                            error_domain = failure.error_domain,
                            os_error_code = failure.os_error_code,
                            failed_count = state.unreported_failures_count,
                            retry_count = state.failed.len(),
                            retry_delay_s = retry.after.duration_since(now).as_secs(),
                            "Cloud provider kept local copies of uploaded objects"
                        );
                        state.unreported_failures_count = 0;
                        state.last_failure_report = Some(now);
                    }
                }
            }
        }
    }

    /// Remember a placeholder this process just hydrated by reading it.
    pub(super) fn hydrated(&'static self, path: PathBuf, now: Instant) {
        let mut state = self.lock();
        if state.queued.contains(&path) {
            return;
        }
        if state.hydrated.len() >= HYDRATED_MAX_COUNT && !state.hydrated.contains_key(&path) {
            let oldest = state
                .hydrated
                .iter()
                .min_by_key(|(_, read)| **read)
                .map(|(path, _)| path.clone());
            if let Some(oldest) = oldest {
                state.hydrated.remove(&oldest);
                // Own objects fall back to the reconciler; other devices'
                // copies are only tracked within this bound.
                self.rewind_path(&mut state, &oldest);
            }
        }
        state.hydrated.insert(path, now);
        self.start_sweeper(&mut state);
    }

    fn start_sweeper(&'static self, state: &mut State) {
        if !state.sweeper {
            state.sweeper = true;
            let spawned = std::thread::Builder::new()
                .name("cipherfs-cloud-release-sweep".into())
                .spawn(move || {
                    loop {
                        std::thread::sleep(HYDRATED_SWEEP_INTERVAL);
                        if !self.sweep(Instant::now()) {
                            return;
                        }
                    }
                });
            if spawned.is_err() {
                state.sweeper = false;
            }
        }
    }

    /// A read of an already materialized file keeps a hydrated copy local.
    pub(super) fn touch(&'static self, path: &Path, now: Instant) {
        // A refused eviction left the copy materialized, so later reads do
        // not hydrate it again. They must still postpone the eventual retry.
        let retry = self.lock().failed.contains_key(path);
        if retry {
            self.hydrated(path.to_path_buf(), now);
            return;
        }
        if let Some(read) = self.lock().hydrated.get_mut(path) {
            *read = now;
        }
    }

    /// Queue hydrated copies idle for `HYDRATED_IDLE`; a full queue leaves
    /// them for the next sweep. Retry refused releases in small batches behind
    /// new work. False once neither hydrated copies nor retries remain.
    fn sweep(&'static self, now: Instant) -> bool {
        let mut state = self.lock();
        let idle: Vec<PathBuf> = state
            .hydrated
            .iter()
            .filter(|(path, read)| {
                !state.failed.contains_key(*path)
                    && now.saturating_duration_since(**read) >= HYDRATED_IDLE
            })
            .map(|(path, _)| path.clone())
            .collect();
        for path in idle {
            if !self.try_enqueue(&mut state, path, PENDING_MAX_COUNT) {
                break;
            }
        }
        let retries: Vec<PathBuf> = state
            .failed
            .iter()
            .filter(|(path, retry)| {
                now >= retry.after
                    && !state.queued.contains(*path)
                    && !state
                        .hydrated
                        .get(*path)
                        .is_some_and(|read| now.saturating_duration_since(*read) < HYDRATED_IDLE)
            })
            .take(RETRIES_PER_SWEEP_MAX_COUNT)
            .map(|(path, _)| path.clone())
            .collect();
        for path in retries {
            if !self.try_enqueue(&mut state, path, BACKLOG_PENDING_MAX_COUNT) {
                break;
            }
        }
        if state.hydrated.is_empty() && state.failed.is_empty() {
            state.sweeper = false;
            return false;
        }
        true
    }

    fn placement(state: &State, path: &Path) -> Option<Placement> {
        state.roots.keys().find_map(|root| {
            let digits = usize::from(root_layout(root)?.sequence_shard_digits());
            let relative = path.strip_prefix(root).ok()?;
            let parts: Vec<_> = relative.iter().filter_map(|part| part.to_str()).collect();
            match parts.as_slice() {
                [kind, device, shard, _file]
                    if OWN_KINDS.contains(kind)
                        && state.devices.contains(*device)
                        && shard.len() == digits =>
                {
                    Some(Placement {
                        root: root.clone(),
                        directory: root.join(kind).join(device),
                        shard: (*shard).to_owned(),
                    })
                }
                _ => None,
            }
        })
    }

    /// Make the backlog walk revisit the shard holding `path`, when `path` is
    /// one of this device's objects below a known root.
    fn rewind_path(&'static self, state: &mut State, path: &Path) {
        let Some(placement) = Self::placement(state, path) else {
            return;
        };
        if let Some(root) = state.roots.get_mut(&placement.root) {
            root.directories
                .entry(placement.directory)
                .or_default()
                .rewind(&placement.shard);
            root.dirty = true;
        }
        self.start_reconciler(state);
    }

    /// A cloud-folder store root was opened: reconcile it.
    #[cfg(target_os = "macos")]
    pub(super) fn register_root(&'static self, root: &Path) {
        let mut state = self.lock();
        if !state.roots.contains_key(root) && state.roots.len() >= ROOTS_MAX_COUNT {
            return;
        }
        state.roots.entry(root.to_path_buf()).or_default().dirty = true;
        self.start_reconciler(&mut state);
    }

    /// An owner opened a store for this device: reconcile every known root.
    #[cfg(target_os = "macos")]
    pub(super) fn note_device(&'static self, device: String) {
        let mut state = self.lock();
        if !state.devices.contains(&device) {
            if state.devices.len() >= DEVICES_MAX_COUNT {
                return;
            }
            state.devices.insert(device);
        }
        for root in state.roots.values_mut() {
            root.dirty = true;
        }
        self.start_reconciler(&mut state);
    }

    /// The provider confirmed an upload below `root`.
    #[cfg(target_os = "macos")]
    pub(super) fn upload_confirmed(&'static self, root: &Path) {
        let mut state = self.lock();
        let roots_count = state.roots.len();
        match state.roots.get_mut(root) {
            Some(known) if known.dirty => return,
            Some(known) => known.dirty = true,
            None if roots_count >= ROOTS_MAX_COUNT => return,
            None => {
                state.roots.insert(
                    root.to_path_buf(),
                    Root {
                        dirty: true,
                        ..Root::default()
                    },
                );
            }
        }
        self.start_reconciler(&mut state);
    }

    fn start_reconciler(&'static self, state: &mut State) {
        if state.reconciler
            || state.devices.is_empty()
            || !state.roots.values().any(|root| root.dirty)
        {
            return;
        }
        state.reconciler = true;
        let spawned = std::thread::Builder::new()
            .name("cipherfs-cloud-reconcile".into())
            .spawn(move || self.reconcile_dirty());
        if spawned.is_err() {
            state.reconciler = false;
        }
    }

    fn reconcile_dirty(&'static self) {
        loop {
            let dirty: Vec<PathBuf> = {
                let mut state = self.lock();
                let dirty: Vec<PathBuf> = state
                    .roots
                    .iter_mut()
                    .filter(|(_, root)| root.dirty)
                    .map(|(path, root)| {
                        root.dirty = false;
                        path.clone()
                    })
                    .collect();
                if dirty.is_empty() {
                    state.reconciler = false;
                    return;
                }
                dirty
            };
            let devices: Vec<String> = self.lock().devices.iter().cloned().collect();
            for root in dirty {
                if self.round(&root, &devices, BACKLOG_VISITS_MAX_COUNT) {
                    if let Some(root) = self.lock().roots.get_mut(&root) {
                        root.dirty = true;
                    }
                }
            }
            std::thread::sleep(ROUND_INTERVAL);
        }
    }

    /// One round below `root`: walk the newest shard of every own directory,
    /// then a slice of older shards. True while backlog remains.
    fn round(&'static self, root: &Path, devices: &[String], backlog_visits: usize) -> bool {
        let Some(layout) = root_layout(root) else {
            return false;
        };
        let mut listings = Vec::new();
        for device in devices {
            for kind in OWN_KINDS {
                let directory = root.join(kind).join(device);
                let shards = list_shards(&directory, usize::from(layout.sequence_shard_digits()));
                let Some(newest) = shards.first().cloned() else {
                    continue;
                };
                self.note_newest(root, &directory, &shards);
                self.walk(&directory.join(&newest), None, usize::MAX, true);
                listings.push((directory, shards));
            }
        }
        let mut visits = backlog_visits;
        let mut remains = false;
        for (directory, shards) in listings {
            while visits > 0 {
                let Some(cursor) = self.cursor(root, &directory) else {
                    break;
                };
                // Shards are newest first; the first is the live front.
                let Some(index) = shards
                    .iter()
                    .skip(1)
                    .position(|shard| *shard <= cursor.shard)
                    .map(|index| index + 1)
                else {
                    self.advance(root, &directory, &cursor, None);
                    break;
                };
                let shard = &shards[index];
                let after = (*shard == cursor.shard)
                    .then(|| cursor.after.clone())
                    .flatten();
                let (last, complete, used) =
                    self.walk(&directory.join(shard), after.as_deref(), visits, false);
                visits = visits.saturating_sub(used);
                let next = if complete {
                    shards.get(index + 1).map(|older| Cursor {
                        shard: older.clone(),
                        after: None,
                    })
                } else {
                    Some(Cursor {
                        shard: shard.clone(),
                        after: last.or(after),
                    })
                };
                self.advance(root, &directory, &cursor, next);
                if !complete {
                    break;
                }
            }
            let mut state = self.lock();
            if let Some(entry) = state
                .roots
                .get_mut(root)
                .and_then(|root| root.directories.get_mut(&directory))
            {
                entry.backlog_shards_count = entry.cursor.as_ref().map_or(0, |cursor| {
                    shards
                        .iter()
                        .skip(1)
                        .filter(|shard| **shard <= cursor.shard)
                        .count()
                });
                remains |= entry.cursor.is_some();
            }
        }
        remains
    }

    /// Track the live front; a shard it leaves behind joins the backlog.
    fn note_newest(&self, root: &Path, directory: &Path, shards: &[String]) {
        let mut state = self.lock();
        let Some(root) = state.roots.get_mut(root) else {
            return;
        };
        let entry = root.directories.entry(directory.to_path_buf()).or_default();
        let newest = shards[0].clone();
        match entry.newest.replace(newest) {
            None => {
                entry.cursor = shards.get(1).map(|shard| Cursor {
                    shard: shard.clone(),
                    after: None,
                });
            }
            Some(previous) if previous != shards[0] => entry.rewind(&previous),
            Some(_) => {}
        }
    }

    fn cursor(&self, root: &Path, directory: &Path) -> Option<Cursor> {
        self.lock()
            .roots
            .get(root)?
            .directories
            .get(directory)?
            .cursor
            .clone()
    }

    /// Move the cursor unless a rewind replaced it meanwhile.
    fn advance(&self, root: &Path, directory: &Path, from: &Cursor, to: Option<Cursor>) {
        let mut state = self.lock();
        if let Some(entry) = state
            .roots
            .get_mut(root)
            .and_then(|root| root.directories.get_mut(directory))
        {
            if entry.cursor.as_ref() == Some(from) {
                entry.cursor = to;
            }
        }
    }

    /// Queue the materialized files of one shard after `after`, in name
    /// order, inspecting at most `visits_max`. The live walk waits for queue
    /// space; the backlog walk stops instead. Returns the last name handled,
    /// whether the shard was finished and the visits used.
    fn walk(
        &'static self,
        shard: &Path,
        after: Option<&str>,
        visits_max: usize,
        live: bool,
    ) -> (Option<String>, bool, usize) {
        let Ok(entries) = std::fs::read_dir(shard) else {
            return (None, true, 0);
        };
        let mut names: Vec<String> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| {
                !name.starts_with('.') && after.is_none_or(|after| name.as_str() > after)
            })
            .collect();
        names.sort_unstable();
        let mut last = None;
        let mut visits = 0;
        for name in names {
            if visits >= visits_max {
                return (last, false, visits);
            }
            visits += 1;
            let path = shard.join(&name);
            if (self.materialized)(&path) && !self.lock().hydrated.contains_key(&path) {
                // A copy still being read is released by its idle sweep.
                if live {
                    while !self.try_enqueue(&mut self.lock(), path.clone(), PENDING_MAX_COUNT) {
                        std::thread::sleep(RETRY_INTERVAL);
                    }
                } else if !self.try_enqueue(&mut self.lock(), path, BACKLOG_PENDING_MAX_COUNT) {
                    return (last, false, visits);
                }
            }
            last = Some(name);
        }
        (last, true, visits)
    }
}

fn report_progress(state: &State) {
    let backlog_shards_count: usize = state
        .roots
        .values()
        .flat_map(|root| root.directories.values())
        .map(|directory| directory.backlog_shards_count)
        .sum();
    tracing::info!(
        error_code = "cloud_local_copies_released",
        released_count = state.released_count,
        released_size_bytes = state.released_size_bytes,
        backlog_shards_count,
        pending_count = state.pending.len(),
        retry_count = state.failed.len(),
        "Cloud provider local copies released since start"
    );
}

/// Shard directory names below `directory`, newest first.
fn list_shards(directory: &Path, shard_digits: usize) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut shards: Vec<String> = entries
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.len() == shard_digits && name.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    shards.sort_unstable_by(|left, right| right.cmp(left));
    shards
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::{
        Condvar,
        atomic::{AtomicUsize, Ordering},
    };

    fn always(_: &Path) -> bool {
        true
    }

    fn wait_idle(releaser: &Releaser) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            {
                let state = releaser.lock();
                if state.workers_count == 0 && state.pending.is_empty() {
                    return;
                }
            }
            assert!(Instant::now() < deadline, "release workers did not finish");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn request(releaser: &'static Releaser, path: &str) {
        assert!(releaser.try_enqueue(&mut releaser.lock(), PathBuf::from(path), PENDING_MAX_COUNT));
    }

    #[test]
    fn requests_never_wait_run_once_and_use_at_most_three_workers() {
        static POOL: ReadPool = ReadPool::new();
        static GATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
        static CALLS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        static PEAK: AtomicUsize = AtomicUsize::new(0);
        fn evict(path: &Path) -> Result<u64, EvictionFailure> {
            CALLS.lock().unwrap().push(path.to_path_buf());
            let active = ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
            PEAK.fetch_max(active, Ordering::SeqCst);
            let (lock, changed) = &GATE;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = changed.wait(open).unwrap();
            }
            ACTIVE.fetch_sub(1, Ordering::SeqCst);
            Ok(10)
        }
        static RELEASER: Releaser = Releaser::new(&POOL, evict, always, always);
        let started = Instant::now();
        for _ in 0..3 {
            for name in ["p/1", "p/2", "p/3", "p/4", "p/5"] {
                request(&RELEASER, name);
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "A blocked provider call must not delay the confirming caller"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while ACTIVE.load(Ordering::SeqCst) < 3 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            POOL.snapshot().active_workers_count <= 3,
            "the last permit stays free"
        );
        {
            let (lock, changed) = &GATE;
            *lock.lock().unwrap() = true;
            changed.notify_all();
        }
        wait_idle(&RELEASER);
        assert_eq!(CALLS.lock().unwrap().len(), 5, "each queued object once");
        assert_eq!(PEAK.load(Ordering::SeqCst), 3);
        assert_eq!(RELEASER.lock().released_size_bytes, 50);
        assert_eq!(POOL.snapshot().active_workers_count, 0, "permits returned");
    }

    #[test]
    fn refused_release_backs_off_rechecks_upload_and_eventually_recovers() {
        static POOL: ReadPool = ReadPool::new();
        static REFUSED: AtomicUsize = AtomicUsize::new(0);
        static RELEASED: AtomicUsize = AtomicUsize::new(0);
        static UPLOADED: AtomicUsize = AtomicUsize::new(1);
        fn uploaded(_: &Path) -> bool {
            UPLOADED.load(Ordering::SeqCst) == 1
        }
        fn evict(path: &Path) -> Result<u64, EvictionFailure> {
            if path == Path::new("p/refused") && REFUSED.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(EvictionFailure {
                    error_domain: "NSCocoaErrorDomain",
                    os_error_code: 256,
                });
            }
            RELEASED.fetch_add(1, Ordering::SeqCst);
            Ok(1)
        }
        static RELEASER: Releaser = Releaser::new(&POOL, evict, always, uploaded);
        request(&RELEASER, "p/refused");
        request(&RELEASER, "p/released");
        wait_idle(&RELEASER);
        request(&RELEASER, "p/refused");
        wait_idle(&RELEASER);
        assert_eq!(REFUSED.load(Ordering::SeqCst), 1);
        assert_eq!(RELEASED.load(Ordering::SeqCst), 1);
        let path = PathBuf::from("p/refused");
        assert!(RELEASER.sweep(Instant::now()));
        wait_idle(&RELEASER);
        assert_eq!(REFUSED.load(Ordering::SeqCst), 1, "no immediate retry");

        // Even a due retry must not evict an object that is uploading again.
        UPLOADED.store(0, Ordering::SeqCst);
        RELEASER.lock().failed.get_mut(&path).unwrap().after = Instant::now();
        assert!(RELEASER.sweep(Instant::now()));
        wait_idle(&RELEASER);
        assert_eq!(REFUSED.load(Ordering::SeqCst), 1);
        assert!(RELEASER.lock().failed[&path].after > Instant::now());

        // Reads postpone a due retry until the hydrated copy is idle again.
        UPLOADED.store(1, Ordering::SeqCst);
        RELEASER.lock().failed.get_mut(&path).unwrap().after = Instant::now();
        let read = Instant::now();
        RELEASER.touch(&path, read);
        assert!(RELEASER.sweep(read));
        wait_idle(&RELEASER);
        assert_eq!(REFUSED.load(Ordering::SeqCst), 1);
        RELEASER.sweep(read + HYDRATED_IDLE);
        wait_idle(&RELEASER);
        assert_eq!(REFUSED.load(Ordering::SeqCst), 2);
        assert_eq!(RELEASED.load(Ordering::SeqCst), 2);
        assert!(RELEASER.lock().failed.is_empty());
    }

    #[test]
    fn release_retry_delay_doubles_and_is_capped() {
        let now = Instant::now();
        let mut retry = Retry::refused(None, now);
        assert_eq!(retry.after.duration_since(now), RELEASE_RETRY_MIN);
        retry = Retry::refused(Some(retry), now);
        assert_eq!(retry.after.duration_since(now), RELEASE_RETRY_MIN * 2);
        for _ in 0..100 {
            retry = Retry::refused(Some(retry), now);
            assert!(retry.after.duration_since(now) <= RELEASE_RETRY_MAX);
        }
        assert_eq!(retry.after.duration_since(now), RELEASE_RETRY_MAX);
    }

    #[test]
    fn retry_sweeps_are_bounded_and_discard_copies_already_released() {
        static POOL: ReadPool = ReadPool::new();
        static RELEASED: AtomicUsize = AtomicUsize::new(0);
        fn evict(_: &Path) -> Result<u64, EvictionFailure> {
            RELEASED.fetch_add(1, Ordering::SeqCst);
            Ok(1)
        }
        fn materialized(path: &Path) -> bool {
            path != Path::new("already-released")
        }
        static RELEASER: Releaser = Releaser::new(&POOL, evict, materialized, always);
        let now = Instant::now();
        let count = RETRIES_PER_SWEEP_MAX_COUNT + 4;
        {
            let mut state = RELEASER.lock();
            for index in 0..count {
                state.failed.insert(
                    PathBuf::from(format!("refused-{index:03}")),
                    Retry {
                        failures_count: 1,
                        after: now,
                    },
                );
            }
            state.failed.insert(
                PathBuf::from("already-released"),
                Retry {
                    failures_count: 1,
                    after: now,
                },
            );
        }
        assert!(RELEASER.sweep(now));
        wait_idle(&RELEASER);
        assert_eq!(
            RELEASED.load(Ordering::SeqCst),
            RETRIES_PER_SWEEP_MAX_COUNT - 1
        );
        assert_eq!(RELEASER.lock().failed.len(), 5);
        RELEASER.sweep(now);
        wait_idle(&RELEASER);
        assert_eq!(RELEASED.load(Ordering::SeqCst), count);
        assert!(RELEASER.lock().failed.is_empty());
        assert!(!RELEASER.sweep(now));
    }

    #[test]
    fn hydrated_copies_are_released_once_after_reads_stop() {
        static POOL: ReadPool = ReadPool::new();
        static RELEASED: AtomicUsize = AtomicUsize::new(0);
        fn evict(path: &Path) -> Result<u64, EvictionFailure> {
            assert_eq!(path, Path::new("p/hydrated"));
            RELEASED.fetch_add(1, Ordering::SeqCst);
            Ok(1)
        }
        static RELEASER: Releaser = Releaser::new(&POOL, evict, always, always);
        let start = Instant::now();
        let path = PathBuf::from("p/hydrated");
        RELEASER.hydrated(path.clone(), start);
        // Further range reads of the same pack keep it local.
        RELEASER.touch(&path, start + HYDRATED_IDLE);
        assert!(RELEASER.sweep(start + HYDRATED_IDLE + Duration::from_secs(1)));
        wait_idle(&RELEASER);
        assert_eq!(RELEASED.load(Ordering::SeqCst), 0);
        assert!(!RELEASER.sweep(start + HYDRATED_IDLE * 2));
        wait_idle(&RELEASER);
        assert!(!RELEASER.sweep(start + HYDRATED_IDLE * 3));
        wait_idle(&RELEASER);
        assert_eq!(RELEASED.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn live_front_is_released_every_round_while_backlog_is_sliced() {
        static POOL: ReadPool = ReadPool::new();
        static EVICTED: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
        static UPLOADING: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
        fn evict(path: &Path) -> Result<u64, EvictionFailure> {
            assert!(
                EVICTED.lock().unwrap().insert(path.to_path_buf()),
                "{path:?}"
            );
            Ok(1)
        }
        fn materialized(path: &Path) -> bool {
            path.is_file() && !EVICTED.lock().unwrap().contains(path)
        }
        fn uploaded(path: &Path) -> bool {
            !UPLOADING.lock().unwrap().contains(path)
        }
        static RELEASER: Releaser = Releaser::new(&POOL, evict, materialized, uploaded);

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let file = |relative: String| {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"x").unwrap();
            path
        };
        let shard = |index: u64| format!("{index:013x}");
        let mut backlog = Vec::new();
        for index in 0..8 {
            for object in 0..20 {
                backlog.push(file(format!("p/own/{}/{object:04}", shard(index))));
            }
        }
        let newest = shard(8);
        let front = file(format!("p/own/{newest}/0000"));
        let foreign = file(format!("p/other/{}/0000", shard(8)));
        let descriptor = file("cipherfs-store.json".into());
        std::fs::write(
            &descriptor,
            StoreDescriptor::new(
                cipherfs::core::index::VaultId([1; 16]),
                StoreLayout::default(),
            )
            .to_bytes(),
        )
        .unwrap();
        let shared_name = cipherfs::core::ObjectName::checkpoint_data(&[0x55u8; 116])
            .unwrap()
            .to_string();
        let shared = file(shared_name);
        // Still uploading in the live front: retried by later rounds.
        let uploading = file(format!("p/own/{newest}/0001"));
        UPLOADING.lock().unwrap().insert(uploading.clone());
        RELEASER
            .lock()
            .roots
            .insert(root.to_path_buf(), Root::default());
        let devices = vec!["own".to_owned()];
        let slice = 30;

        assert!(RELEASER.round(root, &devices, slice));
        wait_idle(&RELEASER);
        let released = |paths: &[PathBuf]| {
            let evicted = EVICTED.lock().unwrap();
            paths.iter().filter(|path| evicted.contains(*path)).count()
        };
        assert!(EVICTED.lock().unwrap().contains(&front));
        assert_eq!(released(&backlog), slice, "the backlog is sliced");

        // New objects appear in the live front during the backlog walk.
        let arrivals: Vec<_> = (2..12)
            .map(|object| file(format!("p/own/{newest}/{object:04}")))
            .collect();
        UPLOADING.lock().unwrap().clear();
        assert!(RELEASER.round(root, &devices, slice));
        wait_idle(&RELEASER);
        assert_eq!(released(&arrivals), arrivals.len(), "within one round");
        assert!(EVICTED.lock().unwrap().contains(&uploading));
        assert_eq!(released(&backlog), slice * 2);

        // The live front moves on; the shard left behind joins the backlog.
        let late = file(format!("p/own/{newest}/0099"));
        let next_front = file(format!("p/own/{}/0000", shard(9)));
        let mut rounds = 0;
        while RELEASER.round(root, &devices, slice) {
            wait_idle(&RELEASER);
            rounds += 1;
            assert!(rounds < 20, "backlog walk must finish");
        }
        wait_idle(&RELEASER);
        assert!(EVICTED.lock().unwrap().contains(&next_front));
        assert!(EVICTED.lock().unwrap().contains(&late));
        assert_eq!(released(&backlog), backlog.len());
        let evicted = EVICTED.lock().unwrap();
        for untouched in [&foreign, &descriptor, &shared] {
            assert!(!evicted.contains(untouched), "{untouched:?}");
        }
    }
}
