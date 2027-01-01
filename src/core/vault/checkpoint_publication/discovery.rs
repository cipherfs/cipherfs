//! Bounded resumable discovery inbox; envelopes never install authoritative state.
use super::*;
use crate::core::StoreId;
use crate::core::index::checkpoint_manifest::{self as codec, ManifestLimits};

const JOB_PREFIX: &[u8] = b"checkpoint-discovery/v1/";
const CANDIDATE_PREFIX: &[u8] = b"checkpoint-candidate/v1/";
const OBSERVATION_PREFIX: &[u8] = b"checkpoint-candidate-seen/v1/";
const UNUSABLE_PREFIX: &[u8] = b"checkpoint-candidate-unusable/v1/";
const NAME_MAX_BYTES: usize = 256;
const RAW_CURSOR_MAX_BYTES: usize = 65536;
const PAGE_MAX_COUNT: usize = 1000;
const POLL_INTERVAL_MAX_MS: u64 = 86_400_000;
/// How long an unusable candidate is passed over before it is tried again.
const UNUSABLE_RETRY_MS: u64 = 3_600_000;
const JOB_MAX_BYTES: usize =
    PAGE_MAX_COUNT * (NAME_MAX_BYTES + 8) + 2 * RAW_CURSOR_MAX_BYTES + 1024;

/// Captured local discovery work and scheduling bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointDiscoveryOptions {
    /// Maximum names in one remote page, 1..1000; default 128.
    pub page_max_count: usize,
    /// Local cycle polling interval, 1..86400000 ms; default 60000.
    pub poll_interval_ms: u64,
    /// Complete envelope and opaque layout byte budgets.
    pub manifest: ManifestLimits,
}
impl Default for CheckpointDiscoveryOptions {
    fn default() -> Self {
        Self {
            page_max_count: 128,
            poll_interval_ms: 60_000,
            manifest: ManifestLimits::default(),
        }
    }
}
impl CheckpointDiscoveryOptions {
    fn validate(self) -> Result<()> {
        self.manifest.validate()?;
        if !(1..=PAGE_MAX_COUNT).contains(&self.page_max_count)
            || !(1..=POLL_INTERVAL_MAX_MS).contains(&self.poll_interval_ms)
        {
            return Err(Error::InvalidConfig(
                "Checkpoint discovery bounds are out of range".into(),
            ));
        }
        Ok(())
    }
    fn proto(self) -> Result<pb::LocalCheckpointDiscoveryOptions> {
        self.validate()?;
        Ok(pb::LocalCheckpointDiscoveryOptions {
            page_max_count: self.page_max_count as u32,
            poll_interval_ms: self.poll_interval_ms,
            manifest_max_bytes: self.manifest.manifest_max_bytes as u64,
            layout_max_bytes: 0,
        })
    }
    fn from_proto(p: &pb::LocalCheckpointDiscoveryOptions) -> Result<Self> {
        let result = Self {
            page_max_count: p.page_max_count as usize,
            poll_interval_ms: p.poll_interval_ms,
            manifest: ManifestLimits {
                manifest_max_bytes: usize::try_from(p.manifest_max_bytes)
                    .map_err(|_| invalid("Discovery manifest budget overflow"))?,
            },
        };
        result.validate()?;
        Ok(result)
    }
}
/// Local work progress; counts never mean author approval or active admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointDiscoveryProgress {
    /// Compare-and-commit revision for the next transport response.
    pub revision: u64,
    /// Entire bounded listing cycles examined.
    pub cycle_count: u64,
    /// Candidates remaining in the committed current page.
    pub pending_candidate_count: usize,
    /// Local next-cycle deadline, Unix epoch milliseconds.
    pub next_poll_time_epoch_ms: u64,
}
/// One bounded transport request; callbacks execute outside the Vault mutex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointDiscoveryRequest {
    /// A local cycle deadline has not arrived.
    Idle(CheckpointDiscoveryProgress),
    /// Fetch one lexicographic c/ page after this exact exclusive raw name.
    List {
        /// Exact local revision to compare when committing the listing response.
        revision: u64,
        /// Exclusive raw name of the last fully examined page.
        after: Option<String>,
        /// Captured maximum raw names in this single page.
        page_max_count: usize,
    },
    /// Fetch the complete original candidate bytes.
    Fetch {
        /// Exact current revision for this candidate response.
        revision: u64,
        /// Complete immutable physical c/ identity to fetch.
        name: ObjectName,
    },
    /// An exact observation already exists; advance without another remote GET.
    Known {
        /// Exact current revision for the local acknowledgement.
        revision: u64,
        /// Immutable identity with an existing per-store observation.
        name: ObjectName,
    },
}
/// Examination result only; none of these authorize state installation or GC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointCandidateOutcome {
    /// A known-epoch, same-vault signed envelope was retained as unapproved.
    Stored,
    /// Exact bytes were already retained, or this store had an exact observation.
    Known,
    /// Object is not yet visible, or its original epoch is not yet available.
    Deferred,
    /// Physical identity, signature, canonical envelope or vault did not match.
    Rejected,
}
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn job_key(store: StoreId) -> Vec<u8> {
    [JOB_PREFIX, store.0.as_slice()].concat()
}
fn object_suffix(object: ObjectName) -> Result<Vec<u8>> {
    let ObjectName::Checkpoint {
        publisher,
        publication_seq,
        hash,
        len,
    } = object
    else {
        return Err(invalid("Expected a checkpoint candidate name"));
    };
    if publication_seq == 0 || len == 0 || len > codec::MANIFEST_MAX_BYTES as u64 {
        return Err(invalid("Candidate position or length is out of range"));
    }
    Ok([
        publisher.0.as_slice(),
        &publication_seq.to_be_bytes(),
        &hash,
        &len.to_be_bytes(),
    ]
    .concat())
}
fn from_suffix(bytes: &[u8]) -> Result<ObjectName> {
    if bytes.len() != 80 {
        return Err(invalid("Candidate key length differs"));
    }
    let value = ObjectName::Checkpoint {
        publisher: DeviceId(crate::core::helpers::try_bytes_into(&bytes[..32])?),
        publication_seq: u64::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[32..40])?),
        hash: crate::core::helpers::try_bytes_into(&bytes[40..72])?,
        len: u64::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[72..80])?),
    };
    object_suffix(value)?;
    Ok(value)
}
fn candidate_key(object: ObjectName) -> Result<Vec<u8>> {
    Ok([CANDIDATE_PREFIX, object_suffix(object)?.as_slice()].concat())
}
fn observation_key(store: StoreId, object: ObjectName) -> Result<Vec<u8>> {
    Ok([
        OBSERVATION_PREFIX,
        store.0.as_slice(),
        object_suffix(object)?.as_slice(),
    ]
    .concat())
}
fn unusable_key(store: StoreId, object: ObjectName) -> Result<Vec<u8>> {
    Ok([
        UNUSABLE_PREFIX,
        store.0.as_slice(),
        object_suffix(object)?.as_slice(),
    ]
    .concat())
}
fn candidate_name(text: &str) -> Result<ObjectName> {
    raw_name(text)?;
    if text.len() > NAME_MAX_BYTES {
        return Err(invalid("Checkpoint candidate name exceeds 256 bytes"));
    }
    let value = ObjectName::parse_checked(text)?;
    object_suffix(value)?;
    if value.to_string() != text {
        return Err(invalid("Noncanonical checkpoint candidate name"));
    }
    Ok(value)
}
fn raw_name(text: &str) -> Result<()> {
    if !text.starts_with("c/") || text.len() > RAW_CURSOR_MAX_BYTES {
        return Err(invalid(
            "Discovery listing name exceeds its namespace/bound",
        ));
    }
    Ok(())
}
struct Job(pb::LocalCheckpointDiscovery);
impl Job {
    fn options(&self) -> Result<CheckpointDiscoveryOptions> {
        CheckpointDiscoveryOptions::from_proto(crate::core::wire::required(
            self.0.options.as_ref(),
            "discovery options",
        )?)
    }
    fn current(&self) -> Result<Option<ObjectName>> {
        self.0
            .pending_object_names
            .get(self.0.pending_index as usize)
            .map(|v| candidate_name(v))
            .transpose()
    }
    fn progress(&self) -> CheckpointDiscoveryProgress {
        CheckpointDiscoveryProgress {
            revision: self.0.revision,
            cycle_count: self.0.cycle_count,
            pending_candidate_count: self.0.pending_object_names.len()
                - self.0.pending_index as usize,
            next_poll_time_epoch_ms: self.0.next_poll_epoch_ms,
        }
    }
    fn validate(&self) -> Result<()> {
        let options = self.options()?;
        if self.0.revision == 0
            || self.0.pending_object_names.len() > options.page_max_count
            || (self.0.pending_object_names.is_empty()
                && (self.0.pending_index != 0 || self.0.page_next_after.is_some()))
            || (!self.0.pending_object_names.is_empty()
                && (self.0.pending_index as usize >= self.0.pending_object_names.len()
                    || self.0.next_poll_epoch_ms != 0))
        {
            return Err(invalid("Invalid checkpoint discovery progress"));
        }
        if let Some(after) = &self.0.after {
            raw_name(after)?;
        }
        if let Some(after) = &self.0.page_next_after {
            raw_name(after)?;
        }
        let mut previous = self.0.after.as_deref();
        for text in &self.0.pending_object_names {
            candidate_name(text)?;
            if previous.is_some_and(|v| v >= text.as_str())
                || self.0.page_next_after.as_ref().is_some_and(|v| v < text)
            {
                return Err(invalid(
                    "Discovery pending names are not an exact ordered page",
                ));
            }
            previous = Some(text);
        }
        if self.0.after.is_some() && self.0.next_poll_epoch_ms != 0 {
            return Err(invalid("Discovery deadline interrupts a listing cycle"));
        }
        Ok(())
    }
    fn bump(&mut self) -> Result<()> {
        self.0.revision = self
            .0
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("Discovery revision overflow"))?;
        Ok(())
    }
    fn finish_page(&mut self, now: u64) -> Result<()> {
        self.0.pending_object_names.clear();
        self.0.pending_index = 0;
        if let Some(after) = self.0.page_next_after.take() {
            self.0.after = Some(after);
            self.0.next_poll_epoch_ms = 0;
        } else {
            self.0.after = None;
            self.0.last_poll_time_epoch_ms = now;
            self.0.next_poll_epoch_ms = now.saturating_add(self.options()?.poll_interval_ms);
            self.0.cycle_count = self
                .0
                .cycle_count
                .checked_add(1)
                .ok_or_else(|| invalid("Discovery cycle count overflow"))?;
        }
        Ok(())
    }
    fn advance(&mut self, now: u64) -> Result<()> {
        self.0.pending_index += 1;
        if self.0.pending_index as usize == self.0.pending_object_names.len() {
            self.finish_page(now)?;
        }
        self.bump()
    }
}
impl WireValue for Job {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > JOB_MAX_BYTES {
            return Err(invalid("Discovery journal exceeds its bound"));
        }
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical discovery journal"));
        }
        Ok(value)
    }
}
struct Candidate(pb::LocalCheckpointManifestCandidate);
impl Candidate {
    fn check(&self, inner: &VaultInner, expected: ObjectName) -> Result<()> {
        if self.0.vault_id != inner.vault_id.0 || !expected.matches_payload(&self.0.ciphertext) {
            return Err(invalid("Candidate inbox identity or vault differs"));
        }
        let header =
            codec::verify_manifest_signature(&self.0.ciphertext, ManifestLimits::default())?;
        if !matches!(expected, ObjectName::Checkpoint { publisher, publication_seq, .. }
            if publisher == header.publisher && publication_seq == header.publication_seq)
        {
            return Err(invalid(
                "Candidate inbox header differs from its named publisher position",
            ));
        }
        if let Some(key) = inner.index_keys.get(&header.key_epoch) {
            let opened = codec::open_manifest(&self.0.ciphertext, key, ManifestLimits::default())?;
            if opened.name != expected || opened.manifest.vault_id != inner.vault_id {
                return Err(invalid("Candidate inbox plaintext context differs"));
            }
        }
        Ok(())
    }
}
impl WireValue for Candidate {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.0.vault_id.len() != 16 {
            return Err(invalid("Candidate verified vault identity length differs"));
        }
        codec::verify_manifest_signature(&self.0.ciphertext, ManifestLimits::default())?;
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > codec::MANIFEST_MAX_BYTES + 128 {
            return Err(invalid("Candidate inbox row exceeds its bound"));
        }
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical candidate inbox row"));
        }
        Ok(value)
    }
}
struct Observation(u64);
impl WireValue for Observation {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(pb::LocalCheckpointCandidateObservation {
            observed_epoch_ms: self.0,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 16 {
            return Err(invalid("Candidate observation exceeds its bound"));
        }
        let p: pb::LocalCheckpointCandidateObservation = crate::core::wire::decode_message(bytes)?;
        let value = Self(p.observed_epoch_ms);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical candidate observation"));
        }
        Ok(value)
    }
}
fn load(tx: &impl TxRead, store: StoreId) -> Result<Job> {
    tx.get_sealed::<Job>(Table::Settings, &job_key(store))?
        .ok_or_else(|| Error::not_found("Checkpoint discovery is unavailable"))
}
fn has_seen(tx: &impl TxRead, store: StoreId, object: ObjectName) -> Result<bool> {
    if tx
        .get_sealed::<Observation>(Table::Settings, &observation_key(store, object)?)?
        .is_none()
    {
        return Ok(false);
    }
    if tx
        .get_raw_bounded(
            Table::Settings,
            &candidate_key(object)?,
            crate::core::storage::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        .is_none()
    {
        return Err(invalid(
            "Candidate observation lost its retained original bytes",
        ));
    }
    Ok(true)
}
fn expected(job: &Job, revision: u64, object: Option<ObjectName>) -> Result<()> {
    if job.0.revision != revision || job.current()? != object {
        return Err(Error::InvalidConfig(
            "Checkpoint discovery response is stale; retry current request".into(),
        ));
    }
    Ok(())
}
fn request(inner: &VaultInner, store: StoreId, job: &Job) -> Result<CheckpointDiscoveryRequest> {
    if let Some(name) = job.current()? {
        return Ok(if has_seen(&inner.db.read()?, store, name)? {
            CheckpointDiscoveryRequest::Known {
                revision: job.0.revision,
                name,
            }
        } else {
            CheckpointDiscoveryRequest::Fetch {
                revision: job.0.revision,
                name,
            }
        });
    }
    let now = inner.clock.now_ms();
    if now >= job.0.last_poll_time_epoch_ms && now < job.0.next_poll_epoch_ms {
        return Ok(CheckpointDiscoveryRequest::Idle(job.progress()));
    }
    Ok(CheckpointDiscoveryRequest::List {
        revision: job.0.revision,
        after: job.0.after.clone(),
        page_max_count: job.options()?.page_max_count,
    })
}
fn next(
    inner: &VaultInner,
    store: StoreId,
    options: CheckpointDiscoveryOptions,
) -> Result<CheckpointDiscoveryRequest> {
    options.validate()?;
    let read = inner.db.read()?;
    if let Some(job) = read.get_sealed::<Job>(Table::Settings, &job_key(store))? {
        if job.options()? != options {
            return Err(Error::InvalidConfig(
                "Discovery options cannot change during resume".into(),
            ));
        }
        return request(inner, store, &job);
    }
    drop(read);
    let job = Job(pb::LocalCheckpointDiscovery {
        options: Some(options.proto()?),
        revision: 1,
        ..Default::default()
    });
    let tx = inner.db.write()?;
    tx.put_sealed(Table::Settings, &job_key(store), &job)?;
    // Cursors and observations are local bookkeeping, not business facts.
    tx.discard_audit_dirty();
    tx.commit()?;
    request(inner, store, &job)
}
fn stage_page(
    inner: &VaultInner,
    store: StoreId,
    revision: u64,
    names: &[String],
    next_after: Option<&str>,
) -> Result<CheckpointDiscoveryProgress> {
    let tx = inner.db.write()?;
    let mut job = load(&tx, store)?;
    expected(&job, revision, None)?;
    if names.len() > job.options()?.page_max_count
        || next_after.is_some_and(|v| names.last().map(String::as_str) != Some(v))
    {
        return Err(invalid(
            "Discovery listing page exceeds its bound or exact marker",
        ));
    }
    let mut previous = job.0.after.as_deref();
    let mut pending = Vec::new();
    for text in names {
        raw_name(text)?;
        if previous.is_some_and(|v| v >= text.as_str()) {
            return Err(invalid("Discovery listing page is not strictly ordered"));
        }
        if candidate_name(text).is_ok() {
            pending.push(text.clone());
        }
        previous = Some(text);
    }
    job.0.pending_object_names = pending;
    job.0.pending_index = 0;
    job.0.page_next_after = next_after.map(str::to_owned);
    job.0.next_poll_epoch_ms = 0;
    if job.0.pending_object_names.is_empty() {
        job.finish_page(inner.clock.now_ms())?;
    }
    job.bump()?;
    tx.put_sealed(Table::Settings, &job_key(store), &job)?;
    let result = job.progress();
    // Cursors and observations are local bookkeeping, not business facts.
    tx.discard_audit_dirty();
    tx.commit()?;
    Ok(result)
}
fn examine(
    inner: &VaultInner,
    expected: ObjectName,
    bytes: &[u8],
    limits: ManifestLimits,
) -> Result<CheckpointCandidateOutcome> {
    if bytes.len() > limits.manifest_max_bytes || !expected.matches_payload(bytes) {
        return Ok(CheckpointCandidateOutcome::Rejected);
    }
    let header = match codec::verify_manifest_signature(bytes, limits) {
        Ok(header) => header,
        Err(error @ Error::UnsupportedFormat { .. }) => {
            tracing::warn!(
                error_code = "unsupported_checkpoint_manifest",
                %error,
                "Checkpoint discovery skipped a manifest that requires a newer format"
            );
            return Ok(CheckpointCandidateOutcome::Rejected);
        }
        Err(_) => return Ok(CheckpointCandidateOutcome::Rejected),
    };
    if !matches!(expected, ObjectName::Checkpoint { publisher, publication_seq, .. }
        if publisher == header.publisher && publication_seq == header.publication_seq)
    {
        return Ok(CheckpointCandidateOutcome::Rejected);
    }
    let Some(key) = inner.index_keys.get(&header.key_epoch) else {
        return Ok(CheckpointCandidateOutcome::Deferred);
    };
    let Ok(opened) = codec::open_manifest(bytes, key, limits) else {
        return Ok(CheckpointCandidateOutcome::Rejected);
    };
    if opened.name != expected || opened.manifest.vault_id != inner.vault_id {
        return Ok(CheckpointCandidateOutcome::Rejected);
    }
    Ok(CheckpointCandidateOutcome::Stored)
}
fn finish(
    inner: &VaultInner,
    store: StoreId,
    revision: u64,
    object: ObjectName,
    bytes: Option<&[u8]>,
    known: bool,
) -> Result<(CheckpointCandidateOutcome, CheckpointDiscoveryProgress)> {
    let read = inner.db.read()?;
    let mut job = load(&read, store)?;
    expected(&job, revision, Some(object))?;
    let oversized = matches!(object, ObjectName::Checkpoint { len, .. } if len > job.options()?.manifest.manifest_max_bytes as u64);
    let mut outcome = if oversized {
        CheckpointCandidateOutcome::Rejected
    } else if known {
        if !has_seen(&read, store, object)? {
            return Err(invalid("Discovery known response has no exact observation"));
        }
        CheckpointCandidateOutcome::Known
    } else if let Some(bytes) = bytes {
        examine(inner, object, bytes, job.options()?.manifest)?
    } else {
        CheckpointCandidateOutcome::Deferred
    };
    drop(read);
    let tx = inner.db.write()?;
    if outcome == CheckpointCandidateOutcome::Stored {
        let bytes = bytes.ok_or_else(|| invalid("Stored discovery result lacks original bytes"))?;
        if let Some(existing) =
            tx.get_sealed::<Candidate>(Table::Settings, &candidate_key(object)?)?
        {
            existing.check(inner, object)?;
            if existing.0.ciphertext != bytes {
                return Err(invalid("Immutable candidate inbox bytes would change"));
            }
            outcome = CheckpointCandidateOutcome::Known;
        } else {
            tx.put_sealed(
                Table::Settings,
                &candidate_key(object)?,
                &Candidate(pb::LocalCheckpointManifestCandidate {
                    ciphertext: bytes.to_vec(),
                    vault_id: inner.vault_id.0.to_vec(),
                }),
            )?;
        }
        if !has_seen(&tx, store, object)? {
            tx.put_sealed(
                Table::Settings,
                &observation_key(store, object)?,
                &Observation(inner.clock.now_ms()),
            )?;
        }
    }
    job.advance(inner.clock.now_ms())?;
    tx.put_sealed(Table::Settings, &job_key(store), &job)?;
    let progress = job.progress();
    // Cursors and observations are local bookkeeping, not business facts.
    tx.discard_audit_dirty();
    tx.commit()?;
    Ok((outcome, progress))
}

pub(super) fn check(inner: &VaultInner, tx: &impl TxRead) -> Result<()> {
    tx.visit_raw(
        Table::Settings,
        JOB_PREFIX,
        Some(&crate::core::helpers::prefix_end(JOB_PREFIX)),
        |key, sealed| {
            if key.len() != JOB_PREFIX.len() + 16 {
                return Err(invalid("Discovery store key length differs"));
            }
            let _: Job = tx.open_sealed(Table::Settings, key, sealed)?;
            Ok(())
        },
    )?;
    tx.visit_raw(
        Table::Settings,
        CANDIDATE_PREFIX,
        Some(&crate::core::helpers::prefix_end(CANDIDATE_PREFIX)),
        |key, sealed| {
            let object = from_suffix(
                key.get(CANDIDATE_PREFIX.len()..)
                    .ok_or_else(|| invalid("Candidate key is truncated"))?,
            )?;
            let value: Candidate = tx.open_sealed(Table::Settings, key, sealed)?;
            value.check(inner, object)
        },
    )?;
    tx.visit_raw(
        Table::Settings,
        OBSERVATION_PREFIX,
        Some(&crate::core::helpers::prefix_end(OBSERVATION_PREFIX)),
        |key, sealed| {
            if key.len() != OBSERVATION_PREFIX.len() + 96 {
                return Err(invalid("Candidate observation key length differs"));
            }
            let at = OBSERVATION_PREFIX.len();
            let store = StoreId(crate::core::helpers::try_bytes_into(&key[at..at + 16])?);
            let object = from_suffix(&key[at + 16..])?;
            let _: Observation = tx.open_sealed(Table::Settings, key, sealed)?;
            load(tx, store)?;
            let value = tx
                .get_sealed::<Candidate>(Table::Settings, &candidate_key(object)?)?
                .ok_or_else(|| invalid("Candidate observation lost its original"))?;
            value.check(inner, object)
        },
    )
}

impl Vault {
    /// Return retained, store-observed manifest identities for bootstrap selection.
    pub fn observed_checkpoint_candidates(&self, store: StoreId) -> Result<Vec<ObjectName>> {
        let inner = self.lock_inner()?;
        let db = inner.db.read()?;
        let prefix = [OBSERVATION_PREFIX, store.0.as_slice()].concat();
        let mut end = prefix.clone();
        let Some(position) = end.iter().rposition(|byte| *byte != u8::MAX) else {
            return Err(invalid("Candidate observation prefix has no upper bound"));
        };
        end[position] += 1;
        end.truncate(position + 1);
        let mut names = Vec::new();
        db.visit_raw(Table::Settings, &prefix, Some(&end), |key, _| {
            if key.len() != prefix.len() + 80 {
                return Err(invalid("Candidate observation key length differs"));
            }
            let object = from_suffix(&key[prefix.len()..])?;
            if db
                .get_raw_bounded(
                    Table::Settings,
                    &candidate_key(object)?,
                    crate::core::storage::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
                )?
                .is_some()
            {
                names.push(object);
            }
            Ok(())
        })?;
        Ok(names)
    }

    /// Persist that this store's copy of one immutable checkpoint is unusable.
    pub fn mark_checkpoint_candidate_unusable(
        &self,
        store: StoreId,
        object: ObjectName,
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        tx.put_sealed(
            Table::Settings,
            &unusable_key(store, object)?,
            &Observation(inner.clock.now_ms()),
        )?;
        tx.commit()
    }

    /// Whether a recent bootstrap attempt found this store's candidate unusable.
    /// The mark lapses, since a missing object may only have been late.
    pub fn checkpoint_candidate_is_unusable(
        &self,
        store: StoreId,
        object: ObjectName,
    ) -> Result<bool> {
        let inner = self.lock_inner()?;
        let marked = inner
            .db
            .read()?
            .get_sealed::<Observation>(Table::Settings, &unusable_key(store, object)?)?;
        let now_ms = inner.clock.now_ms();
        Ok(marked.is_some_and(|at| now_ms.saturating_sub(at.0) < UNUSABLE_RETRY_MS))
    }

    /// Read or initialize one local bounded discovery cursor. Returned requests
    /// carry revisions so remote I/O can run without holding the Vault mutex.
    pub fn checkpoint_discovery_next(
        &self,
        store: StoreId,
        options: CheckpointDiscoveryOptions,
    ) -> Result<CheckpointDiscoveryRequest> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            next(&inner, store, options)
        })
    }
    /// Commit one exact ordered raw listing page before fetching its candidates.
    pub fn stage_checkpoint_discovery_page(
        &self,
        store: StoreId,
        revision: u64,
        names: &[String],
        next_after: Option<&str>,
    ) -> Result<CheckpointDiscoveryProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            stage_page(&inner, store, revision, names, next_after)
        })
    }
    /// Retain a valid known-epoch same-vault envelope as an unapproved candidate,
    /// or advance a missing/invalid candidate for retry on the next listing cycle.
    pub fn examine_checkpoint_discovery_candidate(
        &self,
        store: StoreId,
        revision: u64,
        object: ObjectName,
        bytes: Option<&[u8]>,
    ) -> Result<(CheckpointCandidateOutcome, CheckpointDiscoveryProgress)> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            finish(&inner, store, revision, object, bytes, false)
        })
    }
    /// Advance an already observed exact candidate without fetching it again.
    pub fn acknowledge_known_checkpoint_candidate(
        &self,
        store: StoreId,
        revision: u64,
        object: ObjectName,
    ) -> Result<(CheckpointCandidateOutcome, CheckpointDiscoveryProgress)> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            finish(&inner, store, revision, object, None, true)
        })
    }
    /// Read the original ciphertext from the unapproved inbox. This does not
    /// install files, change a frontier, approve authors or authorize collection.
    pub fn checkpoint_manifest_candidate(&self, object: ObjectName) -> Result<Option<Vec<u8>>> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let Some(value) =
                tx.get_sealed::<Candidate>(Table::Settings, &candidate_key(object)?)?
            else {
                if super::importer::staged_enrollment_checkpoint(&tx, object)?
                    || super::importer::published_archive_matches(&tx, object)?
                {
                    return super::bootstrap::read_manifest(&inner, &self.path, object);
                }
                return Ok(None);
            };
            value.check(&inner, object)?;
            Ok(Some(value.0.ciphertext))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn freeze_review_unusable_checkpoint_candidate_is_tried_again() -> Result<()> {
        let root = tempfile::tempdir()?;
        let clock = std::sync::Arc::new(TestClock(AtomicU64::new(1_800_000_000_000)));
        let vault = Vault::create_with_clock(root.path(), "pw", clock.clone())?;
        let store = StoreId([92; 16]);
        let name = ObjectName::checkpoint(vault.device_id()?, 1, b"a late object")?;
        vault.mark_checkpoint_candidate_unusable(store, name)?;
        clock.0.fetch_add(UNUSABLE_RETRY_MS - 1, Ordering::SeqCst);
        assert!(vault.checkpoint_candidate_is_unusable(store, name)?);
        clock.0.fetch_add(1, Ordering::SeqCst);
        assert!(!vault.checkpoint_candidate_is_unusable(store, name)?);
        Ok(())
    }

    #[test]
    fn discovery_skips_overlong_checkpoint_name_and_keeps_its_cursor() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let store = StoreId([91; 16]);
        let options = CheckpointDiscoveryOptions {
            page_max_count: 1,
            ..Default::default()
        };
        let CheckpointDiscoveryRequest::List { revision, .. } =
            vault.checkpoint_discovery_next(store, options)?
        else {
            panic!("Expected listing request");
        };
        let long_name = format!("c/{}", "x".repeat(300));
        vault.stage_checkpoint_discovery_page(
            store,
            revision,
            std::slice::from_ref(&long_name),
            Some(&long_name),
        )?;
        assert!(matches!(vault.checkpoint_discovery_next(store, options)?,
            CheckpointDiscoveryRequest::List { after: Some(after), .. } if after == long_name));
        Ok(())
    }

    #[test]
    fn checkpoint_discovery_fences_stale_pages_and_replays_committed_candidate_after_reopen()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let store = StoreId([92; 16]);
        let options = CheckpointDiscoveryOptions {
            page_max_count: 1,
            ..Default::default()
        };
        let CheckpointDiscoveryRequest::List { revision, .. } =
            vault.checkpoint_discovery_next(store, options)?
        else {
            panic!("Expected initial list");
        };
        let object = ObjectName::checkpoint(DeviceId([93; 32]), 1, b"not yet visible")?;
        assert!(
            vault
                .stage_checkpoint_discovery_page(
                    store,
                    revision,
                    &[object.to_string(), object.to_string()],
                    None
                )
                .is_err()
        );
        assert!(
            matches!(vault.checkpoint_discovery_next(store, options)?, CheckpointDiscoveryRequest::List { revision: r, .. } if r == revision)
        );
        vault.stage_checkpoint_discovery_page(store, revision, &[object.to_string()], None)?;
        let pending = vault.checkpoint_discovery_next(store, options)?;
        assert!(
            vault
                .stage_checkpoint_discovery_page(store, revision, &[], None)
                .is_err()
        );
        vault.close()?;
        let vault = Vault::open(root.path(), "pw")?;
        assert_eq!(vault.checkpoint_discovery_next(store, options)?, pending);
        let CheckpointDiscoveryRequest::Fetch { revision, name } = pending else {
            panic!("Expected candidate replay");
        };
        let (result, progress) =
            vault.examine_checkpoint_discovery_candidate(store, revision, name, None)?;
        assert_eq!(result, CheckpointCandidateOutcome::Deferred);
        assert_eq!(progress.cycle_count, 1);
        assert!(
            vault
                .examine_checkpoint_discovery_candidate(store, revision, name, None)
                .is_err()
        );
        assert!(vault.checkpoint_manifest_candidate(object)?.is_none());
        vault.fsck(true)?;
        Ok(())
    }
    #[test]
    fn checkpoint_discovery_local_polling_recovers_from_wall_clock_rollback() -> Result<()> {
        let root = tempfile::tempdir()?;
        let clock = Arc::new(TestClock(AtomicU64::new(100)));
        let vault = Vault::create_with_clock(root.path(), "pw", clock.clone())?;
        let store = StoreId([94; 16]);
        let options = CheckpointDiscoveryOptions {
            poll_interval_ms: 10,
            ..Default::default()
        };
        let CheckpointDiscoveryRequest::List { revision, .. } =
            vault.checkpoint_discovery_next(store, options)?
        else {
            panic!("Expected list");
        };
        vault.stage_checkpoint_discovery_page(store, revision, &[], None)?;
        assert!(matches!(
            vault.checkpoint_discovery_next(store, options)?,
            CheckpointDiscoveryRequest::Idle(_)
        ));
        clock.0.store(99, Ordering::SeqCst);
        let CheckpointDiscoveryRequest::List {
            revision, after, ..
        } = vault.checkpoint_discovery_next(store, options)?
        else {
            panic!("Rollback must not postpone local discovery indefinitely");
        };
        assert!(after.is_none());
        let progress = vault.stage_checkpoint_discovery_page(store, revision, &[], None)?;
        assert_eq!(progress.cycle_count, 2);
        assert_eq!(progress.next_poll_time_epoch_ms, 109);
        vault.fsck(true)?;
        Ok(())
    }
}
