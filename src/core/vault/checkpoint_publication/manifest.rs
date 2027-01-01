//! Exact signed manifest intents and serial durable publication chains.

use super::*;
use crate::core::index::checkpoint_manifest::{
    self as codec, Manifest, ManifestLimits, OpenedManifest,
};

const INTENT_PREFIX: &[u8] = b"checkpoint-manifest-intent/v1/";
const PUBLISHER_PREFIX: &[u8] = b"checkpoint-manifest-publisher/v1/";
const FILE_NAME: &str = "manifest.c";

/// Exact locally durable signed publication; source/author admission is separate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedCheckpointManifest {
    name: ObjectName,
    bytes: Vec<u8>,
}
impl PreparedCheckpointManifest {
    /// Immutable physical c/ name committing to these complete bytes.
    pub fn name(&self) -> ObjectName {
        self.name
    }
    /// Original signed encrypted bytes, reused unchanged across every retry.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn intent_key(p: CheckpointPublicationReservation) -> Vec<u8> {
    [
        INTENT_PREFIX,
        p.publisher.0.as_slice(),
        &p.sequence.to_be_bytes(),
    ]
    .concat()
}
fn publisher_key(author: DeviceId) -> Vec<u8> {
    [PUBLISHER_PREFIX, author.0.as_slice()].concat()
}

struct Intent(pb::LocalCheckpointManifestIntent);
impl Intent {
    fn limits(&self) -> Result<ManifestLimits> {
        let limits = ManifestLimits {
            manifest_max_bytes: usize::try_from(self.0.manifest_max_bytes)
                .map_err(|_| invalid("Manifest budget overflow"))?,
        };
        limits.validate()?;
        Ok(limits)
    }
    fn opened(
        &self,
        inner: &VaultInner,
        p: CheckpointPublicationReservation,
    ) -> Result<OpenedManifest> {
        let header = codec::verify_manifest_signature(&self.0.ciphertext, self.limits()?)?;
        if header.publisher != p.publisher
            || header.publication_seq != p.sequence
            || header.key_epoch != p.epoch
        {
            return Err(invalid(
                "Manifest intent differs from its publication reservation",
            ));
        }
        let key = inner
            .index_keys
            .get(&p.epoch)
            .ok_or_else(|| invalid("Manifest intent epoch is unavailable"))?;
        let opened = codec::open_manifest(&self.0.ciphertext, key, self.limits()?)?;
        if opened.manifest.vault_id != inner.vault_id {
            return Err(invalid("Manifest intent vault differs"));
        }
        Ok(opened)
    }
}
impl WireValue for Intent {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        codec::verify_manifest_signature(&self.0.ciphertext, self.limits()?)?;
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > codec::MANIFEST_MAX_BYTES + 4096 {
            return Err(invalid("Manifest intent exceeds its bound"));
        }
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical manifest intent"));
        }
        Ok(value)
    }
}
#[derive(Default)]
struct Publisher(pb::LocalCheckpointManifestPublisher);
impl Publisher {
    fn latest(&self) -> Result<Option<ObjectName>> {
        self.0.latest_object_name.as_deref().map(|name| {
            if name.len() > 512 { return Err(invalid("Manifest publisher name exceeds its bound")); }
            let value = ObjectName::parse_checked(name)?;
            if value.to_string() != name || !matches!(value, ObjectName::Checkpoint { publication_seq, len, .. } if publication_seq != 0 && len != 0 && len <= codec::MANIFEST_MAX_BYTES as u64) {
                return Err(invalid("Manifest publisher head is not canonical"));
            }
            Ok(value)
        }).transpose()
    }
}
impl WireValue for Publisher {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.latest()?;
        if self.0.active_publication_sequence == Some(0) {
            return Err(invalid("Manifest active sequence is zero"));
        }
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 1024 {
            return Err(invalid("Manifest publisher row exceeds its bound"));
        }
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical manifest publisher row"));
        }
        Ok(value)
    }
}
fn publisher(inner: &VaultInner, tx: &impl TxRead) -> Result<Publisher> {
    let stored = tx.get_sealed::<Publisher>(Table::Settings, &publisher_key(inner.device_id))?;
    let was_present = stored.is_some();
    let head = stored.unwrap_or_default();
    let latest = head.latest()?;
    let last_sequence = if let Some(name) = latest {
        let ObjectName::Checkpoint {
            publisher,
            publication_seq,
            ..
        } = name
        else {
            return Err(invalid("Manifest publisher head kind differs"));
        };
        if publisher != inner.device_id {
            return Err(invalid("Manifest publisher identity differs"));
        }
        let p = reservation(inner, publication_seq)?;
        let intent = tx
            .get_sealed::<Intent>(Table::Settings, &intent_key(p))?
            .ok_or_else(|| invalid("Manifest publisher head has lost its ready intent"))?;
        if !intent.0.ready || intent.opened(inner, p)?.name != name {
            return Err(invalid("Manifest publisher head intent differs"));
        }
        Some(publication_seq)
    } else {
        None
    };
    let prefix = [INTENT_PREFIX, inner.device_id.0.as_slice()].concat();
    let rows = if let Some(next) = last_sequence.unwrap_or(0).checked_add(1) {
        let start = [prefix.as_slice(), &next.to_be_bytes()].concat();
        tx.range_raw_bounded(
            Table::Settings,
            &start,
            Some(&inputs::prefix_end(&prefix)?),
            2,
            INTENT_PREFIX.len() + 40,
            crate::core::storage::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
    } else {
        Vec::new()
    };
    if let Some(sequence) = head.0.active_publication_sequence {
        if rows.len() != 1 {
            return Err(invalid("Manifest publisher unfinished position differs"));
        }
        let (key, sealed) = &rows[0];
        let p = publication_for_row(inner, tx, key, INTENT_PREFIX, 0)?;
        let intent: Intent = tx.open_sealed(Table::Settings, key, sealed)?;
        if p.sequence != sequence || intent.0.ready {
            return Err(invalid("Manifest publisher unfinished intent differs"));
        }
    } else if !rows.is_empty() || (was_present && latest.is_none()) {
        return Err(invalid("Manifest publisher lost its committed position"));
    }
    Ok(head)
}
fn read_file(directory: &PrivateDirectory, intent: &Intent, object: ObjectName) -> Result<Vec<u8>> {
    let mut file = directory.open_file(FILE_NAME, false)?;
    let length = intent.0.ciphertext.len() as u64;
    if file.metadata()?.len() != length {
        return Err(invalid("Manifest spool length differs"));
    }
    let mut bytes = Vec::new();
    (&mut file).take(length + 1).read_to_end(&mut bytes)?;
    if !object.matches_payload(&bytes) || bytes != intent.0.ciphertext {
        return Err(invalid("Manifest spool bytes differ"));
    }
    Ok(bytes)
}
fn ensure_file(
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    intent: &Intent,
    object: ObjectName,
) -> Result<()> {
    let directory = spool(path, p, true)?;
    match read_file(&directory, intent, object) {
        Ok(_) => {
            directory.open_file(FILE_NAME, false)?.sync_all()?;
            directory.sync()?;
        }
        Err(Error::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound && !intent.0.ready =>
        {
            let mut nonce = [0; 16];
            crate::core::crypto::fill_random(&mut nonce)?;
            let temporary = format!("manifest-{}.tmp", hex::encode(nonce));
            let mut file = directory.create_file(&temporary)?;
            file.write_all(&intent.0.ciphertext)?;
            file.sync_all()?;
            directory.replace(&temporary, FILE_NAME)?;
            exit_at("after-manifest-rename");
            directory.sync()?;
        }
        Err(error) => return Err(error),
    }
    Ok(())
}
fn compare_draft(draft: Manifest, opened: &OpenedManifest) -> Result<()> {
    if draft != opened.manifest {
        return Err(invalid(
            "Manifest intent differs from its completed native inputs",
        ));
    }
    Ok(())
}

pub(super) fn prepare(
    inner: &VaultInner,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    limits: ManifestLimits,
) -> Result<PreparedCheckpointManifest> {
    require_publisher(inner)?;
    check_reservation(inner, p)?;
    limits.validate()?;
    let read = inner.db.read()?;
    let draft = inputs::draft_manifest(inner, &read, path, p)?;
    let existing = read.get_sealed::<Intent>(Table::Settings, &intent_key(p))?;
    let mut head = publisher(inner, &read)?;
    let mut intent = if let Some(intent) = existing {
        if intent.limits()? != limits {
            return Err(Error::InvalidConfig(
                "Manifest limits cannot change during resume".into(),
            ));
        }
        compare_draft(draft, &intent.opened(inner, p)?)?;
        intent
    } else {
        if head.0.active_publication_sequence.is_some() {
            return Err(Error::InvalidConfig(
                "Complete the pending manifest before advancing this publisher".into(),
            ));
        }
        if head.latest()?.is_some_and(|name| matches!(name, ObjectName::Checkpoint { publication_seq, .. } if publication_seq >= p.sequence)) {
            return Err(Error::InvalidConfig("Manifest publication would precede the completed publisher head".into()));
        }
        let key = inner
            .index_keys
            .get(&p.epoch)
            .ok_or_else(|| invalid("Manifest publication epoch is unavailable"))?;
        let device = inner
            .device
            .as_ref()
            .ok_or_else(|| invalid("Manifest signing identity is unavailable"))?;
        let ciphertext = codec::seal_manifest(
            &draft,
            p.epoch,
            key,
            device,
            limits,
            inner.membership.write_format()?,
        )?;
        let intent = Intent(pb::LocalCheckpointManifestIntent {
            ciphertext,
            manifest_max_bytes: limits.manifest_max_bytes as u64,
            layout_max_bytes: 0,
            ready: false,
        });
        head.0.active_publication_sequence = Some(p.sequence);
        drop(read);
        let tx = inner.db.write()?;
        tx.put_sealed(Table::Settings, &intent_key(p), &intent)?;
        tx.put_sealed(Table::Settings, &publisher_key(p.publisher), &head)?;
        tx.commit()?;
        exit_at("after-manifest-intent");
        intent
    };
    let opened = intent.opened(inner, p)?;
    if intent.0.ready {
        return read_ready(inner, path, p);
    }
    if head.0.active_publication_sequence != Some(p.sequence) {
        return Err(invalid(
            "Manifest intent lost its exclusive publisher position",
        ));
    }
    ensure_file(path, p, &intent, opened.name)?;
    exit_at("after-manifest-file");
    intent.0.ready = true;
    head.0.latest_object_name = Some(opened.name.to_string());
    head.0.active_publication_sequence = None;
    let tx = inner.db.write()?;
    tx.put_sealed(Table::Settings, &intent_key(p), &intent)?;
    tx.put_sealed(Table::Settings, &publisher_key(p.publisher), &head)?;
    // Only a manifest sealed exactly at the upgrade cut is `M_seal` (`FORMAT.md §6.5`).
    if super::finality_plans::is_upgrade_guardrail_anchor(&tx, opened.manifest.base_anchor)?
        && crate::core::storage::anchor_archive::frontier_for_anchor(
            &tx,
            opened.manifest.base_anchor,
        )? == opened.manifest.frontier
    {
        super::finality_plans::record_upgrade_guardrail_sealing_manifest(
            &tx,
            opened.manifest.base_anchor,
            opened.name,
        )?;
    }
    tx.commit()?;
    exit_at("after-manifest-ready");
    Ok(PreparedCheckpointManifest {
        name: opened.name,
        bytes: intent.0.ciphertext,
    })
}
fn ready_intent(
    inner: &VaultInner,
    tx: &impl TxRead,
    p: CheckpointPublicationReservation,
) -> Result<(Intent, OpenedManifest)> {
    check_reservation(inner, p)?;
    let intent = tx
        .get_sealed::<Intent>(Table::Settings, &intent_key(p))?
        .ok_or_else(|| Error::not_found("Checkpoint manifest is unavailable"))?;
    if !intent.0.ready {
        return Err(Error::not_found("Checkpoint manifest is not durable yet"));
    }
    let opened = intent.opened(inner, p)?;
    Ok((intent, opened))
}

pub(super) fn ready_claim(
    inner: &VaultInner,
    tx: &impl TxRead,
    p: CheckpointPublicationReservation,
) -> Result<OpenedManifest> {
    Ok(ready_intent(inner, tx, p)?.1)
}

pub(super) fn read_ready(
    inner: &VaultInner,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
) -> Result<PreparedCheckpointManifest> {
    let tx = inner.db.read()?;
    let (intent, opened) = ready_intent(inner, &tx, p)?;
    let bytes = match read_file(&spool(path, p, false)?, &intent, opened.name) {
        Ok(bytes) => bytes,
        Err(error)
            if spool_reclamation::missing(&error) && has_spool_proof(&tx, p, opened.name)? =>
        {
            intent.0.ciphertext
        }
        Err(error) if spool_reclamation::missing(&error) => {
            return Err(Error::Corrupted(format!(
                "Checkpoint spool manifest {} requires its original file or durable reclamation proof",
                opened.name
            )));
        }
        Err(error) => return Err(error),
    };
    Ok(PreparedCheckpointManifest {
        name: opened.name,
        bytes,
    })
}

pub(super) fn reclaim_file(
    inner: &VaultInner,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    name: ObjectName,
) -> Result<()> {
    let prepared = read_ready(inner, path, p)?;
    if prepared.name() != name || !name.matches_payload(prepared.bytes()) {
        return Err(invalid(
            "Publication manifest differs from its durable intent",
        ));
    }
    let proof = spool_reclamation::proof_key(p, name);
    if !has_spool_proof(&inner.db.read()?, p, name)? {
        let tx = inner.db.write()?;
        tx.put_sealed(Table::Settings, &proof, &name.to_string())?;
        tx.commit()?;
    }
    importer::exit_at("after-spool-manifest-proof");
    spool_reclamation::remove(&spool(path, p, false)?, FILE_NAME)?;
    importer::exit_at("after-spool-manifest-unlink");
    Ok(())
}

fn has_spool_proof(
    tx: &impl TxRead,
    p: CheckpointPublicationReservation,
    name: ObjectName,
) -> Result<bool> {
    let proof: Option<String> =
        tx.get_sealed_bounded(Table::Settings, &spool_reclamation::proof_key(p, name), 512)?;
    match proof {
        Some(proof) if proof == name.to_string() => Ok(true),
        Some(_) => Err(invalid(
            "Manifest spool proof differs from the durable intent",
        )),
        None => Ok(false),
    }
}

pub(super) fn check(inner: &VaultInner, tx: &impl TxRead, path: &std::path::Path) -> Result<()> {
    let mut latest = None;
    let mut active = None;
    let mut count = 0u64;
    tx.visit_raw(
        Table::Settings,
        INTENT_PREFIX,
        Some(&crate::core::helpers::prefix_end(INTENT_PREFIX)),
        |key, sealed| {
            let p = publication_for_row(inner, tx, key, INTENT_PREFIX, 0)?;
            let intent: Intent = tx.open_sealed(Table::Settings, key, sealed)?;
            let opened = intent.opened(inner, p)?;
            if inputs::retired(tx, p)? {
                let cut = sources::cut_for(tx, p)?;
                if !intent.0.ready
                    || cut.frontier != opened.manifest.frontier
                    || cut.base_anchor != opened.manifest.base_anchor
                {
                    return Err(invalid(
                        "Retired input build differs from its published cut",
                    ));
                }
            } else {
                compare_draft(inputs::draft_manifest(inner, tx, path, p)?, &opened)?;
            }
            if active.is_some() {
                return Err(invalid(
                    "Manifest intents do not form one serial publisher chain",
                ));
            }
            match read_file(&spool(path, p, false)?, &intent, opened.name) {
                Ok(_) => (),
                Err(error)
                    if spool_reclamation::missing(&error)
                        && (!intent.0.ready || has_spool_proof(tx, p, opened.name)?) => {}
                Err(error) => return Err(error),
            }
            if intent.0.ready {
                latest = Some(opened.name);
            } else {
                active = Some(p.sequence);
            }
            count = count
                .checked_add(1)
                .ok_or_else(|| invalid("Manifest intent count overflow"))?;
            Ok(())
        },
    )?;
    let mut heads = 0u64;
    tx.visit_raw(
        Table::Settings,
        PUBLISHER_PREFIX,
        Some(&crate::core::helpers::prefix_end(PUBLISHER_PREFIX)),
        |key, sealed| {
            if key != publisher_key(inner.device_id) {
                return Err(invalid("Manifest publisher key differs"));
            }
            let head: Publisher = tx.open_sealed(Table::Settings, key, sealed)?;
            if head.latest()? != latest
                || head.0.active_publication_sequence != active
                || count == 0
            {
                return Err(invalid(
                    "Manifest publisher head differs from its exact intent chain",
                ));
            }
            heads += 1;
            Ok(())
        },
    )?;
    if heads != u64::from(count != 0) {
        return Err(invalid("Manifest publisher head is missing"));
    }
    Ok(())
}
fn exit_at(phase: &str) {
    #[cfg(test)]
    if std::env::var("CIPHERFS_CHECKPOINT_MANIFEST_EXIT_PHASE").as_deref() == Ok(phase) {
        std::process::exit(71);
    }
    #[cfg(not(test))]
    let _ = phase;
}

pub(super) fn object_lengths(names: impl IntoIterator<Item = ObjectName>) -> Result<u64> {
    names
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .try_fold(0, |total, name| {
            let (_, length) = name
                .expected_content()
                .ok_or_else(|| invalid("Checkpoint size summary object has no sealed length"))?;
            codec::checked_size_sum(total, length)
        })
}

pub(super) fn archive_names(
    manifest: &codec::Manifest,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    partial: bool,
) -> Result<std::collections::BTreeSet<ObjectName>> {
    let mut names = std::collections::BTreeSet::new();
    for list in manifest.archive_lists() {
        names.extend(
            crate::core::index::finality::retained_state::page_list_names_with_keys(
                manifest.vault_id,
                keys,
                &list,
                &mut |name| fetch(&name),
                partial,
            )?,
        );
    }
    Ok(names)
}

pub(super) fn local_archives(
    inner: &VaultInner,
    path: &std::path::Path,
    manifest: &codec::Manifest,
    partial: bool,
) -> Result<std::collections::BTreeSet<ObjectName>> {
    archive_names(
        manifest,
        &|epoch| inner.index_keys.get(&epoch).map(|k| **k),
        &mut |name| super::bootstrap::read(path, *name),
        partial,
    )
}

pub(super) fn catalogue_and_shard_length(
    manifest: &codec::Manifest,
    fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    keys: &(impl crate::core::index::checkpoint::IndexKeyring + ?Sized),
) -> Result<u64> {
    let mut walker = crate::core::index::checkpoint_catalogue::CatalogueWalker::new(
        manifest.vault_id,
        manifest.catalog_root.clone(),
        Default::default(),
    )?;
    let mut names = std::collections::BTreeSet::new();
    while let Some(reference) = walker.next(
        &mut |name| {
            names.insert(*name);
            fetch(name)
        },
        keys,
    )? {
        names.insert(reference.name());
    }
    object_lengths(names)
}

/// Authenticate the pages that determine which objects a manifest reaches.
pub(super) fn data_names(
    vault_id: crate::core::index::VaultId,
    opened: OpenedManifest,
    fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    key_for: impl Fn(KeyEpoch) -> Result<Option<[u8; 32]>>,
) -> Result<std::collections::BTreeSet<ObjectName>> {
    let manifest = opened.manifest;
    let keyring_fn = |epoch: KeyEpoch| {
        key_for(epoch)?.ok_or_else(|| Error::not_found("Checkpoint catalogue key is unavailable"))
    };
    let keyring = crate::core::index::checkpoint::EpochKeys(&keyring_fn);
    let mut walker = crate::core::index::checkpoint_catalogue::CatalogueWalker::new(
        vault_id,
        manifest.catalog_root,
        Default::default(),
    )?;
    let mut names = std::collections::BTreeSet::new();
    while let Some(reference) = walker.next(
        &mut |name| {
            names.insert(*name);
            fetch(name)
        },
        &keyring,
    )? {
        names.insert(reference.name());
    }
    let archives = [
        (
            crate::core::index::finality::retained_state::ArchiveKind::Authority,
            manifest.authority_archive_pages,
        ),
        (
            crate::core::index::finality::retained_state::ArchiveKind::Anchors,
            manifest.anchor_archive_pages,
        ),
    ];
    let lookup = |epoch: KeyEpoch| key_for(epoch).ok().flatten();
    for (kind, pages) in archives {
        crate::core::index::finality::retained_state::visit_archive_pages_with_keys(
            vault_id,
            Some(opened.key_epoch),
            &lookup,
            kind,
            &pages,
            |name| fetch(&name),
            |_| Ok(()),
        )?;
        names.extend(
            crate::core::index::finality::retained_state::page_list_names_with_keys(
                vault_id,
                &lookup,
                &pages,
                &mut |name| fetch(&name),
                false,
            )?,
        );
    }
    Ok(names)
}

impl Vault {
    /// Read original permission carriers from an authenticated checkpoint
    /// archive. The usual permission-proof admission still verifies them.
    pub fn checkpoint_archived_permission_originals(
        &self,
        manifest: &Manifest,
        limits: crate::core::artifact_limits::LogicalArtifactLimits,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Vec<Vec<u8>>> {
        use crate::core::index::finality::retained_state::{
            ArchiveKind, visit_archive_pages_with_keys,
        };
        use crate::core::index::{authority, segment};

        let mut originals = Vec::new();
        let mut total = 0usize;
        let mut observations = std::collections::BTreeSet::new();
        // This discovery API only extracts carriers. Archive admission checks
        // the epoch against the signed envelope before accepting the cut.
        visit_archive_pages_with_keys(
            manifest.vault_id,
            None,
            &|epoch| self.lock_inner().ok()?.index_keys.get(&epoch).map(|k| **k),
            ArchiveKind::Authority,
            &manifest.authority_archive_pages,
            |name| fetch(&name),
            |bytes| {
                let header = segment::verify_signature(bytes)?;
                let inner = self.lock_inner()?;
                let source_key = inner
                    .index_keys
                    .get(&header.epoch)
                    .map(|key| **key)
                    .ok_or_else(|| Error::not_found("Archived permission key is unavailable"))?;
                let source = inner.decode_index_segment(bytes, &source_key)?;
                if source.vault_id != manifest.vault_id {
                    return Err(invalid(
                        "Archived permission source belongs to another vault",
                    ));
                }
                let permission = authority::carries_authority(&source);
                for record in &source.records {
                    if let crate::core::index::IndexRecord::MemberDormant(value) = record {
                        let reference = value.last_position;
                        observations.insert((reference.device, reference.seq, reference.hash));
                    }
                }
                total = total
                    .checked_add(bytes.len())
                    .ok_or_else(|| invalid("Archived permission proof size overflow"))?;
                if total > limits.max_wire_size_bytes()
                    || originals.len() >= limits.max_entries_count()
                {
                    return Err(invalid("Archived permission proof exceeds local budget"));
                }
                let identity = (source.device, source.seq, segment::segment_hash(bytes));
                originals.push((identity, permission, bytes.to_vec()));
                Ok(())
            },
        )?;
        let mut result = Vec::with_capacity(originals.len());
        for (identity, permission, bytes) in originals {
            if !(permission || observations.contains(&identity)) {
                return Err(invalid(
                    "Authority archive contains an unreferenced ordinary segment",
                ));
            }
            result.push(bytes);
        }
        Ok(result)
    }

    /// Cache the exact manifest and catalogue evidence reachable from a named checkpoint.
    pub fn cache_checkpoint_reachability(
        &self,
        expected: ObjectName,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<()> {
        let exact = {
            let inner = self.lock_inner()?;
            super::bootstrap::read_manifest(&inner, &self.path, expected)?
        };
        let bytes = exact
            .map_or_else(|| fetch(&expected), |bytes| Ok(Some(bytes)))?
            .ok_or_else(|| Error::not_found("Checkpoint manifest is unavailable"))?;
        let mut cached = |name: &ObjectName| {
            if let Some(bytes) = super::bootstrap::read(&self.path, *name)? {
                return Ok(Some(bytes));
            }
            let fetched = fetch(name)?;
            if let Some(bytes) = &fetched {
                super::bootstrap::retain(&self.path, *name, bytes)?;
            }
            Ok(fetched)
        };
        self.checkpoint_manifest_data_names(expected, &bytes, &mut cached)?;
        // The checkpoint also protects the compaction lists of its base, which a device
        // that joined at this checkpoint has not read.
        let (vault_id, base) = {
            let inner = self.lock_inner()?;
            let claim = inspect(&inner, expected, &bytes, Default::default())?
                .ok_or_else(|| Error::not_found("Checkpoint manifest key is unavailable"))?;
            let base = claim.manifest.base_anchor;
            let candidate = (base != inner.trust_anchor.genesis_hash)
                .then(|| {
                    let tx = inner.db.read()?;
                    crate::core::storage::anchor_archive::candidate_for_identity(&tx, base)
                })
                .transpose()?;
            (inner.vault_id, candidate)
        };
        for list in base.iter().flat_map(|base| {
            base.compacted_versions
                .iter()
                .chain(&base.compacted_packs)
                .map(|g| &g.pages)
        }) {
            crate::core::index::finality::retained_state::page_list_names_with_keys(
                vault_id,
                &|epoch| {
                    let inner = self.lock_inner().ok()?;
                    inner.index_keys.get(&epoch).map(|key| **key)
                },
                list,
                &mut |name| cached(&name),
                false,
            )?;
        }
        let inner = self.lock_inner()?;
        if super::importer::registered_manifest_bytes(&inner, expected)?.is_none() {
            super::bootstrap::retain(&self.path, expected, &bytes)?;
        }
        Ok(())
    }

    /// Walk and authenticate every data object referenced by an exact checkpoint
    /// manifest. The fetch callback runs without the Vault mutex held.
    pub fn checkpoint_manifest_data_names(
        &self,
        expected: ObjectName,
        bytes: &[u8],
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<std::collections::BTreeSet<ObjectName>> {
        let (opened, vault_id) = {
            let inner = self.lock_inner()?;
            if !expected.matches_payload(bytes) {
                return Err(invalid("Checkpoint bytes differ from their object name"));
            }
            let header = codec::verify_manifest_signature(bytes, ManifestLimits::default())?;
            let key = inner
                .index_keys
                .get(&header.key_epoch)
                .ok_or_else(|| Error::not_found("Checkpoint manifest key is unavailable"))?;
            let opened = codec::open_manifest(bytes, key, ManifestLimits::default())?;
            if opened.name != expected || opened.manifest.vault_id != inner.vault_id {
                return Err(invalid("Checkpoint manifest identity or vault differs"));
            }
            (opened, inner.vault_id)
        };
        data_names(vault_id, opened, fetch, |epoch| {
            Ok(self.lock_inner()?.index_keys.get(&epoch).map(|key| **key))
        })
    }

    /// Read the original signed ciphertext from the ready spool or its durable intent.
    pub fn prepared_checkpoint_manifest(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<PreparedCheckpointManifest> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            read_ready(&inner, &self.path, publication)
        })
    }
}

impl Vault {
    /// Inspect a signature-authenticated unapproved claim using an already held epoch.
    /// None means its original key is unavailable; no key/authority/state is imported.
    pub fn inspect_checkpoint_manifest_claim(
        &self,
        expected: ObjectName,
        bytes: &[u8],
        limits: ManifestLimits,
    ) -> Result<Option<OpenedManifest>> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            inspect(&inner, expected, bytes, limits)
        })
    }
}

pub(super) fn inspect(
    inner: &VaultInner,
    expected: ObjectName,
    bytes: &[u8],
    limits: ManifestLimits,
) -> Result<Option<OpenedManifest>> {
    if !matches!(expected, ObjectName::Checkpoint { .. }) || !expected.matches_payload(bytes) {
        return Err(invalid(
            "Checkpoint claim differs from its exact physical name",
        ));
    }
    let header = codec::verify_manifest_signature(bytes, limits)?;
    if !matches!(expected, ObjectName::Checkpoint { publisher, publication_seq, .. }
                if publisher == header.publisher && publication_seq == header.publication_seq)
    {
        return Err(invalid(
            "Checkpoint claim header differs from its named publisher position",
        ));
    }
    let Some(key) = inner.index_keys.get(&header.key_epoch) else {
        return Ok(None);
    };
    let claim = codec::open_manifest(bytes, key, limits)?;
    if claim.name != expected || claim.manifest.vault_id != inner.vault_id {
        return Err(invalid("Checkpoint claim identity or vault differs"));
    }
    Ok(Some(claim))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finish_inputs(
        vault: &Vault,
        publication: CheckpointPublicationReservation,
    ) -> Result<CheckpointInputBuildSession> {
        let mut build = vault
            .start_checkpoint_input_build(publication, CheckpointInputBuildOptions::default())?;
        for round in 0..128 {
            if build.step()?.complete {
                break;
            }
            assert!(round < 127);
        }
        for round in 0..128 {
            if build
                .build_shards_step(ShardLimits::default(), CatalogueLimits::default())?
                .root
                .is_some()
            {
                break;
            }
            assert!(round < 127);
        }
        Ok(build)
    }

    #[test]
    fn checkpoint_manifest_process_exit_child() -> Result<()> {
        let Some(root) = std::env::var_os("CIPHERFS_CHECKPOINT_MANIFEST_EXIT_ROOT") else {
            return Ok(());
        };
        let vault = Vault::open(root, "pw")?;
        let p = vault.checkpoint_publication_reservation(1)?;
        vault
            .resume_checkpoint_input_build(p)?
            .prepare_manifest(ManifestLimits::default())?;
        Err(invalid("Manifest child missed its process-exit boundary"))
    }

    #[test]
    fn checkpoint_manifest_process_exits_preserve_exact_ciphertext_and_serial_predecessor()
    -> Result<()> {
        for phase in [
            "after-manifest-intent",
            "after-manifest-rename",
            "after-manifest-file",
            "after-manifest-ready",
        ] {
            let root = tempfile::tempdir()?;
            let vault = Vault::create(root.path(), "pw")?;
            vault.write_file("first", b"captured original")?;
            let first = vault.reserve_checkpoint_publication()?;
            let build = finish_inputs(&vault, first)?;
            drop(build);
            vault.close()?;
            let child = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "core::vault::checkpoint_publication::manifest::tests::checkpoint_manifest_process_exit_child", "--nocapture"])
                .env("CIPHERFS_CHECKPOINT_MANIFEST_EXIT_ROOT", root.path())
                .env("CIPHERFS_CHECKPOINT_MANIFEST_EXIT_PHASE", phase).output()?;
            assert_eq!(
                child.status.code(),
                Some(71),
                "{phase}: {}",
                String::from_utf8_lossy(&child.stderr)
            );
            let vault = Vault::open(root.path(), "pw")?;
            vault.fsck(true)?;
            let (original, was_ready) = {
                let inner = vault.lock_inner()?;
                let intent = inner
                    .db
                    .read()?
                    .get_sealed::<Intent>(Table::Settings, &intent_key(first))?
                    .unwrap();
                (intent.0.ciphertext, intent.0.ready)
            };
            if !was_ready {
                let file = root
                    .path()
                    .join("checkpoint-publications")
                    .join(format!(
                        "{}-{:016x}",
                        hex::encode(first.publisher.0),
                        first.sequence
                    ))
                    .join(FILE_NAME);
                if file.exists() {
                    let mut damaged = original.clone();
                    damaged[0] ^= 1;
                    std::fs::write(&file, damaged)?;
                    assert!(vault.fsck(true).is_err());
                    std::fs::write(&file, &original)?;
                    vault.fsck(true)?;
                }
            }
            vault.write_file("later", b"next publication only")?;
            let second = vault.reserve_checkpoint_publication()?;
            let next = finish_inputs(&vault, second)?;
            if !was_ready {
                assert!(next.prepare_manifest(ManifestLimits::default()).is_err());
                assert!(vault.prepared_checkpoint_manifest(first).is_err());
            }
            let original_build = vault.resume_checkpoint_input_build(first)?;
            let prepared = original_build.prepare_manifest(ManifestLimits::default())?;
            assert_eq!(prepared.bytes(), original);
            assert_eq!(vault.prepared_checkpoint_manifest(first)?, prepared);
            let prepared_next = next.prepare_manifest(ManifestLimits::default())?;
            let key = {
                let inner = vault.lock_inner()?;
                **inner.index_keys.get(&second.epoch).unwrap()
            };
            let opened =
                codec::open_manifest(prepared_next.bytes(), &key, ManifestLimits::default())?;
            assert_eq!(opened.manifest.publication_seq, second.sequence);
            assert_eq!(
                original_build.prepare_manifest(ManifestLimits::default())?,
                prepared
            );
            assert!(
                opened.manifest.author_roots[0].contribution_count
                    > codec::open_manifest(prepared.bytes(), &key, ManifestLimits::default())?
                        .manifest
                        .author_roots[0]
                        .contribution_count
            );
            vault.fsck(true)?;
        }
        Ok(())
    }

    #[test]
    fn checkpoint_manifest_requires_complete_output_and_retains_missing_ready_file_error()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.write_file("file", b"original")?;
        let publication = vault.reserve_checkpoint_publication()?;
        let build = vault
            .start_checkpoint_input_build(publication, CheckpointInputBuildOptions::default())?;
        assert!(build.prepare_manifest(ManifestLimits::default()).is_err());
        drop(build);
        let build = finish_inputs(&vault, publication)?;
        assert!(
            build
                .prepare_manifest(ManifestLimits {
                    manifest_max_bytes: 1,
                })
                .is_err()
        );
        let prepared = build.prepare_manifest(ManifestLimits::default())?;
        let head = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            let head = tx
                .get_sealed::<Publisher>(Table::Settings, &publisher_key(publication.publisher))?
                .unwrap();
            tx.remove_raw(Table::Settings, &publisher_key(publication.publisher))?;
            tx.commit()?;
            head
        };
        assert!(build.prepare_manifest(ManifestLimits::default()).is_err());
        assert!(vault.fsck(true).is_err());
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.put_sealed(
                Table::Settings,
                &publisher_key(publication.publisher),
                &head,
            )?;
            tx.commit()?;
        }
        let path = root
            .path()
            .join("checkpoint-publications")
            .join(format!(
                "{}-{:016x}",
                hex::encode(publication.publisher.0),
                publication.sequence
            ))
            .join(FILE_NAME);
        std::fs::remove_file(path)?;
        assert!(vault.prepared_checkpoint_manifest(publication).is_err());
        assert!(build.prepare_manifest(ManifestLimits::default()).is_err());
        assert!(vault.fsck(true).is_err());
        let inner = vault.lock_inner()?;
        let intent = inner
            .db
            .read()?
            .get_sealed::<Intent>(Table::Settings, &intent_key(publication))?
            .unwrap();
        assert!(intent.0.ready);
        assert_eq!(intent.0.ciphertext, prepared.bytes());
        Ok(())
    }
}
