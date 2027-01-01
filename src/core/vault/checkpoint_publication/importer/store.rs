use super::*;
use crate::core::owner::private::{FileIdentity, PrivateDirectory};
use crate::core::storage::RedbFileBuilder as _;
use redb::TableHandle;

type Def = TableDefinition<'static, &'static [u8], &'static [u8]>;
pub(super) const DATA: Def = TableDefinition::new("inputs");
pub(super) const META: Def = TableDefinition::new("state");
pub(super) const SEEN: Def = TableDefinition::new("physical_keys");
pub(super) const CURRENT: Def = TableDefinition::new("current_shard");
pub(super) const VERIFIED: Def = TableDefinition::new("verified_hints");
pub(super) const ORIGINALS: Def = TableDefinition::new("originals");
/// Digests of the manifest pages read from the checkpoint, outside every author count.
pub(super) const PAGES: Def = TableDefinition::new("manifest_pages");
const TABLES: [Def; 7] = [DATA, META, SEEN, CURRENT, VERIFIED, ORIGINALS, PAGES];
const DOMAIN: &str = crate::core::format::labels::CHECKPOINT_IMPORT_SCRATCH;
pub(super) const REGISTRATION_MAX_BYTES: usize = 32 * 1024 * 1024 + 4096;

pub(super) fn canonical<M: Message + Default>(bytes: &[u8]) -> Result<M> {
    let p: M = crate::core::wire::decode_message(bytes)?;
    if p.encode_to_vec() != bytes {
        return Err(invalid("Noncanonical checkpoint import metadata"));
    }
    Ok(p)
}
pub(super) struct Registration(pub(super) pb::LocalCheckpointImportRegistration);
impl WireValue for Registration {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        let name = ObjectName::parse_checked(&p.manifest_object_name)?;
        if p.vault_id.len() != 16
            || !name.matches_payload(&p.manifest)
            || p.manifest.len() > 32 * 1024 * 1024
        {
            return Err(invalid("Invalid checkpoint import registration"));
        }
        digest(name)?;
        CheckpointImportOptions::decode(required(p.options.as_ref(), "import options")?)?;
        Ok(p.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > REGISTRATION_MAX_BYTES {
            return Err(invalid("Checkpoint import registration exceeds its bound"));
        }
        let value = Self(canonical(bytes)?);
        value.encode_wire()?;
        Ok(value)
    }
}
pub(super) fn registration(inner: &VaultInner, name: ObjectName) -> Result<Registration> {
    let row = inner
        .db
        .read()?
        .get_sealed_bounded::<Registration>(
            Table::Settings,
            &registration_key(name)?,
            REGISTRATION_MAX_BYTES,
        )?
        .ok_or_else(|| Error::not_found("Checkpoint import is not registered"))?;
    if row.0.vault_id != inner.vault_id.0 || row.0.manifest_object_name != name.to_string() {
        return Err(invalid("Checkpoint import registration context differs"));
    }
    Ok(row)
}
pub(super) fn claim(inner: &VaultInner, name: ObjectName, row: &Registration) -> Result<Manifest> {
    Ok(opened_claim(inner, name, row)?.manifest)
}
pub(super) fn opened_claim(
    inner: &VaultInner,
    name: ObjectName,
    row: &Registration,
) -> Result<OpenedManifest> {
    let opened = super::super::manifest::inspect(inner, name, &row.0.manifest, Default::default())?
        .ok_or_else(|| Error::not_found("Checkpoint import manifest epoch unavailable"))?;
    let m = &opened.manifest;
    let tx = inner.db.read()?;
    let archive = super::load_enrollment_archived_head(inner)?
        .filter(|archive| archive.proof.candidate.checkpoint == name);
    if let Some(archive) = &archive {
        archive
            .chain
            .require_claim_base(m.base_anchor, &m.frontier)?;
    } else {
        crate::core::storage::anchor_archive::require_cut_extends_base(
            &tx,
            m.base_anchor,
            &m.frontier,
        )?;
    }
    for tip in &m.frontier {
        if super::super::super::sync::source_is_held(inner, &tx, tip.device, tip.seq, None)? {
            return Err(Error::Locked(
                "Checkpoint contains a source held by a vote lock".into(),
            ));
        }
        if let Some(closed) =
            crate::core::storage::anchor_archive::closed_position(&tx, tip.device)?
        {
            if (tip.seq == closed.seq && tip.hash != closed.hash)
                || (tip.seq > closed.seq
                    && archive.is_none()
                    && tx
                        .segment_meta(&tip.device, tip.seq)?
                        .is_none_or(|meta| meta.hash != tip.hash))
            {
                return Err(Error::PermissionDenied(
                    "Checkpoint includes a closed member's unaccepted source".into(),
                ));
            }
        }
    }
    Ok(opened)
}
pub(super) fn directory(
    path: &std::path::Path,
    name: ObjectName,
    create: bool,
) -> Result<PrivateDirectory> {
    let root = PrivateDirectory::vault(path)?;
    let parent = root.child("checkpoint-imports", create)?;
    if create {
        root.sync()?;
    }
    let result = parent.child(&hex::encode(digest(name)?), create)?;
    if create {
        parent.sync()?;
    }
    Ok(result)
}
pub(super) struct Scratch {
    pub(super) db: redb::Database,
    scope: PrivateDirectory,
    identity: FileIdentity,
}
impl Scratch {
    pub(super) fn open(
        path: &std::path::Path,
        name: ObjectName,
        options: CheckpointImportOptions,
        create: bool,
    ) -> Result<Self> {
        let scope = directory(path, name, create)?;
        let file = scope.open_file("inputs.redb", create)?;
        let identity = FileIdentity::of(&file)?;
        let mut builder = redb::Database::builder();
        builder.set_cache_size(options.database_cache_bytes);
        let db = builder.create_on_file(file).map_err(db_error)?;
        scope.verify_file("inputs.redb", identity)?;
        if !create {
            let read = db.begin_read().map_err(db_error)?;
            for table in TABLES {
                read.open_table(table).map_err(db_error)?;
            }
        }
        Ok(Self {
            db,
            scope,
            identity,
        })
    }
    pub(super) fn sync(&self) -> Result<()> {
        self.scope.verify_file("inputs.redb", self.identity)?;
        self.scope.sync()
    }
    pub(super) fn verify(&self) -> Result<()> {
        self.scope.verify_file("inputs.redb", self.identity)
    }
}
fn context(name: ObjectName, table: Def, key: &[u8]) -> Result<Vec<u8>> {
    use redb::TableHandle;
    Ok([
        digest(name)?.as_slice(),
        &(table.name().len() as u32).to_be_bytes(),
        table.name().as_bytes(),
        key,
    ]
    .concat())
}
pub(super) fn get(
    read: &impl ReadableTable<&'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    name: ObjectName,
    table: Def,
    key: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(value) = read.get(key).map_err(db_error)? else {
        return Ok(None);
    };
    let max = if table.name() == ORIGINALS.name()
        || (table.name() == META.name() && key == b"identity")
    {
        crate::core::index::segment::MAX_SEGMENT_BYTES + 4096
    } else if table.name() == META.name() {
        1024 * 1024
    } else if table.name() == SEEN.name() {
        0
    } else if table.name() == VERIFIED.name() {
        162
    } else {
        SHARD_MAX_BYTES + 4096
    };
    if value.value().len() > max + 256 {
        return Err(invalid("Checkpoint import scratch row exceeds its bound"));
    }
    Ok(Some(crypto.open(
        DOMAIN,
        &context(name, table, key)?,
        value.value(),
    )?))
}
pub(super) fn put(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    table: Def,
    key: &[u8],
    bytes: &[u8],
) -> Result<()> {
    let sealed = crypto.seal(DOMAIN, &context(name, table, key)?, bytes)?;
    write
        .open_table(table)
        .map_err(db_error)?
        .insert(key, sealed.as_slice())
        .map_err(db_error)?;
    Ok(())
}
pub(super) fn remove(write: &redb::WriteTransaction, table: Def, key: &[u8]) -> Result<()> {
    write
        .open_table(table)
        .map_err(db_error)?
        .remove(key)
        .map_err(db_error)?;
    Ok(())
}
pub(super) fn state(
    read: &impl ReadableTable<&'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    name: ObjectName,
) -> Result<pb::LocalCheckpointImportProgress> {
    let p: pb::LocalCheckpointImportProgress = canonical(
        &get(read, crypto, name, META, b"progress")?
            .ok_or_else(|| invalid("Checkpoint import progress is missing"))?,
    )?;
    if p.revision == 0
        || !(IMPORT_PHYSICAL..=IMPORT_VERIFIED).contains(&p.phase)
        || p.next_sequence == 0
        || p.projection_cursor.len() > 256
        || p.after_key
            .as_ref()
            .is_some_and(|key| key.is_empty() || key.len() > 164)
        || p.catalogue_cursor.len()
            > crate::core::index::checkpoint_catalogue::CATALOGUE_CURSOR_MAX_BYTES
        || p.pending_shard
            .as_ref()
            .is_some_and(|b| b.len() > 16 * 1024)
        || p.current_source.as_ref().is_some_and(|b| b.len() > 128)
        || (p.pending_shard.is_none() && p.pending_index != 0)
        || (p.current_source.is_none() && !p.projection_cursor.is_empty())
        || (p.phase != pb::LocalCheckpointImportProgressPhase::Physical as i32
            && p.pending_shard.is_some())
        || (p.phase != pb::LocalCheckpointImportProgressPhase::Reconstructing as i32
            && p.current_source.is_some())
    {
        return Err(invalid("Invalid checkpoint import progress"));
    }
    Ok(p)
}
pub(super) fn save(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    p: &mut pb::LocalCheckpointImportProgress,
) -> Result<()> {
    p.revision = p
        .revision
        .checked_add(1)
        .ok_or_else(|| invalid("Checkpoint import revision overflow"))?;
    put(write, crypto, name, META, b"progress", &p.encode_to_vec())
}
pub(super) fn author_key(author: DeviceId) -> Vec<u8> {
    [b"a/", author.0.as_slice()].concat()
}
pub(super) fn author(
    read: &impl ReadableTable<&'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    name: ObjectName,
    id: DeviceId,
) -> Result<pb::LocalCheckpointImportAuthor> {
    let p: pb::LocalCheckpointImportAuthor = canonical(
        &get(read, crypto, name, META, &author_key(id))?
            .ok_or_else(|| invalid("Checkpoint import author checkpoint is missing"))?,
    )?;
    if p.next_sequence == 0
        || p.previous_hash.as_ref().is_some_and(|b| b.len() != 32)
        || (p.next_sequence == 1) != p.previous_hash.is_none()
    {
        return Err(invalid("Invalid checkpoint replay author cursor"));
    }
    for bytes in [&p.physical_aggregate, &p.reconstructed_aggregate] {
        if AuthorCommitment::from_canonical_bytes(bytes)?
            .author_root()?
            .author
            != id
        {
            return Err(invalid("Checkpoint import author aggregate differs"));
        }
    }
    Ok(p)
}
pub(super) fn save_author(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    id: DeviceId,
    p: &pb::LocalCheckpointImportAuthor,
) -> Result<()> {
    put(
        write,
        crypto,
        name,
        META,
        &author_key(id),
        &p.encode_to_vec(),
    )
}
pub(super) fn origin(p: &pb::LocalCheckpointImportAuthor) -> u8 {
    u8::from(!p.physical)
}
pub(super) fn input_key(origin: u8, kind: ContributionKind, key: &[u8]) -> Result<Vec<u8>> {
    if key.len() < 40 || key.len() > 160 {
        return Err(invalid("Checkpoint input key is outside its bound"));
    }
    Ok([&[origin], &key[..40], &[kind as u8], &key[40..]].concat())
}
pub(super) fn decode_input(key: &[u8], bytes: &[u8]) -> Result<ClassifiedContribution> {
    if key.len() < 42 || key.len() > 162 || key[0] > 1 {
        return Err(invalid("Malformed checkpoint import input key"));
    }
    let kind = ContributionKind::try_from(u32::from(key[41]))?;
    let p: pb::LocalCheckpointContribution = canonical(bytes)?;
    if input_key(key[0], kind, &p.key)? != key {
        return Err(invalid("Checkpoint input key/value differs"));
    }
    Ok(ClassifiedContribution {
        kind,
        contribution: Contribution::new(p.key, p.value, p.committed_epoch_ms)?,
    })
}
pub(super) fn encode_input(input: &Contribution) -> Vec<u8> {
    pb::LocalCheckpointContribution {
        key: input.key().to_vec(),
        value: input.value().to_vec(),
        committed_epoch_ms: input.commit_time_ms(),
    }
    .encode_to_vec()
}
pub(super) fn input_at(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    key: &[u8],
) -> Result<ClassifiedContribution> {
    let table = write.open_table(DATA).map_err(db_error)?;
    decode_input(
        key,
        &get(&table, crypto, name, DATA, key)?
            .ok_or_else(|| invalid("Checkpoint normalized input is missing"))?,
    )
}
pub(super) fn complete_input_at(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    _vault: crate::core::index::VaultId,
    key: &[u8],
    _keys: crate::core::index::checkpoint_inputs::EpochIndexKey<'_>,
) -> Result<ClassifiedContribution> {
    input_at(write, crypto, name, key)
}

pub(super) fn insert_input(
    context: &Context<'_>,
    kind: ContributionKind,
    input: &Contribution,
    origin: u8,
    p: &mut pb::LocalCheckpointImportProgress,
) -> Result<()> {
    let Context {
        write,
        crypto,
        name,
        options,
        ..
    } = *context;
    let key = input_key(origin, kind, input.key())?;
    let bytes = encode_input(input);
    if bytes.len() > options.step_max_bytes {
        return Err(invalid(
            "Checkpoint input exceeds captured transaction budget",
        ));
    }
    if write
        .open_table(DATA)
        .map_err(db_error)?
        .get(key.as_slice())
        .map_err(db_error)?
        .is_some()
    {
        return Err(invalid("Duplicate checkpoint import logical input"));
    }
    put(write, crypto, name, DATA, &key, &bytes)?;
    p.retained_input_count = p
        .retained_input_count
        .checked_add(1)
        .ok_or_else(|| invalid("Checkpoint retained count overflow"))?;
    Ok(())
}
pub(super) fn next_key(
    write: &redb::WriteTransaction,
    table: Def,
    prefix: &[u8],
    after: &[u8],
) -> Result<Option<Vec<u8>>> {
    let opened = write.open_table(table).map_err(db_error)?;
    let mut rows = if after.is_empty() {
        opened.range(prefix..).map_err(db_error)?
    } else {
        opened
            .range((Excluded(after), Unbounded))
            .map_err(db_error)?
    };
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    let (key, _) = row.map_err(db_error)?;
    if key.value().len() > 164 {
        return Err(invalid("Checkpoint import native key exceeds bound"));
    }
    Ok(key
        .value()
        .starts_with(prefix)
        .then(|| key.value().to_vec()))
}
pub(super) fn source_position(
    input: &Contribution,
    manifest: &Manifest,
) -> Result<(DeviceId, u64)> {
    if input.key().len() < 40 {
        return Err(invalid("Checkpoint input source position is absent"));
    }
    let author = DeviceId(crate::core::helpers::try_bytes_into(&input.key()[..32])?);
    let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&input.key()[32..40])?);
    if seq == 0
        || manifest
            .frontier
            .iter()
            .find(|r| r.device == author)
            .is_none_or(|r| seq > r.seq)
    {
        return Err(invalid(
            "Checkpoint input source is outside the declared cut",
        ));
    }
    Ok((author, seq))
}
pub(super) fn check_counts(
    write: &redb::WriteTransaction,
    p: &pb::LocalCheckpointImportProgress,
) -> Result<()> {
    if write
        .open_table(CURRENT)
        .map_err(db_error)?
        .len()
        .map_err(db_error)?
        != u64::from(p.pending_shard.is_some())
    {
        return Err(invalid("Checkpoint current shard cardinality differs"));
    }
    if write
        .open_table(DATA)
        .map_err(db_error)?
        .len()
        .map_err(db_error)?
        != p.retained_input_count
        || write
            .open_table(SEEN)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?
            != p.physical_input_count
        || write
            .open_table(ORIGINALS)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?
            != p.reconstructed_source_count
                .checked_add(u64::from(p.current_source.is_some()))
                .ok_or_else(|| invalid("Checkpoint reconstructed source count overflow"))?
    {
        return Err(invalid("Checkpoint import scratch cardinality differs"));
    }
    Ok(())
}
pub(super) fn initialize(write: &redb::WriteTransaction) -> Result<()> {
    for table in TABLES {
        drop(write.open_table(table).map_err(db_error)?);
    }
    Ok(())
}
