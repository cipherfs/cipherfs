//! Bounded private control preparation. Policy roots and winner reset atomically.
use super::kv::TableDef;
use super::metadata_store::{ReadTx, Table, TxRead, WriteTx, db_error};
use super::{pack_slots, policy_candidates as candidates, policy_order, unpublished};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const KEY: &[u8] = b"checkpoint-control-preparation/v1";
pub(in crate::core) const MAX_BYTES: usize = 8192;
const RESERVE: usize = 32 * 1024;
const CACHE_MAX_BYTES: usize = 32768;
const OWN: u32 = 10;
const PACK: u32 = 11;
const DONE: u32 = 12;
type Definition = TableDef<'static>;
const POLICIES: [Table; 2] = [Table::RetentionPolicies, Table::RetentionPolicyOrder];
const RETIRED: [Definition; 2] = [
    TableDef::new("checkpoint_old_policies"),
    TableDef::new("checkpoint_old_policy_order"),
];
// Derived caches have bounded inline scalar/cursor values, never original pages.
pub(in crate::core) const SETTINGS: [(&[u8], bool); 8] = [
    (candidates::VERSION_PREFIX, true),
    (candidates::FILE_PREFIX, true),
    (candidates::DUE_PREFIX, true),
    (super::proposal_input::PREFIX, true),
    (super::retirement_control::PREFIX, true),
    (candidates::SWEEP_KEY, false),
    (candidates::QUEUE_POSITION_KEY, false),
    (super::retirement_work::PROPOSAL_OWNER_KEY, false),
];
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn add(n: &mut u64, value: u64) -> Result<()> {
    *n = n
        .checked_add(value)
        .ok_or_else(|| invalid("Control preparation count overflow"))?;
    Ok(())
}
fn layout() -> [u8; 32] {
    let mut h =
        blake3::Hasher::new_derive_key(crate::core::format::labels::LOCAL_CHECKPOINT_SHADOW_LAYOUT);
    h.update(b"checkpoint control preparation/v1\0");
    for (name, prefix) in POLICIES
        .iter()
        .map(|t| (t.name().as_bytes(), false))
        .chain(SETTINGS.iter().copied())
        .chain([
            (unpublished::STATE_PREFIX, true),
            (Table::UnpublishedProtection.name().as_bytes(), false),
            (Table::PackSlots.name().as_bytes(), false),
        ])
    {
        h.update(&(name.len() as u32).to_be_bytes());
        h.update(name);
        h.update(&[u8::from(prefix)]);
    }
    *h.finalize().as_bytes()
}
fn end(prefix: &[u8]) -> Vec<u8> {
    let mut key = prefix.to_vec();
    while key.last() == Some(&255) {
        key.pop();
    }
    if let Some(last) = key.last_mut() {
        *last += 1;
    }
    key
}
pub(in crate::core) fn initialize(tx: &WriteTx<'_>) -> Result<()> {
    for table in RETIRED {
        drop(
            tx.coordinated_transaction()?
                .open_table(table)
                .map_err(db_error)?,
        );
    }
    Ok(())
}
pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointControlPreparation);
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.layout_hash != layout()
            || p.stage > DONE
            || p.source_policy_counts.len() != 2
            || p.reclaimed_policy_counts.len() != 2
            || p.after_key.as_ref().is_some_and(|k| k.len() > 4096)
            || (p.stage == DONE && p.after_key.is_some())
            || (p.stage < OWN
                && (p.visited_own_row_count != 0 || p.deactivated_own_source_count != 0))
            || (p.stage < PACK
                && (p.visited_pack_slot_count != 0 || p.deactivated_pack_slot_count != 0))
            || p.deactivated_own_source_count > p.visited_own_row_count
            || p.deactivated_pack_slot_count > p.visited_pack_slot_count
        {
            return Err(invalid("Invalid control preparation cursor"));
        }
        for i in 0..2 {
            if p.reclaimed_policy_counts[i] > p.source_policy_counts[i]
                || (p.stage > i as u32 && p.reclaimed_policy_counts[i] != p.source_policy_counts[i])
                || (p.stage < i as u32 && p.reclaimed_policy_counts[i] != 0)
            {
                return Err(invalid("Control policy reclamation coverage differs"));
            }
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Control preparation cursor exceeds its bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Control preparation cursor exceeds its bound"));
        }
        let p = Self(crate::core::wire::decode_message(bytes)?);
        if p.encode_wire()? != bytes {
            return Err(invalid("Noncanonical control preparation cursor"));
        }
        Ok(p)
    }
}
impl Progress {
    pub(in crate::core) fn fresh(tx: &WriteTx<'_>) -> Result<Self> {
        // Authenticate the old winner before replacing either policy root.
        policy_order::current(tx)?;
        let native = tx.coordinated_transaction()?;
        let mut counts = Vec::new();
        for (active, retired) in POLICIES.iter().zip(RETIRED) {
            if native
                .open_table(retired)
                .map_err(db_error)?
                .len()
                .map_err(db_error)?
                != 0
            {
                return Err(invalid(
                    "Unstarted control preparation has retired policy rows",
                ));
            }
            counts.push(tx.row_count(*active)?);
        }
        for (active, retired) in POLICIES.iter().zip(RETIRED) {
            native.delete_table(retired).map_err(db_error)?;
            native
                .rename_table(active.definition(), retired)
                .map_err(db_error)?;
            drop(native.open_table(active.definition()).map_err(db_error)?);
        }
        policy_order::reset(tx)?;
        Ok(Self(pb::LocalCheckpointControlPreparation {
            layout_hash: layout().to_vec(),
            source_policy_counts: counts,
            reclaimed_policy_counts: vec![0; 2],
            ..Default::default()
        }))
    }
    pub(in crate::core) fn complete(&self) -> bool {
        self.0.stage == DONE
    }
    fn processed(&self, stage: u32, key: &[u8]) -> bool {
        self.0.stage > stage
            || (self.0.stage == stage && self.0.after_key.as_deref().is_some_and(|a| key <= a))
    }
    fn advance(&mut self) {
        self.0.stage += 1;
        self.0.after_key = None;
    }
}
// Inspect only the native key and value length before charging/copying a row.
fn next(
    tx: &WriteTx<'_>,
    definition: Definition,
    p: &Progress,
) -> Result<Option<(Vec<u8>, usize)>> {
    let table = tx
        .coordinated_transaction()?
        .open_table(definition)
        .map_err(db_error)?;
    let stage = p.0.stage;
    if (2..OWN).contains(&stage) {
        let (key, prefix) = SETTINGS[(stage - 2) as usize];
        if !prefix {
            return if p.0.after_key.is_some() {
                Ok(None)
            } else {
                Ok(table
                    .get(key)
                    .map_err(db_error)?
                    .map(|v| (key.to_vec(), v.value().len())))
            };
        }
        let start = p.0.after_key.as_deref().unwrap_or(key);
        for row in table.range(start..end(key).as_slice()).map_err(db_error)? {
            let (k, v) = row.map_err(db_error)?;
            if p.0.after_key.as_deref().is_some_and(|a| k.value() <= a) {
                continue;
            }
            return Ok(Some((k.value().to_vec(), v.value().len())));
        }
    } else {
        for row in table
            .range(p.0.after_key.as_deref().unwrap_or(&[])..)
            .map_err(db_error)?
        {
            let (k, v) = row.map_err(db_error)?;
            if p.0.after_key.as_deref().is_some_and(|a| k.value() <= a) {
                continue;
            }
            return Ok(Some((k.value().to_vec(), v.value().len())));
        }
    }
    Ok(None)
}
fn authenticate_policy(tx: &impl TxRead, table: Table, key: &[u8], sealed: &[u8]) -> Result<()> {
    let bytes = tx.crypto().open(table.name(), key, sealed)?;
    if table == Table::RetentionPolicies {
        use crate::core::index::retirement::PolicyPublication;
        let publication = PolicyPublication::decode_wire(&bytes)?;
        publication.policy.validate()?;
        if key != super::metadata_store::segment_key(&publication.device, publication.seq) {
            return Err(invalid("Retired policy publication position differs"));
        }
    } else {
        let slot: pb::LocalRetentionPolicyOrder = crate::core::wire::decode_message(&bytes)?;
        if key.len() != 48 || slot.publication_hash.len() != 32 {
            return Err(invalid("Retired policy order slot shape differs"));
        }
    }
    Ok(())
}
pub(in crate::core) fn step(
    tx: &WriteTx<'_>,
    p: &mut Progress,
    count: usize,
    bytes: usize,
) -> Result<()> {
    p.encode_wire()?;
    if !(1..=4096).contains(&count) || bytes < 64 * 1024 {
        return Err(invalid("Invalid control preparation bounds"));
    }
    let maximum = bytes - RESERVE;
    let mut remaining = maximum;
    for _ in 0..count {
        let stage = p.0.stage;
        if stage == DONE {
            break;
        }
        let definition = match stage {
            0 | 1 => RETIRED[stage as usize],
            2..=9 => Table::Settings.definition(),
            OWN => Table::UnpublishedVersions.definition(),
            PACK => Table::PackSlots.definition(),
            _ => return Err(invalid("Unknown control preparation stage")),
        };
        let Some((key, length)) = next(tx, definition, p)? else {
            p.advance();
            continue;
        };
        if key.len() > 4096 {
            return Err(invalid("Control preparation key exceeds its bound"));
        }
        let cost = length
            .checked_mul(if stage == OWN { 3 } else { 2 })
            .and_then(|n| n.checked_add(key.len() * 2 + 2048))
            .ok_or_else(|| invalid("Control preparation byte count overflow"))?;
        if cost > maximum {
            return Err(invalid(
                "Control row cannot fit the captured step byte bound",
            ));
        }
        if cost > remaining {
            break;
        }
        remaining -= cost;
        match stage {
            0 | 1 => {
                let table = POLICIES[stage as usize];
                let limit = if stage == 0 {
                    policy_order::PUBLICATION_MAX_VALUE_BYTES
                } else {
                    policy_order::ORDER_MAX_VALUE_BYTES
                };
                if length > limit {
                    return Err(invalid("Retired policy scalar exceeds its bound"));
                }
                let mut retired = tx
                    .coordinated_transaction()?
                    .open_table(definition)
                    .map_err(db_error)?;
                {
                    let value = retired
                        .get(key.as_slice())
                        .map_err(db_error)?
                        .ok_or_else(|| invalid("Missing retired policy row"))?;
                    authenticate_policy(tx, table, &key, value.value())?;
                }
                retired.remove(key.as_slice()).map_err(db_error)?;
                add(&mut p.0.reclaimed_policy_counts[stage as usize], 1)?;
                add(&mut p.0.cleared_row_count, 1)?;
            }
            2..=9 => {
                let sealed = tx
                    .get_raw_bounded(Table::Settings, &key, CACHE_MAX_BYTES)?
                    .ok_or_else(|| invalid("Missing derived control cache"))?;
                let key_only_candidate = sealed.is_empty()
                    && (key.starts_with(candidates::VERSION_PREFIX)
                        || key.starts_with(candidates::DUE_PREFIX));
                if !key_only_candidate {
                    // Discard opaque values only after inline authentication.
                    // This path never uses a derived cache to authorize work.
                    tx.crypto().open(Table::Settings.name(), &key, &sealed)?;
                }
                tx.remove_raw(Table::Settings, &key)?;
                add(&mut p.0.cleared_row_count, 1)?;
            }
            OWN => {
                match key.len() {
                    8 => {
                        if u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key)?) == 0
                            || tx
                                .get_sealed::<u64>(Table::UnpublishedVersions, &key)?
                                .is_none_or(|n| n > unpublished::SOURCE_RECORD_MAX_COUNT as u64)
                        {
                            return Err(invalid("Own source summary differs"));
                        }
                    }
                    12 => {
                        add(
                            &mut p.0.deactivated_own_source_count,
                            u64::from(unpublished::deactivate_original(tx, &key)?),
                        )?;
                    }
                    _ => return Err(invalid("Own source position differs")),
                }
                add(&mut p.0.visited_own_row_count, 1)?;
            }
            PACK => {
                add(
                    &mut p.0.deactivated_pack_slot_count,
                    u64::from(pack_slots::deactivate_one(tx, &key)?),
                )?;
                add(&mut p.0.visited_pack_slot_count, 1)?;
            }
            _ => unreachable!(),
        }
        p.0.after_key = Some(key);
    }
    p.encode_wire()?;
    Ok(())
}
pub(in crate::core) fn check(tx: &ReadTx<'_>, p: Option<&Progress>) -> Result<()> {
    if let Some(p) = p {
        p.encode_wire()?;
        if policy_order::current(tx)?.is_some() {
            return Err(invalid("Prepared control policy is not empty"));
        }
        for table in POLICIES {
            if tx.row_count(table)? != 0 {
                return Err(invalid("Prepared policy root is not empty"));
            }
        }
    }
    for (i, table) in RETIRED.iter().enumerate() {
        let expected = p.map_or(0, |p| {
            p.0.source_policy_counts[i] - p.0.reclaimed_policy_counts[i]
        });
        if tx
            .native()
            .open_table(*table)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?
            != expected
        {
            return Err(invalid("Retired control policy cardinality differs"));
        }
    }
    Ok(())
}
pub(in crate::core) fn may_update(table: &str, key: &[u8]) -> bool {
    POLICIES.iter().any(|t| t.name() == table)
        || table == Table::UnpublishedProtection.name()
        || table == Table::PackSlots.name()
        || (table == Table::Settings.name()
            && (key == policy_order::WINNER_KEY
                || key.starts_with(unpublished::STATE_PREFIX)
                || SETTINGS.iter().any(|(k, prefix)| {
                    if *prefix {
                        key.starts_with(k)
                    } else {
                        key == *k
                    }
                })))
}

/// Exact frozen-source transformations, including untouched suffixes and reverse pairs.
pub(in crate::core) fn check_data(
    source: &ReadTx<'_>,
    target: &ReadTx<'_>,
    p: &Progress,
    installation: Option<&super::checkpoint_pack_installation::Progress>,
) -> Result<()> {
    check(target, Some(p))?;
    if installation.is_some() && !p.complete() {
        return Err(invalid(
            "Catalogue installation precedes complete control reset",
        ));
    }
    let mut deleted = 0u64;
    for (i, table) in POLICIES.iter().enumerate() {
        if source.row_count(*table)? != p.0.source_policy_counts[i] {
            return Err(invalid("Frozen policy count differs"));
        }
        let retired = target.native().open_table(RETIRED[i]).map_err(db_error)?;
        let mut reclaimed = 0;
        source.visit_raw(*table, &[], None, |key, value| {
            let actual = retired.get(key).map_err(db_error)?;
            if p.processed(i as u32, key) {
                reclaimed += 1;
                if actual.is_some() {
                    return Err(invalid("Reclaimed policy row remains present"));
                }
            } else if actual.is_none_or(|v| v.value() != value) {
                return Err(invalid("Retired policy suffix differs"));
            }
            Ok(())
        })?;
        if reclaimed != p.0.reclaimed_policy_counts[i] {
            return Err(invalid("Retired policy deleted prefix differs"));
        }
        add(&mut deleted, reclaimed)?;
    }
    for (i, (key, prefix)) in SETTINGS.iter().enumerate() {
        let range_end = if *prefix {
            end(key)
        } else {
            let mut k = key.to_vec();
            k.push(0);
            k
        };
        source.visit_raw(Table::Settings, key, Some(&range_end), |k, value| {
            let actual = target.get_raw(Table::Settings, k)?;
            if p.processed(i as u32 + 2, k) {
                add(&mut deleted, 1)?;
                if actual.is_some() {
                    return Err(invalid("Cleared control cache remains present"));
                }
            } else if actual.as_deref() != Some(value) {
                return Err(invalid("Control cache suffix differs"));
            }
            Ok(())
        })?;
        target.visit_raw(Table::Settings, key, Some(&range_end), |k, value| {
            if source.get_raw(Table::Settings, k)?.as_deref() != Some(value) {
                return Err(invalid("Prepared control cache has an extra row"));
            }
            Ok(())
        })?;
    }
    if deleted != p.0.cleared_row_count {
        return Err(invalid("Control deleted row total differs"));
    }
    let mut visited = 0;
    let mut changed = 0;
    let mut protected = 0;
    let mut source_count = 0;
    source.visit_raw(Table::UnpublishedVersions, &[], None, |key, _| {
        let processed = p.processed(OWN, key);
        if processed {
            add(&mut visited, 1)?;
        }
        if key.len() == 12 {
            add(&mut source_count, 1)?;
            unpublished::check_reset(source, target, key, processed)?;
            let old = unpublished::read_source_state(source, key)?;
            let mut reverse = old.version_id.0.to_vec();
            reverse.extend_from_slice(key);
            if source
                .get_sealed::<()>(Table::UnpublishedProtection, &reverse)?
                .is_some()
                != old.protected
            {
                return Err(invalid("Frozen own protection pair differs"));
            }
            if processed && old.protected {
                add(&mut changed, 1)?;
            }
            let expected = old.protected && !processed;
            if target
                .get_sealed::<()>(Table::UnpublishedProtection, &reverse)?
                .is_some()
                != expected
            {
                return Err(invalid("Prepared own protection pair differs"));
            }
            add(&mut protected, u64::from(expected))?;
        } else if key.len() != 8 {
            return Err(invalid("Frozen own source position differs"));
        }
        Ok(())
    })?;
    let mut headers = 0;
    target.visit_raw(
        Table::Settings,
        unpublished::STATE_PREFIX,
        Some(&end(unpublished::STATE_PREFIX)),
        |_, _| add(&mut headers, 1),
    )?;
    if headers != source_count
        || target.row_count(Table::UnpublishedProtection)? != protected
        || visited != p.0.visited_own_row_count
        || changed != p.0.deactivated_own_source_count
    {
        return Err(invalid("Prepared own protection coverage differs"));
    }
    let mut visited = 0;
    let mut changed = 0;
    source.visit_raw(Table::PackSlots, &[], None, |key, _| {
        let processed = p.processed(PACK, key);
        if processed {
            add(&mut visited, 1)?;
        }
        add(
            &mut changed,
            u64::from(if let Some(installation) = installation {
                super::checkpoint_pack_installation::check_source_slot(
                    source,
                    target,
                    key,
                    installation,
                )?
            } else {
                pack_slots::check_deactivation(source, target, key, processed)?
            }),
        )
    })?;
    if source
        .row_count(Table::PackSlots)?
        .checked_add(installation.map_or(0, |p| p.0.created_slot_count))
        != Some(target.row_count(Table::PackSlots)?)
        || visited != p.0.visited_pack_slot_count
        || changed != p.0.deactivated_pack_slot_count
    {
        return Err(invalid("Prepared pack slot coverage differs"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_control_cache_registry_keeps_nearby_settings_and_observed_time() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut db = super::super::MetadataStore::create(directory.path().join("metadata.redb"))?;
        db.unlock(&[23; 32], false)?;
        let tx = db.write()?;
        initialize(&tx)?;
        let mut keys = Vec::new();
        let opaque = vec![4u8; 41].encode_wire()?;
        for (key, prefix) in SETTINGS {
            let mut key = key.to_vec();
            if prefix {
                key.extend_from_slice(&[1; 32]);
            }
            let sealed = tx.crypto().seal(Table::Settings.name(), &key, &opaque)?;
            tx.put_raw(Table::Settings, &key, &sealed)?;
            keys.push(key);
        }
        for (prefix, suffix_bytes) in [
            (candidates::VERSION_PREFIX, 56),
            (candidates::DUE_PREFIX, 32),
        ] {
            let mut key = prefix.to_vec();
            key.resize(prefix.len() + suffix_bytes, 2);
            tx.put_raw(Table::Settings, &key, &[])?;
            keys.push(key);
        }
        let keep = [
            b"policy-candidate-file/v1-extra/".as_slice(),
            b"policy-candidate-sweep/v1-extra",
            b"retirement-proposal-owner/v1-extra",
            crate::core::format::labels::RETIREMENT_OBSERVED_SETTING.as_bytes(),
        ];
        for key in keep {
            tx.put_sealed(Table::Settings, key, &17u64)?;
        }
        let mut p = Progress::fresh(&tx)?;
        tx.commit()?;
        for round in 0..128 {
            let before = p.0.cleared_row_count;
            let tx = db.write()?;
            step(&tx, &mut p, 1, 64 * 1024)?;
            assert!(p.0.cleared_row_count - before <= 1);
            p = Progress::decode_wire(&p.encode_wire()?)?;
            tx.commit()?;
            check(&db.read()?, Some(&p))?;
            for key in keep {
                assert_eq!(
                    db.read()?.get_sealed::<u64>(Table::Settings, key)?,
                    Some(17)
                );
            }
            if p.complete() {
                assert_eq!(p.0.cleared_row_count, keys.len() as u64);
                for key in keys {
                    assert!(db.read()?.get_raw(Table::Settings, &key)?.is_none());
                }
                return Ok(());
            }
            assert!(round < 127);
        }
        unreachable!()
    }
}
