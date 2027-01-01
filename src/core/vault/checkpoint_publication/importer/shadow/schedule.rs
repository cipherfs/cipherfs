//! Durable causal source order; the output is private work, not admission authority.
use super::*;
use crate::core::storage::local_crypto::LocalCrypto;
use crate::core::storage::metadata_store::{
    ReadTx, SegmentMeta, WriteTx, decode_segment_key, segment_key,
};
use std::ops::Bound::{Excluded, Unbounded};

pub(super) const PROGRESS_KEY: &[u8] = b"checkpoint-schedule-progress/v1";
type Definition = crate::core::storage::kv::TableDef<'static>;
const NODES: Definition = Definition::new("checkpoint_schedule_nodes");
const EDGES: Definition = Definition::new("checkpoint_schedule_edges");
const READY: Definition = Definition::new("checkpoint_schedule_ready");
const ORDER: Definition = Definition::new("checkpoint_schedule_order");
const CONTROL_BYTES: usize = 8192;
const UNIT_BYTES: usize = 1024;
const ROW_BYTES: usize = 512;
const PHASE_NODES: i32 = pb::LocalCheckpointSchedulePhase::Nodes as i32;
const PHASE_EDGES: i32 = pb::LocalCheckpointSchedulePhase::Edges as i32;
const PHASE_READY: i32 = pb::LocalCheckpointSchedulePhase::InitialReadyQueue as i32;
const PHASE_EMIT: i32 = pb::LocalCheckpointSchedulePhase::CausalEmission as i32;
const PHASE_COMPLETE: i32 = pb::LocalCheckpointSchedulePhase::Complete as i32;

struct Progress(pb::LocalCheckpointScheduleProgress);
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.after_key.as_ref().is_some_and(Vec::is_empty) {
            return Err(invalid("Empty optional checkpoint cursor"));
        }
        if p.after_edge.as_ref().is_some_and(Vec::is_empty) {
            return Err(invalid("Empty optional checkpoint cursor"));
        }
        if !(PHASE_NODES..=PHASE_COMPLETE).contains(&p.phase)
            || !matches!(p.after_key.as_deref().unwrap_or_default().len(), 0 | 40)
            || !matches!(p.pending_source.len(), 0 | 40)
            || !matches!(p.after_edge.as_deref().unwrap_or_default().len(), 0 | 80)
            || (!p.pending_source.is_empty() && !matches!(p.phase, PHASE_EDGES | PHASE_EMIT))
            || (p.phase != PHASE_EDGES && p.next_dependency_index != 0)
            || (p.pending_source.is_empty()
                && (p.next_dependency_index != 0 || p.after_edge.is_some()))
            || (p.phase != PHASE_EMIT && p.after_edge.is_some())
            || (p.after_edge.is_some()
                && !p
                    .after_edge
                    .as_deref()
                    .unwrap_or_default()
                    .starts_with(&p.pending_source))
            || (p.phase == PHASE_NODES && p.edge_count != 0)
            || (p.phase == PHASE_EDGES
                && !p.pending_source.is_empty()
                && p.next_dependency_index == 0)
            || (p.phase >= PHASE_EMIT && p.after_key.is_some())
            || (p.phase < PHASE_READY && (p.ready_count != 0 || p.ordered_source_count != 0))
            || (p.phase == PHASE_READY && p.ordered_source_count != 0)
            || p.ordered_source_count > p.source_count
            || p.ready_count > p.source_count - p.ordered_source_count
            || (p.phase == PHASE_COMPLETE
                && (p.ordered_source_count != p.source_count
                    || p.ready_count != 0
                    || !p.pending_source.is_empty()))
        {
            return Err(invalid("Invalid checkpoint causal schedule cursor"));
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > 1024 {
            return Err(invalid(
                "Checkpoint causal schedule cursor exceeds its bound",
            ));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 1024 {
            return Err(invalid(
                "Checkpoint causal schedule cursor exceeds its bound",
            ));
        }
        let result = Self(canonical(bytes)?);
        result.encode_wire()?;
        Ok(result)
    }
}

pub(super) fn initialize(tx: &WriteTx<'_>) -> Result<()> {
    for table in [NODES, EDGES, READY, ORDER] {
        tx.coordinated_transaction()?
            .open_table(table)
            .map_err(db_error)?;
    }
    Ok(())
}
fn open(crypto: &LocalCrypto, table: Definition, key: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() > ROW_BYTES + 128 {
        return Err(invalid("Checkpoint schedule row exceeds its bound"));
    }
    let bytes = crypto.open(table.name(), key, sealed)?;
    if bytes.len() > ROW_BYTES {
        return Err(invalid("Checkpoint schedule plaintext exceeds its bound"));
    }
    Ok(bytes.to_vec())
}
fn get(tx: &WriteTx<'_>, table: Definition, key: &[u8]) -> Result<Option<Vec<u8>>> {
    tx.coordinated_transaction()?
        .open_table(table)
        .map_err(db_error)?
        .get(key)
        .map_err(db_error)?
        .map(|row| open(tx.crypto(), table, key, row.value()))
        .transpose()
}
fn put(tx: &WriteTx<'_>, table: Definition, key: &[u8], bytes: &[u8]) -> Result<()> {
    if bytes.len() > ROW_BYTES {
        return Err(invalid("Checkpoint schedule write exceeds its bound"));
    }
    let sealed = tx.crypto().seal(table.name(), key, bytes)?;
    tx.coordinated_transaction()?
        .open_table(table)
        .map_err(db_error)?
        .insert(key, sealed.as_slice())
        .map_err(db_error)?;
    Ok(())
}
fn node(bytes: &[u8]) -> Result<pb::LocalCheckpointScheduleNode> {
    let p: pb::LocalCheckpointScheduleNode = canonical(bytes)?;
    if p.source_hash.len() != 32
        || p.emitted != p.output_ordinal.is_some()
        || (p.emitted && p.unresolved_dependency_count != 0)
    {
        return Err(invalid("Invalid checkpoint schedule node"));
    }
    Ok(p)
}
fn read_node(tx: &WriteTx<'_>, key: &[u8]) -> Result<pb::LocalCheckpointScheduleNode> {
    node(&get(tx, NODES, key)?.ok_or_else(|| invalid("Checkpoint schedule node is missing"))?)
}
fn next_key(
    tx: &WriteTx<'_>,
    table: Definition,
    after: &[u8],
    prefix: &[u8],
    key_len: usize,
) -> Result<Option<Vec<u8>>> {
    let table = tx
        .coordinated_transaction()?
        .open_table(table)
        .map_err(db_error)?;
    let lower = if after.is_empty() {
        Unbounded
    } else {
        Excluded(after)
    };
    let mut iter = table.range((lower, Unbounded)).map_err(db_error)?;
    let next = if after.is_empty() && !prefix.is_empty() {
        table
            .range(prefix..)
            .map_err(db_error)?
            .next()
            .transpose()
            .map_err(db_error)?
    } else {
        iter.next().transpose().map_err(db_error)?
    };
    next.map(|(key, _)| {
        let key = key.value();
        if !key.starts_with(prefix) {
            return Ok(None);
        }
        if key.len() != key_len {
            return Err(invalid("Invalid checkpoint schedule key length"));
        }
        Ok(Some(key.to_vec()))
    })
    .transpose()
    .map(Option::flatten)
}
fn meta_length(tx: &WriteTx<'_>, key: &[u8]) -> Result<usize> {
    let table = tx
        .coordinated_transaction()?
        .open_table(Table::SegmentMeta.definition())
        .map_err(db_error)?;
    let value = table
        .get(key)
        .map_err(db_error)?
        .ok_or_else(|| invalid("Checkpoint schedule source disappeared"))?;
    if value.value().len() > ROW_MAX_BYTES {
        return Err(invalid("Checkpoint schedule metadata exceeds its bound"));
    }
    Ok(value.value().len())
}
fn read_meta(tx: &WriteTx<'_>, key: &[u8], length: usize) -> Result<SegmentMeta> {
    SegmentMeta::decode_wire(
        &tx.get_raw_bounded(Table::SegmentMeta, key, length)?
            .ok_or_else(|| invalid("Checkpoint schedule source disappeared"))?,
    )
}
fn ready_key(key: &[u8], n: &pb::LocalCheckpointScheduleNode) -> Vec<u8> {
    [n.sealed_epoch_ms.to_be_bytes().as_slice(), key].concat()
}
fn queue(
    tx: &WriteTx<'_>,
    key: &[u8],
    n: &pb::LocalCheckpointScheduleNode,
    p: &mut Progress,
) -> Result<()> {
    let key = ready_key(key, n);
    if get(tx, READY, &key)?.is_some() {
        return Err(invalid("Checkpoint source was queued twice"));
    }
    put(tx, READY, &key, &n.source_hash)?;
    bump(&mut p.0.ready_count)
}
fn add_node(tx: &WriteTx<'_>, p: &mut Progress, remaining: &mut usize) -> Result<bool> {
    let Some(key) = next_key(
        tx,
        Table::SegmentMeta.definition(),
        p.0.after_key.as_deref().unwrap_or_default(),
        &[],
        40,
    )?
    else {
        p.0.phase = PHASE_EDGES;
        p.0.after_key = None;
        return Ok(true);
    };
    let length = meta_length(tx, &key)?;
    if length + UNIT_BYTES > *remaining {
        return Ok(false);
    }
    let m = read_meta(tx, &key, length)?;
    let (device, seq) = decode_segment_key(&key)?;
    if seq == 0 || (seq == 1) != m.prev.is_none() || tx.segment_hash(&device, seq)? != Some(m.hash)
    {
        return Err(invalid(
            "Checkpoint schedule source differs from its permanent position",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    if m.deps
        .iter()
        .any(|dep| dep.seq == 0 || dep.device == device || !seen.insert(dep.device))
    {
        return Err(invalid(
            "Checkpoint schedule dependencies repeat or name their own author",
        ));
    }
    if get(tx, NODES, &key)?.is_some() {
        return Err(invalid("Checkpoint schedule node already exists"));
    }
    put(
        tx,
        NODES,
        &key,
        &pb::LocalCheckpointScheduleNode {
            source_hash: m.hash.to_vec(),
            sealed_epoch_ms: m.time_ms,
            unresolved_dependency_count: 0,
            emitted: false,
            output_ordinal: None,
        }
        .encode_to_vec(),
    )?;
    bump(&mut p.0.source_count)?;
    p.0.after_key = Some(key);
    *remaining -= length + UNIT_BYTES;
    Ok(true)
}

fn latest_node_le_write(
    tx: &WriteTx<'_>,
    device: DeviceId,
    max_seq: u64,
) -> Result<Option<(Vec<u8>, pb::LocalCheckpointScheduleNode)>> {
    if max_seq == 0 {
        return Ok(None);
    }
    let start = segment_key(&device, 1);
    let end = segment_key(&device, max_seq);
    let table = tx
        .coordinated_transaction()?
        .open_table(NODES)
        .map_err(db_error)?;
    let Some(entry) = table
        .range(start.as_slice()..=end.as_slice())
        .map_err(db_error)?
        .next_back()
        .transpose()
        .map_err(db_error)?
    else {
        return Ok(None);
    };
    let key = entry.0.value().to_vec();
    let raw = open(tx.crypto(), NODES, &key, entry.1.value())?;
    Ok(Some((key, node(&raw)?)))
}

fn latest_node_le_read(
    tx: &ReadTx<'_>,
    device: DeviceId,
    max_seq: u64,
) -> Result<Option<(Vec<u8>, pb::LocalCheckpointScheduleNode)>> {
    if max_seq == 0 {
        return Ok(None);
    }
    let start = segment_key(&device, 1);
    let end = segment_key(&device, max_seq);
    let table = tx.native().open_table(NODES).map_err(db_error)?;
    let Some(entry) = table
        .range(start.as_slice()..=end.as_slice())
        .map_err(db_error)?
        .next_back()
        .transpose()
        .map_err(db_error)?
    else {
        return Ok(None);
    };
    let key = entry.0.value().to_vec();
    let raw = open(tx.crypto(), NODES, &key, entry.1.value())?;
    Ok(Some((key, node(&raw)?)))
}

/// Bridge surviving pre-anchor causal ancestors across compacted/pruned segments
/// or an implicit `SegmentContext.base_anchor` cut so topological execution
/// never emits a version before an uncompacted ancestor.
fn compacted_bridge_parents(
    tx: &impl TxRead,
    device: DeviceId,
    seq: u64,
    m: &SegmentMeta,
    mut has_node: impl FnMut(&[u8]) -> Result<bool>,
    mut latest_node: impl FnMut(
        DeviceId,
        u64,
    ) -> Result<Option<(Vec<u8>, pb::LocalCheckpointScheduleNode)>>,
) -> Result<Vec<(Vec<u8>, [u8; 32])>> {
    let Some(head) = crate::core::storage::anchor_archive::head(tx)? else {
        return Ok(Vec::new());
    };
    let genesis = tx.identity()?.trust_anchor.genesis_hash;
    let reference = SegmentRef {
        device,
        seq,
        hash: m.hash,
    };
    let Ok(base) = crate::core::storage::source_clocks::base_context(tx, reference) else {
        return Ok(Vec::new());
    };
    let non_genesis_base = match base {
        crate::core::index::SourceBase::Genesis => false,
        crate::core::index::SourceBase::Anchor(hash) => hash != genesis,
    };
    let mut missing_compacted = false;
    if !non_genesis_base {
        let direct = m
            .prev
            .map(|hash| SegmentRef {
                device,
                seq: seq - 1,
                hash,
            })
            .into_iter()
            .chain(m.deps.iter().copied());
        for parent in direct {
            let parent_key = segment_key(&parent.device, parent.seq);
            if !has_node(&parent_key)?
                && crate::core::storage::anchor_archive::covers_compacted_position(tx, parent)?
            {
                missing_compacted = true;
                break;
            }
        }
    }
    if !non_genesis_base && !missing_compacted {
        return Ok(Vec::new());
    }
    let Ok(past) = crate::core::storage::source_clocks::read(tx, reference) else {
        return Ok(Vec::new());
    };
    let head_frontier = &head.proof.candidate.frontier;
    let mut bridges = Vec::new();
    for tip in past {
        let Ok(head_idx) = head_frontier.binary_search_by_key(&tip.device, |b| b.device) else {
            continue;
        };
        let limit = if tip.device == device {
            seq.saturating_sub(1)
        } else {
            tip.seq
        };
        let cap = limit.min(head_frontier[head_idx].seq);
        let Some((parent_key, parent_node)) = latest_node(tip.device, cap)? else {
            continue;
        };
        let (parent_device, parent_seq) = decode_segment_key(&parent_key)?;
        let direct = (parent_device == device && parent_seq + 1 == seq && m.prev.is_some())
            || m.deps
                .iter()
                .any(|d| d.device == parent_device && d.seq == parent_seq);
        if direct {
            continue;
        }
        let parent_hash: [u8; 32] = crate::core::helpers::try_bytes_into(&parent_node.source_hash)?;
        bridges.push((parent_key, parent_hash));
    }
    Ok(bridges)
}

fn add_dependency(
    tx: &WriteTx<'_>,
    own: DeviceId,
    p: &mut Progress,
    remaining: &mut usize,
    capacity: usize,
) -> Result<bool> {
    let key = if p.0.pending_source.is_empty() {
        let Some(key) = next_key(
            tx,
            Table::SegmentMeta.definition(),
            p.0.after_key.as_deref().unwrap_or_default(),
            &[],
            40,
        )?
        else {
            p.0.phase = PHASE_READY;
            p.0.after_key = None;
            return Ok(true);
        };
        key
    } else {
        p.0.pending_source.clone()
    };
    let length = meta_length(tx, &key)?;
    if length + UNIT_BYTES > *remaining {
        return Ok(false);
    }
    let m = read_meta(tx, &key, length)?;
    *remaining -= length;
    let (device, seq) = decode_segment_key(&key)?;
    let mut child = read_node(tx, &key)?;
    if child.source_hash != m.hash || child.sealed_epoch_ms != m.time_ms {
        return Err(invalid("Checkpoint schedule source metadata changed"));
    }
    let index = usize::try_from(p.0.next_dependency_index).map_err(db_error)?;
    if index == m.deps.len() + 1 {
        let bridges = compacted_bridge_parents(
            tx,
            device,
            seq,
            &m,
            |k| Ok(get(tx, NODES, k)?.is_some()),
            |d, s| latest_node_le_write(tx, d, s),
        )?;
        let cost = bridges.len().max(1).saturating_mul(UNIT_BYTES);
        if cost > *remaining {
            return Ok(false);
        }
        for (parent_key, parent_hash) in bridges {
            let edge_key = [parent_key.as_slice(), key.as_slice()].concat();
            if get(tx, EDGES, &edge_key)?.is_some() {
                return Err(invalid("Duplicate checkpoint dependency edge"));
            }
            put(
                tx,
                EDGES,
                &edge_key,
                &[parent_hash.as_slice(), m.hash.as_slice()].concat(),
            )?;
            child.unresolved_dependency_count = child
                .unresolved_dependency_count
                .checked_add(1)
                .ok_or_else(|| invalid("Checkpoint dependency count overflow"))?;
            bump(&mut p.0.edge_count)?;
        }
        put(tx, NODES, &key, &child.encode_to_vec())?;
        p.0.after_key = Some(key);
        p.0.pending_source.clear();
        p.0.next_dependency_index = 0;
        *remaining = remaining.saturating_sub(cost);
        return Ok(true);
    }
    if index > m.deps.len() {
        return Err(invalid(
            "Checkpoint dependency cursor is past its original source",
        ));
    }
    let parent = if index == 0 {
        m.prev.map(|hash| SegmentRef {
            device,
            seq: seq - 1,
            hash,
        })
    } else {
        m.deps.get(index - 1).copied()
    };
    if let Some(parent) = parent {
        if parent.seq == 0 || (index > 0 && parent.device == device) {
            return Err(invalid("Checkpoint schedule dependency is malformed"));
        }
        let parent_key = segment_key(&parent.device, parent.seq);
        if let Some(bytes) = get(tx, NODES, &parent_key)? {
            let parent_node = node(&bytes)?;
            // The base cut, not a node this device happens to keep, judges a hash inside it.
            if parent_node.source_hash != parent.hash
                && !crate::core::storage::anchor_archive::covers_compacted_position(tx, parent)?
            {
                return Err(invalid(
                    "Checkpoint dependency hash differs from its native node",
                ));
            }
            let edge_key = [parent_key.as_slice(), key.as_slice()].concat();
            if get(tx, EDGES, &edge_key)?.is_some() {
                return Err(invalid("Duplicate checkpoint dependency edge"));
            }
            put(
                tx,
                EDGES,
                &edge_key,
                &[parent.hash.as_slice(), m.hash.as_slice()].concat(),
            )?;
            child.unresolved_dependency_count = child
                .unresolved_dependency_count
                .checked_add(1)
                .ok_or_else(|| invalid("Checkpoint dependency count overflow"))?;
            put(tx, NODES, &key, &child.encode_to_vec())?;
            bump(&mut p.0.edge_count)?;
        } else if !crate::core::storage::anchor_archive::covers_compacted_position(tx, parent)? {
            if index == 0 {
                return Err(invalid("Checkpoint author predecessor is missing"));
            }
            let table = tx
                .coordinated_transaction()?
                .open_table(Table::BootstrapSources.definition())
                .map_err(db_error)?;
            let raw_length = table
                .get(parent_key.as_slice())
                .map_err(db_error)?
                .map(|raw| raw.value().len());
            // A sparse proof source lists positions from its parents' complete
            // pasts that the proof never carries; its held parents order it.
            let sparse_source = table.get(key.as_slice()).map_err(db_error)?.is_some();
            drop(table);
            match raw_length {
                Some(proof_length) => {
                    if proof_length > ROW_MAX_BYTES || length + UNIT_BYTES + proof_length > capacity
                    {
                        return Err(invalid(
                            "Checkpoint dependency proof cannot fit the captured step budget",
                        ));
                    }
                    if UNIT_BYTES + proof_length > *remaining {
                        return Ok(false);
                    }
                    let bytes = tx
                        .get_raw_bounded(Table::BootstrapSources, &parent_key, proof_length)?
                        .ok_or_else(|| invalid("Checkpoint bootstrap dependency disappeared"))?;
                    if crate::core::index::segment::segment_hash(&bytes) != parent.hash {
                        return Err(invalid("Checkpoint bootstrap dependency hash differs"));
                    }
                    *remaining -= proof_length;
                }
                None if sparse_source => {}
                // This device's own segment written before it held the
                // positions it names: its author list must still include
                // the past of its enrollment proof. Its held parents order it.
                None if device == own => {}
                None => {
                    return Err(invalid(&format!(
                        "Checkpoint dependency {}:{} of source {device}:{seq} has neither a node nor an independent bootstrap source",
                        parent.device, parent.seq
                    )));
                }
            }
        }
    } else if index > 0 && index <= m.deps.len() {
        return Err(invalid("Checkpoint dependency cursor skipped a slot"));
    }
    p.0.pending_source = key.clone();
    p.0.next_dependency_index =
        p.0.next_dependency_index
            .checked_add(1)
            .ok_or_else(|| invalid("Checkpoint dependency cursor overflow"))?;
    if p.0.next_dependency_index > m.deps.len() as u64 {
        let bridges = compacted_bridge_parents(
            tx,
            device,
            seq,
            &m,
            |k| Ok(get(tx, NODES, k)?.is_some()),
            |d, s| latest_node_le_write(tx, d, s),
        )?;
        if bridges.is_empty() {
            p.0.after_key = Some(key);
            p.0.pending_source.clear();
            p.0.next_dependency_index = 0;
        }
    }
    *remaining -= UNIT_BYTES;
    Ok(true)
}
fn initial_ready(tx: &WriteTx<'_>, p: &mut Progress) -> Result<()> {
    let Some(key) = next_key(
        tx,
        NODES,
        p.0.after_key.as_deref().unwrap_or_default(),
        &[],
        40,
    )?
    else {
        p.0.phase = PHASE_EMIT;
        p.0.after_key = None;
        return Ok(());
    };
    let n = read_node(tx, &key)?;
    if n.unresolved_dependency_count == 0 {
        queue(tx, &key, &n, p)?;
    }
    p.0.after_key = Some(key);
    Ok(())
}
fn emit(tx: &WriteTx<'_>, p: &mut Progress) -> Result<()> {
    if p.0.pending_source.is_empty() {
        let Some(ready) = next_key(tx, READY, &[], &[], 48)? else {
            if p.0.ordered_source_count != p.0.source_count {
                return Err(invalid(
                    "Checkpoint causal source graph is incomplete or cyclic",
                ));
            }
            p.0.phase = PHASE_COMPLETE;
            return Ok(());
        };
        let key = &ready[8..];
        let hash = get(tx, READY, &ready)?
            .ok_or_else(|| invalid("Checkpoint ready source disappeared"))?;
        let mut n = read_node(tx, key)?;
        if hash != n.source_hash
            || ready != ready_key(key, &n)
            || n.emitted
            || n.unresolved_dependency_count != 0
        {
            return Err(invalid("Checkpoint ready source is inconsistent"));
        }
        let ordinal = p.0.ordered_source_count;
        put(
            tx,
            ORDER,
            &ordinal.to_be_bytes(),
            &[key, n.source_hash.as_slice()].concat(),
        )?;
        n.emitted = true;
        n.output_ordinal = Some(ordinal);
        put(tx, NODES, key, &n.encode_to_vec())?;
        tx.coordinated_transaction()?
            .open_table(READY)
            .map_err(db_error)?
            .remove(ready.as_slice())
            .map_err(db_error)?;
        p.0.ready_count =
            p.0.ready_count
                .checked_sub(1)
                .ok_or_else(|| invalid("Checkpoint ready count underflow"))?;
        bump(&mut p.0.ordered_source_count)?;
        p.0.pending_source = key.to_vec();
        return Ok(());
    }
    let Some(edge) = next_key(
        tx,
        EDGES,
        p.0.after_edge.as_deref().unwrap_or_default(),
        &p.0.pending_source,
        80,
    )?
    else {
        p.0.pending_source.clear();
        p.0.after_edge = None;
        return Ok(());
    };
    let binding =
        get(tx, EDGES, &edge)?.ok_or_else(|| invalid("Checkpoint dependency edge disappeared"))?;
    let parent = read_node(tx, &edge[..40])?;
    let mut child = read_node(tx, &edge[40..])?;
    if binding != [parent.source_hash.as_slice(), child.source_hash.as_slice()].concat()
        || !parent.emitted
        || child.emitted
    {
        return Err(invalid(
            "Checkpoint dependency edge binding is inconsistent",
        ));
    }
    child.unresolved_dependency_count = child
        .unresolved_dependency_count
        .checked_sub(1)
        .ok_or_else(|| invalid("Checkpoint dependency count underflow"))?;
    put(tx, NODES, &edge[40..], &child.encode_to_vec())?;
    if child.unresolved_dependency_count == 0 {
        queue(tx, &edge[40..], &child, p)?;
    }
    p.0.after_edge = Some(edge);
    Ok(())
}

pub(super) fn step(
    own: DeviceId,
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase >= SHADOW_ORDERED {
        return report(row, &state);
    }
    let tx = shadow.db.write()?;
    let mut p = if state.0.phase == SHADOW_MERGED {
        if tx.get_raw(Table::Settings, PROGRESS_KEY)?.is_some() {
            return Err(invalid("Unstarted source schedule already has progress"));
        }
        Progress(pb::LocalCheckpointScheduleProgress {
            phase: PHASE_NODES,
            ..Default::default()
        })
    } else {
        tx.get_sealed_bounded::<Progress>(Table::Settings, PROGRESS_KEY, 1280)?
            .ok_or_else(|| invalid("Checkpoint source schedule progress is missing"))?
    };
    let options = row.options()?;
    let capacity = options.step_max_bytes - CONTROL_BYTES;
    let mut remaining = capacity;
    let old = (
        p.0.source_count,
        p.0.edge_count,
        p.0.ordered_source_count,
        p.0.after_edge.clone(),
    );
    for _ in 0..options.step_max_count {
        let advanced = match p.0.phase {
            PHASE_NODES => add_node(&tx, &mut p, &mut remaining)?,
            PHASE_EDGES => add_dependency(&tx, own, &mut p, &mut remaining, capacity)?,
            PHASE_READY => {
                if remaining < UNIT_BYTES {
                    false
                } else {
                    initial_ready(&tx, &mut p)?;
                    remaining -= UNIT_BYTES;
                    true
                }
            }
            PHASE_EMIT => {
                if remaining < UNIT_BYTES {
                    false
                } else {
                    emit(&tx, &mut p)?;
                    remaining -= UNIT_BYTES;
                    true
                }
            }
            PHASE_COMPLETE => break,
            _ => return Err(invalid("Unknown checkpoint source scheduler phase")),
        };
        if !advanced {
            if remaining == capacity {
                return Err(invalid(
                    "Checkpoint source cannot fit the captured step budget",
                ));
            }
            break;
        }
    }
    state.0.phase = if p.0.phase == PHASE_COMPLETE {
        SHADOW_ORDERED
    } else {
        SHADOW_SCHEDULING
    };
    state.0.scheduled_source_count = p.0.ordered_source_count;
    tx.put_sealed(Table::Settings, PROGRESS_KEY, &p)?;
    inputs::capture_counts(&tx, &mut state)?;
    tx.put_sealed(Table::Settings, PROGRESS, &state)?;
    tx.commit()?;
    if p.0.source_count > old.0 {
        shadow_exit("after-schedule-node");
    }
    if p.0.edge_count > old.1 {
        shadow_exit("after-schedule-edge");
    }
    if p.0.ordered_source_count > old.2 {
        shadow_exit("after-schedule-emitted");
    }
    if p.0.after_edge != old.3 && p.0.after_edge.is_some() {
        shadow_exit("after-schedule-fanout");
    }
    if p.0.phase == PHASE_COMPLETE {
        shadow_exit("after-sources-scheduled");
    }
    report(row, &shadow.state(row)?)
}

pub(super) fn ordered(tx: &ReadTx<'_>, ordinal: u64) -> Result<SegmentRef> {
    let key = ordinal.to_be_bytes();
    let table = tx.native().open_table(ORDER).map_err(db_error)?;
    let raw = table
        .get(key.as_slice())
        .map_err(db_error)?
        .ok_or_else(|| invalid("Ordered checkpoint source is missing"))?;
    let bytes = open(tx.crypto(), ORDER, &key, raw.value())?;
    if bytes.len() != 72 {
        return Err(invalid("Ordered checkpoint source length differs"));
    }
    let (device, seq) = decode_segment_key(&bytes[..40])?;
    let hash = crate::core::helpers::try_bytes_into(&bytes[40..])?;
    if tx.segment_hash(&device, seq)? != Some(hash)
        || tx
            .segment_meta(&device, seq)?
            .is_none_or(|m| m.hash != hash)
    {
        return Err(invalid(
            "Ordered checkpoint source differs from permanent facts",
        ));
    }
    Ok(SegmentRef { device, seq, hash })
}

fn read_bytes(tx: &ReadTx<'_>, table: Definition, key: &[u8]) -> Result<Option<Vec<u8>>> {
    tx.native()
        .open_table(table)
        .map_err(db_error)?
        .get(key)
        .map_err(db_error)?
        .map(|row| open(tx.crypto(), table, key, row.value()))
        .transpose()
}
fn read_node_at(tx: &ReadTx<'_>, key: &[u8]) -> Result<pb::LocalCheckpointScheduleNode> {
    node(
        &read_bytes(tx, NODES, key)?
            .ok_or_else(|| invalid("Checkpoint schedule node is missing"))?,
    )
}
fn source_meta(tx: &ReadTx<'_>, key: &[u8]) -> Result<SegmentMeta> {
    SegmentMeta::decode_wire(
        &tx.get_raw_bounded(Table::SegmentMeta, key, ROW_MAX_BYTES)?
            .ok_or_else(|| invalid("Checkpoint schedule metadata is missing"))?,
    )
}

pub(super) fn check(tx: &ReadTx<'_>, own: DeviceId, state: &State, data: bool) -> Result<()> {
    let progress = tx.get_sealed_bounded::<Progress>(Table::Settings, PROGRESS_KEY, 1280)?;
    let mut counts = [0; 4];
    for (i, table) in [NODES, EDGES, READY, ORDER].iter().enumerate() {
        counts[i] = tx
            .native()
            .open_table(*table)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?;
    }
    if state.0.phase < SHADOW_SCHEDULING {
        if progress.is_some() || counts != [0; 4] || state.0.scheduled_source_count != 0 {
            return Err(invalid("Checkpoint schedule precedes its original union"));
        }
        return Ok(());
    }
    let p = progress
        .ok_or_else(|| invalid("Checkpoint source schedule progress is missing"))?
        .0;
    if counts
        != [
            p.source_count,
            p.edge_count,
            p.ready_count,
            p.ordered_source_count,
        ]
        || p.ordered_source_count != state.0.scheduled_source_count
        || (p.phase == PHASE_COMPLETE) != (state.0.phase >= SHADOW_ORDERED)
        || (p.phase == PHASE_NODES && p.source_count > tx.row_count(Table::SegmentMeta)?)
        || (p.phase > PHASE_NODES && p.source_count != tx.row_count(Table::SegmentMeta)?)
    {
        return Err(invalid(
            "Checkpoint schedule roots differ from committed coverage",
        ));
    }
    if !data {
        return Ok(());
    }
    let table = tx.native().open_table(NODES).map_err(db_error)?;
    let mut emitted_count = 0;
    for entry in table.iter().map_err(db_error)? {
        let (key, raw) = entry.map_err(db_error)?;
        let key = key.value();
        let (device, seq) = decode_segment_key(key)?;
        let n = node(&open(tx.crypto(), NODES, key, raw.value())?)?;
        let m = source_meta(tx, key)?;
        if seq == 0
            || tx.segment_hash(&device, seq)? != Some(m.hash)
            || n.source_hash != m.hash
            || n.sealed_epoch_ms != m.time_ms
            || (p.phase == PHASE_NODES && key > p.after_key.as_deref().unwrap_or_default())
        {
            return Err(invalid(
                "Checkpoint schedule node differs from original source facts",
            ));
        }
        if let Some(ordinal) = n.output_ordinal {
            if ordinal >= p.ordered_source_count
                || ordered(tx, ordinal)?
                    != (SegmentRef {
                        device,
                        seq,
                        hash: m.hash,
                    })
            {
                return Err(invalid(
                    "Checkpoint schedule reverse output mapping differs",
                ));
            }
            emitted_count += 1;
        }
        let mut unresolved = 0u64;
        let mut seen = std::collections::BTreeSet::new();
        let parents = m
            .prev
            .map(|hash| SegmentRef {
                device,
                seq: seq - 1,
                hash,
            })
            .into_iter()
            .map(|parent| (0, parent))
            .chain(m.deps.iter().copied().enumerate().map(|(i, p)| (i + 1, p)));
        for (index, parent) in parents {
            if parent.seq == 0
                || !seen.insert(parent.device)
                || (index > 0 && parent.device == device)
            {
                return Err(invalid(
                    "Checkpoint schedule dependency identity is invalid",
                ));
            }
            if p.phase == PHASE_NODES {
                continue;
            }
            let parent_key = segment_key(&parent.device, parent.seq);
            let parent_node = read_bytes(tx, NODES, &parent_key)?
                .map(|b| node(&b))
                .transpose()?;
            let edge_key = [parent_key.as_slice(), key].concat();
            let edge = read_bytes(tx, EDGES, &edge_key)?;
            let built = p.phase > PHASE_EDGES
                || key <= p.after_key.as_deref().unwrap_or_default()
                || (key == p.pending_source && (index as u64) < p.next_dependency_index);
            if let Some(parent_node) = parent_node {
                if edge.is_some() != built
                    || (parent_node.source_hash != parent.hash
                        && !crate::core::storage::anchor_archive::covers_compacted_position(
                            tx, parent,
                        )?)
                {
                    return Err(invalid("Checkpoint scheduler dependency coverage differs"));
                }
                if let Some(binding) = edge {
                    if binding != [parent.hash.as_slice(), m.hash.as_slice()].concat() {
                        return Err(invalid(
                            "Checkpoint scheduler dependency hash binding differs",
                        ));
                    }
                    let released = parent_node.emitted
                        && (p.pending_source != parent_key
                            || (p.after_edge.is_some()
                                && edge_key.as_slice()
                                    <= p.after_edge.as_deref().unwrap_or_default()));
                    if !released {
                        unresolved += 1;
                    }
                    if n.emitted
                        && parent_node
                            .output_ordinal
                            .is_none_or(|i| i >= n.output_ordinal.unwrap_or(0))
                    {
                        return Err(invalid("Checkpoint source output violates causal order"));
                    }
                }
            } else if crate::core::storage::anchor_archive::covers_compacted_position(tx, parent)? {
                if edge.is_some() {
                    return Err(invalid(
                        "Checkpoint scheduler retained a compacted dependency edge",
                    ));
                }
            } else {
                if index == 0 || edge.is_some() {
                    return Err(invalid(
                        "Checkpoint scheduler author predecessor is missing",
                    ));
                }
                match tx.get_raw_bounded(Table::BootstrapSources, &parent_key, ROW_MAX_BYTES)? {
                    Some(raw) => {
                        if crate::core::index::segment::segment_hash(&raw) != parent.hash {
                            return Err(invalid(
                                "Checkpoint scheduler external proof hash differs",
                            ));
                        }
                    }
                    // A sparse proof source names positions its proof never carries.
                    None if tx
                        .get_raw_bounded(Table::BootstrapSources, key, ROW_MAX_BYTES)?
                        .is_some() => {}
                    // This device's own source names its enrollment proof's past.
                    None if device == own => {}
                    None => {
                        return Err(invalid("Checkpoint scheduler external proof is missing"));
                    }
                }
            }
        }
        if p.phase > PHASE_NODES {
            let bridges = compacted_bridge_parents(
                tx,
                device,
                seq,
                &m,
                |k| Ok(read_bytes(tx, NODES, k)?.is_some()),
                |d, s| latest_node_le_read(tx, d, s),
            )?;
            let bridges_built =
                p.phase > PHASE_EDGES || key <= p.after_key.as_deref().unwrap_or_default();
            for (parent_key, parent_hash) in bridges {
                let parent_node = read_node_at(tx, &parent_key)?;
                let edge_key = [parent_key.as_slice(), key].concat();
                let edge = read_bytes(tx, EDGES, &edge_key)?;
                if parent_node.source_hash != parent_hash || edge.is_some() != bridges_built {
                    return Err(invalid("Checkpoint scheduler dependency coverage differs"));
                }
                if let Some(binding) = edge {
                    if binding != [parent_hash.as_slice(), m.hash.as_slice()].concat() {
                        return Err(invalid(
                            "Checkpoint scheduler dependency hash binding differs",
                        ));
                    }
                    let released = parent_node.emitted
                        && (p.pending_source != parent_key
                            || (p.after_edge.is_some()
                                && edge_key.as_slice()
                                    <= p.after_edge.as_deref().unwrap_or_default()));
                    if !released {
                        unresolved += 1;
                    }
                    if n.emitted
                        && parent_node
                            .output_ordinal
                            .is_none_or(|i| i >= n.output_ordinal.unwrap_or(0))
                    {
                        return Err(invalid("Checkpoint source output violates causal order"));
                    }
                }
            }
        }
        if n.unresolved_dependency_count != unresolved {
            return Err(invalid(
                "Checkpoint scheduler unresolved dependency count differs",
            ));
        }
        let queued = p.phase >= PHASE_EMIT
            || (p.phase == PHASE_READY && key <= p.after_key.as_deref().unwrap_or_default());
        let expected = queued && !n.emitted && unresolved == 0;
        let ready = read_bytes(tx, READY, &ready_key(key, &n))?;
        if ready.is_some() != expected || ready.is_some_and(|v| v != n.source_hash) {
            return Err(invalid(
                "Checkpoint scheduler ready queue differs from node eligibility",
            ));
        }
    }
    if emitted_count != p.ordered_source_count {
        return Err(invalid(
            "Checkpoint scheduler emitted-node coverage differs",
        ));
    }
    // Every edge must be an exact dependency, including while the input scan is partial.
    for entry in tx
        .native()
        .open_table(EDGES)
        .map_err(db_error)?
        .iter()
        .map_err(db_error)?
    {
        let (key, raw) = entry.map_err(db_error)?;
        let key = key.value();
        if key.len() != 80 {
            return Err(invalid("Checkpoint dependency edge key length differs"));
        }
        let (parent_device, parent_seq) = decode_segment_key(&key[..40])?;
        let (device, seq) = decode_segment_key(&key[40..])?;
        let parent = read_node_at(tx, &key[..40])?;
        let child = read_node_at(tx, &key[40..])?;
        let binding = open(tx.crypto(), EDGES, key, raw.value())?;
        let m = source_meta(tx, &key[40..])?;
        let is_direct = (parent_device == device
            && parent_seq.checked_add(1) == Some(seq)
            && m.prev
                .as_ref()
                .is_some_and(|h| h.as_slice() == parent.source_hash))
            || m.deps.iter().any(|d| {
                d.device == parent_device
                    && d.seq == parent_seq
                    && d.hash.as_slice() == parent.source_hash
            });
        let is_bridge = !is_direct
            && compacted_bridge_parents(
                tx,
                device,
                seq,
                &m,
                |k| Ok(read_bytes(tx, NODES, k)?.is_some()),
                |d, s| latest_node_le_read(tx, d, s),
            )?
            .iter()
            .any(|(bridge_key, bridge_hash)| {
                bridge_key.as_slice() == &key[..40] && bridge_hash.as_slice() == parent.source_hash
            });
        if binding != [parent.source_hash.as_slice(), child.source_hash.as_slice()].concat()
            || (!is_direct && !is_bridge)
        {
            return Err(invalid(
                "Checkpoint dependency edge is not an original dependency",
            ));
        }
    }
    for entry in tx
        .native()
        .open_table(READY)
        .map_err(db_error)?
        .iter()
        .map_err(db_error)?
    {
        let (key, raw) = entry.map_err(db_error)?;
        let key = key.value();
        if key.len() != 48 {
            return Err(invalid("Checkpoint ready key length differs"));
        }
        let n = read_node_at(tx, &key[8..])?;
        if n.emitted
            || n.unresolved_dependency_count != 0
            || ready_key(&key[8..], &n) != key
            || open(tx.crypto(), READY, key, raw.value())? != n.source_hash
        {
            return Err(invalid("Checkpoint ready queue contains an invalid source"));
        }
    }
    for ordinal in 0..p.ordered_source_count {
        let source = ordered(tx, ordinal)?;
        let n = read_node_at(tx, &segment_key(&source.device, source.seq))?;
        if n.output_ordinal != Some(ordinal) {
            return Err(invalid(
                "Checkpoint causal output contains a duplicate source",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod phase_zero_tests {
    use super::*;

    #[test]
    fn scheduler_rejects_unspecified_phase() -> Result<()> {
        let progress = Progress(pb::LocalCheckpointScheduleProgress {
            phase: PHASE_NODES,
            ..Default::default()
        });
        progress.encode_wire()?;
        assert!(Progress::decode_wire(&[]).is_err());
        Ok(())
    }
}
