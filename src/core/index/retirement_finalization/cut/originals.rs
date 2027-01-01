//! Compact proof for cuts consisting entirely of independent single heads.
use super::*;
use crate::core::index::positions::Positions;

type Heads = Vec<(FileId, ShownSource)>;

/// The general path needs full inputs for the conflict graph. The independent
/// path only needs ordered source witnesses and a temporary position index.
pub(super) enum Originals {
    All(BTreeMap<Position, Input>),
    Independent {
        heads: Heads,
        positions: Positions<(usize, bool)>,
    },
    Replay,
}

impl Originals {
    pub(super) fn add(&mut self, tx: &impl TxRead, input: Input) -> Result<()> {
        let position = input.position;
        match self {
            Self::All(rows) => {
                if let Some(old) = rows.insert(position, input)
                    && old != rows[&position]
                {
                    return Err(invalid("Cut original sources disagree"));
                }
            }
            Self::Independent { heads, positions } => {
                if !input.parents.is_empty()
                    || tx
                        .crypto()
                        .object_identity_key()
                        .is_none_or(|key| key.verify(&input.identity, input.file).is_err())
                {
                    *self = Self::Replay;
                    return Ok(());
                }
                let row = (
                    input.file,
                    ShownSource {
                        id: input.id,
                        position,
                        epoch: input.epoch,
                        time_ms: input.time_ms,
                        body_hash: input.body_hash,
                    },
                );
                let (&(index, _), inserted) =
                    positions.get_or_insert(position, || Ok((heads.len(), false)))?;
                if inserted {
                    heads.push(row);
                } else if heads[index] != row {
                    return Err(invalid("Cut original sources disagree"));
                }
            }
            Self::Replay => (),
        }
        Ok(())
    }

    pub(super) fn check_hint(&mut self, position: Position, file: &[u8], id: &[u8]) -> Result<()> {
        let missing = || invalid("Cut version original is missing");
        let (expected_file, expected_id, seen) = match self {
            Self::All(rows) => {
                let input = rows.get_mut(&position).ok_or_else(missing)?;
                (input.file, input.id, &mut input.seen_hint)
            }
            Self::Independent { heads, positions } => {
                let (index, seen) = positions.get_mut(&position).ok_or_else(missing)?;
                let (file, source) = &heads[*index];
                (*file, source.id, seen)
            }
            Self::Replay => return Ok(()),
        };
        if file != expected_file.0 || id != expected_id.0 {
            return Err(invalid("Cut version hint target differs"));
        }
        *seen = true;
        Ok(())
    }

    pub(super) fn check_unseen(&self, tx: &impl TxRead) -> Result<()> {
        let check = |(device, seq, ordinal), file, id, epoch, time_ms, hash| {
            let retained = crate::core::storage::source_index::version_witness(
                tx, &device, seq, ordinal, &file, &id,
            )?
            .ok_or_else(|| invalid("Cut original has no complete author hint"))?;
            if retained.epoch != epoch
                || retained.time_ms != time_ms
                || *blake3::hash(retained.body.body()).as_bytes() != hash
            {
                return Err(invalid(
                    "Cut retained original differs from the version hint",
                ));
            }
            Ok(())
        };
        match self {
            Self::All(rows) => {
                for row in rows.values().filter(|row| !row.seen_hint) {
                    check(
                        row.position,
                        row.file,
                        row.id,
                        row.epoch,
                        row.time_ms,
                        row.body_hash,
                    )?;
                }
            }
            Self::Independent { heads, positions } => {
                for &(index, seen) in positions.values() {
                    if !seen {
                        let (file, row) = &heads[index];
                        check(
                            row.position,
                            *file,
                            row.id,
                            row.epoch,
                            row.time_ms,
                            row.body_hash,
                        )?;
                    }
                }
            }
            Self::Replay => (),
        }
        Ok(())
    }
}

/// A single head always wins selection and is excluded from compaction.
/// Any ambiguity must run the full reconstruction, including hint checks.
pub(super) fn independent_heads(
    tx: &impl TxRead,
    cut: &Cut,
    membership: &MembershipView,
    archive: ArchivedOriginal<'_>,
    previous_anchor: [u8; 32],
) -> Result<Option<Heads>> {
    if previous_anchor != tx.identity()?.trust_anchor.genesis_hash
        || !proposal_ids_at_cut(tx, cut, membership)?.is_empty()
        || !crate::core::storage::anchor_locks::released_objects_from(tx, previous_anchor)?
            .is_empty()
    {
        return Ok(None);
    }
    let mut rows = Originals::Independent {
        heads: Vec::new(),
        positions: Positions::new(),
    };
    let order = ordered_sources(tx, cut, Some(archive), &mut rows)?;
    let Originals::Independent {
        mut heads,
        positions,
    } = rows
    else {
        return Ok(None);
    };
    drop(positions);
    let allowed: BTreeSet<_> = order
        .into_iter()
        .filter(|(d, s)| membership.can_write_at(d, *s))
        .collect();
    heads.retain(|(_, row)| allowed.contains(&(row.position.0, row.position.1)));
    heads.sort_unstable_by_key(|(_, row)| row.id);
    if heads.windows(2).any(|pair| pair[0].1.id == pair[1].1.id) {
        return Ok(None);
    }
    heads.sort_unstable_by_key(|(file, _)| *file);
    if heads.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Ok(None);
    }
    let mut checked = BTreeSet::new();
    for (_, row) in &heads {
        let (device, seq, _) = row.position;
        if checked.insert((device, seq)) {
            crate::core::storage::source_clocks::at(tx, device, seq)?;
        }
    }
    Ok(Some(heads))
}
