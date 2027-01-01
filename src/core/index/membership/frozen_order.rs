use super::*;

type Position = (DeviceId, u64, u32);

fn position(event: &AuthorityEvent) -> Position {
    (event.device, event.seq, event.ordinal)
}

#[derive(Default)]
struct AuthorOrder {
    last: usize,
    counters: Vec<(u64, usize)>,
}

fn author_order(events: &[&AuthorityEvent]) -> BTreeMap<DeviceId, AuthorOrder> {
    let mut authors = BTreeMap::<_, AuthorOrder>::new();
    for (index, event) in events.iter().enumerate() {
        let author = authors.entry(event.device).or_default();
        author.last = index;
        author.counters.push((event.authority.sequence, index));
    }
    for author in authors.values_mut() {
        author.counters.sort_unstable();
        let mut latest = 0;
        for (_, index) in &mut author.counters {
            latest = latest.max(*index);
            *index = latest;
        }
    }
    authors
}

fn dependency(
    authors: &BTreeMap<DeviceId, AuthorOrder>,
    device: DeviceId,
    seq: u64,
) -> Option<usize> {
    let counters = &authors.get(&device)?.counters;
    let end = counters.partition_point(|(counter, _)| *counter <= seq);
    end.checked_sub(1).map(|last| counters[last].1)
}

pub(super) struct FrozenOrder {
    order: Vec<usize>,
    authors: BTreeMap<DeviceId, AuthorOrder>,
}

impl FrozenOrder {
    pub(super) fn originals<'a>(
        &'a self,
        events: &'a [AuthorityEvent],
    ) -> impl Iterator<Item = &'a AuthorityEvent> {
        self.order.iter().map(|&index| &events[index])
    }

    pub(super) fn from_events(events: &[AuthorityEvent]) -> Result<Option<Self>> {
        let mut positions = BTreeMap::new();
        for (index, event) in events.iter().enumerate() {
            if positions.insert(position(event), index).is_some() {
                return Ok(None);
            }
        }
        let ordered = causal_order(events)?;
        Ok(Some(Self {
            order: ordered
                .iter()
                .map(|event| positions[&position(event)])
                .collect(),
            authors: author_order(&ordered),
        }))
    }

    /// Merge independent frozen originals with a suffix. All records of an
    /// author in the suffix must follow that author's frozen ordinary positions.
    pub(super) fn merge<'a>(
        &self,
        frozen: &[&'a AuthorityEvent],
        mut suffix: Vec<&'a AuthorityEvent>,
    ) -> Result<Option<Vec<&'a AuthorityEvent>>> {
        suffix.sort_unstable_by_key(|event| position(event));
        if suffix
            .windows(2)
            .any(|pair| position(pair[0]) == position(pair[1]))
        {
            return Ok(None);
        }
        let suffix_authors = author_order(&suffix);
        let mut pending = vec![0usize; suffix.len()];
        let mut suffix_successors = vec![Vec::new(); suffix.len()];
        let mut frozen_successors = BTreeMap::<usize, Vec<usize>>::new();
        let mut ready = BinaryHeap::new();
        let key = |event: &AuthorityEvent| (event.time_ms, position(event));
        for (index, event) in suffix.iter().enumerate() {
            let mut wait_suffix = |predecessor: usize| {
                pending[index] += 1;
                suffix_successors[predecessor].push(index);
            };
            let first = index == 0 || suffix[index - 1].device != event.device;
            if !first {
                wait_suffix(index - 1);
            }
            let mut wait_frozen = first
                .then(|| self.authors.get(&event.device))
                .flatten()
                .map(|author| author.last);
            for reference in &event.authority.dependencies {
                if reference.device == event.device {
                    continue;
                }
                if let Some(prior) =
                    dependency(&suffix_authors, reference.device, reference.authority_seq)
                {
                    wait_suffix(prior);
                } else if let Some(prior) =
                    dependency(&self.authors, reference.device, reference.authority_seq)
                {
                    wait_frozen = wait_frozen.max(Some(prior));
                }
            }
            if let Some(prior) = wait_frozen {
                pending[index] += 1;
                frozen_successors.entry(prior).or_default().push(index);
            }
            if pending[index] == 0 {
                ready.push(Reverse((key(event), index)));
            }
        }

        let mut order = Vec::with_capacity(frozen.len() + suffix.len());
        let mut frozen_rank = 0;
        while frozen_rank < self.order.len() || !ready.is_empty() {
            let next_frozen = self.order.get(frozen_rank).map(|&index| frozen[index]);
            let next_suffix = ready.peek().map(|Reverse((key, _))| *key);
            let successors = if let Some(event) = next_frozen
                && next_suffix.is_none_or(|next| key(event) < next)
            {
                order.push(event);
                let successors = frozen_successors
                    .get(&frozen_rank)
                    .map_or(&[][..], Vec::as_slice);
                frozen_rank += 1;
                successors
            } else if let Some(Reverse((_, index))) = ready.pop() {
                order.push(suffix[index]);
                &suffix_successors[index]
            } else {
                unreachable!();
            };
            for &index in successors {
                pending[index] -= 1;
                if pending[index] == 0 {
                    ready.push(Reverse((key(suffix[index]), index)));
                }
            }
        }
        if order.len() != frozen.len() + suffix.len() {
            return Err(Error::Corrupted("Authority dependencies cycle".into()));
        }
        Ok(Some(order))
    }
}
