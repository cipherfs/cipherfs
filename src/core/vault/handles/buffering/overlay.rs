//! Rebase only the dirty intervals when another open publishes first.
use super::*;

pub(super) struct PrivatePatches<'a> {
    snapshot: &'a ReadSnapshot,
    ranges: &'a std::collections::BTreeMap<u64, u64>,
    keys: UnitKeys,
    starts: Vec<u64>,
    cached_index: Option<usize>,
    plaintext: Zeroizing<Vec<u8>>,
}

impl<'a> PrivatePatches<'a> {
    pub(super) fn new(
        inner: &VaultInner,
        snapshot: &'a ReadSnapshot,
        ranges: &'a std::collections::BTreeMap<u64, u64>,
    ) -> Result<Self> {
        let mut end_bytes = 0;
        let starts = snapshot
            .body
            .units
            .iter()
            .map(|unit| {
                let start_bytes = end_bytes;
                end_bytes += u64::from(unit.plain_len);
                start_bytes
            })
            .collect();
        Ok(Self {
            snapshot,
            ranges,
            keys: inner.unit_keys(&snapshot.body)?,
            starts,
            cached_index: None,
            plaintext: Zeroizing::new(Vec::new()),
        })
    }

    fn copy(&mut self, mut offset_bytes: u64, mut output: &mut [u8]) -> Result<bool> {
        let mut changed = false;
        while !output.is_empty() {
            let index = self
                .starts
                .partition_point(|start| *start <= offset_bytes)
                .checked_sub(1)
                .ok_or_else(|| Error::Corrupted("Dirty range precedes its content".into()))?;
            if self.cached_index != Some(index) {
                self.plaintext = super::super::super::read_unit(
                    &self.snapshot.cas,
                    &self.snapshot.body,
                    index,
                    &self.keys,
                )?;
                self.cached_index = Some(index);
            }
            let start = (offset_bytes - self.starts[index]) as usize;
            let length_bytes = output.len().min(self.plaintext.len().saturating_sub(start));
            if length_bytes == 0 {
                return Err(Error::Corrupted("Dirty range exceeds its content".into()));
            }
            let (current, remaining) = output.split_at_mut(length_bytes);
            let source = &self.plaintext[start..start + length_bytes];
            changed |= current != source;
            current.copy_from_slice(source);
            output = remaining;
            offset_bytes += length_bytes as u64;
        }
        Ok(changed)
    }
}

impl range::MutationPatches for PrivatePatches<'_> {
    fn intersects(&self, start_bytes: u64, end_bytes: u64) -> bool {
        self.ranges
            .range(..end_bytes)
            .next_back()
            .is_some_and(|(_, end)| *end > start_bytes)
    }
    fn overlay(&mut self, output: &mut [u8], start_bytes: u64) -> Result<bool> {
        let end_bytes = (start_bytes + output.len() as u64).min(self.snapshot.body.size);
        let intervals: Vec<_> = self
            .ranges
            .range(..end_bytes)
            .filter_map(|(start, end)| {
                let start = (*start).max(start_bytes);
                let end = (*end).min(end_bytes);
                (start < end).then_some((start, end))
            })
            .collect();
        let mut changed = false;
        for (start, end) in intervals {
            changed |= self.copy(
                start,
                &mut output[(start - start_bytes) as usize..(end - start_bytes) as usize],
            )?;
        }
        Ok(changed)
    }
    fn touches_head(&self) -> bool {
        self.ranges
            .first_key_value()
            .is_some_and(|(start, _)| *start < crate::core::attributes::HEAD_WINDOW_BYTES as u64)
    }
}
