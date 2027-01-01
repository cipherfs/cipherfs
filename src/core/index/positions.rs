//! Sparse, segment-grouped indexes for transient authenticated replay inputs.
use super::DeviceId;
use crate::core::Result;
use std::collections::BTreeMap;

type Position = (DeviceId, u64, u32);

/// Store one author and sequence per segment. Ordinals are sparse and are
/// never used as allocation sizes. Iteration follows the original tuple order.
pub(in crate::core) struct Positions<T> {
    segments: BTreeMap<(DeviceId, u64), Vec<(u32, T)>>,
    len: usize,
}

impl<T> Positions<T> {
    pub(in crate::core) fn new() -> Self {
        Self {
            segments: BTreeMap::new(),
            len: 0,
        }
    }

    pub(in crate::core) fn len(&self) -> usize {
        self.len
    }

    pub(in crate::core) fn get_mut(
        &mut self,
        &(device, seq, ordinal): &Position,
    ) -> Option<&mut T> {
        let rows = self.segments.get_mut(&(device, seq))?;
        let index = rows.binary_search_by_key(&ordinal, |row| row.0).ok()?;
        Some(&mut rows[index].1)
    }

    /// Return the existing value or append a newly produced one. A duplicate
    /// position must be compared with its original by the caller.
    pub(in crate::core) fn get_or_insert(
        &mut self,
        (device, seq, ordinal): Position,
        create: impl FnOnce() -> Result<T>,
    ) -> Result<(&T, bool)> {
        let rows = self.segments.entry((device, seq)).or_default();
        match rows.binary_search_by_key(&ordinal, |row| row.0) {
            Ok(index) => Ok((&rows[index].1, false)),
            Err(index) => {
                rows.insert(index, (ordinal, create()?));
                self.len += 1;
                Ok((&rows[index].1, true))
            }
        }
    }

    pub(in crate::core) fn segment(&self, device: DeviceId, seq: u64) -> impl Iterator<Item = &T> {
        self.segments
            .get(&(device, seq))
            .into_iter()
            .flatten()
            .map(|row| &row.1)
    }

    pub(in crate::core) fn values(&self) -> impl Iterator<Item = &T> {
        self.segments.values().flatten().map(|row| &row.1)
    }

    pub(in crate::core) fn into_values(self) -> impl Iterator<Item = T> {
        self.segments.into_values().flatten().map(|row| row.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_positions_keep_first_input_and_tuple_order() -> Result<()> {
        let mut rows = Positions::new();
        let a = DeviceId([1; 32]);
        let b = DeviceId([2; 32]);
        let mut expected = BTreeMap::new();
        for key in [
            (b, 1, 0),
            (a, 2, 0),
            (a, 1, u32::MAX),
            (a, 1, 7),
            (a, 1, 0),
            (a, 1, 7),
        ] {
            let value = expected.len();
            let (stored, inserted) = rows.get_or_insert(key, || Ok(value))?;
            assert_eq!(inserted, !expected.contains_key(&key));
            assert_eq!(*stored, *expected.entry(key).or_insert(value));
        }
        assert_eq!(rows.len(), expected.len());
        assert!(rows.segment(b, 2).next().is_none());
        assert_eq!(rows.segment(a, 1).copied().collect::<Vec<_>>(), [4, 3, 2]);
        *rows
            .get_mut(&(a, 1, 7))
            .ok_or(crate::core::Error::Aborted)? = 9;
        expected.insert((a, 1, 7), 9);
        assert!(rows.values().eq(expected.values()));
        assert!(rows.into_values().eq(expected.into_values()));
        Ok(())
    }
}
