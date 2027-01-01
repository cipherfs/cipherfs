//! Bounded selection over indexes whose encrypted order differs from display order.

use super::*;

/// Maximum number of returned entries in a list or history page.
pub const MAX_PAGE_ENTRIES: usize = 1024;

pub(super) fn validate_limit(limit: usize) -> Result<()> {
    if !(1..=MAX_PAGE_ENTRIES).contains(&limit) {
        return Err(Error::InvalidConfig(format!(
            "Page limit must be between 1 and {MAX_PAGE_ENTRIES}"
        )));
    }
    Ok(())
}

/// Retain the first limit values and whether another value exists. Together
/// with one incoming result this never owns more than limit+1 result values.
pub(super) struct Selection<K, V> {
    limit: usize,
    entries: BTreeMap<K, V>,
    has_more: bool,
}

impl<K: Ord + Clone, V> Selection<K, V> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            entries: BTreeMap::new(),
            has_more: false,
        }
    }

    pub(super) fn insert(&mut self, key: K, value: V) {
        if self.entries.contains_key(&key) {
            self.entries.insert(key, value);
            return;
        }
        if self.entries.len() == self.limit {
            self.has_more = true;
            if self
                .entries
                .last_key_value()
                .is_some_and(|(last, _)| key >= *last)
            {
                return;
            }
            self.entries.pop_last();
        }
        self.entries.insert(key, value);
    }

    /// Update a selected aggregate without retaining groups outside the page.
    /// Once a key is excluded by the decreasing upper bound it cannot return.
    pub(super) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key)
    }

    pub(super) fn finish(self) -> (Vec<V>, Option<K>) {
        let after = if self.has_more {
            self.entries.last_key_value().map(|(key, _)| key.clone())
        } else {
            None
        };
        (self.entries.into_values().collect(), after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    struct Tracked(Rc<Cell<usize>>);
    impl Tracked {
        fn new(live: &Rc<Cell<usize>>) -> Self {
            live.set(live.get() + 1);
            Self(live.clone())
        }
    }
    impl Drop for Tracked {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    #[test]
    fn selection_retains_only_limit_results_plus_one_incoming_value() {
        let live = Rc::new(Cell::new(0));
        let mut selection = Selection::new(3);
        for key in (0..10_000).rev() {
            let value = Tracked::new(&live);
            assert!(live.get() <= 4);
            selection.insert(key, value);
            assert!(live.get() <= 3);
        }
        let (entries, after) = selection.finish();
        assert_eq!(entries.len(), 3);
        assert_eq!(after, Some(2));
        assert_eq!(live.get(), 3);
        drop(entries);
        assert_eq!(live.get(), 0);
    }
}
