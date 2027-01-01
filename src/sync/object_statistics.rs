//! Namespace object counts and exact nearest-rank size distributions.

use crate::sync::{ObjectStore, ObjectStoreResult};
use std::collections::BTreeMap;

/// Exact sizes from one complete store listing, without downloading bodies.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ObjectStatistics {
    /// Number of listed immutable objects.
    pub object_count: u64,
    /// Sum of listed object lengths.
    pub total_bytes: u64,
    /// Smallest object length; absent for an empty namespace.
    pub min_bytes: Option<u64>,
    /// Nearest-rank median object length.
    pub p50_bytes: Option<u64>,
    /// Nearest-rank ninetieth percentile object length.
    pub p90_bytes: Option<u64>,
    /// Largest object length; absent for an empty namespace.
    pub max_bytes: Option<u64>,
    /// Unknown when any listed object lacks an authoritative creation time.
    pub added_last_hour_count: Option<u64>,
}

fn summarize(mut sizes: Vec<u64>, recent: Option<u64>) -> ObjectStatistics {
    sizes.sort_unstable();
    let rank = |percent: usize| {
        if sizes.is_empty() {
            None
        } else {
            Some(sizes[(sizes.len() * percent).div_ceil(100) - 1])
        }
    };
    ObjectStatistics {
        added_last_hour_count: recent,
        object_count: sizes.len() as u64,
        total_bytes: sizes.iter().sum(),
        min_bytes: sizes.first().copied(),
        p50_bytes: rank(50),
        p90_bytes: rank(90),
        max_bytes: sizes.last().copied(),
    }
}

/// Scan the store's data namespaces, following every continuation cursor, and
/// count the open index tails apart under `i_open`.
/// Memory usage is proportional to object count, never payload size.
pub fn store_objects(
    store: &dyn ObjectStore,
) -> ObjectStoreResult<BTreeMap<String, ObjectStatistics>> {
    let mut result = BTreeMap::new();
    for prefix in ["i/", "a/", "p/", "c/", "k/"] {
        let mut sizes = Vec::new();
        let mut after = None;
        let mut recent = Some(0u64);
        let now = std::time::SystemTime::now();
        loop {
            let page = store.list(prefix, after.as_deref(), 1000)?;
            for entry in page.entries {
                let created = crate::sync::ObjectName::parse(&entry.name)
                    .map(|name| store.object_created_at(&name))
                    .transpose()?
                    .flatten();
                recent = match (recent, created) {
                    (Some(count), Some(time)) => Some(
                        count
                            + u64::from(
                                now.duration_since(time)
                                    .is_ok_and(|age| age.as_secs() <= 3600),
                            ),
                    ),
                    _ => None,
                };
                sizes.push(entry.size_bytes);
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        result.insert(prefix.to_owned(), summarize(sizes, recent));
    }
    // Open container tails are not listed objects: they grow in place, so they are
    // counted apart and their creation time is unknown.
    let tails = store
        .list_index_tails()?
        .into_iter()
        .map(|tail| tail.size_bytes)
        .collect();
    result.insert("i_open".to_owned(), summarize(tails, None));
    Ok(result)
}
