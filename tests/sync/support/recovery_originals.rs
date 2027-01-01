use cipherfs::core::ObjectName;
use cipherfs::core::index::{container, segment};
use cipherfs::sync::{Fetch, ObjectStore};

pub fn append(
    store: &dyn ObjectStore,
    objects: &mut Vec<Vec<u8>>,
    genesis_hash: Option<[u8; 32]>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut add = |bytes: &[u8]| {
        if genesis_hash.is_none_or(|hash| segment::segment_hash(bytes) == hash) {
            objects.push(bytes.to_vec());
        }
    };
    let mut after = None;
    loop {
        let page = store.list("i/", after.as_deref(), 256)?;
        for entry in page.entries {
            let Some(name) = ObjectName::parse(&entry.name) else {
                continue;
            };
            let Fetch::Found(bytes) = store.get(&name)? else {
                return Err("Listed recovery source is missing".into());
            };
            match name {
                ObjectName::Segment { .. } => add(&bytes),
                ObjectName::SegmentContainer { .. } => {
                    for entry in container::decode_sealed(&bytes)? {
                        add(&bytes[entry.offset..entry.offset + entry.len]);
                    }
                }
                _ => return Err("Unexpected recovery source in index listing".into()),
            }
        }
        let Some(next) = page.next_after else { break };
        if after.as_ref().is_some_and(|previous| *previous >= next) {
            return Err("Recovery index listing did not advance".into());
        }
        after = Some(next);
    }
    for tail in store.list_index_tails()? {
        let Fetch::Found(bytes) = store.read_index_tail(&tail)? else {
            return Err("Listed recovery tail is missing".into());
        };
        let scan = container::scan(&bytes)?;
        for entry in &scan.entries {
            add(scan.segment(&bytes, entry));
        }
    }
    Ok(())
}
