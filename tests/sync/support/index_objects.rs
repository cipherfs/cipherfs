//! Placing and finding index segments in a container-layout store.
#![allow(dead_code)]

use cipherfs::core::index::DeviceId;
use cipherfs::core::index::container;
use cipherfs::sync::{Fetch, ObjectName, ObjectStore};

/// The container holding exactly these consecutive same-author segments.
pub fn container_of(segments: &[Vec<u8>]) -> (ObjectName, Vec<u8>) {
    let slices: Vec<&[u8]> = segments.iter().map(Vec::as_slice).collect();
    let bytes = container::encode(&slices).unwrap();
    let entries = container::decode_sealed(&bytes).unwrap();
    let name = ObjectName::segment_container(
        entries[0].device,
        entries[0].seq,
        entries[entries.len() - 1].seq,
        &bytes,
    )
    .unwrap();
    (name, bytes)
}

/// Put one container holding these segments and return its name.
pub fn put_container(store: &dyn ObjectStore, segments: &[Vec<u8>]) -> ObjectName {
    let (name, bytes) = container_of(segments);
    store.put(&name, &mut bytes.as_slice()).unwrap();
    name
}

/// The bytes of segment `seq` of `device` held by the store in any sealed
/// container or tail file, if complete.
pub fn stored_segment(store: &dyn ObjectStore, device: &DeviceId, seq: u64) -> Option<Vec<u8>> {
    let mut after: Option<String> = None;
    loop {
        let page = store.list("i/", after.as_deref(), 1000).unwrap();
        for entry in &page.entries {
            let Some(name @ ObjectName::SegmentContainer { .. }) = ObjectName::parse(&entry.name)
            else {
                continue;
            };
            let Fetch::Found(bytes) = store.get(&name).unwrap() else {
                continue;
            };
            let Ok(entries) = container::decode_sealed(&bytes) else {
                continue;
            };
            if let Some(found) = entries
                .iter()
                .find(|entry| entry.device == *device && entry.seq == seq)
            {
                return Some(bytes[found.offset..found.offset + found.len].to_vec());
            }
        }
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    for tail in store.list_index_tails().unwrap() {
        let Fetch::Found(bytes) = store.read_index_tail(&tail).unwrap() else {
            continue;
        };
        let Ok(scanned) = container::scan(&bytes) else {
            continue;
        };
        if let Some(found) = scanned
            .entries
            .iter()
            .find(|entry| entry.device == *device && entry.seq == seq)
        {
            return Some(bytes[found.offset..found.offset + found.len].to_vec());
        }
    }
    None
}

/// Author and sequence of every complete segment the store holds, in sealed
/// containers and tail files.
pub fn stored_positions(store: &dyn ObjectStore) -> Vec<(DeviceId, u64)> {
    let mut found = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = store.list("i/", after.as_deref(), 1000).unwrap();
        for entry in &page.entries {
            let Some(name @ ObjectName::SegmentContainer { .. }) = ObjectName::parse(&entry.name)
            else {
                continue;
            };
            if let Fetch::Found(bytes) = store.get(&name).unwrap() {
                if let Ok(entries) = container::decode_sealed(&bytes) {
                    found.extend(entries.iter().map(|entry| (entry.device, entry.seq)));
                }
            }
        }
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    for tail in store.list_index_tails().unwrap() {
        if let Fetch::Found(bytes) = store.read_index_tail(&tail).unwrap() {
            if let Ok(scanned) = container::scan(&bytes) {
                found.extend(
                    scanned
                        .entries
                        .iter()
                        .map(|entry| (entry.device, entry.seq)),
                );
            }
        }
    }
    found.sort();
    found.dedup();
    found
}
