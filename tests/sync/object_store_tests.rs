//! The directory store is available without network features.
#![allow(clippy::unwrap_used)]

use cipherfs::core::index::DeviceId;
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreLimits, PutResult,
};
use std::io::Cursor;
use tempfile::TempDir;

#[test]
fn immutable_named_objects_list_in_order_across_pages() {
    let directory = TempDir::new().unwrap();
    let store = DirectoryObjectStore::open(directory.path(), ObjectStoreLimits::default()).unwrap();
    let mut expected = Vec::new();
    for value in 1..=10_u8 {
        let payload = vec![value; value as usize * 1024];
        let name = ObjectName::Segment {
            device: DeviceId([value % 3; 32]),
            seq: u64::from(value),
            hash: *blake3::hash(&payload).as_bytes(),
            len: payload.len() as u64,
        };
        assert_eq!(store.get(&name).unwrap(), Fetch::NotArrived);
        assert_eq!(
            store.put(&name, &mut Cursor::new(&payload)).unwrap(),
            PutResult::Created
        );
        assert_eq!(store.get(&name).unwrap(), Fetch::Found(payload.clone()));
        assert_eq!(
            store.put(&name, &mut Cursor::new(&payload)).unwrap(),
            PutResult::AlreadyPresent
        );
        expected.push(name.to_string());
    }
    expected.sort();
    let mut actual = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = store.list("i/", after.as_deref(), 3).unwrap();
        actual.extend(page.entries.into_iter().map(|entry| entry.name));
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(actual, expected);
    assert!(store.list("p/", None, 10).unwrap().entries.is_empty());
}
