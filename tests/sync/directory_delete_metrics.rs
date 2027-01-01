//! Lifetime diagnostics count both real and absent-key directory DELETE attempts.
use cipherfs::core::DeviceId;
use cipherfs::sync::{
    DirectoryObjectStore, ObjectName, ObjectStore, ObjectStoreLimits,
    object_store::directory_delete_attempts_count,
};
use std::io::Cursor;

#[test]
fn directory_delete_lifetime_counter_includes_absent_keys() -> Result<(), Box<dyn std::error::Error>>
{
    let root = tempfile::tempdir()?;
    let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())?;
    let bytes = b"delete counter fixture";
    let name = ObjectName::Segment {
        device: DeviceId([9; 32]),
        seq: 1,
        hash: *blake3::hash(bytes).as_bytes(),
        len: bytes.len() as u64,
    };
    assert_eq!(directory_delete_attempts_count(), 0);
    store.put(&name, &mut Cursor::new(bytes))?;
    store.get(&name)?;
    store.list("i/", None, 1000)?;
    assert_eq!(directory_delete_attempts_count(), 0);
    store.delete(&name)?;
    assert_eq!(directory_delete_attempts_count(), 1);
    store.delete(&name)?;
    assert_eq!(directory_delete_attempts_count(), 2);
    Ok(())
}
