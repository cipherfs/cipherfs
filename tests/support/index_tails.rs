use cipherfs::sync::{Fetch, ObjectName, ObjectStore};
use std::path::Path;

/// Include the appendable store's open index files in a store-only snapshot.
/// Object listings intentionally exclude these files.
pub fn copy_open_index_tails(
    store: &dyn ObjectStore,
    snapshot: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    for tail in store.list_index_tails()? {
        let Fetch::Found(bytes) = store.read_index_tail(&tail)? else {
            return Err("listed index tail is missing".into());
        };
        let path = snapshot.join(ObjectName::index_tail_path(&tail.device, tail.first_seq));
        std::fs::create_dir_all(path.parent().ok_or("index tail parent missing")?)?;
        std::fs::write(path, bytes)?;
    }
    Ok(())
}
