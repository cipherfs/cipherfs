//! Content compression T5, load B through a real FUSE mount: 100 different
//! 5 MiB files copied into an empty vault through the kernel mount, one
//! synchronization to a directory store after the batch, then every data
//! pack listed and every file read back. The bytes match the S3 and CLI
//! entries (`examples/core/object_size_inputs.rs`). Linux only.
//!
//! Usage: fuse_object_size <work-dir>; prints one JSON line.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]

#[cfg(feature = "fuse")]
fn input(file: u64) -> Vec<u8> {
    const FILE_BYTES: usize = 5 * 1024 * 1024;
    const BLOCK_BYTES: usize = 4096;
    const FRAGMENT_BYTES: usize = 400;
    let mut body = vec![0; FILE_BYTES];
    for (block, chunk) in body.chunks_mut(BLOCK_BYTES).enumerate() {
        let mut hasher = blake3::Hasher::new_derive_key("cipherfs t5 object size v1");
        hasher.update(&file.to_le_bytes());
        hasher.update(&(block as u64).to_le_bytes());
        hasher.finalize_xof().fill(&mut chunk[..FRAGMENT_BYTES]);
        let mut position = FRAGMENT_BYTES;
        while position < BLOCK_BYTES {
            let take = FRAGMENT_BYTES.min(BLOCK_BYTES - position);
            chunk.copy_within(..take, position);
            position += take;
        }
    }
    body
}

#[cfg(feature = "fuse")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::{
        Vault,
        storage::{StoreConfig, StoreLocation},
    };
    use cipherfs::fuse::{EncryptedFuse, FuseMount, MountBackend};
    use cipherfs::sync::{DirectoryObjectStore, ObjectStore, VaultSyncEngine};
    use std::io::Write;

    if !cfg!(target_os = "linux") {
        return Err("This measurement needs Linux".into());
    }
    let arguments: Vec<String> = std::env::args().collect();
    let [_, work] = arguments.as_slice() else {
        return Err("usage: fuse_object_size <work-dir>".into());
    };
    let root = std::path::Path::new(work);
    std::fs::create_dir_all(root)?;
    let vault = Vault::create(root.join("vault"), "t5-object-size-password")?;
    let mountpoint = root.join("mount");
    std::fs::create_dir(&mountpoint)?;
    let mut digests = Vec::new();
    {
        let session = FuseMount::new(EncryptedFuse::with_vault(vault.clone()))
            .backend(MountBackend::Kernel)
            .mount_point(&mountpoint)?
            .mount()?
            .spawn()?;
        for file in 0..100u64 {
            let body = input(file);
            digests.push(blake3::hash(&body));
            let mut output = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(mountpoint.join(format!("{file:03}")))?;
            for slice in body.chunks(131_072) {
                output.write_all(slice)?;
            }
            output.sync_all()?;
        }
        drop(session);
    }
    let store_path = root.join("store");
    std::fs::create_dir(&store_path)?;
    let store = DirectoryObjectStore::open(&store_path, Default::default())?;
    let id = VaultSyncEngine::new(&vault, &store).store_id()?;
    vault.add_store(StoreConfig {
        id,
        location: StoreLocation::Directory {
            path: std::fs::canonicalize(&store_path)?,
            cloud_folder: false,
        },
        credential_ref: None,
        name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
        creation_layout: None,
    })?;
    let report = VaultSyncEngine::new(&vault, &store)
        .with_publication_barrier(true)
        .synchronize()?;
    if report.waiting_for_content_segments != 0 {
        return Err("Content segments still wait after the batch".into());
    }
    let mut packs = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = store.list("p/", after.as_deref(), 1000)?;
        packs.extend(page.entries.iter().map(|entry| entry.size_bytes));
        match page.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    for (file, digest) in digests.iter().enumerate() {
        let mut body = Vec::new();
        vault.read_to_writer(&format!("{file:03}"), &mut body)?;
        if blake3::hash(&body) != *digest {
            return Err(format!("Read-back of file {file:03} differs").into());
        }
    }
    packs.sort_unstable();
    println!(
        "{}",
        serde_json::json!({
            "event": "object_size",
            "entry": "mount",
            "files_count": 100,
            "plain_bytes": 100 * 5 * 1024 * 1024,
            "packs_count": packs.len(),
            "packs_total_bytes": packs.iter().sum::<u64>(),
            "packs_below_4_mib_count": packs.iter().filter(|&&size| size < 4 * 1024 * 1024).count(),
            "pack_sizes_bytes": packs,
            "read_back_matches": true,
        })
    );
    Ok(())
}

#[cfg(not(feature = "fuse"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    Err("Enable the fuse feature for this measurement".into())
}
