//! Admit the two anchors a retirement needs, through directory synchronization.
//!
//! Grace starts at the first anchor that confirms a proposal; that anchor
//! selects nothing, and a successor whose finalization time reaches the end of
//! grace selects. These tests drive both with a fake clock.

use cipherfs::core::Vault;
use cipherfs::sync::{DirectoryObjectStore, VaultSyncEngine, register_store_content_source};
use std::path::Path;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// Admit on every signer an anchor that confirms their pending proposals,
/// then move the shared fake clock `grace_ms` (at least the one-day proposal
/// interval) further and admit the successor that selects them. `now` and
/// `set` read and set that clock. Retirements are maintained once every
/// signer holds the successor.
#[allow(dead_code)]
pub fn admit_confirming_and_selecting_anchors(
    root: &Path,
    signers: &[&Vault],
    now: &dyn Fn() -> u64,
    set: &dyn Fn(u64),
    grace_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let path = root.join("retirement-anchor-store");
    std::fs::create_dir_all(&path)?;
    let store = std::sync::Arc::new(DirectoryObjectStore::open(&path, Default::default())?);
    for vault in signers {
        super::configured_store::configure_test_store(vault, store.as_ref(), false)?;
        // A Partial signer reads what it does not hold from the store.
        register_store_content_source(vault, store.clone())?;
    }
    let heads = || -> Result<Vec<Option<[u8; 32]>>, Box<dyn std::error::Error>> {
        let mut heads = Vec::new();
        for vault in signers {
            heads.push(vault.finality_head()?.map(|head| head.hash()).transpose()?);
        }
        Ok(heads)
    };
    let before = heads()?;
    // An anchor is proposed at least one standard interval after its
    // predecessor or genesis.
    set(now() + DAY_MS);
    let mut confirming = None;
    for _ in 0..256 {
        for vault in signers {
            VaultSyncEngine::new(vault, store.as_ref())
                .with_publication_barrier(true)
                .synchronize()?;
        }
        let current = heads()?;
        if current == before
            || current
                .iter()
                .any(|head| head.is_none() || *head != current[0])
        {
            continue;
        }
        match confirming {
            None => {
                confirming = current[0];
                set(now() + grace_ms.max(DAY_MS));
            }
            Some(confirmed) if current[0] != Some(confirmed) => {
                for vault in signers {
                    vault.maintain_retirements()?;
                    vault.rebuild_content_references()?;
                }
                return Ok(());
            }
            Some(_) => {}
        }
    }
    let mut states = Vec::new();
    for vault in signers {
        states.push(format!(
            "device {:?}, role {:?}, due {:?}, candidates {:?}, blocking {:?}",
            vault.device_id(),
            vault.role(),
            vault.finality_proposal_due(1),
            vault
                .finality_candidates()
                .map(|candidates| candidates.len()),
            vault.finality_blocking_devices()
        ));
        for candidate in vault.finality_candidates().unwrap_or_default() {
            let vote = candidate
                .canonical_bytes()
                .and_then(|bytes| vault.sign_finality_candidate(&bytes));
            states.push(format!("vote {:?}", vote.map(drop)));
        }
    }
    Err(format!(
        "retirement anchors were not admitted: confirming {}, signers {states:?}",
        confirming.is_some()
    )
    .into())
}
