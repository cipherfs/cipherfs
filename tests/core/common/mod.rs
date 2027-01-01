//! Shared helpers: two devices of one vault exchanging segments directly.
#![allow(clippy::unwrap_used, dead_code)]

pub mod images;

use cipherfs::core::{ImportOutcome, Vault};

pub fn device(root: &std::path::Path, name: &str) -> Vault {
    Vault::create(root.join(name), "password").unwrap()
}

pub fn second_device(root: &std::path::Path, name: &str, first: &Vault) -> Vault {
    {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (first).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.join(name),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap()
}

/// Copy missing segments both ways until nothing changes; each side can
/// fetch content from the other.
pub fn exchange(left: &Vault, right: &Vault) {
    left.add_content_source(right.cached_ciphertext_source().unwrap())
        .unwrap();
    right
        .add_content_source(left.cached_ciphertext_source().unwrap())
        .unwrap();
    for _ in 0..8 {
        let mut progress = false;
        for (from, to) in [(left, right), (right, left)] {
            let frontier: Vec<_> = to
                .local_frontier()
                .unwrap()
                .into_iter()
                .map(|segment| (segment.device, segment.seq))
                .collect();
            for (_, bytes) in from.export_segments_since(&frontier).unwrap() {
                if to.import_segment(&bytes).unwrap() == ImportOutcome::Imported {
                    progress = true;
                }
            }
        }
        if !progress {
            return;
        }
    }
}
