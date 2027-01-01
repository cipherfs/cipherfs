//! Real signed index segments for store-level tests, sealed once per sequence.
#![allow(dead_code, clippy::unwrap_used)]

use cipherfs::core::crypto::DeviceKey;
use cipherfs::core::index::segment::{Segment, SegmentCausality, encode, index_key};
use cipherfs::core::index::{DeviceId, KeyEpoch, SourceBase, VaultId, encode_record_bodies};
use std::collections::HashMap;

pub fn key() -> DeviceKey {
    DeviceKey::from_seed(&[11; 32]).unwrap()
}

/// Segment bytes are sealed once per sequence, as the vault keeps them: a
/// second encoding of the same sequence differs in its random nonce.
pub fn segment_bytes(key: &DeviceKey, seq: u64) -> Vec<u8> {
    static SEALED: std::sync::Mutex<Option<HashMap<(DeviceId, u64), Vec<u8>>>> =
        std::sync::Mutex::new(None);
    let mut sealed = SEALED.lock().unwrap();
    sealed
        .get_or_insert_with(HashMap::new)
        .entry((key.device_id(), seq))
        .or_insert_with(|| seal_segment(key, seq))
        .clone()
}

fn seal_segment(key: &DeviceKey, seq: u64) -> Vec<u8> {
    let records = vec![];
    let segment = Segment {
        causality: SegmentCausality {
            base: SourceBase::Anchor([7; 32]),
            ..Default::default()
        },
        format: cipherfs::core::wire::LOCAL_MAX_FORMAT,
        vault_id: VaultId([7; 16]),
        device: key.device_id(),
        seq,
        prev: None,
        epoch: KeyEpoch::for_key(&[3; 32]),
        time_ms: seq,
        batch: None,
        record_commits: Vec::new(),
        record_bodies: encode_record_bodies(&records, key.device_id()).unwrap(),
        records,
    };
    encode(&segment, &index_key(&[3; 32]), key).unwrap()
}
