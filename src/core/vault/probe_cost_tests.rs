//! Content compression T5, load C: the cost of opening a unit copy that
//! states no encryption among 2,000 held epochs (FORMAT 6.8, C3). Run in
//! release with `--ignored --nocapture probe_cost`; it prints one JSON line
//! per case. Only `UnitKeys::open` without a hint is timed; building the
//! keys and sealing the sample are not. One untimed open warms the keys.

use super::UnitKeys;
use crate::core::index::{KeyEpoch, SubtreeId, VaultId};

const EPOCHS_COUNT: usize = 2000;
const UNIT_BYTES: usize = 64 * 1024;
const ROUNDS_COUNT: usize = 5;
const POSITIONS: [usize; 3] = [0, 999, 1999];

fn epoch_key(index: usize) -> [u8; 32] {
    blake3::derive_key(
        "cipherfs t5 probe cost epoch",
        &(index as u64).to_le_bytes(),
    )
}

/// Same seed, same bytes before and after compression: incompressible
/// counter-mode BLAKE3 output, or 400 B of it repeated for `compressible`.
fn sample(compressible: bool) -> Vec<u8> {
    let mut output = vec![0; UNIT_BYTES];
    let mut hasher = blake3::Hasher::new_derive_key("cipherfs t5 probe cost sample");
    hasher.update(b"v1");
    let random = if compressible { 400 } else { UNIT_BYTES };
    hasher.finalize_xof().fill(&mut output[..random]);
    for position in (random..UNIT_BYTES).step_by(random) {
        let take = random.min(UNIT_BYTES - position);
        output.copy_within(..take, position);
    }
    output
}

fn keys(position: usize) -> crate::core::Result<(UnitKeys, KeyEpoch)> {
    let keys: Vec<[u8; 32]> = (0..EPOCHS_COUNT).map(epoch_key).collect();
    let unit_keys =
        super::probe_cost_keys(VaultId([7; 16]), &[1; 32], &[2; 32], &keys, SubtreeId::ROOT)?;
    Ok((unit_keys, KeyEpoch::for_key(&keys[position])))
}

pub(super) fn measure(label: &str, compressible: bool) -> crate::core::Result<()> {
    for position in POSITIONS {
        let (keys, epoch) = keys(position)?;
        let plaintext = sample(compressible);
        let sealed = keys.seal(epoch, plaintext.clone())?;
        let (unit, ciphertext) = super::probe_cost_parts(sealed);
        let warm = keys.open(&unit, ciphertext.clone(), None)?;
        assert_eq!(&*warm, plaintext.as_slice());
        let mut elapsed_ns = Vec::new();
        for _ in 0..ROUNDS_COUNT {
            let copy = ciphertext.clone();
            let started = std::time::Instant::now();
            let opened = keys.open(&unit, copy, None)?;
            elapsed_ns.push(started.elapsed().as_nanos() as u64);
            assert_eq!(&*opened, plaintext.as_slice());
        }
        let mut sorted = elapsed_ns.clone();
        sorted.sort_unstable();
        println!(
            "{}",
            serde_json::json!({
                "event": "probe_cost",
                "case": label,
                "epochs_count": EPOCHS_COUNT,
                "correct_epoch_position": position + 1,
                "hint": null,
                "unit_plain_bytes": UNIT_BYTES,
                "ciphertext_bytes": ciphertext.len(),
                "rounds_elapsed_ns": elapsed_ns,
                "median_elapsed_ns": sorted[ROUNDS_COUNT / 2],
            })
        );
    }
    Ok(())
}

#[test]
#[ignore = "T5 measurement; run in release with --ignored --nocapture"]
fn probe_cost_undeclared_scheme_one_copy() -> crate::core::Result<()> {
    measure("scheme1_incompressible", false)
}
