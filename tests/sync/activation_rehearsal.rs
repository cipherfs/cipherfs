// Test format only. Padding models size, never cryptographic strength.
use super::Fixture;
use crate::core::crypto::{DeviceKey, verify_device_signature};
use crate::core::index::DeviceId;
use std::fs;

const SIG: [usize; 3] = [64, 2420, 3309];
const PUBLIC: [usize; 3] = [32, 1312, 1952];
const ROLES: &[u8; 4] = b"ICAV";
const LIMITS: [[u64; 4]; 2] = [[12, 4, 40, 2], [15, 6, 45, 4]];

fn sign(key: &DeviceKey, g: usize, body: &[u8]) -> Vec<u8> {
    let mut value = key.sign(body).to_vec();
    value.resize(SIG[g], 0);
    value
}

fn check(key: DeviceId, g: usize, body: &[u8], value: &[u8]) -> crate::core::Result<()> {
    assert_eq!(value.len(), SIG[g]);
    assert!(value[64..].iter().all(|byte| *byte == 0));
    verify_device_signature(
        &key,
        body,
        &crate::core::helpers::try_bytes_into(&value[..64])?,
    )
}

#[test]
fn two_rotations_read_public_evidence_in_reverse() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let vault = fixture.vault.vault_id()?.0;
    let anchor = fixture.first.hash()?;
    let mut signer = DeviceKey::from_seed(&*fixture.vault.device_secret_seed()?)?;
    let name = signer.device_id();
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    drop(fixture);
    let mut parent = anchor;
    let mut signed_totals = [0u64; 3];
    let mut history = [0u64; 3];
    let mut predecessors = vec![parent];
    for g in 0..3 {
        let mut references: Vec<[u8; 32]> = Vec::new();
        for (role, kind) in ROLES.iter().enumerate() {
            let position = if g == 0 {
                LIMITS[0][role]
            } else {
                LIMITS[g - 1][role] + 1
            };
            let mut raw = vec![*kind];
            raw.extend_from_slice(&position.to_be_bytes());
            raw.extend_from_slice(&name.0);
            raw.push(g as u8);
            raw.extend_from_slice(&vault);
            raw.extend_from_slice(&parent);
            // A successor log entry, checkpoint, audit entry and vote over that checkpoint.
            // All references are 32-byte digests. Only the log carries the new value.
            match role {
                0 => raw.extend_from_slice(format!("set title revision {g}").as_bytes()),
                1 | 2 => raw.extend_from_slice(&references[0]),
                _ => raw.extend_from_slice(&references[1]),
            }
            raw.extend_from_slice(&sign(&signer, g, &raw));
            references.push(*blake3::hash(&raw).as_bytes());
            let path = root.join(format!("object{g}-{role}"));
            fs::write(&path, &raw)?;
            signed_totals[g] += fs::metadata(path)?.len();
            if role == 0 {
                let carrier = root.join(format!("proof{g}"));
                fs::write(&carrier, &raw)?;
                assert_eq!(fs::read(&carrier)?, raw);
                signed_totals[g] += fs::metadata(&carrier)?.len();
            }
        }
        if g == 2 {
            break;
        }
        let next = DeviceKey::generate()?;
        let n = g + 1;
        let mut body = vec![n as u8];
        body.extend_from_slice(&vault);
        body.extend_from_slice(&name.0);
        body.extend_from_slice(&parent);
        for limit in LIMITS[g] {
            body.extend_from_slice(&limit.to_be_bytes());
        }
        body.extend_from_slice(&next.device_id().0);
        body.resize(113 + PUBLIC[n], 0);
        let authorization = sign(&signer, g, &[b"authorize".as_slice(), &body].concat());
        let possession = sign(&next, n, &[b"possess".as_slice(), &body].concat());
        let change = [body, authorization, possession].concat();
        let vote = sign(
            &signer,
            g,
            &[
                b"switch".as_slice(),
                &parent,
                blake3::hash(&change).as_bytes(),
            ]
            .concat(),
        );
        parent = *blake3::hash(&[change.as_slice(), &vote].concat()).as_bytes();
        fs::write(root.join(format!("rotation{n}")), &change)?;
        fs::write(root.join(format!("switch{n}")), &vote)?;
        history[n] = fs::metadata(root.join(format!("rotation{n}")))?.len()
            + fs::metadata(root.join(format!("switch{n}")))?.len();
        predecessors.push(parent);
        // Assignment drops the previous signing capability before the next object.
        signer = next;
    }
    drop(signer);
    // Collect temporary duplicate carriers. The retained proof must still suffice.
    for g in 0..3 {
        let original = root.join(format!("object{g}-0"));
        let proof = root.join(format!("proof{g}"));
        assert_eq!(fs::read(&original)?, fs::read(&proof)?);
        let segment = fs::metadata(&original)?.len();
        let manifest = fs::metadata(root.join(format!("object{g}-1")))?.len();
        fs::remove_file(original)?;
        let retained = history[g] + signed_totals[g] - segment;
        eprintln!(
            "generation {g} key_evidence={} segment={segment} manifest={manifest} proof_source={} retained={retained}",
            history[g],
            fs::metadata(proof)?.len()
        );
    }
    let mut keys = vec![name];
    parent = anchor;
    for n in [1, 2] {
        let change = fs::read(root.join(format!("rotation{n}")))?;
        let size = 113 + PUBLIC[n];
        let body = &change[..size];
        assert_eq!(
            &body[..81],
            &[&[n as u8][..], &vault, &name.0, &parent].concat()
        );
        for (i, limit) in LIMITS[n - 1].iter().enumerate() {
            assert_eq!(body[81 + i * 8..89 + i * 8], limit.to_be_bytes());
        }
        let public = DeviceId(body[113..145].try_into()?);
        assert!(body[145..].iter().all(|byte| *byte == 0));
        let split = size + SIG[n - 1];
        check(
            keys[n - 1],
            n - 1,
            &[b"authorize".as_slice(), body].concat(),
            &change[size..split],
        )?;
        check(
            public,
            n,
            &[b"possess".as_slice(), body].concat(),
            &change[split..],
        )?;
        let vote = fs::read(root.join(format!("switch{n}")))?;
        check(
            keys[n - 1],
            n - 1,
            &[
                b"switch".as_slice(),
                &parent,
                blake3::hash(&change).as_bytes(),
            ]
            .concat(),
            &vote,
        )?;
        parent = *blake3::hash(&[change, vote].concat()).as_bytes();
        keys.push(public);
    }
    for generation in (0..3).rev() {
        let mut hashes = [[0u8; 32]; 4];
        let mut linked = [[0u8; 32]; 4];
        for (role, kind) in ROLES.iter().enumerate().rev() {
            let raw = fs::read(root.join(if role == 0 {
                format!("proof{generation}")
            } else {
                format!("object{generation}-{role}")
            }))?;
            hashes[role] = *blake3::hash(&raw).as_bytes();
            assert_eq!(raw[0], *kind);
            let position = u64::from_be_bytes(raw[1..9].try_into()?);
            let g = LIMITS
                .iter()
                .filter(|limits| position > limits[role])
                .count();
            assert_eq!(g, generation);
            assert_eq!(&raw[9..41], &name.0);
            assert_eq!(raw[41] as usize, g);
            assert_eq!(raw[42..58], vault);
            assert_eq!(raw[58..90], predecessors[g]);
            let (body, signature) = raw.split_at(raw.len() - SIG[g]);
            check(keys[g], g, body, signature)?;
            if role == 0 {
                assert_eq!(&body[90..], format!("set title revision {g}").as_bytes());
            } else {
                linked[role] = body[90..].try_into()?;
            }
            if g > 0 {
                assert!(check(keys[g - 1], g, body, signature).is_err());
            }
        }
        assert_eq!(linked[3], hashes[1]);
        assert_eq!(linked[1], hashes[0]);
        assert_eq!(linked[2], hashes[0]);
    }
    if let Some(python) = std::env::var_os("CIPHERFS_REHEARSAL_PYTHON") {
        let status = std::process::Command::new(python)
            .args(["-B", "tools/test_activation_rehearsal.py"])
            .arg(root)
            .args([hex::encode(name.0), hex::encode(vault), hex::encode(anchor)])
            .status()?;
        assert!(status.success());
    }
    Ok(())
}
