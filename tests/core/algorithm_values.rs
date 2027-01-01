//! Canonical algorithm values and registry boundaries, without new crypto paths.

use std::{collections::HashSet, str::FromStr};

use cipherfs::core::{
    AlgorithmFamily, AlgorithmScope, AlgorithmStatus, ChunkingAlgorithm, Digest,
    EncryptionAlgorithm, Error, HashAlgorithm, KdfAlgorithm, ObjectNameEncoding, PublicKey,
    PublicKeyAlgorithm, Signature, SignatureAlgorithm, algorithm_info, algorithm_registry,
    encryption_algorithm_nonce_length, hash_algorithm_length, public_key_algorithm_length,
    signature_algorithm_length,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// Fixed-width lower-case Crockford base32: 32 bytes are 52 characters and
// 64 bytes 103, so zero bytes are '0' characters.
const ZERO_32: &str = "0000000000000000000000000000000000000000000000000000";
const ZERO_64: &str = concat!(
    "0000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000"
);
// Independent fixtures: 16 zero bytes then 16 0xff bytes. Bits 128..255 set
// start inside character 25 (bits 125..129), whose low 2 bits are ones ('3');
// the 4 unused bits of the last character are zero ('g' = 10000).
const PADDED_FF_32: &str = "00000000000000000000000003zzzzzzzzzzzzzzzzzzzzzzzzzg";
const PADDED_FF_64: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000001zzzzzzzzzzzzzzzzzzzzzzzzzr";

#[test]
fn independent_digest_vectors_preserve_leading_zeros_and_prefixes() -> TestResult {
    let mut bytes_32 = [0u8; 32];
    bytes_32[16..].fill(0xff);
    for (algorithm, value_bytes, expected) in [
        (
            HashAlgorithm::Blake3,
            &[0u8; 32][..],
            format!("b3-{ZERO_32}"),
        ),
        (
            HashAlgorithm::Blake3,
            &bytes_32[..],
            format!("b3-{PADDED_FF_32}"),
        ),
    ] {
        let value = Digest::new(algorithm, value_bytes)?;
        assert_eq!(value.to_string(), expected);
        assert_eq!(format!("{value:?}"), expected);
        let parsed: Digest = expected.parse()?;
        assert_eq!(parsed.algorithm(), algorithm);
        assert_eq!(parsed.as_bytes(), value_bytes);
        assert_eq!(parsed, value);
    }
    Ok(())
}

#[test]
fn independent_signature_and_public_key_vectors_use_family_lengths() -> TestResult {
    let mut key_bytes = [0u8; 32];
    key_bytes[16..].fill(0xff);
    let algorithm = PublicKeyAlgorithm::Ed25519;
    for (value_bytes, encoded) in [(&[0u8; 32][..], ZERO_32), (&key_bytes[..], PADDED_FF_32)] {
        let expected = format!("ed25519-{encoded}");
        let value = PublicKey::new(algorithm, value_bytes)?;
        assert_eq!(value.to_string(), expected);
        let parsed: PublicKey = expected.parse()?;
        assert_eq!(parsed.algorithm(), algorithm);
        assert_eq!(parsed.as_bytes(), value_bytes);
    }
    let bytes = [0u8; 1216];
    let expected = format!("x-wing-{}", "0".repeat(1946));
    let value = PublicKey::new(PublicKeyAlgorithm::XWing, &bytes)?;
    assert_eq!(value.to_string(), expected);
    assert_eq!(expected.parse::<PublicKey>()?, value);

    let mut signature_bytes = [0u8; 64];
    signature_bytes[48..].fill(0xff);
    for (value_bytes, encoded) in [
        (&[0u8; 64][..], ZERO_64),
        (&signature_bytes[..], PADDED_FF_64),
    ] {
        let expected = format!("ed25519-{encoded}");
        let value = Signature::new(SignatureAlgorithm::Ed25519, value_bytes)?;
        assert_eq!(value.to_string(), expected);
        let parsed: Signature = expected.parse()?;
        assert_eq!(parsed.algorithm(), SignatureAlgorithm::Ed25519);
        assert_eq!(parsed.as_bytes(), value_bytes);
    }
    Ok(())
}

#[test]
fn maximum_encoded_lengths_and_single_byte_boundaries_are_accepted() -> TestResult {
    // Independent single-byte fixtures: the last byte spans the last three
    // characters (2 + 5 + 1 bits, then 4 zero bits): 0xff -> 00011 11111 10000.
    for (last_byte, encoded) in [(0x01, "00g"), (0x0f, "07g"), (0x10, "080"), (0xff, "3zg")] {
        let mut bytes = [0u8; 32];
        bytes[31] = last_byte;
        let expected = format!("b3-{}{encoded}", "0".repeat(49));
        assert_eq!(
            Digest::new(HashAlgorithm::Blake3, &bytes)?.to_string(),
            expected
        );
        assert_eq!(expected.parse::<Digest>()?.as_bytes(), bytes);
    }
    for (algorithm, value_bytes, encoded_length_chars) in
        [(HashAlgorithm::Blake3, &[0xffu8; 32][..], 52)]
    {
        let value = Digest::new(algorithm, value_bytes)?;
        let encoded = value.to_string();
        assert_eq!(
            encoded
                .split_once('-')
                .ok_or("encoded digest is missing its separator")?
                .1
                .len(),
            encoded_length_chars
        );
        assert_eq!(encoded.parse::<Digest>()?, value);
    }
    Ok(())
}

#[test]
fn construction_requires_exact_lengths_and_copies_input() -> TestResult {
    for length_bytes in [0, 1, 31, 33, 63, 65] {
        let value_bytes = vec![0u8; length_bytes];
        assert!(Digest::new(HashAlgorithm::Blake3, &value_bytes).is_err());
        assert!(Signature::new(SignatureAlgorithm::Ed25519, &value_bytes).is_err());
        assert!(PublicKey::new(PublicKeyAlgorithm::Ed25519, &value_bytes).is_err());
        assert!(PublicKey::new(PublicKeyAlgorithm::XWing, &value_bytes).is_err());
    }
    assert!(Signature::new(SignatureAlgorithm::Ed25519, &[0u8; 32]).is_err());
    assert!(PublicKey::new(PublicKeyAlgorithm::Ed25519, &[0u8; 64]).is_err());
    assert!(Digest::new(HashAlgorithm::Blake3, &[0u8; 64]).is_err());

    let mut source_bytes = [0u8; 32];
    let digest = Digest::new(HashAlgorithm::Blake3, &source_bytes)?;
    let mut recipient = [0u8; 1216];
    let key = PublicKey::new(PublicKeyAlgorithm::XWing, &recipient)?;
    recipient.fill(0xff);
    source_bytes.fill(0xff);
    assert_eq!(digest.as_bytes(), [0u8; 32]);
    assert_eq!(key.as_bytes(), [0u8; 1216]);
    Ok(())
}

#[test]
fn parsing_rejects_wrong_prefixes_lengths_and_noncanonical_input() -> TestResult {
    for malformed in [
        String::new(),
        "b3".into(),
        "b3-".into(),
        format!("B3-{ZERO_32}"),
        format!("blake3.{ZERO_32}"),
        format!("unknown.{ZERO_32}"),
        format!(" b3-{ZERO_32}"),
        format!("b3-{ZERO_32} "),
        format!("b3-{ZERO_32}\n"),
        format!("b3-{ZERO_32}.extra"),
        format!("b3-{ZERO_32}="),
        format!("b3-{ZERO_32}+"),
        format!("b3-{ZERO_32}/"),
        format!("b3-{ZERO_32}\u{200b}"),
        "b3-0".into(),
        "b3-O".into(),
        "b3-I".into(),
        "b3-l".into(),
        "b3-é".into(),
        format!("b3-{}", &ZERO_32[1..]),
        format!("b3-1{ZERO_32}"),
        format!("b3-{ZERO_64}"),
        format!("b3-{}", "z".repeat(52)),
        format!("b3-{}", "0".repeat(53)),
        format!("b3-{}", PADDED_FF_32.to_uppercase()),
        format!("b3-{}u", &ZERO_32[1..]),
        // Former Bitcoin base58 text of 32 zero bytes.
        format!("b3-{}", "1".repeat(32)),
        format!("sha512-{ZERO_32}"),
        format!("sha512-{}", "z".repeat(103)),
        format!("sha512-{}", "0".repeat(104)),
        format!("ed25519-{ZERO_32}"),
    ] {
        rejects::<Digest>(&malformed);
    }
    for malformed in [
        "ed25519-".into(),
        format!("Ed25519-{ZERO_64}"),
        format!("x25519-{ZERO_64}"),
        format!("b3-{ZERO_64}"),
        format!("ed25519-{ZERO_32}"),
        format!("ed25519-1{ZERO_64}"),
        format!("ed25519-{ZERO_64}\t"),
    ] {
        rejects::<Signature>(&malformed);
    }
    for malformed in [
        "x25519-".into(),
        format!("X25519-{ZERO_32}"),
        format!("b3-{ZERO_32}"),
        format!("ed25519-{ZERO_64}"),
        format!("x25519-1{ZERO_32}"),
        format!("x25519-{ZERO_32}\t"),
    ] {
        rejects::<PublicKey>(&malformed);
    }
    Ok(())
}

#[test]
fn payload_case_is_never_folded_and_signatures_are_not_public_keys() -> TestResult {
    let original: Digest = format!("b3-{PADDED_FF_32}").parse()?;
    assert_eq!(original.to_string(), format!("b3-{PADDED_FF_32}"));
    // One canonical form: an upper-case letter is rejected, not folded.
    let changed = format!("b3-{}", PADDED_FF_32.replacen('g', "G", 1));
    rejects::<Digest>(&changed);
    assert_eq!(
        cipherfs::core::normalize_id_input(&changed).parse::<Digest>()?,
        original
    );

    let key = format!("ed25519-{ZERO_32}");
    let signature = format!("ed25519-{ZERO_64}");
    assert!(key.parse::<PublicKey>().is_ok());
    rejects::<Signature>(&key);
    assert!(signature.parse::<Signature>().is_ok());
    rejects::<PublicKey>(&signature);
    Ok(())
}

#[test]
fn serde_uses_only_canonical_strings_and_validates_on_deserialization() -> TestResult {
    let digest = Digest::new(HashAlgorithm::Blake3, &[0u8; 32])?;
    let signature = Signature::new(SignatureAlgorithm::Ed25519, &[0u8; 64])?;
    let key = PublicKey::new(PublicKeyAlgorithm::XWing, &[0u8; 1216])?;
    let digest_json = format!("\"b3-{ZERO_32}\"");
    let signature_json = format!("\"ed25519-{ZERO_64}\"");
    let key_json = format!(r#""x-wing-{}""#, "0".repeat(1946));
    assert_eq!(serde_json::to_string(&digest)?, digest_json);
    assert_eq!(serde_json::to_string(&signature)?, signature_json);
    assert_eq!(serde_json::to_string(&key)?, key_json);
    assert_eq!(serde_json::from_str::<Digest>(&digest_json)?, digest);
    assert_eq!(
        serde_json::from_str::<Signature>(&signature_json)?,
        signature
    );
    assert_eq!(serde_json::from_str::<PublicKey>(&key_json)?, key);
    for json in [
        "null",
        "1",
        "true",
        "[]",
        "[0, 1]",
        "{}",
        "{\"algorithm\":1,\"value\":[]}",
        "\"\"",
        "\"b3-0\"",
    ] {
        assert!(serde_json::from_str::<Digest>(json).is_err());
        assert!(serde_json::from_str::<Signature>(json).is_err());
        assert!(serde_json::from_str::<PublicKey>(json).is_err());
    }
    assert!(serde_json::from_str::<Digest>(&format!("\"B3-{ZERO_32}\"")).is_err());
    assert!(serde_json::from_str::<Digest>(&format!("\"sha512-{ZERO_32}\"")).is_err());
    assert!(serde_json::from_str::<Signature>(&format!("\"ed25519-{ZERO_32}\"")).is_err());
    assert!(serde_json::from_str::<PublicKey>(&format!("\"ed25519-{ZERO_64}\"")).is_err());
    Ok(())
}

#[test]
fn former_dot_separators_are_rejected_for_every_algorithm_value_family() -> TestResult {
    for (algorithm, bytes) in [(HashAlgorithm::Blake3, &[0u8; 32][..])] {
        let canonical = Digest::new(algorithm, bytes)?.to_string();
        assert!(!canonical.contains('.'));
        rejects::<Digest>(&canonical.replacen('-', ".", 1));
    }
    for algorithm in [PublicKeyAlgorithm::Ed25519, PublicKeyAlgorithm::XWing] {
        let canonical = PublicKey::new(
            algorithm,
            &vec![0u8; public_key_algorithm_length(algorithm)],
        )?
        .to_string();
        assert!(!canonical.contains('.'));
        rejects::<PublicKey>(&canonical.replacen('-', ".", 1));
    }
    let signature = Signature::new(SignatureAlgorithm::Ed25519, &[0u8; 64])?.to_string();
    assert!(!signature.contains('.'));
    rejects::<Signature>(&signature.replacen('-', ".", 1));
    Ok(())
}

#[test]
fn registered_ids_defaults_and_existing_lengths_are_unchanged() -> TestResult {
    for (algorithm, id, text, length_bytes) in [(HashAlgorithm::Blake3, 1u32, "b3", 32)] {
        assert_eq!(algorithm.id(), id);
        assert_eq!(algorithm as u8, id as u8);
        assert_eq!(algorithm.text_id(), text);
        assert_eq!(HashAlgorithm::try_from(id)?, algorithm);
        assert_eq!(HashAlgorithm::try_from(id as u8)?, algorithm);
        assert_eq!(hash_algorithm_length(algorithm), length_bytes);
    }
    for (algorithm, id, text, nonce_length_bytes) in [(
        EncryptionAlgorithm::XChaCha20Poly1305,
        1u32,
        "xchacha20poly1305",
        24,
    )] {
        assert_eq!(algorithm.id(), id);
        assert_eq!(algorithm as u8, id as u8);
        assert_eq!(algorithm.text_id(), text);
        assert_eq!(EncryptionAlgorithm::try_from(id)?, algorithm);
        assert_eq!(EncryptionAlgorithm::try_from(id as u8)?, algorithm);
        assert_eq!(
            encryption_algorithm_nonce_length(algorithm),
            nonce_length_bytes
        );
    }
    assert_eq!(HashAlgorithm::default(), HashAlgorithm::Blake3);
    assert_eq!(
        EncryptionAlgorithm::default(),
        EncryptionAlgorithm::XChaCha20Poly1305
    );
    assert_eq!(SignatureAlgorithm::Ed25519.id(), 1);
    assert_eq!(SignatureAlgorithm::Ed25519.text_id(), "ed25519");
    assert_eq!(signature_algorithm_length(SignatureAlgorithm::Ed25519), 64);
    assert_eq!(PublicKeyAlgorithm::Ed25519.id(), 1);
    assert_eq!(PublicKeyAlgorithm::XWing.id(), 2);
    assert_eq!(PublicKeyAlgorithm::Ed25519.text_id(), "ed25519");
    assert_eq!(PublicKeyAlgorithm::XWing.text_id(), "x-wing");
    assert_eq!(public_key_algorithm_length(PublicKeyAlgorithm::Ed25519), 32);
    assert_eq!(public_key_algorithm_length(PublicKeyAlgorithm::XWing), 1216);
    assert_eq!(KdfAlgorithm::Argon2id.id(), 1);
    assert_eq!(KdfAlgorithm::Argon2id.text_id(), "argon2id");
    assert_eq!(ChunkingAlgorithm::FastCdc2020.id(), 1);
    assert_eq!(ChunkingAlgorithm::Fixed.id(), 2);
    assert_eq!(ChunkingAlgorithm::FastCdc2020.text_id(), "fastcdc-2020");
    assert_eq!(ChunkingAlgorithm::Fixed.text_id(), "fixed");
    assert_eq!(
        SignatureAlgorithm::try_from(1u32)?,
        SignatureAlgorithm::Ed25519
    );
    assert_eq!(
        PublicKeyAlgorithm::try_from(1u32)?,
        PublicKeyAlgorithm::Ed25519
    );
    assert_eq!(
        PublicKeyAlgorithm::try_from(2u32)?,
        PublicKeyAlgorithm::XWing
    );
    assert_eq!(KdfAlgorithm::try_from(1u32)?, KdfAlgorithm::Argon2id);
    assert_eq!(
        ChunkingAlgorithm::try_from(1u32)?,
        ChunkingAlgorithm::FastCdc2020
    );
    assert_eq!(ChunkingAlgorithm::try_from(2u32)?, ChunkingAlgorithm::Fixed);
    assert_eq!(ObjectNameEncoding::Base32Crockford.id(), 1);
    assert_eq!(
        ObjectNameEncoding::Base32Crockford.text_id(),
        "base32-crockford"
    );
    assert_eq!(
        ObjectNameEncoding::try_from(1u32)?,
        ObjectNameEncoding::Base32Crockford
    );
    assert_eq!(
        ObjectNameEncoding::from_text_id("base32-crockford")?,
        ObjectNameEncoding::CURRENT
    );
    assert!(ObjectNameEncoding::from_text_id("base58").is_err());
    assert!(ObjectNameEncoding::from_text_id("Base32-Crockford").is_err());
    Ok(())
}

#[test]
fn zero_unknown_and_overflow_numeric_ids_are_rejected() -> TestResult {
    for id in [0u32, 255, 256, u32::MAX] {
        assert!(HashAlgorithm::try_from(id).is_err());
        assert!(EncryptionAlgorithm::try_from(id).is_err());
        assert!(SignatureAlgorithm::try_from(id).is_err());
        assert!(PublicKeyAlgorithm::try_from(id).is_err());
        assert!(KdfAlgorithm::try_from(id).is_err());
        assert!(ChunkingAlgorithm::try_from(id).is_err());
        assert!(ObjectNameEncoding::try_from(id).is_err());
        for family in [
            AlgorithmFamily::Hash,
            AlgorithmFamily::Signature,
            AlgorithmFamily::PublicKey,
            AlgorithmFamily::Kdf,
            AlgorithmFamily::Aead,
            AlgorithmFamily::Chunking,
            AlgorithmFamily::ObjectNameEncoding,
        ] {
            assert!(algorithm_info(family, id).is_err());
        }
    }
    assert!(HashAlgorithm::try_from(4u32).is_err());
    assert!(EncryptionAlgorithm::try_from(4u32).is_err());
    assert!(SignatureAlgorithm::try_from(2u32).is_err());
    assert!(PublicKeyAlgorithm::try_from(3u32).is_err());
    assert!(KdfAlgorithm::try_from(2u32).is_err());
    assert!(ChunkingAlgorithm::try_from(3u32).is_err());
    assert!(ObjectNameEncoding::try_from(2u32).is_err());
    assert!(HashAlgorithm::try_from(0u8).is_err());
    assert!(EncryptionAlgorithm::try_from(0u8).is_err());
    Ok(())
}

#[test]
fn registry_support_matches_only_currently_implemented_scopes() -> TestResult {
    use AlgorithmFamily as F;
    use AlgorithmScope as S;

    let expected: [(AlgorithmFamily, u32, &str, &[AlgorithmScope]); 11] = [
        (F::Hash, 1, "b3", &[S::ContentHash, S::IdentityHash]),
        (F::Signature, 1, "ed25519", &[S::Signature]),
        (F::PublicKey, 1, "ed25519", &[S::Signature]),
        (F::PublicKey, 2, "x-wing", &[S::KeyAgreement]),
        (F::Kdf, 1, "argon2id", &[S::PasswordKdf]),
        (
            F::Aead,
            1,
            "xchacha20poly1305",
            &[S::ContentAead, S::IndexAead, S::LocalAead, S::SealedBoxAead],
        ),
        (F::Chunking, 1, "fastcdc-2020", &[S::Chunking]),
        (F::Chunking, 2, "fixed", &[S::Chunking]),
        (
            F::ObjectNameEncoding,
            1,
            "base32-crockford",
            &[S::ObjectNames],
        ),
        (F::ContentScheme, 1, "xchacha20poly1305", &[S::ContentAead]),
        (
            F::ContentScheme,
            2,
            "zstd-xchacha20poly1305",
            &[S::ContentAead],
        ),
    ];
    assert_eq!(algorithm_registry().len(), expected.len());
    let mut registered_ids = HashSet::new();
    for (family, id, text, scopes) in expected {
        let entry = algorithm_info(family, id)?;
        assert!(registered_ids.insert((entry.family, entry.id)));
        assert_eq!(entry.text_id, text);
        assert_eq!(entry.status, AlgorithmStatus::Active);
        assert_eq!(entry.supported_scopes, scopes);
        for scope in [
            S::ContentHash,
            S::IdentityHash,
            S::Signature,
            S::KeyAgreement,
            S::PasswordKdf,
            S::ContentAead,
            S::IndexAead,
            S::LocalAead,
            S::SealedBoxAead,
            S::Chunking,
            S::ObjectNames,
        ] {
            assert_eq!(entry.ensure_usable(scope).is_ok(), scopes.contains(&scope));
        }
    }
    Ok(())
}

#[test]
fn unknown_hash_identifiers_are_rejected() -> TestResult {
    for text in [format!("sha256-{ZERO_32}"), format!("sha512-{ZERO_64}")] {
        assert!(text.parse::<Digest>().is_err());
    }
    assert!(HashAlgorithm::try_from(2u32).is_err());
    assert!(HashAlgorithm::try_from(3u32).is_err());
    assert!(EncryptionAlgorithm::try_from(2u32).is_err());
    assert!(EncryptionAlgorithm::try_from(3u32).is_err());
    Ok(())
}

#[test]
fn hand_built_registry_metadata_cannot_forge_identity_or_implementation_support() -> TestResult {
    let canonical = *algorithm_info(AlgorithmFamily::Hash, 1)?;
    for id in [0, 4, u32::MAX] {
        let mut forged = canonical;
        forged.id = id;
        assert!(matches!(
            forged.ensure_usable(AlgorithmScope::ContentHash),
            Err(Error::Corrupted(_))
        ));
    }
    for text_id in ["", "B3", "sha256", "unknown"] {
        let mut forged = canonical;
        forged.text_id = text_id;
        assert!(matches!(
            forged.ensure_usable(AlgorithmScope::ContentHash),
            Err(Error::Corrupted(_))
        ));
    }

    let mut aead = *algorithm_info(AlgorithmFamily::Aead, 1)?;
    aead.supported_scopes = &[AlgorithmScope::ObjectNames];
    for scope in aead.supported_scopes {
        assert!(matches!(
            aead.ensure_usable(*scope),
            Err(Error::Unsupported(_))
        ));
    }
    let mut key_agreement_only = *algorithm_info(AlgorithmFamily::PublicKey, 2)?;
    key_agreement_only.supported_scopes = &[AlgorithmScope::Signature];
    assert!(matches!(
        key_agreement_only.ensure_usable(AlgorithmScope::Signature),
        Err(Error::Unsupported(_))
    ));

    let mut restricted = canonical;
    restricted.supported_scopes = &[AlgorithmScope::IdentityHash];
    assert!(
        restricted
            .ensure_usable(AlgorithmScope::IdentityHash)
            .is_ok()
    );
    assert!(matches!(
        restricted.ensure_usable(AlgorithmScope::ContentHash),
        Err(Error::Unsupported(_))
    ));
    Ok(())
}

fn rejects<T: FromStr>(text: &str) {
    assert!(
        text.parse::<T>().is_err(),
        "accepted malformed value: {text:?}"
    );
}
