//! X-Wing sealed boxes with XChaCha20-Poly1305.

use super::{
    AlgorithmFamily, AlgorithmScope, EncryptionAlgorithm, HashAlgorithm, PublicKeyAlgorithm,
    hybrid_kem::{
        KemCiphertext, RecipientKey, validate_kem_ciphertext, validated_encapsulation_key,
    },
};
use crate::core::wire::{decode_message, ensure_usable, generated as pb, required};
use crate::core::{Error, Result};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use prost::Message;
use x_wing::{
    DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate, KeyExport, TryDecapsulate,
};
use zeroize::Zeroizing;

const SEAL_CONTEXT: &str = crate::core::format::labels::SEALED_BOX;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;

const KEM_ALGORITHM: PublicKeyAlgorithm = PublicKeyAlgorithm::XWing;

pub(in crate::core) fn kem_from_proto(value: &pb::KemCiphertext) -> Result<KemCiphertext> {
    let id = u32::try_from(value.algorithm)
        .map_err(|_| Error::Corrupted("Invalid sealed-box KEM algorithm".into()))?;
    let algorithm = PublicKeyAlgorithm::try_from(id)?;
    if algorithm != KEM_ALGORITHM {
        return Err(Error::Corrupted("Invalid sealed-box KEM algorithm".into()));
    }
    ensure_usable(AlgorithmFamily::PublicKey, id, AlgorithmScope::KeyAgreement)?;
    let bytes = crate::core::helpers::try_bytes_into(&value.value)?;
    validate_kem_ciphertext(&bytes)?;
    Ok(bytes)
}

fn box_key(
    shared: &[u8],
    kem_ciphertext: &KemCiphertext,
    recipient_public: &RecipientKey,
) -> Result<Zeroizing<[u8; 32]>> {
    ensure_usable(
        AlgorithmFamily::Hash,
        HashAlgorithm::Blake3.id(),
        AlgorithmScope::IdentityHash,
    )?;
    let mut hasher = blake3::Hasher::new_derive_key(SEAL_CONTEXT);
    hasher.update(shared);
    hasher.update(&KEM_ALGORITHM.id().to_be_bytes());
    hasher.update(kem_ciphertext);
    hasher.update(recipient_public);
    Ok(Zeroizing::new(*hasher.finalize().as_bytes()))
}

fn cipher(key: &[u8; 32]) -> Result<XChaCha20Poly1305> {
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::EncryptionError("Invalid sealed box key".into()))
}

fn authenticated_aad(
    label: &str,
    context_fields: &[u8],
    kem_ciphertext: &KemCiphertext,
    recipient_public: &RecipientKey,
    algorithm: EncryptionAlgorithm,
) -> Vec<u8> {
    let mut bound = label.as_bytes().to_vec();
    bound.push(0);
    bound.extend_from_slice(&algorithm.id().to_be_bytes());
    bound.extend_from_slice(&KEM_ALGORITHM.id().to_be_bytes());
    bound.extend_from_slice(kem_ciphertext);
    bound.extend_from_slice(recipient_public);
    bound.extend_from_slice(context_fields);
    bound
}

/// Seal plaintext to an X-Wing recipient under the supplied context.
pub fn seal(
    recipient_public: &RecipientKey,
    plaintext: &[u8],
    label: &str,
    context_fields: &[u8],
) -> Result<Vec<u8>> {
    let algorithm = EncryptionAlgorithm::XChaCha20Poly1305;
    let recipient = validated_encapsulation_key(recipient_public)?;
    ensure_usable(
        AlgorithmFamily::PublicKey,
        KEM_ALGORITHM.id(),
        AlgorithmScope::KeyAgreement,
    )?;
    ensure_usable(
        AlgorithmFamily::Aead,
        algorithm.id(),
        AlgorithmScope::SealedBoxAead,
    )?;
    if plaintext.len() > crate::core::index::segment::MAX_SEGMENT_BYTES - TAG_BYTES {
        return Err(Error::Corrupted("Sealed box exceeds the size limit".into()));
    }
    let (kem_ciphertext, shared) =
        recipient.encapsulate_with_rng(&mut crate::core::crypto::SystemRandom);
    let shared = Zeroizing::new(shared);
    let kem_ciphertext = kem_ciphertext.into();
    let key = box_key(shared.as_slice(), &kem_ciphertext, recipient_public)?;
    let mut nonce = [0u8; NONCE_BYTES];
    crate::core::crypto::fill_random(&mut nonce)?;
    let ciphertext = cipher(&key)?
        .encrypt(
            crate::core::crypto::aead_nonce(&nonce)?,
            Payload {
                msg: plaintext,
                aad: &authenticated_aad(
                    label,
                    context_fields,
                    &kem_ciphertext,
                    recipient_public,
                    algorithm,
                ),
            },
        )
        .map_err(|_| Error::EncryptionError("Sealed box encryption failed".into()))?;
    let sealed = pb::SealedBox {
        kem_ciphertext: Some(pb::KemCiphertext {
            algorithm: KEM_ALGORITHM.id() as i32,
            value: kem_ciphertext.to_vec(),
        }),
        ciphertext: Some(pb::AeadCiphertext {
            algorithm: algorithm.id() as i32,
            nonce: nonce.to_vec(),
            ciphertext,
        }),
    };
    if sealed.encoded_len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
        return Err(Error::Corrupted("Sealed box exceeds the size limit".into()));
    }
    Ok(sealed.encode_to_vec())
}

/// Open a tagged sealed box with the recipient's X-Wing seed.
pub fn open(
    recipient_seed: &[u8; 32],
    sealed: &[u8],
    label: &str,
    context_fields: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let message: pb::SealedBox = decode_message(sealed)?;
    let kem_ciphertext = kem_from_proto(required(
        message.kem_ciphertext.as_ref(),
        "sealed-box KEM ciphertext",
    )?)?;
    let ciphertext = required(message.ciphertext, "sealed-box ciphertext")?;
    let algorithm_id = u32::try_from(ciphertext.algorithm)
        .map_err(|_| Error::Corrupted("Unknown sealed-box AEAD algorithm".into()))?;
    let algorithm = EncryptionAlgorithm::try_from(algorithm_id)?;
    ensure_usable(
        AlgorithmFamily::Aead,
        algorithm.id(),
        AlgorithmScope::SealedBoxAead,
    )?;
    if ciphertext.nonce.len() != NONCE_BYTES || ciphertext.ciphertext.len() < TAG_BYTES {
        return Err(Error::Corrupted("Invalid sealed box framing".into()));
    }
    let recipient = DecapsulationKeyRejectNonContrib::from(*recipient_seed);
    let recipient_public = recipient.encapsulation_key().to_bytes().into();
    let shared = Zeroizing::new(
        recipient
            .try_decapsulate(&x_wing::Ciphertext::from(kem_ciphertext))
            .map_err(|_| Error::Corrupted("Invalid sealed-box KEM ciphertext".into()))?,
    );
    let key = box_key(shared.as_slice(), &kem_ciphertext, &recipient_public)?;
    let plaintext = cipher(&key)?
        .decrypt(
            crate::core::crypto::aead_nonce(&ciphertext.nonce)?,
            Payload {
                msg: &ciphertext.ciphertext,
                aad: &authenticated_aad(
                    label,
                    context_fields,
                    &kem_ciphertext,
                    &recipient_public,
                    algorithm,
                ),
            },
        )
        .map_err(|_| Error::Corrupted("Sealed box authentication failed".into()))?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::core::crypto::DeviceKey;
    use crate::core::crypto::hybrid_kem::KEM_CIPHERTEXT_BYTES;

    #[derive(serde::Deserialize)]
    struct KnownAnswer {
        seed: String,
        pk: String,
        ct: String,
        ss: String,
    }

    #[derive(serde::Deserialize)]
    struct RejectionSuite {
        baseline: String,
        cases: Vec<RejectionCase>,
    }

    #[derive(serde::Deserialize)]
    struct RejectionCase {
        field: VectorField,
        #[serde(flatten)]
        mutation: Mutation,
        also: Option<Mutation>,
        reject_at: RejectionStage,
        decapsulation: Option<String>,
    }

    #[derive(Clone, Copy, Debug, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum VectorField {
        Pk,
        Ct,
    }

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum RejectionStage {
        #[serde(rename = "recipient admission")]
        RecipientAdmission,
        #[serde(rename = "ciphertext framing")]
        CiphertextFraming,
        Decapsulation,
        #[serde(rename = "outer envelope authentication")]
        OuterEnvelopeAuthentication,
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(tag = "operation", rename_all = "snake_case")]
    enum Mutation {
        Truncate {
            length: usize,
        },
        Replace {
            offset: usize,
            hex: String,
        },
        MaskOr {
            offset: usize,
            and: u8,
            or: u8,
        },
        Or {
            offset: usize,
            value: u8,
        },
        Fill {
            offset: usize,
            length: usize,
            value: u8,
        },
        Xor {
            offset: usize,
            value: u8,
        },
    }

    impl Mutation {
        fn apply(&self, bytes: &mut Vec<u8>) {
            match self {
                Self::Truncate { length } => bytes.truncate(*length),
                Self::Replace { offset, hex } => {
                    let replacement = hex::decode(hex).unwrap();
                    bytes[*offset..*offset + replacement.len()].copy_from_slice(&replacement);
                }
                Self::MaskOr { offset, and, or } => bytes[*offset] = (bytes[*offset] & and) | or,
                Self::Or { offset, value } => bytes[*offset] |= value,
                Self::Fill {
                    offset,
                    length,
                    value,
                } => bytes[*offset..*offset + length].fill(*value),
                Self::Xor { offset, value } => bytes[*offset] ^= value,
            }
        }
    }

    #[test]
    fn x_wing_shared_rejection_vectors_fail_at_the_expected_stage() -> Result<()> {
        use crate::core::wire::index::recipient_key_from_proto;

        let vectors: Vec<KnownAnswer> =
            serde_json::from_str(include_str!("../../../tests/core/x_wing_revision_11.json"))
                .unwrap();
        let suite: RejectionSuite = serde_json::from_str(include_str!(
            "../../../tests/core/x_wing_rejection_cases.json"
        ))
        .unwrap();
        assert_eq!(suite.baseline, "x_wing_revision_11.json[0]");
        assert!(!suite.cases.is_empty());
        let vector = &vectors[0];
        let seed: [u8; 32] = hex::decode(&vector.seed).unwrap().try_into().unwrap();
        let recipient_key: RecipientKey = hex::decode(&vector.pk).unwrap().try_into().unwrap();
        let kem: KemCiphertext = hex::decode(&vector.ct).unwrap().try_into().unwrap();
        let shared = hex::decode(&vector.ss).unwrap();
        let public = pb::PublicKey {
            algorithm: KEM_ALGORITHM.id() as i32,
            value: recipient_key.to_vec(),
        };
        assert_eq!(recipient_key_from_proto(&public)?, recipient_key);

        let label = "test vector";
        let context = b"rejection suite";
        let plaintext = b"baseline wrapped under the known-answer secret";
        let algorithm = EncryptionAlgorithm::XChaCha20Poly1305;
        let nonce = [0; NONCE_BYTES];
        let key = box_key(&shared, &kem, &recipient_key)?;
        let ciphertext = cipher(&key)?
            .encrypt(
                crate::core::crypto::aead_nonce(&nonce)?,
                Payload {
                    msg: plaintext,
                    aad: &authenticated_aad(label, context, &kem, &recipient_key, algorithm),
                },
            )
            .unwrap();
        let baseline = pb::SealedBox {
            kem_ciphertext: Some(pb::KemCiphertext {
                algorithm: KEM_ALGORITHM.id() as i32,
                value: kem.to_vec(),
            }),
            ciphertext: Some(pb::AeadCiphertext {
                algorithm: algorithm.id() as i32,
                nonce: nonce.to_vec(),
                ciphertext,
            }),
        };
        assert_eq!(
            open(&seed, &baseline.encode_to_vec(), label, context)?.as_slice(),
            plaintext
        );

        let recipient = DecapsulationKeyRejectNonContrib::from(seed);
        for case in suite.cases {
            let description = format!("{:?} {:?}", case.field, case.mutation);
            let mut public = public.clone();
            let mut sealed = baseline.clone();
            let kem = required(sealed.kem_ciphertext.as_mut(), "fixture KEM ciphertext")?;
            let bytes = match case.field {
                VectorField::Pk => &mut public.value,
                VectorField::Ct => &mut kem.value,
            };
            case.mutation.apply(bytes);
            if let Some(also) = case.also {
                also.apply(bytes);
            }
            let actual = match case.field {
                VectorField::Pk => {
                    assert!(recipient_key_from_proto(&public).is_err(), "{description}");
                    RejectionStage::RecipientAdmission
                }
                VectorField::Ct => {
                    let opened = open(&seed, &sealed.encode_to_vec(), label, context);
                    let kem = required(sealed.kem_ciphertext.as_ref(), "fixture KEM ciphertext")?;
                    match kem_from_proto(kem) {
                        Err(framing_error) => {
                            assert!(
                                matches!(
                                    opened,
                                    Err(error) if error.to_string() == framing_error.to_string()
                                ),
                                "{description}"
                            );
                            RejectionStage::CiphertextFraming
                        }
                        Ok(kem) => {
                            match recipient.try_decapsulate(&x_wing::Ciphertext::from(kem)) {
                                Err(_) => {
                                    assert!(
                                        matches!(
                                            opened,
                                            Err(Error::Corrupted(message)) if message == "Invalid sealed-box KEM ciphertext"
                                        ),
                                        "{description}"
                                    );
                                    RejectionStage::Decapsulation
                                }
                                Ok(substitute) => {
                                    assert_eq!(
                                        case.decapsulation.as_deref(),
                                        Some("returns a substitute secret different from ss"),
                                        "{description}"
                                    );
                                    assert_ne!(
                                        substitute.as_slice(),
                                        shared.as_slice(),
                                        "{description}"
                                    );
                                    assert!(
                                        matches!(
                                            opened,
                                            Err(Error::Corrupted(message)) if message == "Sealed box authentication failed"
                                        ),
                                        "{description}"
                                    );
                                    RejectionStage::OuterEnvelopeAuthentication
                                }
                            }
                        }
                    }
                }
            };
            if case.reject_at == RejectionStage::Decapsulation
                && actual == RejectionStage::CiphertextFraming
            {
                // Format-1 checks non-contributory X25519 coordinates at ciphertext framing.
                continue;
            }
            assert_eq!(actual, case.reject_at, "{description}");
        }
        Ok(())
    }

    #[test]
    fn only_the_recipient_opens_and_tampering_fails() {
        let recipient = DeviceKey::generate().unwrap();
        let other = DeviceKey::generate().unwrap();
        let sealed = seal(&recipient.kx_public(), b"epoch key", "test label", b"aad").unwrap();
        assert_eq!(
            open(&recipient.kx_secret(), &sealed, "test label", b"aad")
                .unwrap()
                .as_slice(),
            b"epoch key"
        );
        assert!(open(&recipient.kx_secret(), &sealed, "wrong label", b"aad").is_err());
        assert!(open(&other.kx_secret(), &sealed, "test label", b"aad").is_err());
        assert!(open(&recipient.kx_secret(), &sealed, "test label", b"other").is_err());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&recipient.kx_secret(), &tampered, "test label", b"aad").is_err());
        assert!(open(&recipient.kx_secret(), &sealed[..40], "test label", b"aad").is_err());
        assert!(
            seal(
                &[0; super::super::hybrid_kem::RECIPIENT_KEY_BYTES],
                b"x",
                "test label",
                b""
            )
            .is_err()
        );
    }

    #[test]
    fn boxes_reject_wrong_tags_missing_fields_and_native_concatenations() -> Result<()> {
        let recipient = DeviceKey::generate()?;
        let sealed = seal(
            &recipient.kx_public(),
            b"synthetic value",
            "test label",
            b"aad",
        )?;
        let baseline: pb::SealedBox = decode_message(&sealed)?;
        let mut invalid = Vec::new();
        for algorithm in [0, 1, 99] {
            let mut message = baseline.clone();
            required(message.kem_ciphertext.as_mut(), "test KEM ciphertext")?.algorithm = algorithm;
            invalid.push(message);
        }
        for algorithm in [0, 2, 3, 99] {
            let mut message = baseline.clone();
            required(message.ciphertext.as_mut(), "test ciphertext")?.algorithm = algorithm;
            invalid.push(message);
        }
        let mut short_public = baseline.clone();
        required(short_public.kem_ciphertext.as_mut(), "test KEM ciphertext")?
            .value
            .pop();
        invalid.push(short_public);
        let mut low_order = baseline.clone();
        required(low_order.kem_ciphertext.as_mut(), "test KEM ciphertext")?.value
            [KEM_CIPHERTEXT_BYTES - 32..]
            .fill(0);
        invalid.push(low_order);
        let mut noncanonical = baseline.clone();
        required(noncanonical.kem_ciphertext.as_mut(), "test KEM ciphertext")?.value
            [KEM_CIPHERTEXT_BYTES - 1] |= 0x80;
        invalid.push(noncanonical);
        let mut mlkem_tamper = baseline.clone();
        required(mlkem_tamper.kem_ciphertext.as_mut(), "test KEM ciphertext")?.value[0] ^= 1;
        assert!(matches!(
            open(&recipient.kx_secret(), &mlkem_tamper.encode_to_vec(), "test label", b"aad"),
            Err(Error::Corrupted(message)) if message == "Sealed box authentication failed"
        ));
        let mut short_nonce = baseline.clone();
        required(short_nonce.ciphertext.as_mut(), "test ciphertext")?
            .nonce
            .pop();
        invalid.push(short_nonce);
        let mut nonce_tamper = baseline.clone();
        required(nonce_tamper.ciphertext.as_mut(), "test ciphertext")?.nonce[0] ^= 1;
        invalid.push(nonce_tamper);
        let mut missing = baseline.clone();
        missing.ciphertext = None;
        invalid.push(missing);
        for message in invalid {
            assert!(
                open(
                    &recipient.kx_secret(),
                    &message.encode_to_vec(),
                    "test label",
                    b"aad"
                )
                .is_err()
            );
        }
        let public = required(baseline.kem_ciphertext, "test KEM ciphertext")?;
        let encrypted = required(baseline.ciphertext, "test ciphertext")?;
        let mut native = public.value;
        native.extend_from_slice(&encrypted.nonce);
        native.extend_from_slice(&encrypted.ciphertext);
        assert!(open(&recipient.kx_secret(), &native, "test label", b"aad").is_err());
        let mut unknown = sealed;
        unknown.extend_from_slice(&[0xa0, 0x06, 7]);
        assert!(open(&recipient.kx_secret(), &unknown, "test label", b"aad").is_err());
        Ok(())
    }
}
