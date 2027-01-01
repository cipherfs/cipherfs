//! Canonical public JSON adapters that retain existing binary byte projections.

use super::hybrid_kem::{RecipientKey, validated_encapsulation_key};
use super::{Digest, HashAlgorithm, PublicKey, PublicKeyAlgorithm, Signature, SignatureAlgorithm};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub(in crate::core) struct DebugValue<'a>(
    pub(in crate::core) &'static str,
    pub(in crate::core) &'a [u8],
);
impl std::fmt::Debug for DebugValue<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}{}", self.0, super::encode_id_text(self.1))
    }
}

pub(in crate::core) struct DigestRangesDebug<'a>(pub(in crate::core) &'a [([u8; 32], u64, u64)]);
impl std::fmt::Debug for DigestRangesDebug<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = formatter.debug_list();
        for (hash, offset, length) in self.0 {
            list.entry(&(DebugValue("b3-", hash), offset, length));
        }
        list.finish()
    }
}

macro_rules! fixed {
    ($name:ident, $value:ty, $algorithm:expr_2021, $length:expr_2021 $(, $validate:path)?) => {
        pub(in crate::core) mod $name {
            use super::*;

            pub(in crate::core) fn serialize<S: Serializer>(
                value: &[u8; $length],
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                if serializer.is_human_readable() {
                    <$value>::new($algorithm, value)
                        .map_err(serde::ser::Error::custom)?
                        .serialize(serializer)
                } else {
                    value.serialize(serializer)
                }
            }

            pub(in crate::core) fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<[u8; $length], D::Error> {
                let bytes = if deserializer.is_human_readable() {
                    let value = <$value>::deserialize(deserializer)?;
                    if value.algorithm() != $algorithm {
                        return Err(serde::de::Error::custom(
                            "Unexpected public value algorithm",
                        ));
                    }
                    crate::core::helpers::try_bytes_into(value.as_bytes())
                        .map_err(serde::de::Error::custom)?
                } else {
                    <[u8; $length]>::deserialize(deserializer)?
                };
                $($validate(&bytes).map_err(serde::de::Error::custom)?;)?
                Ok(bytes)
            }
        }
    };
}

fixed!(blake3, Digest, HashAlgorithm::Blake3, 32);
#[cfg(test)]
fixed!(ed25519, PublicKey, PublicKeyAlgorithm::Ed25519, 32);

fn recipient_value(key: &RecipientKey) -> crate::core::Result<PublicKey> {
    PublicKey::new(PublicKeyAlgorithm::XWing, key)
}

fn recipient_bytes(value: PublicKey) -> crate::core::Result<RecipientKey> {
    if value.algorithm() != PublicKeyAlgorithm::XWing {
        return Err(crate::core::Error::Corrupted(
            "Expected X-Wing recipient key".into(),
        ));
    }
    let bytes = crate::core::helpers::try_bytes_into(value.as_bytes())?;
    validated_encapsulation_key(&bytes)?;
    Ok(bytes)
}

pub(in crate::core) mod recipient {
    use super::*;

    pub(in crate::core) fn serialize<S: Serializer>(
        value: &RecipientKey,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        recipient_value(value)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }

    pub(in crate::core) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<RecipientKey, D::Error> {
        recipient_bytes(PublicKey::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

pub(in crate::core) mod optional_recipient {
    use super::*;

    pub(in crate::core) fn serialize<S: Serializer>(
        value: &Option<RecipientKey>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value
            .as_ref()
            .map(recipient_value)
            .transpose()
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }

    pub(in crate::core) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<RecipientKey>, D::Error> {
        Option::<PublicKey>::deserialize(deserializer)?
            .map(recipient_bytes)
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

pub(in crate::core) mod optional_ed25519 {
    use super::*;

    pub(in crate::core) fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            value
                .as_ref()
                .map(|value| PublicKey::new(PublicKeyAlgorithm::Ed25519, value))
                .transpose()
                .map_err(serde::ser::Error::custom)?
                .serialize(serializer)
        } else {
            value.serialize(serializer)
        }
    }

    pub(in crate::core) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        if deserializer.is_human_readable() {
            Option::<PublicKey>::deserialize(deserializer)?
                .map(|value| {
                    if value.algorithm() != PublicKeyAlgorithm::Ed25519 {
                        return Err(serde::de::Error::custom(
                            "Expected Ed25519 verification key",
                        ));
                    }
                    crate::core::helpers::try_bytes_into(value.as_bytes())
                        .map_err(serde::de::Error::custom)
                })
                .transpose()
        } else {
            Option::<[u8; 32]>::deserialize(deserializer)
        }
    }
}

pub(in crate::core) mod optional_blake3 {
    use super::*;
    pub(in crate::core) fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            value
                .as_ref()
                .map(|value| Digest::new(HashAlgorithm::Blake3, value))
                .transpose()
                .map_err(serde::ser::Error::custom)?
                .serialize(serializer)
        } else {
            value.serialize(serializer)
        }
    }
    pub(in crate::core) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<[u8; 32]>, D::Error> {
        if deserializer.is_human_readable() {
            Option::<Digest>::deserialize(deserializer)?
                .map(|value| {
                    if value.algorithm() != HashAlgorithm::Blake3 {
                        return Err(serde::de::Error::custom("Unexpected digest algorithm"));
                    }
                    crate::core::helpers::try_bytes_into(value.as_bytes())
                        .map_err(serde::de::Error::custom)
                })
                .transpose()
        } else {
            Option::<[u8; 32]>::deserialize(deserializer)
        }
    }
}

pub(in crate::core) mod digest_ranges {
    use super::*;
    pub(in crate::core) fn serialize<S: Serializer>(
        value: &[([u8; 32], u64, u64)],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            value
                .iter()
                .map(|(hash, offset, length)| {
                    Ok((Digest::new(HashAlgorithm::Blake3, hash)?, *offset, *length))
                })
                .collect::<crate::core::Result<Vec<_>>>()
                .map_err(serde::ser::Error::custom)?
                .serialize(serializer)
        } else {
            value.serialize(serializer)
        }
    }
    pub(in crate::core) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<([u8; 32], u64, u64)>, D::Error> {
        if deserializer.is_human_readable() {
            Vec::<(Digest, u64, u64)>::deserialize(deserializer)?
                .into_iter()
                .map(|(hash, offset, length)| {
                    if hash.algorithm() != HashAlgorithm::Blake3 {
                        return Err(serde::de::Error::custom("Unexpected digest algorithm"));
                    }
                    Ok((
                        crate::core::helpers::try_bytes_into(hash.as_bytes())
                            .map_err(serde::de::Error::custom)?,
                        offset,
                        length,
                    ))
                })
                .collect()
        } else {
            Vec::<([u8; 32], u64, u64)>::deserialize(deserializer)
        }
    }
}

pub(in crate::core) mod signature {
    use super::*;
    pub(in crate::core) fn serialize<S: Serializer>(
        value: &[u8],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            Signature::new(SignatureAlgorithm::Ed25519, value)
                .map_err(serde::ser::Error::custom)?
                .serialize(serializer)
        } else {
            value.serialize(serializer)
        }
    }
    pub(in crate::core) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<u8>, D::Error> {
        if deserializer.is_human_readable() {
            Ok(Signature::deserialize(deserializer)?.as_bytes().to_vec())
        } else {
            Vec::<u8>::deserialize(deserializer)
        }
    }
}

pub(in crate::core) mod random16 {
    use super::*;
    pub(in crate::core) fn serialize<S: Serializer>(
        value: &[u8; 16],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&super::super::encode_id_text(value))
        } else {
            value.serialize(serializer)
        }
    }
    pub(in crate::core) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 16], D::Error> {
        if deserializer.is_human_readable() {
            let value = String::deserialize(deserializer)?;
            let bytes =
                super::super::decode_id_text(&value, 16).map_err(serde::de::Error::custom)?;
            crate::core::helpers::try_bytes_into(&bytes).map_err(serde::de::Error::custom)
        } else {
            <[u8; 16]>::deserialize(deserializer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Eq)]
    struct PublicValues {
        #[serde(with = "blake3")]
        hash: [u8; 32],
        #[serde(with = "ed25519")]
        signing_key: [u8; 32],
        #[serde(with = "recipient")]
        recipient_key: RecipientKey,
        #[serde(with = "optional_blake3")]
        previous: Option<[u8; 32]>,
        #[serde(with = "digest_ranges")]
        units: Vec<([u8; 32], u64, u64)>,
        #[serde(with = "signature")]
        signature: Vec<u8>,
        #[serde(with = "random16")]
        random_id: [u8; 16],
    }

    #[test]
    fn public_values_keep_family_lengths_presence_and_range_order()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let source = PublicValues {
            hash: [0; 32],
            signing_key: [1; 32],
            recipient_key: super::super::hybrid_kem::recipient_public_key(&[2; 32]),
            previous: None,
            units: vec![([3; 32], 8, 9), ([4; 32], 2, 3)],
            signature: vec![5; 64],
            random_id: [0; 16],
        };
        let value = serde_json::to_value(&source)?;
        assert_eq!(value["hash"], format!("b3-{}", "0".repeat(52)));
        assert_eq!(value["random_id"], "0".repeat(26));
        assert!(
            value["signing_key"]
                .as_str()
                .is_some_and(|text| text.starts_with("ed25519-"))
        );
        assert!(
            value["recipient_key"]
                .as_str()
                .is_some_and(|text| text.starts_with("x-wing-"))
        );
        assert_eq!(value["previous"], serde_json::Value::Null);
        assert_eq!(value["units"][0][1], 8);
        assert_eq!(value["units"][1][1], 2);
        assert!(serde_json::from_value::<PublicValues>(value.clone())? == source);
        for field in ["hash", "signing_key", "recipient_key", "random_id"] {
            let mut invalid = value.clone();
            invalid[field] = serde_json::json!([0, 1, 2]);
            assert!(serde_json::from_value::<PublicValues>(invalid).is_err());
        }
        let mut invalid = value.clone();
        invalid["hash"] = value["recipient_key"].clone();
        assert!(serde_json::from_value::<PublicValues>(invalid).is_err());
        let mut invalid = value.clone();
        invalid["recipient_key"] = value["signing_key"].clone();
        assert!(serde_json::from_value::<PublicValues>(invalid).is_err());
        let mut invalid = value;
        invalid["signature"] = invalid["signing_key"].clone();
        assert!(serde_json::from_value::<PublicValues>(invalid).is_err());
        Ok(())
    }
}
