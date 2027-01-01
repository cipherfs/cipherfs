//! Validated algorithm-tagged values with canonical lower-case Crockford base32 text.
//!
//! These types validate representation and length, not cryptographic validity,
//! implementation support, or repository-policy authorization.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::{
    HashAlgorithm, PublicKeyAlgorithm, SignatureAlgorithm, hash_algorithm_length,
    public_key_algorithm_length, signature_algorithm_length,
};
use crate::core::{Error, Result};

macro_rules! algorithm_value {
    ($(#[$meta:meta])* $name:ident, $algorithm:ty, $length:path, {
        $($prefix:literal => $variant:path),+ $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name {
            algorithm: $algorithm,
            value_bytes: Box<[u8]>,
        }

        impl $name {
            /// Copy a value after checking its algorithm's exact byte length.
            ///
            /// This does not check cryptographic validity or authorize its use.
            pub fn new(algorithm: $algorithm, value_bytes: &[u8]) -> Result<Self> {
                validate_length(value_bytes.len(), $length(algorithm))?;
                Ok(Self {
                    algorithm,
                    value_bytes: value_bytes.into(),
                })
            }

            /// Return the registered algorithm carried by this value.
            pub fn algorithm(&self) -> $algorithm {
                self.algorithm
            }

            /// Borrow the validated bytes without allowing mutation.
            pub fn as_bytes(&self) -> &[u8] {
                &self.value_bytes
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "{}-{}",
                    self.algorithm.text_id(),
                    encode_value(&self.value_bytes)
                )
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, formatter)
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(text: &str) -> Result<Self> {
                let (prefix, value_text) = text.rsplit_once('-').ok_or_else(|| {
                    Error::Corrupted("Algorithm value must have a prefix and base32 value".into())
                })?;
                let algorithm = match prefix {
                    $($prefix => $variant),+,
                    _ => return Err(Error::Corrupted("Unknown algorithm value prefix".into())),
                };
                let value_bytes = decode_value(value_text, $length(algorithm))?;
                Self::new(algorithm, &value_bytes)
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                struct ValueVisitor;

                impl de::Visitor<'_> for ValueVisitor {
                    type Value = $name;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a canonical algorithm-prefixed lower-case base32 string")
                    }

                    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        value.parse().map_err(E::custom)
                    }
                }

                deserializer.deserialize_str(ValueVisitor)
            }
        }
    };
}

algorithm_value! {
    /// A hash algorithm and an immutable digest of its exact registered length.
    ///
    /// Text and Serde use `b3-<base32>`.
    Digest, HashAlgorithm, hash_algorithm_length, {
        "b3" => HashAlgorithm::Blake3,
    }
}

algorithm_value! {
    /// A signature algorithm and immutable signature bytes of the exact length.
    ///
    /// Text and Serde use `ed25519-<base32>` with exactly 64 decoded bytes.
    Signature, SignatureAlgorithm, signature_algorithm_length, {
        "ed25519" => SignatureAlgorithm::Ed25519,
    }
}

algorithm_value! {
    /// A public-key algorithm and immutable key bytes of the exact length.
    ///
    /// Text and Serde use `ed25519-<base32>` for 32 bytes or
    /// `x-wing-<base32>` for 1,216 bytes. Construction checks representation.
    PublicKey, PublicKeyAlgorithm, public_key_algorithm_length, {
        "ed25519" => PublicKeyAlgorithm::Ed25519,
        "x-wing" => PublicKeyAlgorithm::XWing,
    }
}

fn validate_length(actual_length_bytes: usize, expected_length_bytes: usize) -> Result<()> {
    if actual_length_bytes != expected_length_bytes {
        return Err(Error::Corrupted(format!(
            "Algorithm value requires {expected_length_bytes} bytes, got {actual_length_bytes}"
        )));
    }
    Ok(())
}

/// Lower-case Crockford base32 alphabet of all ID, digest, signature and
/// public-key text (no `i`, `l`, `o` or `u`).
pub const ID_TEXT_ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Registered text identifier of the ID and object-name text encoding.
pub const ID_TEXT_ENCODING: &str = "base32-crockford";

/// Canonical text length of a value of `length_bytes` bytes.
pub const fn id_text_length(length_bytes: usize) -> usize {
    (length_bytes * 8).div_ceil(5)
}

/// Encode bytes as lower-case Crockford base32: five bits per character, most
/// significant bit first (RFC 4648 bit order), no padding, zero trailing bits.
pub(in crate::core) fn encode_value(value_bytes: &[u8]) -> String {
    let mut text = String::with_capacity(id_text_length(value_bytes.len()));
    let mut buffer: u16 = 0;
    let mut bits = 0u32;
    for byte in value_bytes {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(
                ID_TEXT_ALPHABET[usize::from((buffer >> bits) & 0x1f)],
            ));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(char::from(
            ID_TEXT_ALPHABET[usize::from((buffer << (5 - bits)) & 0x1f)],
        ));
    }
    text
}

fn digit_value(character: u8) -> Option<u16> {
    let value = match character {
        b'0'..=b'9' => character - b'0',
        b'a'..=b'h' => character - b'a' + 10,
        b'j' | b'k' => character - b'j' + 18,
        b'm' | b'n' => character - b'm' + 20,
        b'p'..=b't' => character - b'p' + 22,
        b'v'..=b'z' => character - b'v' + 27,
        _ => return None,
    };
    Some(u16::from(value))
}

/// Strictly decode canonical text of exactly `expected_length_bytes` bytes.
///
/// Rejects upper case, whitespace, the aliases `i`, `l`, `o` and `u`, any other
/// character outside the alphabet, a wrong length and nonzero trailing bits.
pub(in crate::core) fn decode_value(
    value_text: &str,
    expected_length_bytes: usize,
) -> Result<Vec<u8>> {
    if !matches!(
        expected_length_bytes,
        16 | 32 | 64 | super::hybrid_kem::RECIPIENT_KEY_BYTES
    ) {
        return Err(Error::Corrupted(
            "Unsupported algorithm value length".into(),
        ));
    }
    if value_text.len() != id_text_length(expected_length_bytes) {
        return Err(Error::Corrupted(format!(
            "Invalid base32 value length: {expected_length_bytes} bytes need {} characters",
            id_text_length(expected_length_bytes)
        )));
    }
    let mut value_bytes = Vec::with_capacity(expected_length_bytes);
    let mut buffer: u16 = 0;
    let mut bits = 0u32;
    for character in value_text.bytes() {
        let digit = digit_value(character).ok_or_else(|| {
            Error::Corrupted("Invalid character in a lower-case Crockford base32 value".into())
        })?;
        buffer = (buffer << 5) | digit;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            value_bytes.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if buffer != 0 {
        return Err(Error::Corrupted(
            "Noncanonical base32 value: trailing bits are not zero".into(),
        ));
    }
    validate_length(value_bytes.len(), expected_length_bytes)?;
    Ok(value_bytes)
}

/// Normalize user-typed ID text before strict parsing: IDs are case-insensitive
/// for people, so upper case is folded to the canonical lower case. Core
/// parsing itself never folds case.
pub fn normalize_id_input(text: &str) -> String {
    text.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_matches_rfc4648_bit_order_with_the_crockford_alphabet() {
        assert_eq!(encode_value(&[0; 16]), "0".repeat(26));
        assert_eq!(encode_value(&[0xff; 32]), format!("{}g", "z".repeat(51)));
        assert_eq!(encode_value(&[0xff; 64]), format!("{}r", "z".repeat(102)));
        // "f" -> 01100 110.. -> "cr" in RFC 4648 base32hex ("CO"), Crockford "cr".
        let mut sixteen = [0u8; 16];
        sixteen[0] = b'f';
        assert!(encode_value(&sixteen).starts_with("cr"));
        for length in [16usize, 32, 64] {
            let bytes: Vec<u8> = (0..length).map(|index| (index * 37 + 11) as u8).collect();
            let text = encode_value(&bytes);
            assert_eq!(text.len(), id_text_length(length));
            assert_eq!(decode_value(&text, length).ok(), Some(bytes));
        }
        assert_eq!(id_text_length(16), 26);
        assert_eq!(id_text_length(32), 52);
        assert_eq!(id_text_length(64), 103);
    }

    #[test]
    fn decoding_is_strict() {
        let text = encode_value(&[7; 32]);
        assert!(decode_value(&text, 32).is_ok());
        for bad in [
            text.to_ascii_uppercase(),
            format!(" {}", &text[1..]),
            format!("{}i", &text[..51]),
            format!("{}l", &text[..51]),
            format!("{}o", &text[..51]),
            format!("{}u", &text[..51]),
            format!("{}=", &text[..51]),
            text[..51].to_owned(),
            format!("{text}0"),
            String::new(),
        ] {
            assert!(decode_value(&bad, 32).is_err(), "{bad}");
        }
        // 32 bytes leave 4 unused bits: only the last character's low bits.
        let mut nonzero_tail = text.clone();
        nonzero_tail.replace_range(51.., "1");
        let mut zero_tail = text[..51].to_owned();
        zero_tail.push('0');
        assert!(decode_value(&zero_tail, 32).is_ok());
        assert!(decode_value(&nonzero_tail, 32).is_err());
        assert!(decode_value(&encode_value(&[0; 16]), 32).is_err());
        assert!(decode_value(&text, 24).is_err());
        assert_eq!(normalize_id_input(&text.to_ascii_uppercase()), text);
        // Whitespace is not trimmed; it stays an error.
        assert!(decode_value(&normalize_id_input(&format!(" {text}")), 32).is_err());
    }
}
