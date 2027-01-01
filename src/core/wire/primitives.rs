//! Representation conversions and unified canonical/open protobuf wire validation
//! (`FORMAT.md §2.1`).

use std::{any::type_name, collections::BTreeSet};

use prost::Message;

use super::{generated, profile_generated as profile};
use crate::core::crypto::{
    AlgorithmFamily, AlgorithmScope, Digest, HashAlgorithm, PublicKey, PublicKeyAlgorithm,
    Signature, SignatureAlgorithm, algorithm_info,
};
use crate::core::{Error, Result};

const MAX_PROTOBUF_DEPTH: usize = 64;
/// Maximum decoded protobuf message size (`32 MiB`, matching `AnchorArchive`,
/// `CFSCMAN\n`, and `CFSRCVR\n` limits).
pub(crate) const MAX_PROTOBUF_MESSAGE_BYTES: usize = 32 * 1024 * 1024;

pub(crate) fn required<T>(value: Option<T>, field: &'static str) -> Result<T> {
    value.ok_or_else(|| Error::Corrupted(format!("Missing protobuf {field}")))
}

pub(crate) fn decode_message<T: Message + Default>(body: &[u8]) -> Result<T> {
    if body.len() > MAX_PROTOBUF_MESSAGE_BYTES {
        return Err(Error::Corrupted(
            "Protobuf body exceeds the size limit".into(),
        ));
    }
    if profile::applies_to(type_name::<T>())
        && let Some(name) = type_name::<T>().rsplit("::").next()
    {
        validate_profile(name, body, 0)?;
    }
    T::decode(body).map_err(|_| Error::Corrupted("Invalid protobuf body".into()))
}

/// Decode a minimal base-128 protobuf varint (`<= 10` bytes, no overlong trailing
/// zero continuation byte, no 64-bit overflow).
pub(crate) fn decode_minimal_varint(cursor: &mut &[u8]) -> Result<u64> {
    let malformed = || Error::Corrupted("Invalid or non-minimal protobuf varint".into());
    let mut value = 0u64;
    for index in 0..10 {
        let Some((&byte, rest)) = cursor.split_first() else {
            return Err(malformed());
        };
        *cursor = rest;
        if index == 9 && byte > 1 {
            return Err(malformed());
        }
        if index > 0 && byte == 0 {
            return Err(malformed());
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(malformed())
}

fn decode_minimal_key(cursor: &mut &[u8]) -> Result<(u32, u8)> {
    let raw = decode_minimal_varint(cursor)?;
    let key = u32::try_from(raw)
        .map_err(|_| Error::Corrupted("Protobuf field tag exceeds u32".into()))?;
    let number = key >> 3;
    let wire = (key & 0x07) as u8;
    if number == 0 || (19000..=19999).contains(&number) {
        return Err(Error::Corrupted("Invalid protobuf field number".into()));
    }
    if !matches!(wire, 0 | 1 | 2 | 5) {
        return Err(Error::Corrupted("Unsupported protobuf wire type".into()));
    }
    Ok((number, wire))
}

fn skip_unknown_field(wire: u8, cursor: &mut &[u8]) -> Result<()> {
    let malformed = || Error::Corrupted("Invalid unknown protobuf field framing".into());
    match wire {
        0 => {
            decode_minimal_varint(cursor)?;
            Ok(())
        }
        1 => {
            if cursor.len() < 8 {
                return Err(malformed());
            }
            *cursor = &cursor[8..];
            Ok(())
        }
        2 => {
            let length =
                usize::try_from(decode_minimal_varint(cursor)?).map_err(|_| malformed())?;
            if cursor.len() < length {
                return Err(malformed());
            }
            *cursor = &cursor[length..];
            Ok(())
        }
        5 => {
            if cursor.len() < 4 {
                return Err(malformed());
            }
            *cursor = &cursor[4..];
            Ok(())
        }
        _ => Err(malformed()),
    }
}

/// Validate `body` against the unified Format-1 protobuf wire profile:
/// 1. Non-decreasing field numbers (strictly increasing for singular/oneof,
///    contiguous for repeated fields).
/// 2. Shortest (minimal) varint encoding on all tags, lengths and varint scalars.
/// 3. Non-`repeated`, non-`optional`, non-`oneof` scalar/enum/string/bytes fields
///    must omit their proto3 default value (`0`, `false`, empty); packed repeated
///    scalar fields must be non-empty.
/// 4. Closed messages reject unknown field numbers; open messages preserve unknown
///    fields while still validating their framing and tag order.
/// 5. `OpenEnum` accepts `1..=i32::MAX`; all other enums accept only their assigned
///    nonzero values.
fn validate_profile(name: &str, body: &[u8], depth: usize) -> Result<()> {
    if depth > MAX_PROTOBUF_DEPTH {
        return Err(Error::Corrupted(
            "Protobuf nesting exceeds the format limit".into(),
        ));
    }
    let fields = profile::fields(name)
        .ok_or_else(|| Error::Corrupted(format!("Missing protobuf profile for {name}")))?;
    let closed = profile::is_closed(name);
    let malformed = || Error::Corrupted("Invalid protobuf body profile".into());
    let mut cursor = body;
    let mut last_number = 0u32;
    let mut seen = BTreeSet::new();
    let mut seen_oneofs = BTreeSet::new();
    while !cursor.is_empty() {
        let (number, actual_wire) = decode_minimal_key(&mut cursor)?;
        if number < last_number {
            return Err(Error::Corrupted(format!(
                "Out-of-order protobuf field {number} in {name}"
            )));
        }
        last_number = number;

        let Some(field) = fields.iter().find(|field| field.number == number) else {
            if closed {
                return Err(Error::Corrupted(format!(
                    "Unknown protobuf field {number} in closed message {name}"
                )));
            }
            skip_unknown_field(actual_wire, &mut cursor)?;
            continue;
        };

        if !field.repeated && !seen.insert(number) {
            return Err(Error::Corrupted(format!(
                "Repeated singular protobuf field {number} in {name}"
            )));
        }
        if field.oneof != 0 && !seen_oneofs.insert(field.oneof) {
            return Err(Error::Corrupted(format!(
                "Multiple protobuf oneof branches in {name}"
            )));
        }

        if field.repeated && field.packed && field.wire != 2 {
            if actual_wire != 2 {
                return Err(Error::Corrupted(format!(
                    "Unpacked repeated scalar protobuf field {number} in {name}"
                )));
            }
            if !seen.insert(number) {
                return Err(Error::Corrupted(format!(
                    "Split packed repeated protobuf field {number} in {name}"
                )));
            }
            let packed_len =
                usize::try_from(decode_minimal_varint(&mut cursor)?).map_err(|_| malformed())?;
            if packed_len == 0 {
                return Err(Error::Corrupted(format!(
                    "Empty packed repeated protobuf field {number} in {name}"
                )));
            }
            let packed = cursor.get(..packed_len).ok_or_else(malformed)?;
            validate_packed(field.kind, field.enum_values, field.wire, packed)?;
            cursor = &cursor[packed_len..];
            continue;
        }

        if actual_wire != field.wire {
            return Err(Error::Corrupted(format!(
                "Wrong protobuf wire type for field {number} in {name}"
            )));
        }

        let omit_default = !field.repeated && !field.optional && field.oneof == 0;
        match actual_wire {
            0 => {
                let value = decode_minimal_varint(&mut cursor)?;
                if omit_default && value == 0 {
                    return Err(Error::Corrupted(format!(
                        "Non-canonical default value for protobuf field {number} in {name}"
                    )));
                }
                validate_scalar(field.kind, field.enum_values, value)?;
            }
            1 => {
                let raw = cursor.get(..8).ok_or_else(malformed)?;
                if omit_default && raw == [0; 8] {
                    return Err(Error::Corrupted(format!(
                        "Non-canonical zero fixed64 for protobuf field {number} in {name}"
                    )));
                }
                cursor = &cursor[8..];
            }
            2 => {
                let length = usize::try_from(decode_minimal_varint(&mut cursor)?)
                    .map_err(|_| malformed())?;
                let value = cursor.get(..length).ok_or_else(malformed)?;
                if let Some(nested) = field.nested {
                    validate_profile(nested, value, depth + 1)?;
                } else {
                    if omit_default && value.is_empty() {
                        return Err(Error::Corrupted(format!(
                            "Non-canonical empty bytes/string for protobuf field {number} in {name}"
                        )));
                    }
                    if field.kind == profile::ValueKind::Str && std::str::from_utf8(value).is_err()
                    {
                        return Err(Error::Corrupted(format!(
                            "Invalid UTF-8 in protobuf field {number} of {name}"
                        )));
                    }
                }
                cursor = &cursor[length..];
            }
            5 => {
                let raw = cursor.get(..4).ok_or_else(malformed)?;
                if omit_default && raw == [0; 4] {
                    return Err(Error::Corrupted(format!(
                        "Non-canonical zero fixed32 for protobuf field {number} in {name}"
                    )));
                }
                cursor = &cursor[4..];
            }
            _ => return Err(malformed()),
        }
    }
    Ok(())
}

pub(crate) fn validate_message_profile(name: &str, body: &[u8]) -> Result<()> {
    validate_profile(name, body, 0)
}

fn validate_packed(
    kind: profile::ValueKind,
    enum_values: &[i32],
    wire: u8,
    mut packed: &[u8],
) -> Result<()> {
    if wire == 1 || wire == 5 {
        let width = if wire == 1 { 8 } else { 4 };
        if packed.len() % width != 0 {
            return Err(Error::Corrupted("Invalid packed protobuf scalar".into()));
        }
        return Ok(());
    }
    while !packed.is_empty() {
        let value = decode_minimal_varint(&mut packed)?;
        validate_scalar(kind, enum_values, value)?;
    }
    Ok(())
}

fn validate_scalar(kind: profile::ValueKind, enum_values: &[i32], value: u64) -> Result<()> {
    let valid = match kind {
        profile::ValueKind::None
        | profile::ValueKind::Str
        | profile::ValueKind::UInt64
        | profile::ValueKind::Int64 => true,
        profile::ValueKind::UInt32 => value <= u32::MAX as u64,
        profile::ValueKind::Enum => {
            value > 0 && value <= i32::MAX as u64 && enum_values.contains(&(value as i32))
        }
        // Every positive 31-bit number, known or not, checked on the raw
        // varint before it is narrowed.
        profile::ValueKind::OpenEnum => (1..=i32::MAX as u64).contains(&value),
        profile::ValueKind::Int32 => {
            value <= i32::MAX as u64 || value >= u64::MAX - i32::MAX as u64
        }
        profile::ValueKind::Bool => value <= 1,
    };
    if valid {
        Ok(())
    } else {
        Err(Error::Corrupted(
            "Protobuf scalar is outside the declared wire width".into(),
        ))
    }
}

pub(crate) fn reject_duplicate_fields(bytes: &[u8], singular: &[u32]) -> Result<()> {
    let mut seen = BTreeSet::new();
    super::borrowed::visit_fields(bytes, |tag, _, _| {
        if singular.contains(&tag) && !seen.insert(tag) {
            return Err(Error::Corrupted(format!(
                "Repeated singular protobuf field {tag}"
            )));
        }
        Ok(())
    })
}

pub(crate) fn ensure_usable(family: AlgorithmFamily, id: u32, scope: AlgorithmScope) -> Result<()> {
    algorithm_info(family, id)?.ensure_usable(scope)
}

fn algorithm_id(value: i32) -> Result<u32> {
    u32::try_from(value)
        .map_err(|_| Error::Corrupted("Unknown protobuf algorithm identifier".into()))
}

#[cfg(test)]
mod profile_tests {
    use super::{
        decode_message, decode_minimal_varint, reject_duplicate_fields, validate_message_profile,
    };
    use crate::core::wire::{generated as pb, metadata_generated as local_pb};

    #[test]
    fn minimal_varint_rejects_overlong_and_overflow_encodings() {
        let mut zero: &[u8] = &[0x00];
        assert_eq!(decode_minimal_varint(&mut zero).ok(), Some(0));
        assert!(zero.is_empty());

        let mut two_byte: &[u8] = &[0x80, 0x01];
        assert_eq!(decode_minimal_varint(&mut two_byte).ok(), Some(128));
        assert!(two_byte.is_empty());

        let mut overlong_zero: &[u8] = &[0x80, 0x00];
        assert!(decode_minimal_varint(&mut overlong_zero).is_err());

        let mut overlong_one: &[u8] = &[0x81, 0x00];
        assert!(decode_minimal_varint(&mut overlong_one).is_err());

        let mut overflow: &[u8] = &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        assert!(decode_minimal_varint(&mut overflow).is_err());
    }

    #[test]
    fn closed_vs_open_order_and_default_omission_are_enforced() {
        // Digest is closed: unknown field 99 is rejected.
        assert!(
            validate_message_profile("Digest", &[0x08, 1, 0x12, 1, 0xaa, 0x98, 0x06, 1]).is_err()
        );
        // Out-of-order fields (field 2 before field 1) are rejected.
        assert!(validate_message_profile("Digest", &[0x12, 1, 0xaa, 0x08, 1]).is_err());
        // Non-canonical empty bytes on non-optional field 2 are rejected.
        assert!(validate_message_profile("Digest", &[0x08, 1, 0x12, 0]).is_err());
        // Valid canonical Digest passes.
        assert!(validate_message_profile("Digest", &[0x08, 1, 0x12, 1, 0xaa]).is_ok());

        // VaultPolicy is open: unknown field 200 in ascending order is accepted.
        assert!(validate_message_profile("VaultPolicy", &[0xc0, 0x0c, 1]).is_ok());
        // Out-of-order unknown field (200 before 1) is rejected.
        assert!(validate_message_profile("VaultPolicy", &[0xc0, 0x0c, 1, 0x08, 1]).is_err());
        // Deprecated proto2 group wire types (3, 4) and reserved field numbers 19000..=19999 are rejected.
        assert!(validate_message_profile("VaultPolicy", &[0xc3, 0x0c, 0xc4, 0x0c]).is_err());
        // Field 19000 wire 0 -> key = (19000 << 3) = 152000 = [0xc0, 0xa3, 0x09].
        assert!(validate_message_profile("VaultPolicy", &[0xc0, 0xa3, 0x09, 1]).is_err());

        // ContentSchemeSet.schemes is packed repeated uint32: single non-empty packed record passes,
        // while unpacked or split-packed occurrences are rejected.
        assert!(validate_message_profile("ContentSchemeSet", &[0x0a, 2, 1, 2]).is_ok());
        assert!(validate_message_profile("ContentSchemeSet", &[0x08, 1, 0x08, 2]).is_err());
        assert!(validate_message_profile("ContentSchemeSet", &[0x0a, 1, 1, 0x0a, 1, 2]).is_err());
        assert!(validate_message_profile("ContentSchemeSet", &[0x0a, 0]).is_err());

        // Invalid UTF-8 on a string field is rejected by validate_message_profile alone.
        assert!(validate_message_profile("Attribute", &[0x0a, 2, 0xff, 0xfe]).is_err());
    }

    #[test]
    fn singular_field_profile_preserves_unknown_fields_and_rejects_duplicates() {
        assert!(reject_duplicate_fields(&[0x08, 1, 0x08, 2], &[1]).is_err());
        assert!(reject_duplicate_fields(&[0x08, 1, 0x10, 2], &[1]).is_ok());
        assert!(reject_duplicate_fields(&[0x10, 2, 0x10, 3], &[1]).is_ok());
    }

    #[test]
    fn generated_typed_message_profiles_match_the_shared_corpus() -> crate::core::Result<()> {
        let corpus: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../cipherfs/tests/core/format-vectors/protobuf-profile.json"
        ))
        .map_err(|error| crate::core::Error::Other(error.to_string()))?;
        for case in corpus["typed_messages"]
            .as_array()
            .ok_or_else(|| crate::core::Error::Other("Missing typed protobuf corpus".into()))?
        {
            let name = case["name"].as_str().unwrap_or("unknown");
            let message = case["message"].as_str().unwrap_or("");
            let bytes = hex::decode(case["wire"].as_str().unwrap_or(""))
                .map_err(|error| crate::core::Error::Other(error.to_string()))?;
            let valid = case["valid"].as_bool().unwrap_or(false);
            let result = match message {
                "Digest" => decode_message::<pb::Digest>(&bytes).map(|_| ()),
                "SignedBytes" => decode_message::<pb::SignedBytes>(&bytes).map(|_| ()),
                "MemberUpdate" => decode_message::<pb::MemberUpdate>(&bytes).map(|_| ()),
                "MemberRecord" => decode_message::<pb::MemberRecord>(&bytes).map(|_| ()),
                "IndexRecordBody" => decode_message::<pb::IndexRecordBody>(&bytes).map(|_| ()),
                "VersionBody" => decode_message::<pb::VersionBody>(&bytes).map(|_| ()),
                "ContentBody" => decode_message::<pb::ContentBody>(&bytes).map(|_| ()),
                "SegmentPayload" => decode_message::<pb::SegmentPayload>(&bytes).map(|_| ()),
                "RecoveryPayload" => decode_message::<pb::RecoveryPayload>(&bytes).map(|_| ()),
                "RecoveryEnrollmentBody" => {
                    decode_message::<pb::RecoveryEnrollmentBody>(&bytes).map(|_| ())
                }
                "OriginalSegmentPayload" => {
                    decode_message::<local_pb::OriginalSegmentPayload>(&bytes).map(|_| ())
                }
                "LocalUnlockSecrets" => {
                    decode_message::<local_pb::LocalUnlockSecrets>(&bytes).map(|_| ())
                }
                "LocalDeviceIdentity" => {
                    decode_message::<local_pb::LocalDeviceIdentity>(&bytes).map(|_| ())
                }
                "LocalVolumeConfig" => {
                    decode_message::<local_pb::LocalVolumeConfig>(&bytes).map(|_| ())
                }
                "LocalVolumeStore" => {
                    decode_message::<local_pb::LocalVolumeStore>(&bytes).map(|_| ())
                }
                "LocalVolumeForgetIntent" => {
                    decode_message::<local_pb::LocalVolumeForgetIntent>(&bytes).map(|_| ())
                }
                "LocalVersionScan" => {
                    decode_message::<local_pb::LocalVersionScan>(&bytes).map(|_| ())
                }
                _ => {
                    return Err(crate::core::Error::Other(format!(
                        "Unknown corpus message {message}"
                    )));
                }
            };
            assert_eq!(result.is_ok(), valid, "shared typed corpus case {name}");
        }
        Ok(())
    }
}

impl TryFrom<&generated::Digest> for Digest {
    type Error = Error;

    fn try_from(value: &generated::Digest) -> Result<Self> {
        Self::new(
            HashAlgorithm::try_from(algorithm_id(value.algorithm)?)?,
            &value.value,
        )
    }
}

impl From<&Digest> for generated::Digest {
    fn from(value: &Digest) -> Self {
        Self {
            algorithm: value.algorithm().id() as i32,
            value: value.as_bytes().to_vec(),
        }
    }
}

impl TryFrom<&generated::Signature> for Signature {
    type Error = Error;

    fn try_from(value: &generated::Signature) -> Result<Self> {
        Self::new(
            SignatureAlgorithm::try_from(algorithm_id(value.algorithm)?)?,
            &value.value,
        )
    }
}

impl From<&Signature> for generated::Signature {
    fn from(value: &Signature) -> Self {
        Self {
            algorithm: value.algorithm().id() as i32,
            value: value.as_bytes().to_vec(),
        }
    }
}

impl TryFrom<&generated::PublicKey> for PublicKey {
    type Error = Error;

    fn try_from(value: &generated::PublicKey) -> Result<Self> {
        Self::new(
            PublicKeyAlgorithm::try_from(algorithm_id(value.algorithm)?)?,
            &value.value,
        )
    }
}

impl From<&PublicKey> for generated::PublicKey {
    fn from(value: &PublicKey) -> Self {
        Self {
            algorithm: value.algorithm().id() as i32,
            value: value.as_bytes().to_vec(),
        }
    }
}
