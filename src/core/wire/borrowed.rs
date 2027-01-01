//! Borrow length-delimited protobuf fields without copying secret byte strings.

use crate::core::{Error, Result};
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};

/// Visit complete fields, borrowing byte/message payloads from the original guarded input.
/// Other wire types are validated and skipped; a known field must check its wire type.
pub(in crate::core) fn visit_fields(
    bytes: &[u8],
    mut visitor: impl FnMut(u32, WireType, &[u8]) -> Result<()>,
) -> Result<()> {
    if bytes.len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
        return Err(Error::Corrupted(
            "Secret protobuf exceeds the size limit".into(),
        ));
    }
    let malformed = || Error::Corrupted("Invalid secret protobuf field".into());
    let mut cursor = bytes;
    while !cursor.is_empty() {
        let (tag, wire_type) = decode_key(&mut cursor).map_err(|_| malformed())?;
        if wire_type == WireType::LengthDelimited {
            let length = usize::try_from(decode_varint(&mut cursor).map_err(|_| malformed())?)
                .map_err(|_| malformed())?;
            let payload = cursor.get(..length).ok_or_else(malformed)?;
            cursor = &cursor[length..];
            visitor(tag, wire_type, payload)?;
        } else {
            skip_field(wire_type, tag, &mut cursor, DecodeContext::default())
                .map_err(|_| malformed())?;
            visitor(tag, wire_type, &[])?;
        }
    }
    Ok(())
}

/// Known secret and nested-message fields are always length-delimited.
pub(in crate::core) fn require_bytes(wire_type: WireType) -> Result<()> {
    if wire_type != WireType::LengthDelimited {
        return Err(Error::Corrupted("Invalid secret protobuf wire type".into()));
    }
    Ok(())
}
