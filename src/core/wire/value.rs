//! Explicit protobuf codecs for local persistent domain values.

use super::{decode_message, generated as pb, metadata_generated as mpb};
use crate::core::Result;
use prost::Message;

pub(in crate::core) trait WireValue: Sized {
    fn encode_wire(&self) -> Result<Vec<u8>>;
    fn decode_wire(bytes: &[u8]) -> Result<Self>;
    fn decode_wire_with_file(bytes: &[u8], _file: super::VersionFile<'_>) -> Result<Self> {
        Self::decode_wire(bytes)
    }
}

macro_rules! scalar {
    ($domain:ty, $message:ident, $mode:ident) => {
        impl WireValue for $domain {
            fn encode_wire(&self) -> Result<Vec<u8>> { Ok(mpb::$message { value: scalar!(@value self, $mode) }.encode_to_vec()) }
            fn decode_wire(bytes: &[u8]) -> Result<Self> { Ok(decode_message::<mpb::$message>(bytes)?.value) }
        }
    };
    (@value $value:ident, copy) => { *$value };
    (@value $value:ident, clone) => { $value.clone() };
}
scalar!(u32, Uint32Value, copy);
scalar!(u64, Uint64Value, copy);
scalar!(String, StringValue, clone);
scalar!(Vec<u8>, BytesValue, clone);

impl WireValue for () {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(pb::Empty {}.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        decode_message::<pb::Empty>(bytes).map(|_| ())
    }
}
