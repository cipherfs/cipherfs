//! Reject ambiguous JSON member names before typed descriptor decoding.

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fmt;

struct UniqueValue;

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = UniqueValue;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value without repeated member names")
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue)
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue)
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue)
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue)
    }
    fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue)
    }
    fn visit_string<E: serde::de::Error>(self, _: String) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue)
    }
    fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue)
    }
    fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue)
    }
    fn visit_some<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        UniqueValue::deserialize(deserializer)
    }
    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut sequence: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        while sequence.next_element::<UniqueValue>()?.is_some() {}
        Ok(UniqueValue)
    }
    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut names = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !names.insert(name) {
                return Err(A::Error::custom("duplicate JSON member name"));
            }
            map.next_value::<UniqueValue>()?;
        }
        Ok(UniqueValue)
    }
}

/// Validate JSON syntax and reject duplicate object member names at every depth.
pub fn validate_unique_json(bytes: &[u8]) -> std::result::Result<(), serde_json::Error> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    UniqueValue::deserialize(&mut decoder)?;
    decoder.end()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_repeated_members_at_every_depth() {
        for json in [
            br#"{"x":1,"x":2}"#.as_slice(),
            br#"{"outer":[{"x":1,"x":2}]}"#,
            br#"{"x":1,"\u0078":2}"#,
        ] {
            assert!(validate_unique_json(json).is_err());
        }
        assert!(validate_unique_json(br#"{"x":[null,true,1,1.0,"text",{}]}"#).is_ok());
    }
}
