//! Content types and open key-value attributes of entries (`FORMAT.md` section 6.9).
//!
//! The format fixes only the carrier: a required content type and sorted
//! attribute lists, validated here for every record. Which type and which
//! `cipherfs.*` values a writer derives from content bytes is writer policy,
//! implemented in [`analysis`] and applied by every content write.

pub mod analysis;
mod exif;

use crate::core::{Error, Result};
use serde::{Deserialize, Serialize};

pub use analysis::{Analysis, HEAD_WINDOW_BYTES, Preview, analyze, image_dimensions, preview_of};

/// Longest content type, in bytes.
pub const MAX_CONTENT_TYPE_BYTES: usize = 255;
/// Longest attribute key, in bytes.
pub const MAX_ATTRIBUTE_KEY_BYTES: usize = 255;
/// Reader maximum for key and value bytes of one attribute list.
pub const READER_MAX_ATTRIBUTES_BYTES: usize = 65_536;
/// Writer default maximum for key and value bytes of one attribute list.
pub const WRITER_DEFAULT_MAX_ATTRIBUTES_BYTES: usize = 4_096;
/// Writer default limit alias (kept for existing callers and analysis budget).
pub const MAX_ATTRIBUTES_BYTES: usize = WRITER_DEFAULT_MAX_ATTRIBUTES_BYTES;
/// Namespace reserved for attributes this specification defines.
pub const RESERVED_NAMESPACE: &str = "cipherfs";
/// Content type of a file without a recognized signature.
pub const OCTET_STREAM: &str = "application/octet-stream";
/// Image width in pixels, a decimal string.
pub const IMAGE_WIDTH: &str = "cipherfs.image.width";
/// Image height in pixels, a decimal string.
pub const IMAGE_HEIGHT: &str = "cipherfs.image.height";
/// `<offset>,<length>,<content-type>` of an embedded preview image.
pub const PREVIEW: &str = "cipherfs.preview";

/// Where a content write takes the entry's content type from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ContentType {
    /// Recognize the file signature; anything else is
    /// `application/octet-stream`. Writes through a mount use this.
    #[default]
    Detect,
    /// The type the caller declares, stored as given.
    Given(String),
}

impl ContentType {
    /// Reject a declared type that is not a valid content type.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Detect => Ok(()),
            Self::Given(content_type) => validate_content_type(content_type).map_err(|_| {
                Error::InvalidConfig(
                    "A content type is a lowercase type/subtype without parameters".into(),
                )
            }),
        }
    }
}

/// One open attribute of an entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribute {
    /// UTF-8, 1 to 255 bytes, with at least one dot.
    pub key: String,
    /// Opaque bytes; JSON carries them as standard base64.
    #[serde(rename = "value_base64", with = "base64_bytes")]
    pub value: Vec<u8>,
}

impl Attribute {
    /// A new attribute; validate lists with [`validate_attributes`].
    pub fn new(key: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }

    /// The value as standard base64, as JSON carries it.
    pub fn value_base64(&self) -> String {
        base64_bytes::encode(&self.value)
    }

    /// Decode a value given as standard base64.
    pub fn decode_value(text: &str) -> Result<Vec<u8>> {
        base64_bytes::decode(text)
    }

    /// The text before the first dot, which names the owner of the key.
    pub fn namespace(&self) -> &str {
        namespace(&self.key)
    }
}

/// The text before the first dot of `key`.
pub fn namespace(key: &str) -> &str {
    key.split_once('.').map_or(key, |(namespace, _)| namespace)
}

/// Whether `key` is in the namespace reserved for writer-derived attributes.
pub fn is_reserved(key: &str) -> bool {
    namespace(key) == RESERVED_NAMESPACE
}

mod base64_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn encode(value: &[u8]) -> String {
        STANDARD.encode(value)
    }

    pub fn decode(text: &str) -> crate::core::Result<Vec<u8>> {
        STANDARD.decode(text).map_err(|_| {
            crate::core::Error::InvalidConfig("An attribute value is not base64".into())
        })
    }

    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

/// Check one key: 1 to 255 bytes of UTF-8 with at least one dot.
pub fn validate_attribute_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > MAX_ATTRIBUTE_KEY_BYTES || !key.contains('.') {
        return Err(Error::Corrupted("Invalid attribute key".into()));
    }
    Ok(())
}

/// Check an attribute list against the reader limit: valid keys sorted by key
/// bytes without duplicates, and at most `READER_MAX_ATTRIBUTES_BYTES` key and
/// value bytes in total.
pub fn validate_attributes(attributes: &[Attribute]) -> Result<()> {
    validate_attributes_with_limit(attributes, READER_MAX_ATTRIBUTES_BYTES)
}

/// Check an attribute list against the writer default limit (`4,096` bytes).
pub fn validate_attributes_for_write(attributes: &[Attribute]) -> Result<()> {
    validate_attributes_with_limit(attributes, WRITER_DEFAULT_MAX_ATTRIBUTES_BYTES)
}

fn validate_attributes_with_limit(attributes: &[Attribute], max_bytes: usize) -> Result<()> {
    let mut total = 0usize;
    let mut previous: Option<&str> = None;
    for attribute in attributes {
        validate_attribute_key(&attribute.key)?;
        if previous.is_some_and(|previous| previous.as_bytes() >= attribute.key.as_bytes()) {
            return Err(Error::Corrupted(
                "Attributes are not sorted by unique key".into(),
            ));
        }
        previous = Some(&attribute.key);
        total = total.saturating_add(attribute.key.len() + attribute.value.len());
    }
    if total > max_bytes {
        return Err(Error::Corrupted(format!(
            "Attributes exceed {max_bytes} bytes"
        )));
    }
    Ok(())
}

/// Check a content type: lowercase `type/subtype` without parameters, at most
/// 255 bytes. Each part starts with a letter or digit and continues with
/// letters, digits and `!#$&-^_.+`.
pub fn validate_content_type(content_type: &str) -> Result<()> {
    let valid_part = |part: &str| {
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
            && bytes.all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$&-^_.+".contains(&byte)
            })
    };
    let valid = content_type.len() <= MAX_CONTENT_TYPE_BYTES
        && content_type
            .split_once('/')
            .is_some_and(|(kind, subtype)| valid_part(kind) && valid_part(subtype));
    if valid {
        Ok(())
    } else {
        Err(Error::Corrupted("Invalid content type".into()))
    }
}

/// Insert or replace `key`, keeping the list sorted.
pub fn set_attribute(attributes: &mut Vec<Attribute>, key: &str, value: Vec<u8>) {
    match attributes.binary_search_by(|existing| existing.key.as_bytes().cmp(key.as_bytes())) {
        Ok(index) => attributes[index].value = value,
        Err(index) => attributes.insert(index, Attribute::new(key, value)),
    }
}

/// Remove `key`; whether it was present.
pub fn remove_attribute(attributes: &mut Vec<Attribute>, key: &str) -> bool {
    match attributes.binary_search_by(|existing| existing.key.as_bytes().cmp(key.as_bytes())) {
        Ok(index) => {
            attributes.remove(index);
            true
        }
        Err(_) => false,
    }
}

/// The value of `key`.
pub fn get_attribute<'a>(attributes: &'a [Attribute], key: &str) -> Option<&'a [u8]> {
    attributes
        .binary_search_by(|existing| existing.key.as_bytes().cmp(key.as_bytes()))
        .ok()
        .map(|index| attributes[index].value.as_slice())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn content_types_are_lowercase_type_slash_subtype() {
        for valid in [
            "text/plain",
            "image/jpeg",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/octet-stream",
            "image/svg+xml",
        ] {
            validate_content_type(valid).unwrap();
        }
        for invalid in [
            "",
            "text",
            "text/",
            "/plain",
            "Text/plain",
            "text/plain; charset=utf-8",
            "text/plain/extra",
            "text /plain",
            "text/pl ain",
            "-text/plain",
        ] {
            assert!(validate_content_type(invalid).is_err(), "{invalid}");
        }
        let long = format!("text/{}", "a".repeat(251));
        validate_content_type(&long[..255]).unwrap();
        assert!(validate_content_type(&format!("{long}a")).is_err());
    }

    #[test]
    fn attribute_lists_are_sorted_unique_and_bounded() {
        let ok = vec![
            Attribute::new("a.b", *b"1"),
            Attribute::new("a.c", Vec::new()),
            Attribute::new("b.z", vec![0xff, 0x00]),
        ];
        validate_attributes(&ok).unwrap();
        let unsorted = vec![Attribute::new("b.z", *b"1"), Attribute::new("a.b", *b"1")];
        assert!(validate_attributes(&unsorted).is_err());
        let duplicate = vec![Attribute::new("a.b", *b"1"), Attribute::new("a.b", *b"2")];
        assert!(validate_attributes(&duplicate).is_err());
        assert!(validate_attributes(&[Attribute::new("nodot", *b"1")]).is_err());
        assert!(validate_attributes(&[Attribute::new("", *b"1")]).is_err());
        let long_key = format!("a.{}", "k".repeat(254));
        assert!(validate_attributes(&[Attribute::new(long_key, *b"1")]).is_err());
        let writer_exact = vec![Attribute::new(
            "a.b",
            vec![0; WRITER_DEFAULT_MAX_ATTRIBUTES_BYTES - 3],
        )];
        validate_attributes_for_write(&writer_exact).unwrap();
        let writer_over = vec![Attribute::new(
            "a.b",
            vec![0; WRITER_DEFAULT_MAX_ATTRIBUTES_BYTES - 2],
        )];
        assert!(validate_attributes_for_write(&writer_over).is_err());
        validate_attributes(&writer_over).unwrap();
        let reader_exact = vec![Attribute::new(
            "a.b",
            vec![0; READER_MAX_ATTRIBUTES_BYTES - 3],
        )];
        validate_attributes(&reader_exact).unwrap();
        let reader_over = vec![Attribute::new(
            "a.b",
            vec![0; READER_MAX_ATTRIBUTES_BYTES - 2],
        )];
        assert!(validate_attributes(&reader_over).is_err());
    }

    #[test]
    fn list_helpers_keep_the_list_sorted() {
        let mut list = Vec::new();
        set_attribute(&mut list, "m.x", b"1".to_vec());
        set_attribute(&mut list, "a.x", b"2".to_vec());
        set_attribute(&mut list, "z.x", b"3".to_vec());
        set_attribute(&mut list, "m.x", b"4".to_vec());
        validate_attributes(&list).unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(get_attribute(&list, "m.x"), Some(&b"4"[..]));
        assert!(remove_attribute(&mut list, "m.x"));
        assert!(!remove_attribute(&mut list, "m.x"));
        assert_eq!(get_attribute(&list, "m.x"), None);
        assert!(is_reserved("cipherfs.image.width"));
        assert!(!is_reserved("cipherfsx.a"));
    }

    #[test]
    fn json_carries_values_as_base64() {
        let attribute = Attribute::new("a.b", vec![0xff, 0x00, 0x01]);
        let json = serde_json::to_string(&attribute).unwrap();
        assert_eq!(json, r#"{"key":"a.b","value_base64":"/wAB"}"#);
        assert_eq!(serde_json::from_str::<Attribute>(&json).unwrap(), attribute);
    }
}
