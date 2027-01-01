//! `cipherfs-store.json`, the fixed-name descriptor at the root of every store.
//!
//! Its name is lower case and never encoded, so a reader finds it before it
//! knows the store's object-name encoding. Automatic creation uses the default
//! path layout, so concurrent devices of one vault write identical bytes.

use crate::core::index::{VaultId, store_layout::StoreLayout};
use crate::core::{Error, ObjectNameEncoding, Result};

/// Fixed file or object name of the descriptor, at the store root.
pub const STORE_DESCRIPTOR_NAME: &str = "cipherfs-store.json";
/// Value of the descriptor's `format` field.
pub const STORE_DESCRIPTOR_FORMAT: &str = "cipherfs-store";
/// Descriptor version written and read by this implementation.
pub const STORE_DESCRIPTOR_VERSION: u32 = 1;
/// Largest descriptor a reader accepts.
pub const MAX_STORE_DESCRIPTOR_BYTES: usize = 65536;

/// The parsed descriptor of one store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreDescriptor {
    /// The vault whose objects the store holds.
    pub vault_id: VaultId,
    /// Encoding of the store's object names.
    pub name_encoding: ObjectNameEncoding,
    /// Number of sequence digits in a shard directory.
    pub sequence_shard_chars: u64,
    /// Number of hash characters in a checkpoint data shard directory.
    pub hash_shard_chars: u64,
}

#[derive(serde::Deserialize)]
struct Version1 {
    format: String,
    version: u64,
    vault_id: String,
    name_encoding: String,
    sequence_shard_chars: u64,
    hash_shard_chars: u64,
}

#[derive(serde::Deserialize)]
struct Header {
    format: Option<String>,
    version: Option<u64>,
}

impl StoreDescriptor {
    /// Construct a format-1 descriptor with the given vault and path layout.
    pub fn new(vault_id: VaultId, layout: StoreLayout) -> Self {
        Self {
            vault_id,
            name_encoding: ObjectNameEncoding::CURRENT,
            sequence_shard_chars: u64::from(layout.sequence_shard_digits()),
            hash_shard_chars: u64::from(layout.hash_shard_chars()),
        }
    }

    /// Canonical bytes: compact JSON with keys in this fixed order and one
    /// trailing line feed.
    pub fn to_bytes(&self) -> Vec<u8> {
        format!(
            "{{\"format\":\"{STORE_DESCRIPTOR_FORMAT}\",\"version\":{STORE_DESCRIPTOR_VERSION},\
             \"vault_id\":\"{}\",\"name_encoding\":\"{}\",\"sequence_shard_chars\":{},\"hash_shard_chars\":{}}}\n",
            self.vault_id,
            self.name_encoding.text_id(),
            self.sequence_shard_chars,
            self.hash_shard_chars
        )
        .into_bytes()
    }

    /// Parse and check a descriptor. Readers compare fields, not bytes; a
    /// different `format`, a version or encoding this implementation does
    /// not know is an explicit error. Members this version does not know are
    /// ignored. Object wire formats are declared by the objects themselves.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_STORE_DESCRIPTOR_BYTES {
            return Err(Error::Corrupted("Store descriptor is too large".into()));
        }
        crate::core::format::validate_unique_json(bytes).map_err(|_| {
            Error::Corrupted("Store descriptor has invalid or duplicate JSON members".into())
        })?;
        // Derived struct decoding also takes an array of the fields in order.
        let first = bytes.iter().find(|byte| !b" \t\r\n".contains(byte));
        if first != Some(&b'{') {
            return Err(Error::Corrupted(
                "Store descriptor is not a JSON object".into(),
            ));
        }
        let header: Header = serde_json::from_slice(bytes)
            .map_err(|_| Error::Corrupted("Store descriptor is not a JSON object".into()))?;
        if header.format.as_deref() != Some(STORE_DESCRIPTOR_FORMAT) {
            return Err(Error::Corrupted(
                "Store descriptor does not declare format cipherfs-store".into(),
            ));
        }
        match header.version {
            Some(version) if version == u64::from(STORE_DESCRIPTOR_VERSION) => {}
            Some(version) if version > u64::from(STORE_DESCRIPTOR_VERSION) => {
                return Err(Error::Unsupported(format!(
                    "Store descriptor version {version} is not supported; this version reads {STORE_DESCRIPTOR_VERSION}"
                )));
            }
            Some(_) => return Err(Error::Corrupted("Invalid store descriptor version".into())),
            None => return Err(Error::Corrupted("Store descriptor has no version".into())),
        }
        let fields: Version1 = serde_json::from_slice(bytes)
            .map_err(|_| Error::Corrupted("Store descriptor fields are invalid".into()))?;
        debug_assert_eq!(fields.format, STORE_DESCRIPTOR_FORMAT);
        debug_assert_eq!(fields.version, u64::from(STORE_DESCRIPTOR_VERSION));
        let name_encoding = ObjectNameEncoding::from_text_id(&fields.name_encoding)?;
        let vault_id = fields
            .vault_id
            .parse()
            .map_err(|_| Error::Corrupted("Store descriptor vault ID is invalid".into()))?;
        if StoreLayout::new(fields.sequence_shard_chars, fields.hash_shard_chars).is_none() {
            return Err(Error::Unsupported(
                "Store path parameters are not supported by this version".into(),
            ));
        }
        Ok(Self {
            vault_id,
            name_encoding,
            sequence_shard_chars: fields.sequence_shard_chars,
            hash_shard_chars: fields.hash_shard_chars,
        })
    }

    /// Path layout selected by this descriptor.
    #[allow(clippy::expect_used)] // Parsing and construction validate these widths.
    pub fn layout(&self) -> StoreLayout {
        StoreLayout::new(self.sequence_shard_chars, self.hash_shard_chars)
            .expect("parsed or constructed store layout")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_canonical_and_round_trip() -> Result<()> {
        let descriptor = StoreDescriptor::new(VaultId([0; 16]), Default::default());
        assert_eq!(
            String::from_utf8(descriptor.to_bytes()).ok().as_deref(),
            Some(
                "{\"format\":\"cipherfs-store\",\"version\":1,\"vault_id\":\"00000000000000000000000000\",\"name_encoding\":\"base32-crockford\",\"sequence_shard_chars\":13,\"hash_shard_chars\":1}\n"
            )
        );
        assert_eq!(StoreDescriptor::parse(&descriptor.to_bytes())?, descriptor);
        // Whitespace and key order do not matter to readers.
        let spaced = br#"{ "name_encoding": "base32-crockford",
            "vault_id": "00000000000000000000000000", "version": 1, "format": "cipherfs-store", "sequence_shard_chars": 13, "hash_shard_chars": 1 }"#;
        assert_eq!(StoreDescriptor::parse(spaced)?, descriptor);
        Ok(())
    }

    #[test]
    fn supported_path_parameters_round_trip_and_outside_ranges_refuse() -> Result<()> {
        for (digits, chars) in [(12, 0), (14, 2), (15, 1)] {
            let layout = StoreLayout::new(digits, chars).unwrap();
            let descriptor = StoreDescriptor::new(VaultId([9; 16]), layout);
            assert_eq!(descriptor.layout(), layout);
            assert_eq!(StoreDescriptor::parse(&descriptor.to_bytes())?, descriptor);
        }
        Ok(())
    }

    #[test]
    fn unknown_versions_encodings_and_formats_are_explicit_errors() {
        let good = String::from_utf8(
            StoreDescriptor::new(VaultId([1; 16]), Default::default()).to_bytes(),
        )
        .unwrap_or_default();
        let unsupported = [
            good.replace("\"version\":1", "\"version\":2"),
            good.replace("base32-crockford", "base58"),
            good.replace("\"sequence_shard_chars\":13", "\"sequence_shard_chars\":11"),
            good.replace("\"hash_shard_chars\":1", "\"hash_shard_chars\":3"),
        ];
        for text in unsupported {
            assert!(
                matches!(
                    StoreDescriptor::parse(text.as_bytes()),
                    Err(Error::Unsupported(_))
                ),
                "{text}"
            );
        }
        let corrupted = [
            good.replace("\"version\":1", "\"version\":0"),
            String::new(),
            "[]".to_owned(),
            good.replace("cipherfs-store", "other"),
            good.replace("\"version\":1,", ""),
            good.replace("\"sequence_shard_chars\":13,", ""),
            good.replace(",\"hash_shard_chars\":1", ""),
            good.replace(
                &VaultId([1; 16]).to_string(),
                &VaultId([1; 16]).to_string().to_uppercase(),
            ),
            " ".repeat(MAX_STORE_DESCRIPTOR_BYTES + 1),
        ];
        for text in corrupted {
            assert!(
                matches!(
                    StoreDescriptor::parse(text.as_bytes()),
                    Err(Error::Corrupted(_))
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn unknown_members_are_ignored() -> Result<()> {
        let descriptor = StoreDescriptor::new(VaultId([1; 16]), Default::default());
        let good = String::from_utf8(descriptor.to_bytes()).unwrap_or_default();
        let text = good.replace(
            "\"version\":1",
            "\"version\":1,\"extra\":true,\"later\":{\"a\":[1,\"x\",null]}",
        );
        assert_ne!(text, good);
        assert_eq!(StoreDescriptor::parse(text.as_bytes())?, descriptor);
        Ok(())
    }

    #[test]
    fn descriptor_bound_and_repeated_unknown_members() {
        let good = String::from_utf8(
            StoreDescriptor::new(VaultId([1; 16]), Default::default()).to_bytes(),
        )
        .unwrap();
        let prefix = good.trim_end().strip_suffix('}').unwrap().to_owned() + ",\"padding\":\"";
        let suffix = "\"}";
        let exact = format!(
            "{prefix}{}{suffix}",
            "x".repeat(MAX_STORE_DESCRIPTOR_BYTES - prefix.len() - suffix.len())
        );
        assert_eq!(exact.len(), MAX_STORE_DESCRIPTOR_BYTES);
        assert!(StoreDescriptor::parse(exact.as_bytes()).is_ok());
        assert!(matches!(
            StoreDescriptor::parse(
                format!(
                    "{prefix}{}{suffix}",
                    "x".repeat(MAX_STORE_DESCRIPTOR_BYTES + 1 - prefix.len() - suffix.len())
                )
                .as_bytes()
            ),
            Err(Error::Corrupted(_))
        ));
        let repeated = good.replace("\"version\":1", "\"version\":1,\"extra\":0,\"extra\":1");
        assert!(matches!(
            StoreDescriptor::parse(repeated.as_bytes()),
            Err(Error::Corrupted(_))
        ));
    }

    #[test]
    fn a_repeated_known_member_is_rejected() {
        let good = String::from_utf8(
            StoreDescriptor::new(VaultId([1; 16]), Default::default()).to_bytes(),
        )
        .unwrap_or_default();
        let text = good.replace("\"version\":1", "\"version\":1,\"version\":1");
        assert_ne!(text, good);
        assert!(matches!(
            StoreDescriptor::parse(text.as_bytes()),
            Err(Error::Corrupted(_))
        ));
    }

    fn canonical() -> String {
        String::from_utf8_lossy(
            &StoreDescriptor::new(VaultId([1; 16]), Default::default()).to_bytes(),
        )
        .into_owned()
    }

    fn assert_corrupted(bytes: &[u8]) {
        let parsed = StoreDescriptor::parse(bytes);
        assert!(
            matches!(parsed, Err(Error::Corrupted(_))),
            "{:?}: {parsed:?}",
            String::from_utf8_lossy(bytes)
        );
    }

    #[test]
    fn an_array_is_not_a_descriptor() {
        let id = VaultId([1; 16]);
        for text in [
            format!(r#"["cipherfs-store",1,"{id}","base32-crockford",13,1]"#),
            r#"["cipherfs-store",1]"#.to_owned(),
            r#"["cipherfs-store",2]"#.to_owned(),
            " \t\r\n[\"cipherfs-store\",2]".to_owned(),
        ] {
            assert_corrupted(text.as_bytes());
        }
    }

    #[test]
    fn a_version_that_is_not_an_integer_is_damage() {
        let good = canonical();
        for version in [
            "1.0", "2.0", "1.5", "1e0", "\"1\"", "\"2\"", "-1", "true", "null",
        ] {
            let text = good.replace("\"version\":1", &format!("\"version\":{version}"));
            assert_ne!(text, good);
            assert_corrupted(text.as_bytes());
        }
    }

    #[test]
    fn a_byte_order_mark_is_damage() {
        assert_corrupted(format!("\u{feff}{}", canonical()).as_bytes());
    }

    #[test]
    fn repeated_members_inside_unknown_members_are_damage() {
        let good = canonical();
        for value in [r#"{"a":1,"a":2}"#, r#"[[{"b":{"a":1,"a":1}}]]"#] {
            let text = good.replace("\"version\":1", &format!("\"version\":1,\"extra\":{value}"));
            assert_ne!(text, good);
            assert_corrupted(text.as_bytes());
        }
    }

    #[test]
    fn unknown_member_nesting_has_a_fixed_bound() {
        // Levels count the arrays or objects forming the unknown member's
        // value; the descriptor object around them is not counted.
        const LEVELS: usize = 126;
        let good = canonical();
        for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
            let nested = |levels: usize| {
                let value = format!("{}0{}", open.repeat(levels), close.repeat(levels));
                good.replace("\"version\":1", &format!("\"version\":1,\"extra\":{value}"))
            };
            assert!(StoreDescriptor::parse(nested(LEVELS).as_bytes()).is_ok());
            assert_corrupted(nested(LEVELS + 1).as_bytes());
        }
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn newer_descriptor_versions_are_unsupported() {
        let descriptor = StoreDescriptor::new(VaultId([1; 16]), Default::default());
        let supported = String::from_utf8_lossy(&descriptor.to_bytes()).into_owned();
        let newer = supported.replace("\"version\":1", "\"version\":2");
        assert!(matches!(
            StoreDescriptor::parse(newer.as_bytes()),
            Err(Error::Unsupported(_))
        ));
        let stale = supported.replace("\"version\":1", "\"version\":1,\"wire_format\":2");
        assert_eq!(
            StoreDescriptor::parse(stale.as_bytes()).ok(),
            Some(descriptor)
        );
    }
}
