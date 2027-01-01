//! Non-secret references persisted separately from external secret material.
use crate::core::wire::{WireValue, decode_message, metadata_generated::LocalCredentialReference};
use crate::core::{Error, Result};
use prost::Message;
use serde::{Deserialize, Serialize};

/// A configured resolver and an exact lookup name. This type contains no secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialReference {
    /// Public source identity in the owner's configuration.
    pub source: String,
    /// Exact lookup name interpreted by that source.
    pub name: String,
}
impl std::fmt::Debug for CredentialReference {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialReference")
            .finish_non_exhaustive()
    }
}
impl CredentialReference {
    /// Reject ambiguous identifiers before resolving or persisting a reference.
    pub fn validate(&self) -> Result<()> {
        let invalid = || Error::InvalidConfig("Invalid credential reference".into());
        if self.source.is_empty()
            || self.source.len() > 64
            || !self
                .source
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(invalid());
        }
        if self.name.is_empty()
            || self.name.len() > 255
            || matches!(self.name.as_str(), "." | "..")
            || self
                .name
                .bytes()
                .any(|byte| byte.is_ascii_control() || b"/\\:*?\"<>|".contains(&byte))
        {
            return Err(invalid());
        }
        Ok(())
    }
}
impl WireValue for CredentialReference {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(LocalCredentialReference {
            source: self.source.clone(),
            name: self.name.clone(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let row = decode_message::<LocalCredentialReference>(bytes)?;
        let reference = Self {
            source: row.source,
            name: row.name,
        };
        reference
            .validate()
            .map_err(|_| Error::Corrupted("Invalid credential reference record".into()))?;
        Ok(reference)
    }
}
