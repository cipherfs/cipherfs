//! Immutable original-body carriers; Debug never exposes their plaintext.

use std::fmt;

use prost::Message;
use serde::{Deserialize, Serialize};

use super::{decode_message, generated, required};
use crate::core::crypto::{
    AlgorithmFamily, AlgorithmScope, DeviceKey, Digest, HashAlgorithm, PublicKey,
    PublicKeyAlgorithm, Signature, SignatureAlgorithm, verify_device_signature,
};
use crate::core::{Error, Result};

/// An immutable original preimage, also used for raw authenticated record bodies.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashedBytes {
    body: Vec<u8>,
}

impl HashedBytes {
    /// Retain an already encoded body without interpreting or re-encoding it.
    pub fn new(body: Vec<u8>) -> Self {
        Self { body }
    }

    /// Borrow the original bytes without allowing mutation.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub(in crate::core) fn into_body(self) -> Vec<u8> {
        self.body
    }

    /// Derive the current BLAKE3 identity using the caller's existing domain label.
    pub fn derive_blake3(&self, label: &str) -> Result<Digest> {
        super::primitives::ensure_usable(
            AlgorithmFamily::Hash,
            HashAlgorithm::Blake3.id(),
            AlgorithmScope::IdentityHash,
        )?;
        Digest::new(
            HashAlgorithm::Blake3,
            &blake3::derive_key(label, &self.body),
        )
    }

    /// Verify the original preimage; registered SHA values are not executable here.
    pub fn verify_blake3(&self, expected: &Digest, label: &str) -> Result<()> {
        super::primitives::ensure_usable(
            AlgorithmFamily::Hash,
            expected.algorithm().id(),
            AlgorithmScope::IdentityHash,
        )?;
        if self.derive_blake3(label)? != *expected {
            return Err(Error::Corrupted("Original body identity mismatch".into()));
        }
        Ok(())
    }
}

impl fmt::Debug for HashedBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HashedBytes")
            .field("body_length_bytes", &self.body.len())
            .finish()
    }
}

/// Domain-separated message signed by [`SignedBytes`]: `domain ‖ 0x00 ‖ body`.
pub(crate) fn domain_signed_message(domain: &str, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain.len() + 1 + body.len());
    message.extend_from_slice(domain.as_bytes());
    message.push(0);
    message.extend_from_slice(body);
    message
}

/// An immutable original signed body. Signature validity does not grant authority.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct SignedBytes {
    body: Vec<u8>,
    signature: Signature,
    signer: PublicKey,
}

impl SignedBytes {
    /// Check the domain-separated signature (`domain ‖ 0x00 ‖ body`) without
    /// assigning trusted authority to its signer.
    pub fn from_parts_with_domain(
        domain: &str,
        body: Vec<u8>,
        signature: Signature,
        signer: PublicKey,
    ) -> Result<Self> {
        let value = Self {
            body,
            signature,
            signer,
        };
        value.verify_signature_with_domain(domain)?;
        Ok(value)
    }

    /// Sign an already encoded body under `domain ‖ 0x00 ‖ body` with a device identity.
    pub fn sign_with_domain(domain: &str, body: Vec<u8>, key: &DeviceKey) -> Result<Self> {
        let message = domain_signed_message(domain, &body);
        let signature = Signature::new(SignatureAlgorithm::Ed25519, &key.sign(&message))?;
        let signer = PublicKey::new(PublicKeyAlgorithm::Ed25519, &key.device_id().0)?;
        Self::from_parts_with_domain(domain, body, signature, signer)
    }

    /// Borrow the original signed bytes without allowing mutation.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Borrow the registered signature value.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Borrow the public signer, which the caller must match against trusted context.
    pub fn signer(&self) -> &PublicKey {
        &self.signer
    }

    /// Authenticate only `domain ‖ 0x00 ‖ body`; callers separately authorize the signer.
    pub fn verify_signature_with_domain(&self, domain: &str) -> Result<()> {
        super::primitives::ensure_usable(
            AlgorithmFamily::Signature,
            self.signature.algorithm().id(),
            AlgorithmScope::Signature,
        )?;
        super::primitives::ensure_usable(
            AlgorithmFamily::PublicKey,
            self.signer.algorithm().id(),
            AlgorithmScope::Signature,
        )?;
        let device = crate::core::index::DeviceId(crate::core::helpers::try_bytes_into(
            self.signer.as_bytes(),
        )?);
        let signature = crate::core::helpers::try_bytes_into(self.signature.as_bytes())?;
        let message = domain_signed_message(domain, &self.body);
        verify_device_signature(&device, &message, &signature)
    }

    /// Build the protobuf carrier without modifying its original body.
    pub fn to_protobuf(&self) -> generated::SignedBytes {
        generated::SignedBytes {
            body: self.body.clone(),
            signature: Some((&self.signature).into()),
            signer_public_key: Some((&self.signer).into()),
        }
    }

    /// Authenticate the provided signer's original bytes under `domain` before decoding any body projection.
    pub fn from_protobuf_with_domain(domain: &str, value: generated::SignedBytes) -> Result<Self> {
        let signature = Signature::try_from(&required(value.signature, "signed signature")?)?;
        let signer = PublicKey::try_from(&required(value.signer_public_key, "signed signer")?)?;
        Self::from_parts_with_domain(domain, value.body, signature, signer)
    }

    /// Encode the carrier, retaining the original signed body.
    pub fn encode_protobuf(&self) -> Vec<u8> {
        self.to_protobuf().encode_to_vec()
    }

    /// Decode a bounded carrier and verify its signature under `domain`, without granting authority.
    pub fn decode_protobuf_with_domain(domain: &str, bytes: &[u8]) -> Result<Self> {
        Self::from_protobuf_with_domain(domain, decode_message(bytes)?)
    }
}

impl fmt::Debug for SignedBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignedBytes")
            .field("body_length_bytes", &self.body.len())
            .field("signature_algorithm", &self.signature.algorithm())
            .field("signer", &self.signer)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_body_bytes_remain_signed_and_debug_redacts_plaintext() -> Result<()> {
        let key = DeviceKey::from_seed(&[7; 32])?;
        let domain = "test-domain-v1";
        let raw = b"synthetic private/path\x98\x06\x01".to_vec();
        let signed = SignedBytes::sign_with_domain(domain, raw.clone(), &key)?;
        let stored = signed.encode_protobuf();
        let reopened = SignedBytes::decode_protobuf_with_domain(domain, &stored)?;
        assert_eq!(reopened.body(), raw);
        assert_eq!(
            SignedBytes::decode_protobuf_with_domain(domain, &signed.encode_protobuf())?,
            signed
        );
        assert!(SignedBytes::decode_protobuf_with_domain("other domain", &stored).is_err());
        assert!(!format!("{signed:?}").contains("private/path"));
        let mut changed = signed.to_protobuf();
        changed.body[0] ^= 1;
        assert!(SignedBytes::from_protobuf_with_domain(domain, changed).is_err());
        let hashed = HashedBytes::new(raw);
        assert!(!format!("{hashed:?}").contains("private/path"));
        let sha =
            crate::core::wire::index::digest_from_proto(&crate::core::wire::generated::Digest {
                algorithm: 2,
                value: vec![0; 32],
            });
        assert!(sha.is_err());
        Ok(())
    }
}
