//! Registered algorithm identifiers and their currently implemented uses.
//!
//! Registration permits an algorithm-tagged value to be parsed; it does not
//! enable a cryptographic operation. Callers check the intended scope and supply
//! the current time explicitly before using an entry.

use super::{EncryptionAlgorithm, HashAlgorithm};
use crate::core::{Error, Result};

macro_rules! algorithm_enum {
    ($(#[$meta:meta])* $name:ident, $family:literal, {
        $($(#[$variant_meta:meta])* $variant:ident = $id:literal => $text:literal),+ $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u32)]
        pub enum $name {
            $($(#[$variant_meta])* $variant = $id),+
        }

        impl $name {
            /// Return the registered numeric identifier.
            pub const fn id(self) -> u32 {
                self as u32
            }

            /// Return the canonical, case-sensitive text identifier.
            pub const fn text_id(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }
        }

        impl TryFrom<u32> for $name {
            type Error = Error;

            fn try_from(value: u32) -> Result<Self> {
                match value {
                    $($id => Ok(Self::$variant)),+,
                    _ => Err(unknown_algorithm($family, value)),
                }
            }
        }
    };
}

algorithm_enum! {
    /// Registered signature algorithms, separate from public-key algorithms.
    SignatureAlgorithm, "signature", {
        /// Ed25519 with a 64-byte signature.
        Ed25519 = 1 => "ed25519",
    }
}

algorithm_enum! {
    /// Registered public-key algorithms, separate from signature algorithms.
    PublicKeyAlgorithm, "public key", {
        /// Ed25519 with a 32-byte public key.
        Ed25519 = 1 => "ed25519",
        /// X-Wing with a 1,216-byte recipient public key.
        XWing = 2 => "x-wing",
    }
}

algorithm_enum! {
    /// Registered password key-derivation algorithms.
    KdfAlgorithm, "KDF", {
        /// Argon2id, using the existing parameter and wrapping implementation.
        Argon2id = 1 => "argon2id",
    }
}

algorithm_enum! {
    /// Registered identifiers for the existing chunking strategies.
    ChunkingAlgorithm, "chunking", {
        /// FastCDC 2020 with the existing chunk-size configuration.
        FastCdc2020 = 1 => "fastcdc-2020",
        /// Fixed-size chunks with the existing chunk-size configuration.
        Fixed = 2 => "fixed",
    }
}

algorithm_enum! {
    /// Registered text encodings of IDs and object names. A store declares its
    /// encoding in `cipherfs-store.json`; readers reject an unknown one.
    ObjectNameEncoding, "object-name encoding", {
        /// Lower-case Crockford base32, RFC 4648 bit order, no padding.
        Base32Crockford = 1 => "base32-crockford",
    }
}

impl ObjectNameEncoding {
    /// The encoding written by this version.
    pub const CURRENT: Self = Self::Base32Crockford;

    /// Parse a registered text identifier exactly.
    pub fn from_text_id(text: &str) -> Result<Self> {
        match text {
            "base32-crockford" => Ok(Self::Base32Crockford),
            _ => Err(Error::Unsupported(
                "Unknown object-name encoding; this version supports base32-crockford".into(),
            )),
        }
    }
}

impl Default for ObjectNameEncoding {
    fn default() -> Self {
        Self::CURRENT
    }
}

impl std::fmt::Display for ObjectNameEncoding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.text_id())
    }
}

impl std::str::FromStr for ObjectNameEncoding {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::from_text_id(text)
    }
}

impl serde::Serialize for ObjectNameEncoding {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.text_id())
    }
}

impl<'de> serde::Deserialize<'de> for ObjectNameEncoding {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_text_id(&text).map_err(serde::de::Error::custom)
    }
}

impl HashAlgorithm {
    /// Return the registered numeric identifier without changing the existing ID.
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Return the canonical, case-sensitive digest prefix.
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Blake3 => "b3",
        }
    }
}

impl TryFrom<u32> for HashAlgorithm {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self> {
        match value {
            1 => Ok(Self::Blake3),
            _ => Err(unknown_algorithm("hash", value)),
        }
    }
}

impl EncryptionAlgorithm {
    /// Return the registered numeric identifier without changing the existing ID.
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Return the canonical, case-sensitive AEAD text identifier.
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "xchacha20poly1305",
        }
    }
}

impl TryFrom<u32> for EncryptionAlgorithm {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self> {
        match value {
            1 => Ok(Self::XChaCha20Poly1305),
            _ => Err(unknown_algorithm("AEAD", value)),
        }
    }
}

/// Return the required signature length in bytes.
pub const fn signature_algorithm_length(algorithm: SignatureAlgorithm) -> usize {
    match algorithm {
        SignatureAlgorithm::Ed25519 => 64,
    }
}

/// Return the required public-key length in bytes.
pub const fn public_key_algorithm_length(algorithm: PublicKeyAlgorithm) -> usize {
    match algorithm {
        PublicKeyAlgorithm::Ed25519 => 32,
        PublicKeyAlgorithm::XWing => super::hybrid_kem::RECIPIENT_KEY_BYTES,
    }
}

/// Namespace in which a numeric algorithm identifier is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlgorithmFamily {
    /// Content and authenticated identity digests.
    Hash,
    /// Digital signatures.
    Signature,
    /// Signature verification and key-agreement public keys.
    PublicKey,
    /// Password key derivation.
    Kdf,
    /// Authenticated encryption.
    Aead,
    /// Content chunk boundaries.
    Chunking,
    /// Text encoding of IDs and store object names.
    ObjectNameEncoding,
    /// Sealing of a content unit's stored copy (FORMAT 6.8).
    ContentScheme,
}

impl AlgorithmFamily {
    /// Return the registry namespace's text identifier.
    pub const fn text_id(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::Signature => "signature",
            Self::PublicKey => "public-key",
            Self::Kdf => "kdf",
            Self::Aead => "aead",
            Self::Chunking => "chunking",
            Self::ObjectNameEncoding => "object-name-encoding",
            Self::ContentScheme => "content-scheme",
        }
    }
}

/// A cryptographic use implemented by the current code, independent of parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlgorithmScope {
    /// Content digest calculation and verification.
    ContentHash,
    /// Authenticated record and object identity derivation.
    IdentityHash,
    /// Signature generation or verification, including its public key.
    Signature,
    /// X-Wing key encapsulation for sealed boxes.
    KeyAgreement,
    /// Password-based key derivation using existing Argon2id parameters.
    PasswordKdf,
    /// Encryption and decryption of V4 file content.
    ContentAead,
    /// Encryption and decryption of index segments and snapshots.
    IndexAead,
    /// Existing encrypted local database values and key wrapping.
    LocalAead,
    /// Authenticated encryption inside a sealed box.
    SealedBoxAead,
    /// Existing content chunking strategies.
    Chunking,
    /// Text of IDs and object names in stores and public JSON.
    ObjectNames,
}

/// Published registry lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmStatus {
    /// Available for implemented scopes.
    Active,
    /// Discouraged and still available for implemented scopes.
    Deprecated,
}

/// Registration metadata, including the scope of current implementation support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmInfo {
    /// Namespace of the registered numeric ID.
    pub family: AlgorithmFamily,
    /// Registered numeric ID; zero is never registered.
    pub id: u32,
    /// Canonical, case-sensitive text identifier.
    pub text_id: &'static str,
    /// Published lifecycle status.
    pub status: AlgorithmStatus,
    /// Uses implemented by the current code; an empty slice permits parsing only.
    pub supported_scopes: &'static [AlgorithmScope],
}

impl AlgorithmInfo {
    /// Check the registered identity and implementation support for this purpose.
    pub fn ensure_usable(&self, scope: AlgorithmScope) -> Result<()> {
        let canonical = algorithm_info(self.family, self.id)?;
        if self.text_id != canonical.text_id {
            return Err(Error::Corrupted(format!(
                "Algorithm {}/{} text identifier does not match its registration",
                self.family.text_id(),
                self.id
            )));
        }
        if !canonical.supported_scopes.contains(&scope) || !self.supported_scopes.contains(&scope) {
            return Err(Error::Unsupported(format!(
                "Algorithm {}/{} is not implemented for {:?}",
                self.family.text_id(),
                self.text_id,
                scope
            )));
        }
        Ok(())
    }
}

const HASH_SCOPES: &[AlgorithmScope] = &[AlgorithmScope::ContentHash, AlgorithmScope::IdentityHash];
const SIGNATURE_SCOPES: &[AlgorithmScope] = &[AlgorithmScope::Signature];
const KEY_AGREEMENT_SCOPES: &[AlgorithmScope] = &[AlgorithmScope::KeyAgreement];
const KDF_SCOPES: &[AlgorithmScope] = &[AlgorithmScope::PasswordKdf];
const XCHACHA_SCOPES: &[AlgorithmScope] = &[
    AlgorithmScope::ContentAead,
    AlgorithmScope::IndexAead,
    AlgorithmScope::LocalAead,
    AlgorithmScope::SealedBoxAead,
];
const CHUNKING_SCOPES: &[AlgorithmScope] = &[AlgorithmScope::Chunking];
const OBJECT_NAME_SCOPES: &[AlgorithmScope] = &[AlgorithmScope::ObjectNames];
const CONTENT_SCHEME_SCOPES: &[AlgorithmScope] = &[AlgorithmScope::ContentAead];

macro_rules! entry {
    ($family:ident, $algorithm:expr_2021, $scopes:expr_2021) => {
        AlgorithmInfo {
            family: AlgorithmFamily::$family,
            id: $algorithm.id(),
            text_id: $algorithm.text_id(),
            status: AlgorithmStatus::Active,
            supported_scopes: $scopes,
        }
    };
}

static ALGORITHM_REGISTRY: &[AlgorithmInfo] = &[
    entry!(Hash, HashAlgorithm::Blake3, HASH_SCOPES),
    entry!(Signature, SignatureAlgorithm::Ed25519, SIGNATURE_SCOPES),
    entry!(PublicKey, PublicKeyAlgorithm::Ed25519, SIGNATURE_SCOPES),
    entry!(PublicKey, PublicKeyAlgorithm::XWing, KEY_AGREEMENT_SCOPES),
    entry!(Kdf, KdfAlgorithm::Argon2id, KDF_SCOPES),
    entry!(Aead, EncryptionAlgorithm::XChaCha20Poly1305, XCHACHA_SCOPES),
    entry!(Chunking, ChunkingAlgorithm::FastCdc2020, CHUNKING_SCOPES),
    entry!(Chunking, ChunkingAlgorithm::Fixed, CHUNKING_SCOPES),
    entry!(
        ObjectNameEncoding,
        ObjectNameEncoding::Base32Crockford,
        OBJECT_NAME_SCOPES
    ),
    // Content schemes are opened by `ContentScheme`; listed here so the
    // registry names every numbered family FORMAT 3.1 quotes.
    AlgorithmInfo {
        family: AlgorithmFamily::ContentScheme,
        id: 1,
        text_id: "xchacha20poly1305",
        status: AlgorithmStatus::Active,
        supported_scopes: CONTENT_SCHEME_SCOPES,
    },
    AlgorithmInfo {
        family: AlgorithmFamily::ContentScheme,
        id: 2,
        text_id: "zstd-xchacha20poly1305",
        status: AlgorithmStatus::Active,
        supported_scopes: CONTENT_SCHEME_SCOPES,
    },
];

/// Return the registry without enabling any algorithms or changing existing paths.
pub fn algorithm_registry() -> &'static [AlgorithmInfo] {
    ALGORITHM_REGISTRY
}

/// Look up a numeric algorithm ID in its namespace, rejecting unknown values.
pub fn algorithm_info(family: AlgorithmFamily, id: u32) -> Result<&'static AlgorithmInfo> {
    ALGORITHM_REGISTRY
        .iter()
        .find(|entry| entry.family == family && entry.id == id)
        .ok_or_else(|| unknown_algorithm(family.text_id(), id))
}

fn unknown_algorithm(family: &str, id: u32) -> Error {
    Error::Corrupted(format!("Unknown {family} algorithm: {id}"))
}
