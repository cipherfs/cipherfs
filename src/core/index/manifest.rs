//! Two-level content manifests.
//!
//! A version names its units through one reference: none, one inline unit, or
//! the digest of a manifest. A manifest of 2 to N units is one leaf page; a
//! longer one is a root over leaf pages of exactly N units, only the last of
//! which may be shorter. Each unit list has exactly one legal manifest, so the
//! content root depends on the units alone. Pages are closed canonical
//! messages: a page is accepted only if it re-encodes to its own bytes.

use super::UnitRef;
use super::records::MAX_UNIT_PLAINTEXT_BYTES;
use crate::core::format::labels;
use crate::core::wire::{decode_message, generated as pb, index as values, required};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::HashMap;

/// Most units one leaf page holds (N).
pub const MANIFEST_LEAF_MAX_UNITS: usize = 4_096;
/// Most leaf pages one root page lists (M).
pub const MANIFEST_ROOT_MAX_LEAVES: usize = 65_536;
/// Most units one file holds: N × M = 2^28.
pub const MAX_FILE_UNITS: usize = MANIFEST_LEAF_MAX_UNITS * MANIFEST_ROOT_MAX_LEAVES;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// How a version refers to its units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentRef {
    /// No units.
    Empty,
    /// Exactly one unit, inline.
    Unit(UnitRef),
    /// Two or more units: the digest of a leaf page or a root page.
    Root([u8; 32]),
}

/// One canonical manifest page.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ManifestPage {
    /// 1 to N units in plaintext order.
    Leaf(Vec<UnitRef>),
    /// 2 to M leaf-page digests in plaintext order.
    Root(Vec<[u8; 32]>),
}

impl ManifestPage {
    /// Canonical bytes; the page must satisfy its count bounds.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.check_bounds()?;
        Ok(match self {
            Self::Leaf(units) => pb::ManifestLeaf {
                units: units.iter().map(values::unit_to_proto).collect(),
            }
            .encode_to_vec(),
            Self::Root(leaves) => pb::ManifestRoot {
                leaves: leaves.iter().map(values::digest_to_proto).collect(),
            }
            .encode_to_vec(),
        })
    }

    /// The page's address: BLAKE3 in its own domain over its canonical bytes.
    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(page_digest(self.is_root(), &self.canonical_bytes()?))
    }

    /// Whether this is a root page.
    pub fn is_root(&self) -> bool {
        matches!(self, Self::Root(_))
    }

    fn check_bounds(&self) -> Result<()> {
        match self {
            Self::Leaf(units) => {
                if units.is_empty() || units.len() > MANIFEST_LEAF_MAX_UNITS {
                    return Err(invalid("Manifest leaf page has an invalid unit count"));
                }
                if units
                    .iter()
                    .any(|unit| unit.plain_len == 0 || unit.plain_len > MAX_UNIT_PLAINTEXT_BYTES)
                {
                    return Err(invalid("Manifest leaf page has an invalid unit"));
                }
            }
            Self::Root(leaves) => {
                if leaves.len() < 2 || leaves.len() > MANIFEST_ROOT_MAX_LEAVES {
                    return Err(invalid("Manifest root page has an invalid leaf count"));
                }
            }
        }
        Ok(())
    }

    /// Decode a leaf page, accepting only its canonical encoding.
    pub fn decode_leaf(bytes: &[u8]) -> Result<Self> {
        let p: pb::ManifestLeaf = decode_message(bytes)?;
        let page = Self::Leaf(
            p.units
                .iter()
                .map(values::unit_from_proto)
                .collect::<Result<_>>()?,
        );
        page.require_canonical(bytes)
    }

    /// Decode a root page, accepting only its canonical encoding.
    pub fn decode_root(bytes: &[u8]) -> Result<Self> {
        let p: pb::ManifestRoot = decode_message(bytes)?;
        let page = Self::Root(
            p.leaves
                .iter()
                .map(values::digest_from_proto)
                .collect::<Result<_>>()?,
        );
        page.require_canonical(bytes)
    }

    fn require_canonical(self, bytes: &[u8]) -> Result<Self> {
        if self.canonical_bytes()? != bytes {
            return Err(invalid("Noncanonical manifest page"));
        }
        Ok(self)
    }

    /// Sum of plaintext lengths of a leaf page.
    fn leaf_length(units: &[UnitRef]) -> Result<u64> {
        units.iter().try_fold(0u64, |sum, unit| {
            sum.checked_add(u64::from(unit.plain_len))
                .ok_or_else(|| invalid("Content size overflow"))
        })
    }
}

/// The digest of canonical page bytes in the leaf or root domain.
pub fn page_digest(root: bool, canonical: &[u8]) -> [u8; 32] {
    let domain = if root {
        labels::MANIFEST_ROOT
    } else {
        labels::MANIFEST_LEAF
    };
    let mut hash = blake3::Hasher::new_derive_key(domain);
    hash.update(canonical);
    *hash.finalize().as_bytes()
}

/// The single legal manifest of a unit list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// The version's reference.
    pub content: ContentRef,
    /// Pages to publish with their digests: leaf pages in order, then the root.
    pub pages: Vec<([u8; 32], ManifestPage)>,
}

impl Manifest {
    /// Build the manifest of `units`.
    pub fn build(units: &[UnitRef]) -> Result<Self> {
        if units.len() > MAX_FILE_UNITS {
            return Err(Error::Unsupported(format!(
                "A file holds at most {MAX_FILE_UNITS} units; write it with a larger unit size"
            )));
        }
        match units {
            [] => Ok(Self {
                content: ContentRef::Empty,
                pages: Vec::new(),
            }),
            [unit] => Ok(Self {
                content: ContentRef::Unit(*unit),
                pages: Vec::new(),
            }),
            _ if units.len() <= MANIFEST_LEAF_MAX_UNITS => {
                let page = ManifestPage::Leaf(units.to_vec());
                let digest = page.digest()?;
                Ok(Self {
                    content: ContentRef::Root(digest),
                    pages: vec![(digest, page)],
                })
            }
            _ => {
                let mut pages =
                    Vec::with_capacity(units.len().div_ceil(MANIFEST_LEAF_MAX_UNITS) + 1);
                for chunk in units.chunks(MANIFEST_LEAF_MAX_UNITS) {
                    let page = ManifestPage::Leaf(chunk.to_vec());
                    pages.push((page.digest()?, page));
                }
                let root = ManifestPage::Root(pages.iter().map(|(digest, _)| *digest).collect());
                let digest = root.digest()?;
                pages.push((digest, root));
                Ok(Self {
                    content: ContentRef::Root(digest),
                    pages,
                })
            }
        }
    }
}

/// Where a reader finds manifest pages by digest.
pub trait PageSource {
    /// The page with this digest, if held. A returned page must have this digest.
    fn page(&self, digest: &[u8; 32]) -> Result<Option<ManifestPage>>;

    /// Whether missing external manifest pages may be left unresolved when
    /// inspecting a segment solely for authority or dormancy metadata.
    fn allow_unresolved(&self) -> bool {
        false
    }
}

/// No pages: resolves only empty and single-unit content.
pub struct NoPages;

impl PageSource for NoPages {
    fn page(&self, _digest: &[u8; 32]) -> Result<Option<ManifestPage>> {
        Ok(None)
    }
}

/// Authority-carrier page source: permits unresolved external manifest pages
/// on ordinary segments named by dormancy declarations or atomic batches.
pub struct UnresolvedPages;

impl PageSource for UnresolvedPages {
    fn page(&self, _digest: &[u8; 32]) -> Result<Option<ManifestPage>> {
        Ok(None)
    }

    fn allow_unresolved(&self) -> bool {
        true
    }
}

/// Pages held in memory, keyed by digest.
#[derive(Default, Clone, Debug)]
pub struct PageMap(pub HashMap<[u8; 32], ManifestPage>);

impl PageMap {
    /// Add every page of a manifest.
    pub fn extend(&mut self, manifest: &Manifest) {
        for (digest, page) in &manifest.pages {
            self.0.insert(*digest, page.clone());
        }
    }
}

impl PageSource for PageMap {
    fn page(&self, digest: &[u8; 32]) -> Result<Option<ManifestPage>> {
        Ok(self.0.get(digest).cloned())
    }
}

/// Look in `first`, then `second`.
pub struct Layered<'a>(pub &'a dyn PageSource, pub &'a dyn PageSource);

impl PageSource for Layered<'_> {
    fn page(&self, digest: &[u8; 32]) -> Result<Option<ManifestPage>> {
        match self.0.page(digest)? {
            Some(page) => Ok(Some(page)),
            None => self.1.page(digest),
        }
    }

    fn allow_unresolved(&self) -> bool {
        self.0.allow_unresolved() || self.1.allow_unresolved()
    }
}

fn fetch(source: &dyn PageSource, digest: &[u8; 32]) -> Result<ManifestPage> {
    let page = source.page(digest)?.ok_or_else(|| {
        Error::NotFound(format!(
            "Manifest page {:?} is not held",
            crate::core::crypto::text::DebugValue("b3-", digest)
        ))
    })?;
    if page.digest()? != *digest {
        return Err(invalid("Manifest page does not match its digest"));
    }
    Ok(page)
}

/// The units a reference names, checked against the single legal manifest
/// shape. A missing page is `NotFound`, never an empty file.
pub fn resolve(content: &ContentRef, source: &dyn PageSource) -> Result<Vec<UnitRef>> {
    let mut units = Vec::new();
    walk(content, source, |unit| {
        units.push(unit);
        Ok(())
    })?;
    Ok(units)
}

/// Visit the units a reference names in order, page by page, returning the
/// total plaintext length. Caches the most recently fetched leaf so repeated
/// references to the same leaf digest are validated only once without
/// materializing the full flattened unit list.
pub fn walk(
    content: &ContentRef,
    source: &dyn PageSource,
    mut visit: impl FnMut(UnitRef) -> Result<()>,
) -> Result<u64> {
    match content {
        ContentRef::Empty => Ok(0),
        ContentRef::Unit(unit) => {
            if unit.plain_len == 0 || unit.plain_len > MAX_UNIT_PLAINTEXT_BYTES {
                return Err(invalid("Invalid content unit"));
            }
            visit(*unit)?;
            Ok(u64::from(unit.plain_len))
        }
        ContentRef::Root(digest) => match fetch(source, digest)? {
            ManifestPage::Leaf(units) => {
                if units.len() < 2 {
                    return Err(invalid("A single unit must be inline, not in a manifest"));
                }
                let total = ManifestPage::leaf_length(&units)?;
                units.into_iter().try_for_each(&mut visit)?;
                Ok(total)
            }
            ManifestPage::Root(leaves) => {
                let last = leaves.len() - 1;
                let mut total = 0u64;
                let mut last_leaf: Option<([u8; 32], Vec<UnitRef>, u64)> = None;
                for (index, leaf) in leaves.iter().enumerate() {
                    let cached = match last_leaf.as_ref() {
                        Some((d, _, _)) if d == leaf => last_leaf.as_ref(),
                        _ => {
                            let ManifestPage::Leaf(units) = fetch(source, leaf)? else {
                                return Err(invalid("A manifest root lists a root page"));
                            };
                            let leaf_len = ManifestPage::leaf_length(&units)?;
                            Some(last_leaf.insert((*leaf, units, leaf_len)) as &_)
                        }
                    };
                    let Some((_, units, leaf_len)) = cached else {
                        return Err(invalid("Missing cached manifest leaf"));
                    };
                    if index != last && units.len() != MANIFEST_LEAF_MAX_UNITS {
                        return Err(invalid("A manifest page before the last is not full"));
                    }
                    total = total
                        .checked_add(*leaf_len)
                        .ok_or_else(|| invalid("Content size overflow"))?;
                    for &unit in units {
                        visit(unit)?;
                    }
                }
                Ok(total)
            }
        },
    }
}

/// Validate a content reference and compute its total plaintext length without
/// flattening all units into memory. Repeated leaf digests are decoded and
/// validated once.
pub fn total_length(content: &ContentRef, source: &dyn PageSource) -> Result<u64> {
    match content {
        ContentRef::Empty => Ok(0),
        ContentRef::Unit(unit) => {
            if unit.plain_len == 0 || unit.plain_len > MAX_UNIT_PLAINTEXT_BYTES {
                return Err(invalid("Invalid content unit"));
            }
            Ok(u64::from(unit.plain_len))
        }
        ContentRef::Root(digest) => match fetch(source, digest)? {
            ManifestPage::Leaf(units) => {
                if units.len() < 2 {
                    return Err(invalid("A single unit must be inline, not in a manifest"));
                }
                ManifestPage::leaf_length(&units)
            }
            ManifestPage::Root(leaves) => {
                let last = leaves.len() - 1;
                let mut total = 0u64;
                let mut seen: std::collections::BTreeMap<[u8; 32], (usize, u64)> =
                    std::collections::BTreeMap::new();
                for (index, leaf) in leaves.iter().enumerate() {
                    let (unit_count, leaf_len) = if let Some(&cached) = seen.get(leaf) {
                        cached
                    } else {
                        let ManifestPage::Leaf(units) = fetch(source, leaf)? else {
                            return Err(invalid("A manifest root lists a root page"));
                        };
                        let pair = (units.len(), ManifestPage::leaf_length(&units)?);
                        seen.insert(*leaf, pair);
                        pair
                    };
                    if index != last && unit_count != MANIFEST_LEAF_MAX_UNITS {
                        return Err(invalid("A manifest page before the last is not full"));
                    }
                    total = total
                        .checked_add(leaf_len)
                        .ok_or_else(|| invalid("Content size overflow"))?;
                }
                Ok(total)
            }
        },
    }
}

/// The distinct pages a content root reaches: the root page, then each unique leaf.
pub fn pages_of(root: &[u8; 32], source: &dyn PageSource) -> Result<Vec<ManifestPage>> {
    let page = fetch(source, root)?;
    let mut pages = Vec::new();
    if let ManifestPage::Root(leaves) = &page {
        let mut seen = std::collections::BTreeSet::new();
        for leaf in leaves {
            if seen.insert(*leaf) {
                pages.push(fetch(source, leaf)?);
            }
        }
    }
    pages.insert(0, page);
    Ok(pages)
}

/// Wire form of a reference.
pub(in crate::core) fn content_ref_to_proto(content: &ContentRef) -> pb::content_body::Content {
    match content {
        ContentRef::Empty => pb::content_body::Content::Empty(pb::Empty {}),
        ContentRef::Unit(unit) => pb::content_body::Content::Unit(values::unit_to_proto(unit)),
        ContentRef::Root(digest) => {
            pb::content_body::Content::ContentRoot(values::digest_to_proto(digest))
        }
    }
}

/// Reference from its wire form; a missing branch is rejected.
pub(in crate::core) fn content_ref_from_proto(
    content: Option<&pb::content_body::Content>,
) -> Result<ContentRef> {
    Ok(match required(content, "content reference")? {
        pb::content_body::Content::Empty(_) => ContentRef::Empty,
        pb::content_body::Content::Unit(unit) => ContentRef::Unit(values::unit_from_proto(unit)?),
        pb::content_body::Content::ContentRoot(digest) => {
            ContentRef::Root(values::digest_from_proto(digest)?)
        }
    })
}

/// The units a local row keeps beside an original: a multi-unit list as
/// packed 36-byte entries (identity, u32be plaintext length), or none.
pub(in crate::core) fn local_units(units: &[UnitRef]) -> Vec<u8> {
    if units.len() < 2 {
        return Vec::new();
    }
    let mut packed = Vec::with_capacity(units.len() * 36);
    for unit in units {
        packed.extend_from_slice(&unit.id);
        packed.extend_from_slice(&unit.plain_len.to_be_bytes());
    }
    packed
}

/// Pages rebuilt from a local row's units; the original's root must match them.
pub(in crate::core) fn local_pages(packed: &[u8]) -> Result<PageMap> {
    if packed.len() % 36 != 0 {
        return Err(invalid("Invalid local unit list"));
    }
    let units = packed
        .chunks_exact(36)
        .map(|entry| {
            Ok(UnitRef {
                id: crate::core::helpers::try_bytes_into(&entry[..32])?,
                plain_len: u32::from_be_bytes(crate::core::helpers::try_bytes_into(&entry[32..])?),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut pages = PageMap::default();
    pages.extend(&Manifest::build(&units)?);
    Ok(pages)
}

/// The units a version record holds, as a local row keeps them.
pub(in crate::core) fn local_version_units(record: &super::VersionRecord) -> Vec<u8> {
    record
        .content()
        .map(|body| local_units(&body.units))
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "manifest_tests.rs"]
mod tests;

#[cfg(test)]
mod replay_cases;
