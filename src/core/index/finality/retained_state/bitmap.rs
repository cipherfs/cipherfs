//! High-bit-first selection bitmaps over `Entries` or `Locators` in catalogue order
//! (`PageKind::HeadBitmap = 34`, `RetiredBitmap = 35`, `ReleasedBitmap = 36`).

use super::*;
use crate::core::format::page_frame::PageKind;

const CAPACITY: usize = MAX_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct Bitmap {
    count: usize,
    bytes: Vec<u8>,
}

impl Bitmap {
    pub(in crate::core) fn new(count: usize) -> Self {
        Self {
            count,
            bytes: vec![0; count.div_ceil(8)],
        }
    }

    pub(in crate::core) fn select(&mut self, index: usize) -> Result<()> {
        if index >= self.count || self.selected(index) {
            return Err(invalid("Invalid bitmap entry index"));
        }
        self.bytes[index / 8] |= 128 >> (index % 8);
        Ok(())
    }

    pub(in crate::core) fn selected(&self, index: usize) -> bool {
        index < self.count && self.bytes[index / 8] & (128 >> (index % 8)) != 0
    }

    pub(in crate::core) fn len(&self) -> usize {
        self.count
    }

    pub(in crate::core) fn build(
        &self,
        vault: VaultId,
        epoch: KeyEpoch,
        kind: PageKind,
        key: &[u8; 32],
        mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
    ) -> Result<PageList> {
        check_bitmap_kind(kind)?;
        let mut names = Vec::new();
        for chunk in self.bytes.chunks(CAPACITY) {
            let (name, wire) = seal_page(vault, epoch, kind, key, chunk)?;
            write(name, wire)?;
            names.push(name);
        }
        build_page_list(vault, epoch, key, names, write)
    }

    pub(in crate::core) fn read(
        vault: VaultId,
        epoch: KeyEpoch,
        kind: PageKind,
        key: &[u8; 32],
        list: &PageList,
        count: usize,
        fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Self> {
        check_bitmap_kind(kind)?;
        let size = count.div_ceil(8);
        if list.count != size.div_ceil(CAPACITY) as u64 {
            return Err(invalid("Bitmap page count differs"));
        }
        let pages = page_list_pages(vault, epoch, key, list, fetch)?;
        let mut bytes = Vec::with_capacity(size);
        for name in pages {
            let wire = fetch(name)?.ok_or_else(|| Error::not_found("Selection bitmap pending"))?;
            if !name.matches_payload(&wire) {
                return Err(invalid("Bitmap digest differs"));
            }
            let plain = open_page(vault, epoch, kind, key, &wire)?;
            if plain.len() != CAPACITY.min(size - bytes.len()) {
                return Err(invalid("Invalid bitmap page length"));
            }
            bytes.extend_from_slice(&plain);
        }
        let unused = (8 - count % 8) % 8;
        if bytes.last().is_some_and(|b| b & ((1 << unused) - 1) != 0) {
            return Err(invalid("Nonzero bitmap padding"));
        }
        Ok(Self { count, bytes })
    }
}

fn check_bitmap_kind(kind: PageKind) -> Result<()> {
    match kind {
        PageKind::HeadBitmap | PageKind::RetiredBitmap | PageKind::ReleasedBitmap => Ok(()),
        _ => Err(invalid("Invalid bitmap page kind")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_bounds_and_padding() -> Result<()> {
        let vault = VaultId([1; 16]);
        let epoch = KeyEpoch([1; 32]);
        let key = [2; 32];
        for kind in [
            PageKind::HeadBitmap,
            PageKind::RetiredBitmap,
            PageKind::ReleasedBitmap,
        ] {
            for count in [
                0,
                1,
                7,
                8,
                9,
                CAPACITY * 8 - 1,
                CAPACITY * 8,
                CAPACITY * 8 + 1,
            ] {
                let mut bits = Bitmap::new(count);
                assert!(bits.select(count).is_err());
                if count > 0 {
                    bits.select(0)?;
                    assert_eq!(bits.bytes[0], 128);
                    assert!(bits.select(0).is_err());
                    if count > 1 {
                        bits.select(count - 1)?;
                    }
                }
                let mut data = std::collections::BTreeMap::new();
                let list = bits.build(vault, epoch, kind, &key, |n, b| {
                    data.insert(n, b);
                    Ok(())
                })?;
                let read = |n| {
                    Bitmap::read(vault, epoch, kind, &key, &list, n, &mut |name| {
                        Ok(data.get(&name).cloned())
                    })
                };
                assert_eq!(read(count)?, bits);
                if count > 0 {
                    assert!(
                        Bitmap::read(vault, epoch, kind, &key, &list, count, &mut |_| Ok(None))
                            .is_err()
                    );
                    assert!(read(count - 1).is_err());
                }
                assert!(read(count + 8).is_err());
            }
        }
        Ok(())
    }
}
