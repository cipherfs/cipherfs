//! The embedded JPEG thumbnail of an EXIF block: tags `JPEGInterchangeFormat`
//! and `JPEGInterchangeFormatLength` of the second image file directory.

const TAG_THUMBNAIL_OFFSET: u16 = 0x0201;
const TAG_THUMBNAIL_LENGTH: u16 = 0x0202;
const TYPE_SHORT: u16 = 3;
const TYPE_LONG: u16 = 4;
const ENTRY_BYTES: usize = 12;

struct Tiff<'a> {
    data: &'a [u8],
    big_endian: bool,
}

impl Tiff<'_> {
    fn u16(&self, at: usize) -> Option<u16> {
        let bytes: [u8; 2] = self.data.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if self.big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    }

    fn u32(&self, at: usize) -> Option<u32> {
        let bytes: [u8; 4] = self.data.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    /// The single numeric value of an entry whose type is SHORT or LONG.
    fn value(&self, entry: usize) -> Option<u32> {
        match self.u16(entry + 2)? {
            TYPE_SHORT => self.u16(entry + 8).map(u32::from),
            TYPE_LONG => self.u32(entry + 8),
            _ => None,
        }
    }
}

/// Offset and length of the thumbnail, relative to the start of the TIFF
/// header `tiff`; `None` when the block has no usable thumbnail.
pub(super) fn thumbnail_range(tiff: &[u8]) -> Option<(u64, u64)> {
    let big_endian = match tiff.get(..2)? {
        b"II" => false,
        b"MM" => true,
        _ => return None,
    };
    let tiff = Tiff {
        data: tiff,
        big_endian,
    };
    if tiff.u16(2)? != 42 {
        return None;
    }
    let first = usize::try_from(tiff.u32(4)?).ok()?;
    let first_count = usize::from(tiff.u16(first)?);
    let next_at = first
        .checked_add(2)?
        .checked_add(first_count * ENTRY_BYTES)?;
    let second = usize::try_from(tiff.u32(next_at)?).ok()?;
    if second == 0 {
        return None;
    }
    let count = usize::from(tiff.u16(second)?);
    let (mut offset, mut length) = (None, None);
    for index in 0..count {
        let entry = second + 2 + index * ENTRY_BYTES;
        match tiff.u16(entry)? {
            TAG_THUMBNAIL_OFFSET => offset = tiff.value(entry),
            TAG_THUMBNAIL_LENGTH => length = tiff.value(entry),
            _ => {}
        }
    }
    let (offset, length) = (u64::from(offset?), u64::from(length?));
    (length > 0).then_some((offset, length))
}
