//! Writer-side content analysis: the content type from magic numbers, image
//! dimensions, and the JPEG EXIF thumbnail as an embedded preview.
//!
//! Only the leading [`HEAD_WINDOW_BYTES`] of a file are examined, never the
//! file name. The result is writer policy; readers rely on the validated
//! carrier fields, not on how a writer derived them.

use super::{
    Attribute, IMAGE_HEIGHT, IMAGE_WIDTH, MAX_ATTRIBUTES_BYTES, OCTET_STREAM, PREVIEW, exif,
    set_attribute, validate_attributes, validate_content_type,
};

/// How many leading bytes of a file a writer examines.
pub const HEAD_WINDOW_BYTES: usize = 256 * 1024;

const JPEG_SIGNATURE: [u8; 3] = [0xff, 0xd8, 0xff];
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const EXIF_HEADER: &[u8] = b"Exif\0\0";

/// An image embedded in a file, addressed by its plaintext range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preview {
    /// Offset of the first byte in the plaintext.
    pub offset: u64,
    /// Length in bytes; never zero.
    pub length: u64,
    /// Content type of the embedded image.
    pub content_type: String,
}

impl Preview {
    /// The offset one past the last byte.
    pub fn end(&self) -> u64 {
        self.offset.saturating_add(self.length)
    }

    /// The `cipherfs.preview` attribute value.
    pub fn to_value(&self) -> String {
        format!("{},{},{}", self.offset, self.length, self.content_type)
    }

    /// Parse a `cipherfs.preview` value; `None` for any malformed value.
    pub fn parse(value: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(value).ok()?;
        let mut parts = text.splitn(3, ',');
        let offset = decimal(parts.next()?)?;
        let length = decimal(parts.next()?)?;
        let content_type = parts.next()?;
        validate_content_type(content_type).ok()?;
        (length > 0).then(|| Self {
            offset,
            length,
            content_type: content_type.to_owned(),
        })
    }
}

fn decimal(text: &str) -> Option<u64> {
    let value: u64 = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
}

/// The preview of an entry with `size_bytes` of content; ignored when the
/// attribute is malformed or its range exceeds the content.
pub fn preview_of(attributes: &[Attribute], size_bytes: u64) -> Option<Preview> {
    let preview = Preview::parse(super::get_attribute(attributes, PREVIEW)?)?;
    (preview.end() <= size_bytes).then_some(preview)
}

/// Pixel dimensions from `cipherfs.image.width` and `cipherfs.image.height`.
pub fn image_dimensions(attributes: &[Attribute]) -> Option<(u32, u32)> {
    let number = |key| {
        let text = std::str::from_utf8(super::get_attribute(attributes, key)?).ok()?;
        let value: u32 = text.parse().ok()?;
        (value > 0 && value.to_string() == text).then_some(value)
    };
    Some((number(IMAGE_WIDTH)?, number(IMAGE_HEIGHT)?))
}

/// What a writer derives from the leading bytes of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Analysis {
    /// Content type from the file signature; `application/octet-stream`
    /// when none is recognized.
    pub content_type: String,
    /// Image width in pixels.
    pub width: Option<u32>,
    /// Image height in pixels.
    pub height: Option<u32>,
    /// The embedded preview image, when the file carries one.
    pub preview: Option<Preview>,
}

/// Analyze the leading bytes of a file.
pub fn analyze(head: &[u8]) -> Analysis {
    let mut analysis = Analysis {
        content_type: detect(head),
        width: None,
        height: None,
        preview: None,
    };
    if head.starts_with(&JPEG_SIGNATURE) {
        let (dimensions, preview) = jpeg(head);
        (analysis.width, analysis.height) = split(dimensions);
        analysis.preview = preview;
    } else if head.starts_with(&PNG_SIGNATURE) {
        (analysis.width, analysis.height) = split(png(head));
    }
    analysis
}

fn split(dimensions: Option<(u32, u32)>) -> (Option<u32>, Option<u32>) {
    (dimensions.map(|d| d.0), dimensions.map(|d| d.1))
}

impl Analysis {
    /// Store the result: the content type, and the `cipherfs.*` keys derived
    /// from content, replacing earlier values. Other keys stay. Derived keys
    /// are dropped when they would not fit the attribute budget.
    pub fn apply(&self, content_type: &mut String, attributes: &mut Vec<Attribute>) {
        content_type.clone_from(&self.content_type);
        attributes.retain(|attribute| !super::is_reserved(&attribute.key));
        let mut derived = Vec::new();
        if let (Some(width), Some(height)) = (self.width, self.height) {
            derived.push((IMAGE_WIDTH, width.to_string().into_bytes()));
            derived.push((IMAGE_HEIGHT, height.to_string().into_bytes()));
        }
        if let Some(preview) = &self.preview {
            derived.push((PREVIEW, preview.to_value().into_bytes()));
        }
        let used: usize = attributes
            .iter()
            .map(|attribute| attribute.key.len() + attribute.value.len())
            .sum();
        let wanted: usize = derived
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        if used + wanted > MAX_ATTRIBUTES_BYTES {
            return;
        }
        for (key, value) in derived {
            set_attribute(attributes, key, value);
        }
        debug_assert!(validate_attributes(attributes).is_ok());
    }
}

/// The type of a recognized file signature. Content is never guessed from
/// its look: everything else, text included, is `application/octet-stream`.
fn detect(head: &[u8]) -> String {
    infer::get(head)
        .map(|kind| kind.mime_type())
        // Two-byte signatures also open ordinary text files.
        .filter(|mime| {
            !matches!(
                *mime,
                "image/bmp" | "application/vnd.microsoft.portable-executable"
            )
        })
        .filter(|mime| validate_content_type(mime).is_ok())
        .unwrap_or(OCTET_STREAM)
        .to_owned()
}

fn be16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        data.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn png(head: &[u8]) -> Option<(u32, u32)> {
    if head.get(12..16)? != b"IHDR" {
        return None;
    }
    let (width, height) = (be32(head, 16)?, be32(head, 20)?);
    (width > 0 && height > 0 && width <= i32::MAX as u32 && height <= i32::MAX as u32)
        .then_some((width, height))
}

/// Walk the marker segments up to the scan: dimensions from the frame header
/// and the EXIF thumbnail.
fn jpeg(head: &[u8]) -> (Option<(u32, u32)>, Option<Preview>) {
    let mut dimensions = None;
    let mut preview = None;
    let mut position = 2usize;
    while head.get(position) == Some(&0xff) {
        while head.get(position) == Some(&0xff) {
            position += 1;
        }
        let Some(&marker) = head.get(position) else {
            break;
        };
        position += 1;
        match marker {
            0x00 | 0x01 | 0xd0..=0xd8 => continue,
            0xd9 | 0xda => break,
            _ => {}
        }
        let Some(length) = be16(head, position)
            .map(usize::from)
            .filter(|length| *length >= 2)
        else {
            break;
        };
        let Some(segment) = head.get(position + 2..position + length) else {
            break;
        };
        let frame = (0xc0..=0xcf).contains(&marker) && ![0xc4, 0xc8, 0xcc].contains(&marker);
        if frame && dimensions.is_none() {
            if let (Some(height), Some(width)) = (be16(segment, 1), be16(segment, 3)) {
                if width > 0 && height > 0 {
                    dimensions = Some((u32::from(width), u32::from(height)));
                }
            }
        } else if marker == 0xe1 && preview.is_none() && segment.starts_with(EXIF_HEADER) {
            let tiff_start = position + 2 + EXIF_HEADER.len();
            preview = thumbnail(head, &segment[EXIF_HEADER.len()..], tiff_start);
        }
        position += length;
    }
    (dimensions, preview)
}

/// The thumbnail inside `head`, as a JPEG image that lies completely in it.
fn thumbnail(head: &[u8], tiff: &[u8], tiff_start: usize) -> Option<Preview> {
    let (offset, length) = exif::thumbnail_range(tiff)?;
    let start = u64::try_from(tiff_start).ok()?.checked_add(offset)?;
    let end = start.checked_add(length)?;
    let bytes = head.get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)?;
    bytes.starts_with(&JPEG_SIGNATURE[..2]).then(|| Preview {
        offset: start,
        length,
        content_type: "image/jpeg".to_owned(),
    })
}

/// Sample images shared with the integration tests.
#[cfg(test)]
#[path = "../../../tests/core/common/images.rs"]
mod images;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(in crate::core) mod tests {
    pub(in crate::core) use super::images::{jpeg_with_thumbnail, png_image};
    use super::*;

    #[test]
    fn jpeg_thumbnail_and_dimensions_are_found_in_either_byte_order() {
        for big_endian in [false, true] {
            let (file, thumbnail) = jpeg_with_thumbnail(640, 480, big_endian);
            let analysis = analyze(&file);
            assert_eq!(analysis.content_type, "image/jpeg");
            assert_eq!((analysis.width, analysis.height), (Some(640), Some(480)));
            let preview = analysis.preview.unwrap();
            assert_eq!(preview.content_type, "image/jpeg");
            let range = preview.offset as usize..preview.end() as usize;
            assert_eq!(&file[range], thumbnail.as_slice());
        }
    }

    #[test]
    fn a_damaged_exif_block_gives_no_preview_but_keeps_the_type_and_size() {
        let (file, _) = jpeg_with_thumbnail(10, 20, false);
        // Cut the file inside the thumbnail.
        let cut = &file[..60];
        let analysis = analyze(cut);
        assert_eq!(analysis.content_type, "image/jpeg");
        assert_eq!(analysis.preview, None);
        // Point the thumbnail beyond the file.
        let mut broken = file.clone();
        let at = broken
            .windows(2)
            .position(|pair| pair == [0x01, 0x02])
            .unwrap();
        broken[at - 6] = 0xee;
        assert_eq!(analyze(&broken).preview, None);
        assert_eq!(analyze(&[0xff, 0xd8, 0xff]).preview, None);
        assert_eq!(analyze(&[0xff, 0xd8, 0xff, 0xe1, 0xff]).width, None);
    }

    #[test]
    fn png_dimensions_come_from_the_header_chunk() {
        let analysis = analyze(&png_image(3, 5));
        assert_eq!(analysis.content_type, "image/png");
        assert_eq!((analysis.width, analysis.height), (Some(3), Some(5)));
        assert_eq!(analysis.preview, None);
        assert_eq!(analyze(&png_image(0, 5)).width, None);
    }

    #[test]
    fn content_type_comes_from_the_signature_alone() {
        assert_eq!(analyze(b"%PDF-1.7\n").content_type, "application/pdf");
        for unrecognized in [
            &b""[..],
            b"plain words\n",
            "你好, 世界".as_bytes(),
            &[0x80, 0x81, 0x82, 0xfe],
            &[0; 64],
            b"BM is an ordinary word",
            b"MZ is an ordinary word",
        ] {
            assert_eq!(analyze(unrecognized).content_type, OCTET_STREAM);
        }
    }

    #[test]
    fn apply_replaces_derived_keys_and_keeps_the_rest() {
        let mut attributes = vec![
            Attribute::new("cipherfs.future", *b"keep"),
            Attribute::new(IMAGE_WIDTH, *b"1"),
            Attribute::new(PREVIEW, *b"0,1,image/jpeg"),
            Attribute::new("org.example.tag", *b"mine"),
        ];
        attributes.sort_by(|a, b| a.key.cmp(&b.key));
        let mut content_type = String::new();
        let (file, _) = jpeg_with_thumbnail(7, 9, false);
        analyze(&file).apply(&mut content_type, &mut attributes);
        assert_eq!(content_type, "image/jpeg");
        validate_attributes(&attributes).unwrap();
        assert_eq!(image_dimensions(&attributes), Some((7, 9)));
        assert!(preview_of(&attributes, file.len() as u64).is_some());
        assert!(preview_of(&attributes, 10).is_none());
        assert_eq!(
            super::super::get_attribute(&attributes, "org.example.tag"),
            Some(&b"mine"[..])
        );
        assert_eq!(
            super::super::get_attribute(&attributes, "cipherfs.future"),
            None
        );
        analyze(b"text").apply(&mut content_type, &mut attributes);
        assert_eq!(content_type, OCTET_STREAM);
        assert_eq!(image_dimensions(&attributes), None);
        assert!(super::super::get_attribute(&attributes, PREVIEW).is_none());
        assert_eq!(attributes.len(), 1);
    }

    #[test]
    fn malformed_preview_values_are_ignored() {
        for value in [
            "",
            "1,2",
            "01,2,image/jpeg",
            "1,0,image/jpeg",
            "1,2,Image/JPEG",
            "a,2,image/jpeg",
            "-1,2,image/jpeg",
        ] {
            assert_eq!(Preview::parse(value.as_bytes()), None, "{value}");
        }
        let preview = Preview::parse(b"12,34,image/jpeg").unwrap();
        assert_eq!(
            (preview.offset, preview.length, preview.end()),
            (12, 34, 46)
        );
        assert_eq!(preview.to_value(), "12,34,image/jpeg");
    }
}
