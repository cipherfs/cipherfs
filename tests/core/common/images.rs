//! Synthetic sample images shared by the unit tests, the format vectors and the
//! integration tests: structurally valid, not meant to be decoded as pictures.
#![allow(dead_code, clippy::unwrap_used)]

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const EXIF_HEADER: &[u8] = b"Exif\0\0";

/// A JPEG with an APP1 Exif block holding a thumbnail, followed by a frame
/// header of `width` by `height` and a scan.
pub fn jpeg_with_thumbnail(width: u16, height: u16, big_endian: bool) -> (Vec<u8>, Vec<u8>) {
    let thumbnail: Vec<u8> = [&[0xff, 0xd8, 0xff, 0xd9][..], &[0x55; 20]].concat();
    let put16 = |value: u16| {
        if big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let put32 = |value: u32| {
        if big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let mut tiff = Vec::new();
    tiff.extend_from_slice(if big_endian { b"MM" } else { b"II" });
    tiff.extend_from_slice(&put16(42));
    tiff.extend_from_slice(&put32(8));
    // IFD0: one entry (orientation), next IFD at 26.
    tiff.extend_from_slice(&put16(1));
    tiff.extend_from_slice(&put16(0x0112));
    tiff.extend_from_slice(&put16(3));
    tiff.extend_from_slice(&put32(1));
    tiff.extend_from_slice(&put16(1));
    tiff.extend_from_slice(&[0, 0]);
    tiff.extend_from_slice(&put32(26));
    // IFD1: offset and length of the thumbnail, no next IFD.
    tiff.extend_from_slice(&put16(2));
    tiff.extend_from_slice(&put16(0x0201));
    tiff.extend_from_slice(&put16(4));
    tiff.extend_from_slice(&put32(1));
    tiff.extend_from_slice(&put32(26 + 2 + 24 + 4));
    tiff.extend_from_slice(&put16(0x0202));
    tiff.extend_from_slice(&put16(4));
    tiff.extend_from_slice(&put32(1));
    tiff.extend_from_slice(&put32(thumbnail.len() as u32));
    tiff.extend_from_slice(&put32(0));
    assert_eq!(tiff.len(), 26 + 2 + 24 + 4);
    tiff.extend_from_slice(&thumbnail);
    let mut app1 = EXIF_HEADER.to_vec();
    app1.extend_from_slice(&tiff);
    let mut file = vec![0xff, 0xd8, 0xff, 0xe1];
    file.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
    file.extend_from_slice(&app1);
    // Frame header: precision, height, width, one component.
    file.extend_from_slice(&[0xff, 0xc0, 0x00, 0x0b, 0x08]);
    file.extend_from_slice(&height.to_be_bytes());
    file.extend_from_slice(&width.to_be_bytes());
    file.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
    file.extend_from_slice(&[0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00]);
    file.extend_from_slice(&[0x12, 0x34, 0xff, 0xd9]);
    (file, thumbnail)
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for byte in bytes {
        a = (a + u32::from(*byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn chunk(file: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    file.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = file.len();
    file.extend_from_slice(kind);
    file.extend_from_slice(data);
    let crc = crc32(&file[start..]);
    file.extend_from_slice(&crc.to_be_bytes());
}

/// A complete black RGB PNG of `width` by `height` pixels (stored deflate).
pub fn png_image(width: u32, height: u32) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]);
    let raw = vec![0u8; (height * (1 + width * 3)) as usize];
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend_from_slice(&(raw.len() as u16).to_le_bytes());
    zlib.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
    zlib.extend_from_slice(&raw);
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut file = PNG_SIGNATURE.to_vec();
    chunk(&mut file, b"IHDR", &header);
    chunk(&mut file, b"IDAT", &zlib);
    chunk(&mut file, b"IEND", &[]);
    file
}
