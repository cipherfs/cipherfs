//! # Helper Utilities Module
//!
//! Provides safe error handling helper functions to avoid using unwrap/expect/panic.

use crate::core::{Error, Result};

/// Attempts to convert a byte array to an array of specified size
///
/// Safely converts after verifying length, returns Corrupted error on failure
pub fn try_bytes_into<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| {
        Error::Corrupted(format!(
            "Failed to convert byte array, expected {} bytes",
            N
        ))
    })
}

/// Exclusive upper bound of the keys that start with `prefix`.
pub(in crate::core) fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < u8::MAX {
            end.push(last + 1);
            return end;
        }
    }
    end
}

#[cfg(test)]
mod tests {
    use super::prefix_end;

    #[test]
    fn prefix_end_preserves_range_bounds() {
        assert_eq!(
            prefix_end(b"wire-format-block/v1/"),
            b"wire-format-block/v10"
        );
        assert_eq!(prefix_end(&[1, 255]), [2]);
        assert!(prefix_end(&[255, 255]).is_empty());
        assert!(prefix_end(&[]).is_empty());
    }
}

/// The `u32be` length or count that frames a variable-length field in a
/// preimage or associated data. Every format-1 object and list is far below
/// 4 GiB entries or bytes, so the value always fits.
pub(in crate::core) fn length_u32be(length: usize) -> [u8; 4] {
    debug_assert!(u32::try_from(length).is_ok());
    (length as u32).to_be_bytes()
}
