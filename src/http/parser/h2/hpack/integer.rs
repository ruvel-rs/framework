//! HPACK variable-length prefix integer coding (RFC 7541 §5.1).

use super::super::error::ErrorCode;

/// Decode an RFC 7541 §5.1 prefix integer (`prefix_bits` in `1..=8`).
///
/// Returns `(decoded_value, bytes_consumed)` or `ErrorCode::CompressionError` on truncation or
/// overflow beyond `u32::MAX`.
#[inline]
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), ErrorCode> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let Some(&first_byte) = buf.first() else {
        return Err(ErrorCode::CompressionError);
    };

    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let first = first_byte & mask;
    if first < mask {
        return Ok((usize::from(first), 1));
    }

    let mut value = u64::from(first);
    let mut shift = 0u32;
    for (idx, &byte) in buf[1..].iter().enumerate() {
        let low = u64::from(byte & 0x7f);
        if shift >= 32 {
            // Continuation bytes past 32 bits can only be non-zero overflow or non-canonical padding.
            if low != 0 || idx >= 5 {
                return Err(ErrorCode::CompressionError);
            }
        } else {
            let term = low.checked_shl(shift).ok_or(ErrorCode::CompressionError)?;
            value = value.checked_add(term).ok_or(ErrorCode::CompressionError)?;
            if value > u64::from(u32::MAX) {
                return Err(ErrorCode::CompressionError);
            }
        }
        if (byte & 0x80) == 0 {
            return Ok((value as usize, idx + 2));
        }
        shift = shift.saturating_add(7);
    }

    Err(ErrorCode::CompressionError)
}

/// Encode an RFC 7541 §5.1 prefix integer into `dst`, OR-ing `first_byte_mask` into the high
/// `8 - prefix_bits` bits of the first byte.
#[inline]
pub fn encode_int(dst: &mut Vec<u8>, first_byte_mask: u8, prefix_bits: u8, value: usize) {
    debug_assert!((1..=8).contains(&prefix_bits));
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        dst.push(first_byte_mask | (value as u8));
        return;
    }

    dst.push(first_byte_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 128 {
        dst.push(((rem & 0x7f) as u8) | 0x80);
        rem >>= 7;
    }
    dst.push(rem as u8);
}
