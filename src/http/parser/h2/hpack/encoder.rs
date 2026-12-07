//! Stateless RFC 7541 HPACK header block encoder (static-table indexing, compile-time common
//! headers, and Huffman literals).

use super::huffman::{HUFFMAN_BITS, HUFFMAN_CODES, encode_huffman, encoded_bit_len};
use super::integer::encode_int;

/// Compile-time HPACK pre-encoder for literal-without-indexing fields whose static name index
/// is `>= 15` (`0x0f, idx - 15`) and whose Huffman-encoded value is `< 127` bytes.
const fn preencode_huffman_field<const N: usize>(name_idx: u8, raw_val: &[u8]) -> [u8; N] {
    assert!(name_idx >= 15);
    let mut out = [0u8; N];
    out[0] = 0x0f;
    out[1] = name_idx - 15;

    let mut total_bits = 0usize;
    let mut i = 0usize;
    while i < raw_val.len() {
        total_bits += HUFFMAN_BITS[raw_val[i] as usize] as usize;
        i += 1;
    }
    let huff_len = total_bits.div_ceil(8);
    assert!(huff_len < 127);
    assert!(3 + huff_len == N);
    out[2] = 0x80 | (huff_len as u8);

    let mut pos = 3usize;
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut j = 0usize;
    while j < raw_val.len() {
        let idx = raw_val[j] as usize;
        let len = HUFFMAN_BITS[idx] as u32;
        let code = HUFFMAN_CODES[idx] as u64;
        acc = (acc << len) | code;
        bits += len;
        while bits >= 8 {
            bits -= 8;
            out[pos] = ((acc >> bits) & 0xff) as u8;
            pos += 1;
        }
        j += 1;
    }
    if bits > 0 {
        let pad = 8 - bits;
        out[pos] = (((acc << pad) | ((1u64 << pad) - 1)) & 0xff) as u8;
        pos += 1;
    }
    assert!(pos == N);
    out
}

const PRE_CT_HTML: [u8; 21] = preencode_huffman_field(31, b"text/html; charset=utf-8");
const PRE_CT_JSON: [u8; 14] = preencode_huffman_field(31, b"application/json");
const PRE_CT_PLAIN: [u8; 21] = preencode_huffman_field(31, b"text/plain; charset=utf-8");
const PRE_CT_OCTET: [u8; 19] = preencode_huffman_field(31, b"application/octet-stream");

/// Stateless HPACK encoder that uses static-table indices, compile-time pre-encoded common
/// headers, and literal-without-indexing entries, never mutating peer dynamic-table state.
#[derive(Debug, Default, Clone, Copy)]
pub struct Encoder;

impl Encoder {
    #[inline]
    pub const fn new() -> Self {
        Self
    }

    /// Encode `:status` using exact static-table indices for common codes or indexed-name literal.
    #[inline]
    pub fn encode_status(&self, dst: &mut Vec<u8>, status_code: u16) {
        let static_idx: Option<u8> = match status_code {
            200 => Some(8),
            204 => Some(9),
            206 => Some(10),
            304 => Some(11),
            400 => Some(12),
            404 => Some(13),
            500 => Some(14),
            _ => None,
        };
        if let Some(idx) = static_idx {
            dst.push(0x80 | idx);
            return;
        }
        // Literal without indexing with static name index 8 (`:status`)
        let d0 = b'0' + ((status_code / 100) % 10) as u8;
        let d1 = b'0' + ((status_code / 10) % 10) as u8;
        let d2 = b'0' + (status_code % 10) as u8;
        dst.extend_from_slice(&[0x08, 0x03, d0, d1, d2]);
    }

    /// Fast-path encoding for `content-length` (static name index 28) using raw ASCII digits
    /// without Huffman scanning.
    #[inline]
    pub fn encode_content_length(&self, dst: &mut Vec<u8>, value_ascii: &[u8]) {
        debug_assert!(value_ascii.len() <= 20);
        dst.extend_from_slice(&[0x0f, 0x0d, value_ascii.len() as u8]);
        dst.extend_from_slice(value_ascii);
    }

    /// Encode a header `(lowercase_name, value)` as literal-without-indexing, reusing static table
    /// indices and compile-time pre-encoded common `content-type` fields whenever available.
    #[inline]
    pub fn encode_header(&self, dst: &mut Vec<u8>, lowercase_name: &[u8], value: &[u8]) {
        if lowercase_name == b"content-type" {
            match value {
                b"text/html; charset=utf-8" => {
                    dst.extend_from_slice(&PRE_CT_HTML);
                    return;
                }
                b"application/json" => {
                    dst.extend_from_slice(&PRE_CT_JSON);
                    return;
                }
                b"text/plain; charset=utf-8" => {
                    dst.extend_from_slice(&PRE_CT_PLAIN);
                    return;
                }
                b"application/octet-stream" => {
                    dst.extend_from_slice(&PRE_CT_OCTET);
                    return;
                }
                _ => {}
            }
        }

        if let Some(exact_idx) = static_exact_index(lowercase_name, value) {
            dst.push(0x80 | exact_idx);
            return;
        }

        if let Some(name_idx) = static_name_index(lowercase_name) {
            encode_int(dst, 0x00, 4, usize::from(name_idx));
        } else {
            dst.push(0x00);
            encode_string(dst, lowercase_name);
        }
        encode_string(dst, value);
    }
}

#[inline]
fn encode_string(dst: &mut Vec<u8>, bytes: &[u8]) {
    // Short literals (< 6 bytes) save at most 1 byte under Huffman and aren't worth two passes.
    if bytes.len() >= 6 {
        let huff_bytes = encoded_bit_len(bytes).div_ceil(8);
        if huff_bytes < bytes.len() {
            encode_int(dst, 0x80, 7, huff_bytes);
            encode_huffman(bytes, dst);
            return;
        }
    }
    encode_int(dst, 0x00, 7, bytes.len());
    dst.extend_from_slice(bytes);
}

#[inline]
fn static_exact_index(name: &[u8], value: &[u8]) -> Option<u8> {
    match (name, value) {
        (b":method", b"GET") => Some(2),
        (b":method", b"POST") => Some(3),
        (b":path", b"/") => Some(4),
        (b":path", b"/index.html") => Some(5),
        (b":scheme", b"http") => Some(6),
        (b":scheme", b"https") => Some(7),
        (b":status", b"200") => Some(8),
        (b":status", b"204") => Some(9),
        (b":status", b"206") => Some(10),
        (b":status", b"304") => Some(11),
        (b":status", b"400") => Some(12),
        (b":status", b"404") => Some(13),
        (b":status", b"500") => Some(14),
        (b"accept-encoding", b"gzip, deflate") => Some(16),
        _ => None,
    }
}

#[inline]
fn static_name_index(name: &[u8]) -> Option<u8> {
    match name.len() {
        3 => match name {
            b"age" => Some(21),
            b"via" => Some(60),
            _ => None,
        },
        4 => match name {
            b"date" => Some(33),
            b"etag" => Some(34),
            b"from" => Some(37),
            b"host" => Some(38),
            b"link" => Some(45),
            b"vary" => Some(59),
            _ => None,
        },
        5 => match name {
            b":path" => Some(4),
            b"allow" => Some(22),
            b"range" => Some(50),
            _ => None,
        },
        6 => match name {
            b"accept" => Some(19),
            b"cookie" => Some(32),
            b"expect" => Some(35),
            b"server" => Some(54),
            _ => None,
        },
        7 => match name {
            b":method" => Some(2),
            b":scheme" => Some(6),
            b":status" => Some(8),
            b"expires" => Some(36),
            b"referer" => Some(51),
            b"refresh" => Some(52),
            _ => None,
        },
        8 => match name {
            b"if-match" => Some(39),
            b"if-range" => Some(42),
            b"location" => Some(46),
            _ => None,
        },
        10 => match name {
            b":authority" => Some(1),
            b"set-cookie" => Some(55),
            b"user-agent" => Some(58),
            _ => None,
        },
        11 => match name {
            b"retry-after" => Some(53),
            _ => None,
        },
        12 => match name {
            b"content-type" => Some(31),
            b"max-forwards" => Some(47),
            _ => None,
        },
        13 => match name {
            b"accept-ranges" => Some(18),
            b"authorization" => Some(23),
            b"cache-control" => Some(24),
            b"content-range" => Some(30),
            b"if-none-match" => Some(41),
            b"last-modified" => Some(44),
            _ => None,
        },
        14 => match name {
            b"accept-charset" => Some(15),
            b"content-length" => Some(28),
            _ => None,
        },
        15 => match name {
            b"accept-encoding" => Some(16),
            b"accept-language" => Some(17),
            _ => None,
        },
        16 => match name {
            b"content-encoding" => Some(26),
            b"content-language" => Some(27),
            b"content-location" => Some(29),
            b"www-authenticate" => Some(61),
            _ => None,
        },
        17 => match name {
            b"if-modified-since" => Some(40),
            b"transfer-encoding" => Some(57),
            _ => None,
        },
        18 => match name {
            b"proxy-authenticate" => Some(48),
            _ => None,
        },
        19 => match name {
            b"content-disposition" => Some(25),
            b"if-unmodified-since" => Some(43),
            b"proxy-authorization" => Some(49),
            _ => None,
        },
        25 => match name {
            b"strict-transport-security" => Some(56),
            _ => None,
        },
        27 => match name {
            b"access-control-allow-origin" => Some(20),
            _ => None,
        },
        _ => None,
    }
}
