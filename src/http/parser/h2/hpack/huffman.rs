//! RFC 7541 Appendix B canonical HPACK Huffman encoder and compile-time 4-bit nibble decoder.

use super::super::error::ErrorCode;

/// Exact RFC 7541 Appendix B Huffman code bit lengths for symbols `0..=255` and `EOS` (`256`).
///
/// Because Appendix B is strictly canonical in `(bit_len, symbol)` order, all 257 codes and the
/// 4-bit nibble decoder state machine are generated and verified at compile time from this table.
pub(super) const HUFFMAN_BITS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

pub(super) const HUFFMAN_CODES: [u32; 257] = {
    let mut codes = [0u32; 257];
    let mut kraft: u64 = 0;
    let mut code: u32 = 0;
    let mut prev_len: u8 = 5;
    let mut bit_len: u8 = 5;
    while bit_len <= 30 {
        let mut sym = 0usize;
        while sym < 257 {
            if HUFFMAN_BITS[sym] == bit_len {
                code <<= bit_len - prev_len;
                codes[sym] = code;
                code += 1;
                prev_len = bit_len;
                kraft += 1u64 << (30 - bit_len);
            }
            sym += 1;
        }
        bit_len += 1;
    }
    assert!(kraft == (1u64 << 30));
    assert!(codes[256] == 0x3fff_ffff);
    codes
};

const FLAG_EMIT: u8 = 1 << 0;
const FLAG_FAIL: u8 = 1 << 1;

#[derive(Clone, Copy)]
struct NibbleStep {
    next_state: u8,
    sym: u8,
    flags: u8,
}

struct DecodeTables {
    steps: [[NibbleStep; 16]; 256],
    is_accept: [bool; 256],
}

const DECODE_TABLES: DecodeTables = {
    // 257 leaves in a complete binary tree => exactly 256 internal nodes (0..=255).
    // Child values >= 0 are internal node indices; negative values encode `-(sym + 1)`.
    let mut children = [[-999i16; 2]; 256];
    let mut next_internal: i16 = 1;

    let mut sym = 0usize;
    while sym < 257 {
        let code = HUFFMAN_CODES[sym];
        let len = HUFFMAN_BITS[sym];
        let mut node: usize = 0;
        let mut shift = len - 1;
        while shift > 0 {
            let bit = ((code >> shift) & 1) as usize;
            let nxt = children[node][bit];
            if nxt == -999 {
                children[node][bit] = next_internal;
                node = next_internal as usize;
                next_internal += 1;
            } else {
                node = nxt as usize;
            }
            shift -= 1;
        }
        let last_bit = (code & 1) as usize;
        assert!(children[node][last_bit] == -999);
        children[node][last_bit] = -((sym as i16) + 1);
        sym += 1;
    }
    assert!(next_internal == 256);

    // A state is a valid end-of-string padding state iff it is root (0) or reached from root
    // via 1..=7 consecutive `1` bits (prefix of EOS).
    let mut is_accept = [false; 256];
    is_accept[0] = true;
    let mut ones_node: i16 = 0;
    let mut depth = 0usize;
    while depth < 7 {
        ones_node = children[ones_node as usize][1];
        assert!(ones_node >= 0);
        is_accept[ones_node as usize] = true;
        depth += 1;
    }

    // Because `min(HUFFMAN_BITS) == 5`, consuming 4 bits can emit at most one symbol.
    let mut steps = [[NibbleStep {
        next_state: 0,
        sym: 0,
        flags: 0,
    }; 16]; 256];

    let mut st = 0usize;
    while st < 256 {
        let mut nib = 0usize;
        while nib < 16 {
            let mut cur = st;
            let mut emitted_sym = 0u8;
            let mut flags = 0u8;
            let mut b = 4usize;
            while b > 0 {
                b -= 1;
                let bit = (nib >> b) & 1;
                let nxt = children[cur][bit];
                if nxt < 0 {
                    let decoded = (-nxt - 1) as u16;
                    if decoded == 256 {
                        flags |= FLAG_FAIL;
                        cur = 0;
                        break;
                    }
                    assert!((flags & FLAG_EMIT) == 0);
                    emitted_sym = decoded as u8;
                    flags |= FLAG_EMIT;
                    cur = 0;
                } else {
                    cur = nxt as usize;
                }
            }
            steps[st][nib] = NibbleStep {
                next_state: cur as u8,
                sym: emitted_sym,
                flags,
            };
            nib += 1;
        }
        st += 1;
    }

    DecodeTables { steps, is_accept }
};

/// Decode an RFC 7541 §5.2 Huffman-encoded byte slice, appending decoded bytes into `out`.
///
/// Rejects embedded EOS symbols, non-`1` trailing padding bits, and padding longer than 7 bits
/// with `ErrorCode::CompressionError`.
pub fn decode_huffman(src: &[u8], out: &mut Vec<u8>) -> Result<(), ErrorCode> {
    out.reserve(src.len());
    let mut state: usize = 0;

    for &byte in src {
        let hi = DECODE_TABLES.steps[state][(byte >> 4) as usize];
        if (hi.flags & FLAG_FAIL) != 0 {
            return Err(ErrorCode::CompressionError);
        }
        if (hi.flags & FLAG_EMIT) != 0 {
            out.push(hi.sym);
        }
        state = usize::from(hi.next_state);

        let lo = DECODE_TABLES.steps[state][(byte & 0x0f) as usize];
        if (lo.flags & FLAG_FAIL) != 0 {
            return Err(ErrorCode::CompressionError);
        }
        if (lo.flags & FLAG_EMIT) != 0 {
            out.push(lo.sym);
        }
        state = usize::from(lo.next_state);
    }

    if !DECODE_TABLES.is_accept[state] {
        return Err(ErrorCode::CompressionError);
    }

    Ok(())
}

/// Exact number of encoded bits needed for `src` under RFC 7541 Appendix B Huffman coding.
#[inline]
pub fn encoded_bit_len(src: &[u8]) -> usize {
    let mut bits = 0usize;
    for &b in src {
        bits += usize::from(HUFFMAN_BITS[usize::from(b)]);
    }
    bits
}

/// Huffman-encode `src` into `dst`, padding any partial trailing octet with `1` bits (EOS prefix).
pub fn encode_huffman(src: &[u8], dst: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;

    for &b in src {
        let idx = usize::from(b);
        let len = u32::from(HUFFMAN_BITS[idx]);
        let code = u64::from(HUFFMAN_CODES[idx]);
        acc = (acc << len) | code;
        bits += len;
        while bits >= 8 {
            bits -= 8;
            dst.push(((acc >> bits) & 0xff) as u8);
        }
    }

    if bits > 0 {
        let pad = 8 - bits;
        let last = ((acc << pad) | ((1u64 << pad) - 1)) & 0xff;
        dst.push(last as u8);
    }
}
