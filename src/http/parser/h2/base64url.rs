//! RFC 4648 §5 URL-safe base64 decoder for HTTP/1.1 `HTTP2-Settings` headers (RFC 7540 §3.2.1).

#[inline]
const fn decode_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decode a base64url byte slice (unpadded or optionally `=`-padded) into raw bytes.
/// Returns `None` on invalid characters, malformed padding, or impossible lengths.
pub fn decode_base64url(mut input: &[u8]) -> Option<Vec<u8>> {
    // Strip optional trailing `=` padding (at most 2 chars when length is a multiple of 4).
    if input.ends_with(b"=") {
        if !input.len().is_multiple_of(4) {
            return None;
        }
        input = &input[..input.len() - 1];
        if input.ends_with(b"=") {
            input = &input[..input.len() - 1];
        }
        if input.ends_with(b"=") {
            return None;
        }
    }

    let rem = input.len() % 4;
    if rem == 1 {
        return None;
    }

    let full_groups = input.len() / 4;
    let out_len = full_groups * 3
        + match rem {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => return None,
        };
    let mut out = Vec::with_capacity(out_len);

    let (chunks, tail) = input.as_chunks::<4>();
    for &[c0, c1, c2, c3] in chunks {
        let v0 = decode_sextet(c0)?;
        let v1 = decode_sextet(c1)?;
        let v2 = decode_sextet(c2)?;
        let v3 = decode_sextet(c3)?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    match tail {
        [] => {}
        [c0, c1] => {
            let v0 = decode_sextet(*c0)?;
            let v1 = decode_sextet(*c1)?;
            if (v1 & 0x0f) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [c0, c1, c2] => {
            let v0 = decode_sextet(*c0)?;
            let v1 = decode_sextet(*c1)?;
            let v2 = decode_sextet(*c2)?;
            if (v2 & 0x03) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => return None,
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_rfc_http2_settings_and_rejects_invalid() {
        // RFC 7540 §3.2 example: `AAMAAABkAAQCAAAAAAIAAAAA` (3 settings, 18 bytes)
        let decoded = decode_base64url(b"AAMAAABkAAQCAAAAAAIAAAAA").unwrap();
        assert_eq!(decoded.len(), 18);
        // Empty settings
        assert_eq!(decode_base64url(b"").unwrap(), b"");
        // URL-safe `-` and `_`
        assert_eq!(decode_base64url(b"--__").unwrap(), vec![0xfb, 0xef, 0xff]);
        // Reject standard base64 `+` / `/` and bad lengths
        assert!(decode_base64url(b"++++").is_none());
        assert!(decode_base64url(b"A").is_none());
        assert!(decode_base64url(b"AB").is_none()); // non-zero trailing bits
    }
}
