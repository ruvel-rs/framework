//! Direct in-place HTTP/2 response `HEADERS` frame encoding from [`crate::http::Response`]
//! straight into `out_buf` without an intermediate scratch buffer copy.

use crate::http::parser::h2::{
    DEFAULT_MAX_FRAME_SIZE, FrameHeader, FrameType, HpackEncoder, encode_headers_block, flags,
};
use crate::http::parser::syntax;
use crate::http::{Response, Status};

use super::super::date;

#[inline]
fn is_forbidden_h2_response_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"connection")
        || name.eq_ignore_ascii_case(b"keep-alive")
        || name.eq_ignore_ascii_case(b"proxy-connection")
        || name.eq_ignore_ascii_case(b"transfer-encoding")
        || name.eq_ignore_ascii_case(b"upgrade")
}

#[inline]
fn format_usize_ascii(mut n: usize, temp: &mut [u8; 20]) -> &[u8] {
    if n == 0 {
        temp[19] = b'0';
        return &temp[19..];
    }
    let mut i = 20;
    while n > 0 {
        i -= 1;
        temp[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &temp[i..]
}

/// Patch the 9-byte `FrameHeader` reserved at `hdr_pos` in place when the HPACK block fits in a
/// single frame (`block_len <= max_frame_size`), falling back to `CONTINUATION` splitting only for
/// oversized response header blocks.
#[inline]
fn finalize_headers_frame_in_place(
    out_buf: &mut Vec<u8>,
    hdr_pos: usize,
    stream_id: u32,
    end_stream: bool,
    max_frame_size: usize,
) {
    let payload_start = hdr_pos + FrameHeader::LEN;
    let block_len = out_buf.len() - payload_start;
    let max_chunk = max_frame_size.max(DEFAULT_MAX_FRAME_SIZE as usize);

    if block_len <= max_chunk {
        let len = block_len as u32;
        let frame_flags = flags::END_HEADERS | if end_stream { flags::END_STREAM } else { 0 };
        let sid = (stream_id & 0x7fff_ffff).to_be_bytes();
        out_buf[hdr_pos] = ((len >> 16) & 0xff) as u8;
        out_buf[hdr_pos + 1] = ((len >> 8) & 0xff) as u8;
        out_buf[hdr_pos + 2] = (len & 0xff) as u8;
        out_buf[hdr_pos + 3] = FrameType::Headers.as_u8();
        out_buf[hdr_pos + 4] = frame_flags;
        out_buf[hdr_pos + 5] = sid[0];
        out_buf[hdr_pos + 6] = sid[1];
        out_buf[hdr_pos + 7] = sid[2];
        out_buf[hdr_pos + 8] = sid[3];
    } else {
        let block = out_buf[payload_start..].to_vec();
        out_buf.truncate(hdr_pos);
        encode_headers_block(out_buf, stream_id, end_stream, &block, max_chunk);
    }
}

/// Encode `response` headers as an HTTP/2 `HEADERS` frame directly into `out_buf`.
///
/// Returns `true` if `response.body` should be sent in subsequent `DATA` frames, or `false` if
/// the `HEADERS` frame itself carries `END_STREAM`.
pub(super) fn write_response_headers_frame(
    encoder: &HpackEncoder,
    response: &Response,
    stream_id: u32,
    is_head: bool,
    max_frame_size: usize,
    out_buf: &mut Vec<u8>,
) -> bool {
    let code = response.status_code();
    let is_informational = (100..200).contains(&code);
    let forbid_content_length = is_informational || code == 204;
    let is_reset_content = code == 205;
    let is_not_modified = code == 304;
    let suppress_body = is_head || is_informational || matches!(code, 204 | 205 | 304);
    let emit_body = !suppress_body && !response.body.is_empty();

    let hdr_pos = out_buf.len();
    out_buf.extend_from_slice(&[0u8; FrameHeader::LEN]);

    encoder.encode_status(out_buf, code);

    let preserve_manual_cl =
        !forbid_content_length && !is_reset_content && (is_head || is_not_modified);
    let has_manual_cl = preserve_manual_cl && response.headers.has_content_length();

    let mut num_buf = [0u8; 20];
    if !forbid_content_length && !has_manual_cl {
        let auto_cl = if is_reset_content {
            Some(0usize)
        } else if !is_not_modified || !response.body.is_empty() {
            Some(response.body.len())
        } else {
            None
        };
        if let Some(cl) = auto_cl {
            encoder.encode_content_length(out_buf, format_usize_ascii(cl, &mut num_buf));
        }
    }

    let needs_validation = response.headers.needs_wire_validation();
    let check_cl = response.headers.has_content_length();
    let check_date = !is_informational && response.headers.has_date();
    let skip_header_cl = forbid_content_length || !has_manual_cl;
    let mut emitted_manual_cl = false;
    let mut has_manual_date = false;
    let mut lower_stack = [0u8; 128];

    for (k, v) in response.headers.iter() {
        let k_bytes = k.as_bytes();
        let v_bytes = v.as_bytes();
        if needs_validation
            && (!syntax::is_valid_token(k_bytes)
                || v_bytes.iter().any(|&b| matches!(b, b'\r' | b'\n' | b'\0')))
        {
            continue;
        }
        if is_forbidden_h2_response_header(k_bytes) {
            continue;
        }
        if check_cl && k_bytes.len() == 14 && k_bytes.eq_ignore_ascii_case(b"content-length") {
            if skip_header_cl || emitted_manual_cl {
                continue;
            }
            emitted_manual_cl = true;
        } else if check_date && k_bytes.len() == 4 && k_bytes.eq_ignore_ascii_case(b"date") {
            has_manual_date = true;
        }

        if !k_bytes.iter().any(u8::is_ascii_uppercase) {
            encoder.encode_header(out_buf, k_bytes, v_bytes);
        } else if k_bytes.len() <= lower_stack.len() {
            let dst = &mut lower_stack[..k_bytes.len()];
            for (d, &b) in dst.iter_mut().zip(k_bytes) {
                *d = b.to_ascii_lowercase();
            }
            encoder.encode_header(out_buf, dst, v_bytes);
        } else {
            let lowered: Vec<u8> = k_bytes.iter().map(u8::to_ascii_lowercase).collect();
            encoder.encode_header(out_buf, &lowered, v_bytes);
        }
    }

    if !is_informational && !has_manual_date {
        date::write_current_h2_date_header(out_buf);
    }

    finalize_headers_frame_in_place(out_buf, hdr_pos, stream_id, !emit_body, max_frame_size);
    emit_body
}

/// Encode a minimal status-only HTTP/2 `HEADERS` frame (`100 Continue`, or empty-body HTTP error
/// responses such as `405`, `413`, `414`, `417`, `431`, `501`) directly into `out_buf`.
pub(super) fn write_status_only_frame(
    encoder: &HpackEncoder,
    status: Status,
    allow: Option<&str>,
    stream_id: u32,
    end_stream: bool,
    max_frame_size: usize,
    out_buf: &mut Vec<u8>,
) {
    let hdr_pos = out_buf.len();
    out_buf.extend_from_slice(&[0u8; FrameHeader::LEN]);

    let code = status.code();
    encoder.encode_status(out_buf, code);
    let is_informational = (100..200).contains(&code);
    if !is_informational && code != 204 {
        encoder.encode_content_length(out_buf, b"0");
    }
    if let Some(allow_val) = allow {
        encoder.encode_header(out_buf, b"allow", allow_val.as_bytes());
    }
    if !is_informational {
        date::write_current_h2_date_header(out_buf);
    }

    finalize_headers_frame_in_place(out_buf, hdr_pos, stream_id, end_stream, max_frame_size);
}
