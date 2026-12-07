//! HTTP/2 request header/trailer validation and conversion into [`crate::http::Request`].

use std::borrow::Cow;

use crate::constants::{
    MAX_REQUEST_BODY_SIZE, MAX_REQUEST_HEADERS, REQUEST_HEADER_SIZE, REQUEST_LINE_SIZE,
};
use crate::http::parser::h2::{ErrorCode, HpackDecoder};
use crate::http::parser::syntax;
use crate::http::{Headers, Method, Request, Status, Version};
use crate::routing::Params;

/// Validated HTTP/2 request ready for body collection or immediate Kernel dispatch.
pub(super) struct ParsedH2Request {
    pub(super) request: Request,
    pub(super) is_head: bool,
    pub(super) expected_content_length: Option<usize>,
    pub(super) expect_100_continue: bool,
}

/// Stream-level failure latched while decoding an HTTP/2 request header block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestReject {
    /// Protocol violation requiring `RST_STREAM(stream_id, code)`.
    Reset(ErrorCode),
    /// Well-formed HTTP/2 framing that violates HTTP policy or limits (returns HTTP error status).
    HttpStatus(Status),
}

impl RequestReject {
    #[inline]
    fn latch(slot: &mut Option<Self>, next: Self) {
        match (*slot, next) {
            // Protocol errors take precedence over HTTP status errors.
            (Some(Self::Reset(_)), _) => {}
            (_, Self::Reset(_)) => *slot = Some(next),
            (None, Self::HttpStatus(_)) => *slot = Some(next),
            (Some(Self::HttpStatus(_)), Self::HttpStatus(_)) => {}
        }
    }
}

enum ParsedPath {
    None,
    Asterisk,
    Origin(Cow<'static, str>, Cow<'static, str>),
}

#[inline]
fn is_valid_h2_field_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|&b| syntax::TOKEN_MAP[usize::from(b)] == 1 && !b.is_ascii_uppercase())
}

#[inline]
fn is_valid_h2_field_value(value: &[u8]) -> bool {
    if let (Some(&first), Some(&last)) = (value.first(), value.last())
        && (matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t'))
    {
        return false;
    }
    !value.iter().any(|&b| matches!(b, 0x00 | b'\r' | b'\n'))
}

#[inline]
fn is_forbidden_connection_header(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
    )
}

#[inline]
fn intern_host(bytes: &[u8]) -> Result<Cow<'static, str>, Status> {
    if bytes == b"localhost" {
        return Ok(Cow::Borrowed("localhost"));
    }
    let s = std::str::from_utf8(bytes).map_err(|_| Status::BadRequest)?;
    Ok(Cow::Owned(s.to_owned()))
}

fn parse_content_length(value: &[u8]) -> Option<u64> {
    if value.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in value {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

/// Decode a complete HPACK request header block (always finishing HPACK decoding to preserve
/// dynamic-table synchronization) and validate it into a [`ParsedH2Request`].
pub(super) fn decode_h2_request(
    decoder: &mut HpackDecoder,
    block: &[u8],
) -> Result<Result<ParsedH2Request, RequestReject>, ErrorCode> {
    let mut reject: Option<RequestReject> = None;
    let mut seen_regular = false;

    let mut seen_method = false;
    let mut method: Option<Method> = None;
    let mut seen_scheme = false;
    let mut seen_authority = false;
    let mut authority: Option<Cow<'static, str>> = None;
    let mut seen_path = false;
    let mut parsed_path = ParsedPath::None;
    let mut seen_host = false;
    let mut host: Option<Cow<'static, str>> = None;

    let mut headers = Headers::with_capacity(8);
    let mut seen_singletons: u32 = 0;
    let mut cookies: Vec<Vec<u8>> = Vec::new();
    let mut content_length: Option<u64> = None;
    let mut expect_100_continue = false;
    let mut regular_count: usize = 0;
    let mut regular_bytes: usize = 0;

    decoder.decode(block, |name, value| {
        if name.starts_with(b":") {
            if seen_regular || !is_valid_h2_field_value(value) {
                RequestReject::latch(&mut reject, RequestReject::Reset(ErrorCode::ProtocolError));
                return;
            }
            match name {
                b":method" => {
                    if seen_method {
                        RequestReject::latch(
                            &mut reject,
                            RequestReject::Reset(ErrorCode::ProtocolError),
                        );
                        return;
                    }
                    seen_method = true;
                    match Method::from_bytes(value) {
                        Some(Method::Connect) => {
                            RequestReject::latch(
                                &mut reject,
                                RequestReject::HttpStatus(Status::MethodNotAllowed),
                            );
                        }
                        Some(m) => method = Some(m),
                        None => {
                            if syntax::is_valid_token(value) {
                                RequestReject::latch(
                                    &mut reject,
                                    RequestReject::HttpStatus(Status::NotImplemented),
                                );
                            } else {
                                RequestReject::latch(
                                    &mut reject,
                                    RequestReject::Reset(ErrorCode::ProtocolError),
                                );
                            }
                        }
                    }
                }
                b":scheme" => {
                    if seen_scheme || !syntax::is_valid_scheme(value) {
                        RequestReject::latch(
                            &mut reject,
                            RequestReject::Reset(ErrorCode::ProtocolError),
                        );
                        return;
                    }
                    seen_scheme = true;
                }
                b":authority" => {
                    if seen_authority {
                        RequestReject::latch(
                            &mut reject,
                            RequestReject::Reset(ErrorCode::ProtocolError),
                        );
                        return;
                    }
                    seen_authority = true;
                    if !syntax::is_valid_host_bytes(value) {
                        RequestReject::latch(
                            &mut reject,
                            RequestReject::HttpStatus(Status::BadRequest),
                        );
                    } else if reject.is_none() {
                        match intern_host(value) {
                            Ok(h) => authority = Some(h),
                            Err(st) => {
                                RequestReject::latch(&mut reject, RequestReject::HttpStatus(st));
                            }
                        }
                    }
                }
                b":path" => {
                    if seen_path {
                        RequestReject::latch(
                            &mut reject,
                            RequestReject::Reset(ErrorCode::ProtocolError),
                        );
                        return;
                    }
                    seen_path = true;
                    if value.is_empty() {
                        RequestReject::latch(
                            &mut reject,
                            RequestReject::Reset(ErrorCode::ProtocolError),
                        );
                    } else if value.len() > REQUEST_LINE_SIZE {
                        RequestReject::latch(
                            &mut reject,
                            RequestReject::HttpStatus(Status::UriTooLong),
                        );
                    } else if value == b"*" {
                        parsed_path = ParsedPath::Asterisk;
                    } else if value[0] != b'/'
                        || !value.iter().all(|&b| syntax::is_valid_uri_byte(b))
                    {
                        RequestReject::latch(
                            &mut reject,
                            RequestReject::Reset(ErrorCode::ProtocolError),
                        );
                    } else if reject.is_none() {
                        match std::str::from_utf8(value) {
                            Ok(full_str) => {
                                parsed_path = match full_str.split_once('?') {
                                    Some((p, q)) => {
                                        let p_cow = if p == "/" {
                                            Cow::Borrowed("/")
                                        } else {
                                            Cow::Owned(p.to_owned())
                                        };
                                        let q_cow = if q.is_empty() {
                                            Cow::Borrowed("")
                                        } else {
                                            Cow::Owned(q.to_owned())
                                        };
                                        ParsedPath::Origin(p_cow, q_cow)
                                    }
                                    None => {
                                        let p_cow = if full_str == "/" {
                                            Cow::Borrowed("/")
                                        } else {
                                            Cow::Owned(full_str.to_owned())
                                        };
                                        ParsedPath::Origin(p_cow, Cow::Borrowed(""))
                                    }
                                };
                            }
                            Err(_) => {
                                RequestReject::latch(
                                    &mut reject,
                                    RequestReject::HttpStatus(Status::BadRequest),
                                );
                            }
                        }
                    }
                }
                _ => {
                    RequestReject::latch(
                        &mut reject,
                        RequestReject::Reset(ErrorCode::ProtocolError),
                    );
                }
            }
            return;
        }

        seen_regular = true;

        if !is_valid_h2_field_name(name) || !is_valid_h2_field_value(value) {
            RequestReject::latch(&mut reject, RequestReject::Reset(ErrorCode::ProtocolError));
            return;
        }

        if is_forbidden_connection_header(name) {
            RequestReject::latch(&mut reject, RequestReject::Reset(ErrorCode::ProtocolError));
            return;
        }
        if name == b"te" && value != b"trailers" {
            RequestReject::latch(&mut reject, RequestReject::Reset(ErrorCode::ProtocolError));
            return;
        }

        regular_count = regular_count.saturating_add(1);
        regular_bytes = regular_bytes
            .saturating_add(name.len())
            .saturating_add(value.len());
        if regular_count > MAX_REQUEST_HEADERS || regular_bytes > REQUEST_HEADER_SIZE {
            RequestReject::latch(
                &mut reject,
                RequestReject::HttpStatus(Status::RequestHeaderFieldsTooLarge),
            );
            return;
        }

        if name == b"host" {
            if seen_host {
                RequestReject::latch(&mut reject, RequestReject::Reset(ErrorCode::ProtocolError));
                return;
            }
            seen_host = true;
            if !syntax::is_valid_host_bytes(value) {
                RequestReject::latch(&mut reject, RequestReject::HttpStatus(Status::BadRequest));
            } else if reject.is_none() {
                match intern_host(value) {
                    Ok(h) => host = Some(h),
                    Err(st) => {
                        RequestReject::latch(&mut reject, RequestReject::HttpStatus(st));
                    }
                }
            }
            return;
        }

        if name == b"content-length" {
            let Some(cl) = parse_content_length(value) else {
                RequestReject::latch(&mut reject, RequestReject::Reset(ErrorCode::ProtocolError));
                return;
            };
            if let Some(prev) = content_length {
                if prev != cl {
                    RequestReject::latch(
                        &mut reject,
                        RequestReject::Reset(ErrorCode::ProtocolError),
                    );
                    return;
                }
            } else {
                content_length = Some(cl);
                if cl > MAX_REQUEST_BODY_SIZE as u64 {
                    RequestReject::latch(
                        &mut reject,
                        RequestReject::HttpStatus(Status::PayloadTooLarge),
                    );
                    return;
                }
            }
        } else if name == b"expect" {
            if value.eq_ignore_ascii_case(b"100-continue") {
                expect_100_continue = true;
            } else {
                RequestReject::latch(
                    &mut reject,
                    RequestReject::HttpStatus(Status::ExpectationFailed),
                );
                return;
            }
        } else if name == b"cookie" {
            if reject.is_none() {
                cookies.push(value.to_vec());
            }
            return;
        }

        if reject.is_none()
            && let Err(status) =
                Request::push_wire_header(&mut headers, &mut seen_singletons, name, value)
        {
            RequestReject::latch(&mut reject, RequestReject::HttpStatus(status));
        }
    })?;

    if let Some(err) = reject {
        return Ok(Err(err));
    }

    let (Some(method), true) = (method, seen_scheme) else {
        return Ok(Err(RequestReject::Reset(ErrorCode::ProtocolError)));
    };

    let (path, query) = match parsed_path {
        ParsedPath::None => return Ok(Err(RequestReject::Reset(ErrorCode::ProtocolError))),
        ParsedPath::Asterisk => {
            if method != Method::Options {
                return Ok(Err(RequestReject::HttpStatus(Status::BadRequest)));
            }
            (Cow::Borrowed("*"), Cow::Borrowed(""))
        }
        ParsedPath::Origin(p, q) => (p, q),
    };

    // Validate `:authority` / `host` consistency and populate `Host` for domain routing.
    match (authority, host) {
        (Some(auth), Some(h)) => {
            if !auth.eq_ignore_ascii_case(&h) {
                return Ok(Err(RequestReject::Reset(ErrorCode::ProtocolError)));
            }
            headers.push_direct(Cow::Borrowed("Host"), h);
        }
        (Some(auth), None) => {
            headers.push_direct(Cow::Borrowed("Host"), auth);
        }
        (None, Some(h)) => {
            headers.push_direct(Cow::Borrowed("Host"), h);
        }
        (None, None) => {}
    }

    // RFC 9113 §8.2.3: join multiple `cookie` header fields with `"; "`.
    if !cookies.is_empty() {
        let joined = if cookies.len() == 1 {
            cookies.pop().unwrap_or_default()
        } else {
            let total_len: usize =
                cookies.iter().map(Vec::len).sum::<usize>() + (cookies.len() - 1) * 2;
            let mut out = Vec::with_capacity(total_len);
            for (idx, part) in cookies.iter().enumerate() {
                if idx > 0 {
                    out.extend_from_slice(b"; ");
                }
                out.extend_from_slice(part);
            }
            out
        };
        if let Err(status) =
            Request::push_wire_header(&mut headers, &mut seen_singletons, b"Cookie", &joined)
        {
            return Ok(Err(RequestReject::HttpStatus(status)));
        }
    }

    let is_head = method == Method::Head;
    let request = Request {
        method,
        path,
        query,
        version: Version::Http2,
        headers,
        body: Vec::new(),
        params: Params::new(),
    };

    Ok(Ok(ParsedH2Request {
        request,
        is_head,
        expected_content_length: content_length.map(|n| n as usize),
        expect_100_continue,
    }))
}

/// Decode and validate a trailing `HEADERS` block (RFC 9113 §8.1 / RFC 9110 §6.5.1),
/// always finishing HPACK decoding to preserve dynamic-table synchronization.
pub(super) fn decode_h2_trailers(
    decoder: &mut HpackDecoder,
    block: &[u8],
) -> Result<Result<(), ErrorCode>, ErrorCode> {
    let mut stream_err: Option<ErrorCode> = None;
    let mut count = 0usize;
    let mut bytes = 0usize;

    decoder.decode(block, |name, value| {
        if stream_err.is_some() {
            return;
        }
        if name.starts_with(b":")
            || !is_valid_h2_field_name(name)
            || !is_valid_h2_field_value(value)
            || is_forbidden_connection_header(name)
            || syntax::is_forbidden_trailer(name)
        {
            stream_err = Some(ErrorCode::ProtocolError);
            return;
        }
        count = count.saturating_add(1);
        bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
        if count > MAX_REQUEST_HEADERS || bytes > REQUEST_HEADER_SIZE {
            stream_err = Some(ErrorCode::EnhanceYourCalm);
        }
    })?;

    Ok(match stream_err {
        Some(code) => Err(code),
        None => Ok(()),
    })
}
