//! HTTP/2 frame header/payload codec and growable frame reader (RFC 9113 §4, §6).

use super::DEFAULT_MAX_FRAME_SIZE;
use super::error::{ErrorCode, H2Error};

/// HTTP/2 frame flag bitmasks (RFC 9113 §6).
pub mod flags {
    pub const END_STREAM: u8 = 0x01;
    pub const ACK: u8 = 0x01;
    pub const END_HEADERS: u8 = 0x04;
    pub const PADDED: u8 = 0x08;
    pub const PRIORITY: u8 = 0x20;
}

/// HTTP/2 frame types (RFC 9113 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Data,
    Headers,
    Priority,
    RstStream,
    Settings,
    PushPromise,
    Ping,
    GoAway,
    WindowUpdate,
    Continuation,
    Unknown(u8),
}

impl FrameType {
    #[inline]
    pub const fn from_u8(ty: u8) -> Self {
        match ty {
            0x0 => Self::Data,
            0x1 => Self::Headers,
            0x2 => Self::Priority,
            0x3 => Self::RstStream,
            0x4 => Self::Settings,
            0x5 => Self::PushPromise,
            0x6 => Self::Ping,
            0x7 => Self::GoAway,
            0x8 => Self::WindowUpdate,
            0x9 => Self::Continuation,
            other => Self::Unknown(other),
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Data => 0x0,
            Self::Headers => 0x1,
            Self::Priority => 0x2,
            Self::RstStream => 0x3,
            Self::Settings => 0x4,
            Self::PushPromise => 0x5,
            Self::Ping => 0x6,
            Self::GoAway => 0x7,
            Self::WindowUpdate => 0x8,
            Self::Continuation => 0x9,
            Self::Unknown(other) => other,
        }
    }
}

/// Decoded 9-byte HTTP/2 frame header (RFC 9113 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub length: u32,
    pub frame_type: FrameType,
    pub flags: u8,
    pub stream_id: u32,
}

impl FrameHeader {
    pub const LEN: usize = 9;

    #[inline]
    pub const fn decode(raw: &[u8; Self::LEN]) -> Self {
        let length = ((raw[0] as u32) << 16) | ((raw[1] as u32) << 8) | (raw[2] as u32);
        let frame_type = FrameType::from_u8(raw[3]);
        let flags = raw[4];
        let stream_id = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]) & 0x7fff_ffff;
        Self {
            length,
            frame_type,
            flags,
            stream_id,
        }
    }

    #[inline]
    pub fn encode(&self, dst: &mut Vec<u8>) {
        let len = self.length;
        let sid = (self.stream_id & 0x7fff_ffff).to_be_bytes();
        dst.extend_from_slice(&[
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            self.frame_type.as_u8(),
            self.flags,
            sid[0],
            sid[1],
            sid[2],
            sid[3],
        ]);
    }
}

/// Decoded zero-copy HTTP/2 frame borrowing payload slices from the connection buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    Data {
        stream_id: u32,
        end_stream: bool,
        data: &'a [u8],
    },
    Headers {
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        fragment: &'a [u8],
    },
    Priority {
        stream_id: u32,
    },
    RstStream {
        stream_id: u32,
        error_code: ErrorCode,
    },
    Settings {
        ack: bool,
        payload: &'a [u8],
    },
    Ping {
        ack: bool,
        opaque_data: [u8; 8],
    },
    GoAway {
        last_stream_id: u32,
        error_code: ErrorCode,
        debug_data: &'a [u8],
    },
    WindowUpdate {
        stream_id: u32,
        increment: u32,
    },
    Continuation {
        stream_id: u32,
        end_headers: bool,
        fragment: &'a [u8],
    },
    Unknown {
        header: FrameHeader,
        payload: &'a [u8],
    },
}

#[inline]
fn strip_padding(payload: &[u8], padded: bool) -> Result<&[u8], H2Error> {
    if !padded {
        return Ok(payload);
    }
    let Some((&pad_len, rest)) = payload.split_first() else {
        return Err(H2Error::Connection(ErrorCode::ProtocolError));
    };
    let pad_len = usize::from(pad_len);
    if pad_len > rest.len() {
        return Err(H2Error::Connection(ErrorCode::ProtocolError));
    }
    Ok(&rest[..rest.len() - pad_len])
}

impl<'a> Frame<'a> {
    /// Validate and decode a frame from its header and exact `header.length`-byte payload.
    pub fn decode(header: FrameHeader, payload: &'a [u8]) -> Result<Self, H2Error> {
        let sid = header.stream_id;
        let f = header.flags;

        match header.frame_type {
            FrameType::Data => {
                if sid == 0 {
                    return Err(H2Error::Connection(ErrorCode::ProtocolError));
                }
                let data = strip_padding(payload, (f & flags::PADDED) != 0)?;
                Ok(Self::Data {
                    stream_id: sid,
                    end_stream: (f & flags::END_STREAM) != 0,
                    data,
                })
            }
            FrameType::Headers => {
                if sid == 0 {
                    return Err(H2Error::Connection(ErrorCode::ProtocolError));
                }
                let mut rest = strip_padding(payload, (f & flags::PADDED) != 0)?;
                if (f & flags::PRIORITY) != 0 {
                    if rest.len() < 5 {
                        return Err(H2Error::Connection(ErrorCode::FrameSizeError));
                    }
                    // RFC 9113 §5.3: priority signaling is deprecated and ignored by the server.
                    rest = &rest[5..];
                }
                Ok(Self::Headers {
                    stream_id: sid,
                    end_stream: (f & flags::END_STREAM) != 0,
                    end_headers: (f & flags::END_HEADERS) != 0,
                    fragment: rest,
                })
            }
            FrameType::Priority => {
                if sid == 0 {
                    return Err(H2Error::Connection(ErrorCode::ProtocolError));
                }
                if payload.len() != 5 {
                    return Err(H2Error::Stream(sid, ErrorCode::FrameSizeError));
                }
                Ok(Self::Priority { stream_id: sid })
            }
            FrameType::RstStream => {
                if sid == 0 {
                    return Err(H2Error::Connection(ErrorCode::ProtocolError));
                }
                if payload.len() != 4 {
                    return Err(H2Error::Connection(ErrorCode::FrameSizeError));
                }
                let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Ok(Self::RstStream {
                    stream_id: sid,
                    error_code: ErrorCode::from_u32(code),
                })
            }
            FrameType::Settings => {
                if sid != 0 {
                    return Err(H2Error::Connection(ErrorCode::ProtocolError));
                }
                let ack = (f & flags::ACK) != 0;
                if ack && !payload.is_empty() {
                    return Err(H2Error::Connection(ErrorCode::FrameSizeError));
                }
                if !payload.len().is_multiple_of(6) {
                    return Err(H2Error::Connection(ErrorCode::FrameSizeError));
                }
                Ok(Self::Settings { ack, payload })
            }
            FrameType::PushPromise => {
                // RFC 9113 §8.4: clients MUST NOT send PUSH_PROMISE frames.
                Err(H2Error::Connection(ErrorCode::ProtocolError))
            }
            FrameType::Ping => {
                if sid != 0 {
                    return Err(H2Error::Connection(ErrorCode::ProtocolError));
                }
                if payload.len() != 8 {
                    return Err(H2Error::Connection(ErrorCode::FrameSizeError));
                }
                let mut opaque_data = [0u8; 8];
                opaque_data.copy_from_slice(payload);
                Ok(Self::Ping {
                    ack: (f & flags::ACK) != 0,
                    opaque_data,
                })
            }
            FrameType::GoAway => {
                if sid != 0 {
                    return Err(H2Error::Connection(ErrorCode::ProtocolError));
                }
                if payload.len() < 8 {
                    return Err(H2Error::Connection(ErrorCode::FrameSizeError));
                }
                let last_stream_id =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7fff_ffff;
                let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                Ok(Self::GoAway {
                    last_stream_id,
                    error_code: ErrorCode::from_u32(code),
                    debug_data: &payload[8..],
                })
            }
            FrameType::WindowUpdate => {
                if payload.len() != 4 {
                    return Err(H2Error::Connection(ErrorCode::FrameSizeError));
                }
                let increment =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7fff_ffff;
                if increment == 0 {
                    if sid == 0 {
                        return Err(H2Error::Connection(ErrorCode::ProtocolError));
                    }
                    return Err(H2Error::Stream(sid, ErrorCode::ProtocolError));
                }
                Ok(Self::WindowUpdate {
                    stream_id: sid,
                    increment,
                })
            }
            FrameType::Continuation => {
                if sid == 0 {
                    return Err(H2Error::Connection(ErrorCode::ProtocolError));
                }
                Ok(Self::Continuation {
                    stream_id: sid,
                    end_headers: (f & flags::END_HEADERS) != 0,
                    fragment: payload,
                })
            }
            FrameType::Unknown(_) => Ok(Self::Unknown { header, payload }),
        }
    }
}

/// Encode a `SETTINGS` ACK frame (stream 0, empty payload).
#[inline]
pub fn encode_settings_ack(dst: &mut Vec<u8>) {
    FrameHeader {
        length: 0,
        frame_type: FrameType::Settings,
        flags: flags::ACK,
        stream_id: 0,
    }
    .encode(dst);
}

/// Encode a `PING` or `PING ACK` frame (stream 0, 8-byte opaque payload).
#[inline]
pub fn encode_ping(dst: &mut Vec<u8>, ack: bool, opaque_data: [u8; 8]) {
    FrameHeader {
        length: 8,
        frame_type: FrameType::Ping,
        flags: if ack { flags::ACK } else { 0 },
        stream_id: 0,
    }
    .encode(dst);
    dst.extend_from_slice(&opaque_data);
}

/// Encode a `GOAWAY` frame (stream 0).
#[inline]
pub fn encode_goaway(dst: &mut Vec<u8>, last_stream_id: u32, code: ErrorCode, debug_data: &[u8]) {
    let payload_len = 8usize.saturating_add(debug_data.len());
    FrameHeader {
        length: payload_len as u32,
        frame_type: FrameType::GoAway,
        flags: 0,
        stream_id: 0,
    }
    .encode(dst);
    dst.extend_from_slice(&(last_stream_id & 0x7fff_ffff).to_be_bytes());
    dst.extend_from_slice(&code.as_u32().to_be_bytes());
    dst.extend_from_slice(debug_data);
}

/// Encode an `RST_STREAM` frame for `stream_id`.
#[inline]
pub fn encode_rst_stream(dst: &mut Vec<u8>, stream_id: u32, code: ErrorCode) {
    FrameHeader {
        length: 4,
        frame_type: FrameType::RstStream,
        flags: 0,
        stream_id,
    }
    .encode(dst);
    dst.extend_from_slice(&code.as_u32().to_be_bytes());
}

/// Encode a `WINDOW_UPDATE` frame for `stream_id` (`0` for connection-level).
#[inline]
pub fn encode_window_update(dst: &mut Vec<u8>, stream_id: u32, increment: u32) {
    FrameHeader {
        length: 4,
        frame_type: FrameType::WindowUpdate,
        flags: 0,
        stream_id,
    }
    .encode(dst);
    dst.extend_from_slice(&(increment & 0x7fff_ffff).to_be_bytes());
}

/// Encode an HPACK header block as a `HEADERS` frame followed by `CONTINUATION` frames when the
/// block exceeds `max_frame_size`.
pub fn encode_headers_block(
    dst: &mut Vec<u8>,
    stream_id: u32,
    end_stream: bool,
    block: &[u8],
    max_frame_size: usize,
) {
    let max_chunk = max_frame_size.max(DEFAULT_MAX_FRAME_SIZE as usize);
    let first_len = block.len().min(max_chunk);
    let mut first_flags = if end_stream { flags::END_STREAM } else { 0 };
    if first_len == block.len() {
        first_flags |= flags::END_HEADERS;
    }

    FrameHeader {
        length: first_len as u32,
        frame_type: FrameType::Headers,
        flags: first_flags,
        stream_id,
    }
    .encode(dst);
    dst.extend_from_slice(&block[..first_len]);

    let mut offset = first_len;
    while offset < block.len() {
        let end = (offset + max_chunk).min(block.len());
        let cont_flags = if end == block.len() {
            flags::END_HEADERS
        } else {
            0
        };
        FrameHeader {
            length: (end - offset) as u32,
            frame_type: FrameType::Continuation,
            flags: cont_flags,
            stream_id,
        }
        .encode(dst);
        dst.extend_from_slice(&block[offset..end]);
        offset = end;
    }
}

/// Encode a single `DATA` frame for `stream_id`.
#[inline]
pub fn encode_data(dst: &mut Vec<u8>, stream_id: u32, end_stream: bool, data: &[u8]) {
    FrameHeader {
        length: data.len() as u32,
        frame_type: FrameType::Data,
        flags: if end_stream { flags::END_STREAM } else { 0 },
        stream_id,
    }
    .encode(dst);
    dst.extend_from_slice(data);
}

const INITIAL_READ_BUF: usize = crate::constants::REQUEST_BUFFER_SIZE;
const RETAIN_MAX_READ_BUF: usize = 64 * 1024;

/// Growable sans-IO HTTP/2 frame buffer that yields validated frames while enforcing
/// `max_frame_size` before buffering oversized payloads.
pub struct FrameReader {
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    max_frame_size: u32,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameReader {
    pub fn new() -> Self {
        Self::with_initial(Vec::new())
    }

    pub fn with_initial(mut initial: Vec<u8>) -> Self {
        let filled = initial.len();
        let target_cap = filled.max(INITIAL_READ_BUF);
        if initial.len() < target_cap {
            initial.resize(target_cap, 0);
        }
        Self {
            buf: initial,
            pos: 0,
            filled,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }

    /// Construct a `FrameReader` directly from an already-allocated `(buf, pos, filled)` buffer
    /// (zero allocation / zero copy handoff from HTTP/1 sniffing or `Upgrade: h2c`).
    #[inline]
    pub(crate) fn from_parts(mut buf: Vec<u8>, pos: usize, filled: usize) -> Self {
        if buf.len() < INITIAL_READ_BUF {
            buf.resize(INITIAL_READ_BUF, 0);
        }
        Self {
            buf,
            pos,
            filled,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }

    #[inline]
    pub fn set_max_frame_size(&mut self, max_frame_size: u32) {
        self.max_frame_size = max_frame_size;
    }

    #[inline]
    pub fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..self.filled]
    }

    #[inline]
    pub fn has_partial_frame(&self) -> bool {
        self.pos < self.filled
    }

    #[inline]
    pub fn consume_bytes(&mut self, n: usize) {
        debug_assert!(n <= self.filled - self.pos);
        self.pos += n;
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
            if self.buf.len() > RETAIN_MAX_READ_BUF {
                self.buf.resize(INITIAL_READ_BUF, 0);
                self.buf.shrink_to_fit();
            }
        }
    }

    /// Ensure spare space at the tail of the buffer and return the writable slice for socket reads.
    pub fn prepare_read(&mut self) -> &mut [u8] {
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        } else if self.pos > 0 && (self.buf.len() - self.filled) < 1024 {
            self.buf.copy_within(self.pos..self.filled, 0);
            self.filled -= self.pos;
            self.pos = 0;
        }

        // If we already know the pending frame size, make sure there is room to finish it.
        let available = self.filled - self.pos;
        let needed_total = if available >= FrameHeader::LEN {
            let hdr_raw: [u8; FrameHeader::LEN] = [
                self.buf[self.pos],
                self.buf[self.pos + 1],
                self.buf[self.pos + 2],
                self.buf[self.pos + 3],
                self.buf[self.pos + 4],
                self.buf[self.pos + 5],
                self.buf[self.pos + 6],
                self.buf[self.pos + 7],
                self.buf[self.pos + 8],
            ];
            let hdr = FrameHeader::decode(&hdr_raw);
            let clamped_len = hdr.length.min(self.max_frame_size) as usize;
            FrameHeader::LEN + clamped_len
        } else {
            INITIAL_READ_BUF
        };

        let tail = self.buf.len() - self.filled;
        if tail == 0 || (available < needed_total && (self.buf.len() - self.pos) < needed_total) {
            if self.pos > 0 {
                self.buf.copy_within(self.pos..self.filled, 0);
                self.filled -= self.pos;
                self.pos = 0;
            }
            let min_cap = needed_total.max(self.filled + 4096);
            let new_cap = (self.buf.len() * 2).max(min_cap);
            self.buf.resize(new_cap, 0);
        }

        &mut self.buf[self.filled..]
    }

    #[inline]
    pub fn advance_filled(&mut self, n: usize) {
        debug_assert!(self.filled + n <= self.buf.len());
        self.filled += n;
    }

    /// Inspect the next frame header without consuming it.
    ///
    /// Returns `Ok(Some(header))` once the entire frame (`9 + header.length` bytes) is buffered,
    /// `Ok(None)` when more bytes are needed, or `Err(FrameSizeError)` immediately if the frame's
    /// declared length exceeds `self.max_frame_size`.
    #[inline]
    pub fn peek_complete_header(&self) -> Result<Option<FrameHeader>, H2Error> {
        let avail = self.filled - self.pos;
        if avail < FrameHeader::LEN {
            return Ok(None);
        }
        let raw: [u8; FrameHeader::LEN] = [
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
            self.buf[self.pos + 4],
            self.buf[self.pos + 5],
            self.buf[self.pos + 6],
            self.buf[self.pos + 7],
            self.buf[self.pos + 8],
        ];
        let header = FrameHeader::decode(&raw);
        if header.length > self.max_frame_size {
            return Err(H2Error::Connection(ErrorCode::FrameSizeError));
        }
        let total = FrameHeader::LEN + header.length as usize;
        if avail < total {
            return Ok(None);
        }
        Ok(Some(header))
    }

    /// Borrow the payload slice for a frame previously returned by [`Self::peek_complete_header`].
    #[inline]
    pub fn current_payload(&self, header: FrameHeader) -> &[u8] {
        let start = self.pos + FrameHeader::LEN;
        let end = start + header.length as usize;
        &self.buf[start..end]
    }

    /// Consume a frame previously returned by [`Self::peek_complete_header`].
    #[inline]
    pub fn consume_frame(&mut self, header: FrameHeader) {
        self.consume_bytes(FrameHeader::LEN + header.length as usize);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_masks_reserved_bit_and_roundtrips() {
        let raw = [0x00, 0x00, 0x05, 0x00, flags::END_STREAM, 0x80, 0, 0, 3];
        let hdr = FrameHeader::decode(&raw);
        assert_eq!(hdr.length, 5);
        assert_eq!(hdr.frame_type, FrameType::Data);
        assert_eq!(hdr.flags, flags::END_STREAM);
        assert_eq!(hdr.stream_id, 3);

        let mut encoded = Vec::new();
        hdr.encode(&mut encoded);
        assert_eq!(encoded, [0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0, 0, 3]);
    }

    #[test]
    fn padded_data_and_headers_with_priority_decode_correctly() {
        // Padded DATA: pad_len=2, data="hi", padding=[0, 0]
        let hdr = FrameHeader {
            length: 5,
            frame_type: FrameType::Data,
            flags: flags::PADDED | flags::END_STREAM,
            stream_id: 1,
        };
        let frame = Frame::decode(hdr, &[2, b'h', b'i', 0, 0]).unwrap();
        assert_eq!(
            frame,
            Frame::Data {
                stream_id: 1,
                end_stream: true,
                data: b"hi"
            }
        );

        // Over-long padding -> PROTOCOL_ERROR
        assert_eq!(
            Frame::decode(hdr, &[5, 0, 0, 0, 0]),
            Err(H2Error::Connection(ErrorCode::ProtocolError))
        );

        // HEADERS with PRIORITY + PADDED
        let h_hdr = FrameHeader {
            length: 10,
            frame_type: FrameType::Headers,
            flags: flags::PADDED | flags::PRIORITY | flags::END_HEADERS,
            stream_id: 3,
        };
        let h_frame = Frame::decode(h_hdr, &[2, 0, 0, 0, 0, 16, 0x82, 0x86, 0, 0]).unwrap();
        assert_eq!(
            h_frame,
            Frame::Headers {
                stream_id: 3,
                end_stream: false,
                end_headers: true,
                fragment: &[0x82, 0x86],
            }
        );
    }

    #[test]
    fn control_frame_validation_rules() {
        // WINDOW_UPDATE with increment 0 -> connection error on 0, stream error on >0
        let wu0 = FrameHeader {
            length: 4,
            frame_type: FrameType::WindowUpdate,
            flags: 0,
            stream_id: 0,
        };
        assert_eq!(
            Frame::decode(wu0, &[0, 0, 0, 0]),
            Err(H2Error::Connection(ErrorCode::ProtocolError))
        );
        let wu1 = FrameHeader {
            stream_id: 5,
            ..wu0
        };
        assert_eq!(
            Frame::decode(wu1, &[0, 0, 0, 0]),
            Err(H2Error::Stream(5, ErrorCode::ProtocolError))
        );

        // PUSH_PROMISE from client -> PROTOCOL_ERROR
        let pp = FrameHeader {
            length: 4,
            frame_type: FrameType::PushPromise,
            flags: 0,
            stream_id: 1,
        };
        assert_eq!(
            Frame::decode(pp, &[0, 0, 0, 2]),
            Err(H2Error::Connection(ErrorCode::ProtocolError))
        );

        // SETTINGS ACK with non-empty payload -> FRAME_SIZE_ERROR
        let sack = FrameHeader {
            length: 6,
            frame_type: FrameType::Settings,
            flags: flags::ACK,
            stream_id: 0,
        };
        assert_eq!(
            Frame::decode(sack, &[0; 6]),
            Err(H2Error::Connection(ErrorCode::FrameSizeError))
        );
    }

    #[test]
    fn encode_headers_block_splits_into_continuations() {
        let block = vec![0x82u8; DEFAULT_MAX_FRAME_SIZE as usize + 10];
        let mut out = Vec::new();
        encode_headers_block(&mut out, 7, true, &block, DEFAULT_MAX_FRAME_SIZE as usize);

        let mut reader = FrameReader::with_initial(out);
        let h1 = reader.peek_complete_header().unwrap().unwrap();
        assert_eq!(h1.frame_type, FrameType::Headers);
        assert_eq!(h1.flags, flags::END_STREAM);
        assert_eq!(h1.length, DEFAULT_MAX_FRAME_SIZE);
        reader.consume_frame(h1);

        let h2 = reader.peek_complete_header().unwrap().unwrap();
        assert_eq!(h2.frame_type, FrameType::Continuation);
        assert_eq!(h2.flags, flags::END_HEADERS);
        assert_eq!(h2.length, 10);
        reader.consume_frame(h2);
        assert!(!reader.has_partial_frame());
    }
}
