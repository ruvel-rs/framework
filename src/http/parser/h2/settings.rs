//! HTTP/2 SETTINGS parameters and validation (RFC 9113 §6.5.2).

use crate::constants::{
    H2_MAX_CONCURRENT_STREAMS, MAX_REQUEST_HEADERS, REQUEST_HEADER_SIZE, REQUEST_LINE_SIZE,
};

use super::error::{ErrorCode, H2Error};
use super::frame::{FrameHeader, FrameType};
use super::{DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, MAX_FLOW_CONTROL_WINDOW};

pub const SETTING_HEADER_TABLE_SIZE: u16 = 0x1;
pub const SETTING_ENABLE_PUSH: u16 = 0x2;
pub const SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x3;
pub const SETTING_INITIAL_WINDOW_SIZE: u16 = 0x4;
pub const SETTING_MAX_FRAME_SIZE: u16 = 0x5;
pub const SETTING_MAX_HEADER_LIST_SIZE: u16 = 0x6;

const MAX_ALLOWED_FRAME_SIZE: u32 = 16_777_215;

/// Compute the RFC 9113 §6.5.2 `SETTINGS_MAX_HEADER_LIST_SIZE` advertised by the server from the
/// existing compile-time request limits (`REQUEST_LINE_SIZE`, `REQUEST_HEADER_SIZE`, and
/// `MAX_REQUEST_HEADERS`, adding 32 bytes per entry for RFC 7541 overhead).
pub const fn advertised_max_header_list_size() -> u32 {
    let overhead = MAX_REQUEST_HEADERS.saturating_add(4).saturating_mul(32);
    let total = REQUEST_LINE_SIZE
        .saturating_add(REQUEST_HEADER_SIZE)
        .saturating_add(overhead);
    if total > u32::MAX as usize {
        u32::MAX
    } else {
        total as u32
    }
}

/// Active HTTP/2 connection settings (RFC 9113 §6.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub header_table_size: u32,
    pub enable_push: bool,
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: u32,
    pub max_frame_size: u32,
    pub max_header_list_size: Option<u32>,
}

impl Default for Settings {
    fn default() -> Self {
        Self::new()
    }
}

impl Settings {
    /// RFC 9113 §6.5.2 default initial peer settings.
    #[inline]
    pub const fn new() -> Self {
        Self {
            header_table_size: 4096,
            enable_push: true,
            max_concurrent_streams: None,
            initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: None,
        }
    }

    /// Default settings advertised by the Ruvel HTTP/2 server.
    #[inline]
    pub const fn default_server_advertised() -> Self {
        Self {
            header_table_size: 4096,
            enable_push: false,
            max_concurrent_streams: Some(H2_MAX_CONCURRENT_STREAMS),
            initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: Some(advertised_max_header_list_size()),
        }
    }

    /// Decode a raw `SETTINGS` payload (sequence of 6-byte `(id, value)` pairs) and apply it to
    /// `self`, validating all RFC 9113 §6.5.2 parameter bounds.
    pub fn decode_and_apply(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        if !payload.len().is_multiple_of(6) {
            return Err(H2Error::Connection(ErrorCode::FrameSizeError));
        }

        let mut next = *self;
        for chunk in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                SETTING_HEADER_TABLE_SIZE => {
                    next.header_table_size = val;
                }
                SETTING_ENABLE_PUSH => match val {
                    0 => next.enable_push = false,
                    1 => next.enable_push = true,
                    _ => return Err(H2Error::Connection(ErrorCode::ProtocolError)),
                },
                SETTING_MAX_CONCURRENT_STREAMS => {
                    next.max_concurrent_streams = Some(val);
                }
                SETTING_INITIAL_WINDOW_SIZE => {
                    if val > MAX_FLOW_CONTROL_WINDOW {
                        return Err(H2Error::Connection(ErrorCode::FlowControlError));
                    }
                    next.initial_window_size = val;
                }
                SETTING_MAX_FRAME_SIZE => {
                    if !(DEFAULT_MAX_FRAME_SIZE..=MAX_ALLOWED_FRAME_SIZE).contains(&val) {
                        return Err(H2Error::Connection(ErrorCode::ProtocolError));
                    }
                    next.max_frame_size = val;
                }
                SETTING_MAX_HEADER_LIST_SIZE => {
                    next.max_header_list_size = Some(val);
                }
                // RFC 9113 §6.5.2: unknown setting identifiers MUST be ignored.
                _ => {}
            }
        }

        *self = next;
        Ok(())
    }

    /// Encode this `Settings` as an HTTP/2 `SETTINGS` frame into `dst`.
    pub fn encode_server_initial(&self, dst: &mut Vec<u8>) {
        let mut pairs = [(0u16, 0u32); 4];
        let mut count = 0usize;

        pairs[count] = (SETTING_ENABLE_PUSH, u32::from(self.enable_push));
        count += 1;
        if let Some(max_streams) = self.max_concurrent_streams {
            pairs[count] = (SETTING_MAX_CONCURRENT_STREAMS, max_streams);
            count += 1;
        }
        if let Some(max_hdrs) = self.max_header_list_size {
            pairs[count] = (SETTING_MAX_HEADER_LIST_SIZE, max_hdrs);
            count += 1;
        }
        if self.max_frame_size != DEFAULT_MAX_FRAME_SIZE {
            pairs[count] = (SETTING_MAX_FRAME_SIZE, self.max_frame_size);
            count += 1;
        }

        let payload_len = (count * 6) as u32;
        FrameHeader {
            length: payload_len,
            frame_type: FrameType::Settings,
            flags: 0,
            stream_id: 0,
        }
        .encode(dst);

        for &(id, val) in &pairs[..count] {
            dst.extend_from_slice(&id.to_be_bytes());
            dst.extend_from_slice(&val.to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_apply_validates_bounds_and_ignores_unknown() {
        let mut s = Settings::new();
        let mut payload = Vec::new();
        payload.extend_from_slice(&SETTING_ENABLE_PUSH.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&SETTING_MAX_CONCURRENT_STREAMS.to_be_bytes());
        payload.extend_from_slice(&100u32.to_be_bytes());
        payload.extend_from_slice(&SETTING_INITIAL_WINDOW_SIZE.to_be_bytes());
        payload.extend_from_slice(&131_072u32.to_be_bytes());
        payload.extend_from_slice(&0x9999u16.to_be_bytes());
        payload.extend_from_slice(&42u32.to_be_bytes());

        s.decode_and_apply(&payload).unwrap();
        assert!(!s.enable_push);
        assert_eq!(s.max_concurrent_streams, Some(100));
        assert_eq!(s.initial_window_size, 131_072);

        // Invalid length
        assert_eq!(
            s.decode_and_apply(&[0, 1, 2, 3, 4]),
            Err(H2Error::Connection(ErrorCode::FrameSizeError))
        );

        // Invalid ENABLE_PUSH = 2
        let bad_push = [0, 2, 0, 0, 0, 2];
        assert_eq!(
            s.decode_and_apply(&bad_push),
            Err(H2Error::Connection(ErrorCode::ProtocolError))
        );

        // Invalid INITIAL_WINDOW_SIZE > 2^31 - 1
        let bad_win = [0, 4, 0x80, 0, 0, 0];
        assert_eq!(
            s.decode_and_apply(&bad_win),
            Err(H2Error::Connection(ErrorCode::FlowControlError))
        );

        // Invalid MAX_FRAME_SIZE < 16384
        let bad_frame = [0, 5, 0, 0, 0x3f, 0xff];
        assert_eq!(
            s.decode_and_apply(&bad_frame),
            Err(H2Error::Connection(ErrorCode::ProtocolError))
        );
    }
}
