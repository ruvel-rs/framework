//! HTTP/2 error codes (RFC 9113 §7) and connection/stream error classification.

use std::fmt;

/// HTTP/2 32-bit error codes (RFC 9113 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    NoError,
    ProtocolError,
    InternalError,
    FlowControlError,
    SettingsTimeout,
    StreamClosed,
    FrameSizeError,
    RefusedStream,
    Cancel,
    CompressionError,
    ConnectError,
    EnhanceYourCalm,
    InadequateSecurity,
    Http11Required,
    Unknown(u32),
}

impl ErrorCode {
    #[inline]
    pub const fn from_u32(code: u32) -> Self {
        match code {
            0x0 => Self::NoError,
            0x1 => Self::ProtocolError,
            0x2 => Self::InternalError,
            0x3 => Self::FlowControlError,
            0x4 => Self::SettingsTimeout,
            0x5 => Self::StreamClosed,
            0x6 => Self::FrameSizeError,
            0x7 => Self::RefusedStream,
            0x8 => Self::Cancel,
            0x9 => Self::CompressionError,
            0xa => Self::ConnectError,
            0xb => Self::EnhanceYourCalm,
            0xc => Self::InadequateSecurity,
            0xd => Self::Http11Required,
            other => Self::Unknown(other),
        }
    }

    #[inline]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::NoError => 0x0,
            Self::ProtocolError => 0x1,
            Self::InternalError => 0x2,
            Self::FlowControlError => 0x3,
            Self::SettingsTimeout => 0x4,
            Self::StreamClosed => 0x5,
            Self::FrameSizeError => 0x6,
            Self::RefusedStream => 0x7,
            Self::Cancel => 0x8,
            Self::CompressionError => 0x9,
            Self::ConnectError => 0xa,
            Self::EnhanceYourCalm => 0xb,
            Self::InadequateSecurity => 0xc,
            Self::Http11Required => 0xd,
            Self::Unknown(other) => other,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoError => f.write_str("NO_ERROR"),
            Self::ProtocolError => f.write_str("PROTOCOL_ERROR"),
            Self::InternalError => f.write_str("INTERNAL_ERROR"),
            Self::FlowControlError => f.write_str("FLOW_CONTROL_ERROR"),
            Self::SettingsTimeout => f.write_str("SETTINGS_TIMEOUT"),
            Self::StreamClosed => f.write_str("STREAM_CLOSED"),
            Self::FrameSizeError => f.write_str("FRAME_SIZE_ERROR"),
            Self::RefusedStream => f.write_str("REFUSED_STREAM"),
            Self::Cancel => f.write_str("CANCEL"),
            Self::CompressionError => f.write_str("COMPRESSION_ERROR"),
            Self::ConnectError => f.write_str("CONNECT_ERROR"),
            Self::EnhanceYourCalm => f.write_str("ENHANCE_YOUR_CALM"),
            Self::InadequateSecurity => f.write_str("INADEQUATE_SECURITY"),
            Self::Http11Required => f.write_str("HTTP_1_1_REQUIRED"),
            Self::Unknown(code) => write!(f, "UNKNOWN({code:#x})"),
        }
    }
}

/// HTTP/2 protocol error scoped to either the entire connection or a single stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2Error {
    /// Connection-level error requiring `GOAWAY` and connection teardown.
    Connection(ErrorCode),
    /// Stream-level error requiring `RST_STREAM(stream_id, error_code)`.
    Stream(u32, ErrorCode),
}

impl fmt::Display for H2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(code) => write!(f, "HTTP/2 connection error: {code}"),
            Self::Stream(sid, code) => write!(f, "HTTP/2 stream {sid} error: {code}"),
        }
    }
}

impl std::error::Error for H2Error {}
