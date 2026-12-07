//! Pure sans-IO HTTP/2 frame codec, settings, base64url decoder, and HPACK implementation
//! (RFC 9113 / RFC 7541).

pub mod base64url;
pub mod error;
pub mod frame;
pub mod hpack;
pub mod settings;

/// RFC 9113 §3.4 client connection preface magic string (24 bytes).
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// RFC 9113 §6.5.2 default initial flow-control window size (65,535 bytes).
pub const DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65_535;

/// RFC 9113 §6.5.2 default maximum frame payload size (16,384 bytes).
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;

/// RFC 9113 §6.9.1 maximum permitted flow-control window size (`2^31 - 1`).
pub const MAX_FLOW_CONTROL_WINDOW: u32 = 0x7fff_ffff;

pub use base64url::decode_base64url;
pub use error::{ErrorCode, H2Error};
pub use frame::{
    Frame, FrameHeader, FrameReader, FrameType, encode_data, encode_goaway, encode_headers_block,
    encode_ping, encode_rst_stream, encode_settings_ack, encode_window_update, flags,
};
pub use hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder};
pub use settings::Settings;
