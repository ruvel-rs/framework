//! HTTP/2 connection-level and stream-level flow-control window accounting (RFC 9113 §5.2, §6.9).

use crate::http::parser::h2::{ErrorCode, MAX_FLOW_CONTROL_WINDOW};

/// Signed 64-bit send window (RFC 9113 §6.9.2 allows negative stream windows after a
/// `SETTINGS_INITIAL_WINDOW_SIZE` reduction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SendWindow(i64);

impl SendWindow {
    #[inline]
    pub(super) const fn new(initial: u32) -> Self {
        Self(initial as i64)
    }

    #[inline]
    pub(super) fn available(self) -> usize {
        if self.0 <= 0 { 0 } else { self.0 as usize }
    }

    #[inline]
    pub(super) fn consume(&mut self, bytes: usize) {
        self.0 -= bytes as i64;
    }

    /// Apply a signed delta (`WINDOW_UPDATE` increment or `SETTINGS_INITIAL_WINDOW_SIZE` change).
    /// Returns `Err(ErrorCode::FlowControlError)` if the resulting window exceeds `2^31 - 1`.
    #[inline]
    pub(super) fn adjust(&mut self, delta: i64) -> Result<(), ErrorCode> {
        let next = self.0.saturating_add(delta);
        if next > i64::from(MAX_FLOW_CONTROL_WINDOW) {
            return Err(ErrorCode::FlowControlError);
        }
        self.0 = next;
        Ok(())
    }
}
