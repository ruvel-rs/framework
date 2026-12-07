//! Per-stream HTTP/2 state machine and task cancellation guard.

use tokio::task::AbortHandle;

use crate::http::Request;

use super::flow::SendWindow;

/// Receive-side state for an active client-initiated HTTP/2 stream.
pub(super) enum StreamRecvState {
    ReceivingBody {
        request: Box<Request>,
        expected_content_length: Option<usize>,
    },
    HalfClosedRemote,
}

/// Send-side state for an active HTTP/2 stream.
pub(super) enum StreamSendState {
    /// Still receiving request body before spawning the Kernel task.
    Idle,
    /// `Kernel::handle(req)` is running in a spawned task.
    Running(AbortHandle),
    /// Response `HEADERS` have been queued; remaining `DATA` bytes await flow control.
    SendingBody { body: Vec<u8>, offset: usize },
}

/// Active HTTP/2 stream entry stored in the connection stream table.
pub(super) struct StreamState {
    pub(super) recv: StreamRecvState,
    pub(super) send: StreamSendState,
    pub(super) is_head: bool,
    pub(super) send_window: SendWindow,
    pub(super) recv_window: i64,
    pub(super) unacked_recv: u32,
    pub(super) queued_for_send: bool,
}

impl Drop for StreamState {
    fn drop(&mut self) {
        if let StreamSendState::Running(ref abort) = self.send {
            abort.abort();
        }
    }
}
