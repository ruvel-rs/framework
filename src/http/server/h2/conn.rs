//! HTTP/2 server connection state machine: preface/SETTINGS handshake, continuation framing,
//! inline fast-poll dispatch with lazy async channel fallback, flow control, and batched
//! `WINDOW_UPDATE`s.

use std::collections::VecDeque;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::constants::{
    H2_MAX_CONCURRENT_STREAMS, MAX_REQUEST_BODY_SIZE, REQUEST_HEADER_SIZE, REQUEST_LINE_SIZE,
    RESPONSE_BUFFER_SIZE,
};
use crate::http::parser::h2::{
    DEFAULT_INITIAL_WINDOW_SIZE, ErrorCode, Frame, FrameReader, H2Error, HpackDecoder,
    HpackEncoder, PREFACE, Settings, encode_data, encode_goaway, encode_ping, encode_rst_stream,
    encode_settings_ack, encode_window_update,
};
use crate::http::{Kernel, Request, Response, Status};
use crate::routing::route::FxHashMap;

use super::super::validate::SUPPORTED_METHODS_ALLOW;
use super::H2Upgrade;
use super::flow::SendWindow;
use super::request::{RequestReject, decode_h2_request, decode_h2_trailers};
use super::response::{write_response_headers_frame, write_status_only_frame};
use super::stream::{StreamRecvState, StreamSendState, StreamState};

/// Target connection-level receive window (1 MiB) advertised via an initial stream-0 `WINDOW_UPDATE`.
const CONN_RECV_WINDOW_TARGET: u32 = 1024 * 1024;
const CONN_WINDOW_UPDATE_THRESHOLD: u32 = CONN_RECV_WINDOW_TARGET / 2;
const STREAM_WINDOW_UPDATE_THRESHOLD: u32 = DEFAULT_INITIAL_WINDOW_SIZE / 2;

/// High-water mark for staging outbound frames in `out_buf` before flushing to the socket.
/// Kept at 16 KiB so multiplexed connections coalesce ~64–300 responses per `write()` syscall
/// without holding a worker core long enough to inflate sibling connection `p99` latency.
pub(super) const OUT_BUF_HIGH_WATER: usize = 16 * 1024;

/// Maximum number of incoming frames processed per connection poll turn before flushing `out_buf`
/// and yielding fairly to sibling connections.
pub(super) const MAX_FRAMES_PER_TURN: usize = 64;

/// Maximum assembled compressed header block size across `HEADERS` + `CONTINUATION` frames.
const MAX_COMPRESSED_HEADER_BLOCK: usize = (REQUEST_LINE_SIZE + REQUEST_HEADER_SIZE) * 2 + 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakePhase {
    WaitingPreface,
    WaitingFirstSettings,
    Ready,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ProcessOutcome {
    pub(super) progressed: bool,
    pub(super) hit_cap: bool,
}

struct PendingHeaderBlock {
    stream_id: u32,
    end_stream: bool,
    is_trailers: bool,
    buf: Vec<u8>,
}

pub(super) struct H2Conn {
    kernel: Arc<Kernel>,
    resp_tx: Option<UnboundedSender<(u32, Response)>>,
    pub(super) out_buf: Vec<u8>,
    pub(super) write_pos: usize,
    decoder: HpackDecoder,
    encoder: HpackEncoder,
    peer_settings: Settings,
    conn_send_window: SendWindow,
    conn_recv_window: i64,
    conn_unacked_recv: u32,
    last_client_stream_id: u32,
    streams: FxHashMap<u32, StreamState>,
    blocked_streams: VecDeque<u32>,
    pending_continuation: Option<PendingHeaderBlock>,
    handshake: HandshakePhase,
    goaway_sent: Option<u32>,
    peer_goaway: bool,
    pub(super) fatal_close: bool,
}

impl H2Conn {
    pub(super) fn new(
        kernel: Arc<Kernel>,
        upgrade: Option<H2Upgrade>,
        resp_rx: &mut Option<UnboundedReceiver<(u32, Response)>>,
    ) -> Self {
        let mut out_buf = Vec::with_capacity(RESPONSE_BUFFER_SIZE);
        let server_settings = Settings::default_server_advertised();
        server_settings.encode_server_initial(&mut out_buf);

        let initial_conn_delta = CONN_RECV_WINDOW_TARGET - DEFAULT_INITIAL_WINDOW_SIZE;
        encode_window_update(&mut out_buf, 0, initial_conn_delta);

        let mut conn = Self {
            kernel,
            resp_tx: None,
            out_buf,
            write_pos: 0,
            decoder: HpackDecoder::new(server_settings.header_table_size as usize),
            encoder: HpackEncoder::new(),
            peer_settings: Settings::new(),
            conn_send_window: SendWindow::new(DEFAULT_INITIAL_WINDOW_SIZE),
            conn_recv_window: i64::from(CONN_RECV_WINDOW_TARGET),
            conn_unacked_recv: 0,
            last_client_stream_id: 0,
            streams: FxHashMap::default(),
            blocked_streams: VecDeque::new(),
            pending_continuation: None,
            handshake: HandshakePhase::WaitingPreface,
            goaway_sent: None,
            peer_goaway: false,
            fatal_close: false,
        };

        if let Some(up) = upgrade {
            conn.peer_settings = up.peer_settings;
            conn.last_client_stream_id = 1;
            conn.dispatch_request(1, up.is_head, up.request, resp_rx);
        }

        conn
    }

    #[inline]
    pub(super) fn has_pending_write(&self) -> bool {
        self.write_pos < self.out_buf.len()
    }

    #[inline]
    pub(super) fn pending_write_len(&self) -> usize {
        self.out_buf.len() - self.write_pos
    }

    #[inline]
    pub(super) fn is_idle(&self) -> bool {
        self.streams.is_empty() && self.pending_continuation.is_none()
    }

    #[inline]
    pub(super) fn should_close_after_drain(&self) -> bool {
        self.fatal_close || (self.peer_goaway && self.streams.is_empty())
    }

    #[inline]
    pub(super) fn is_handshake_complete(&self) -> bool {
        self.handshake == HandshakePhase::Ready
    }

    #[inline]
    pub(super) fn has_pending_continuation(&self) -> bool {
        self.pending_continuation.is_some()
    }

    #[inline]
    pub(super) fn has_blocked_send_streams(&self) -> bool {
        !self.blocked_streams.is_empty()
            && self.conn_send_window.available() > 0
            && self.blocked_streams.iter().any(|sid| {
                self.streams
                    .get(sid)
                    .is_some_and(|st| st.send_window.available() > 0)
            })
    }

    pub(super) fn queue_graceful_goaway(&mut self) {
        if self.goaway_sent.is_none() {
            self.goaway_sent = Some(self.last_client_stream_id);
            encode_goaway(
                &mut self.out_buf,
                self.last_client_stream_id,
                ErrorCode::NoError,
                b"",
            );
        }
        self.fatal_close = true;
    }

    fn fail_connection(&mut self, code: ErrorCode) {
        if self.goaway_sent.is_none() {
            self.goaway_sent = Some(self.last_client_stream_id);
            encode_goaway(&mut self.out_buf, self.last_client_stream_id, code, b"");
        }
        self.streams.clear();
        self.blocked_streams.clear();
        self.pending_continuation = None;
        self.fatal_close = true;
    }

    #[inline]
    fn ensure_resp_tx(
        &mut self,
        resp_rx: &mut Option<UnboundedReceiver<(u32, Response)>>,
    ) -> UnboundedSender<(u32, Response)> {
        if let Some(ref tx) = self.resp_tx {
            return tx.clone();
        }
        let (tx, rx) = mpsc::unbounded_channel();
        *resp_rx = Some(rx);
        self.resp_tx = Some(tx.clone());
        tx
    }

    /// Hybrid inline fast-poll dispatch:
    /// Polls `Kernel::handle_static(request)` once synchronously; fast handlers complete inline
    /// without allocating an `mpsc` channel, calling `tokio::spawn`, or touching `self.streams`.
    /// Only genuinely pending async handlers lazily initialize the channel and spawn onto Tokio.
    fn dispatch_request(
        &mut self,
        stream_id: u32,
        is_head: bool,
        request: Request,
        resp_rx: &mut Option<UnboundedReceiver<(u32, Response)>>,
    ) {
        let mut fut = self.kernel.handle_static(request);
        let mut noop_cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut noop_cx) {
            Poll::Ready(response) => {
                self.emit_response(stream_id, is_head, response);
            }
            Poll::Pending => {
                let tx = self.ensure_resp_tx(resp_rx);
                let abort = tokio::spawn(async move {
                    let response = fut.await;
                    let _ = tx.send((stream_id, response));
                })
                .abort_handle();
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.send = StreamSendState::Running(abort);
                } else {
                    self.streams.insert(
                        stream_id,
                        StreamState {
                            recv: StreamRecvState::HalfClosedRemote,
                            send: StreamSendState::Running(abort),
                            is_head,
                            send_window: SendWindow::new(self.peer_settings.initial_window_size),
                            recv_window: i64::from(DEFAULT_INITIAL_WINDOW_SIZE),
                            unacked_recv: 0,
                            queued_for_send: false,
                        },
                    );
                }
            }
        }
    }

    /// Process up to `max_frames` complete frames buffered in `frame_reader` (zero-copy borrow)
    /// until no complete frame remains or `out_buf` reaches [`OUT_BUF_HIGH_WATER`].
    pub(super) fn process_buffered(
        &mut self,
        frame_reader: &mut FrameReader,
        resp_rx: &mut Option<UnboundedReceiver<(u32, Response)>>,
        max_frames: usize,
    ) -> ProcessOutcome {
        if self.fatal_close {
            return ProcessOutcome {
                progressed: false,
                hit_cap: false,
            };
        }

        let mut progressed = false;

        if self.handshake == HandshakePhase::WaitingPreface {
            let buf = frame_reader.buffered();
            if buf.len() < PREFACE.len() {
                if !PREFACE.starts_with(buf) {
                    self.fail_connection(ErrorCode::ProtocolError);
                    return ProcessOutcome {
                        progressed: true,
                        hit_cap: false,
                    };
                }
                return ProcessOutcome {
                    progressed: false,
                    hit_cap: false,
                };
            }
            if &buf[..PREFACE.len()] != PREFACE {
                self.fail_connection(ErrorCode::ProtocolError);
                return ProcessOutcome {
                    progressed: true,
                    hit_cap: false,
                };
            }
            frame_reader.consume_bytes(PREFACE.len());
            self.handshake = HandshakePhase::WaitingFirstSettings;
            progressed = true;
        }

        let mut frames_processed = 0usize;
        while !self.fatal_close {
            if frames_processed >= max_frames || self.pending_write_len() >= OUT_BUF_HIGH_WATER {
                return ProcessOutcome {
                    progressed,
                    hit_cap: true,
                };
            }

            let header = match frame_reader.peek_complete_header() {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(H2Error::Connection(code)) => {
                    self.fail_connection(code);
                    return ProcessOutcome {
                        progressed: true,
                        hit_cap: false,
                    };
                }
                Err(H2Error::Stream(sid, code)) => {
                    self.reset_stream(sid, code);
                    return ProcessOutcome {
                        progressed: true,
                        hit_cap: false,
                    };
                }
            };

            progressed = true;
            frames_processed += 1;
            let payload = frame_reader.current_payload(header);
            let decoded = Frame::decode(header, payload);

            match decoded {
                Err(H2Error::Connection(code)) => {
                    self.fail_connection(code);
                    frame_reader.consume_frame(header);
                    return ProcessOutcome {
                        progressed: true,
                        hit_cap: false,
                    };
                }
                Err(H2Error::Stream(sid, code)) => {
                    self.reset_stream(sid, code);
                    frame_reader.consume_frame(header);
                    continue;
                }
                Ok(frame) => {
                    // Enforce first client frame MUST be non-ACK SETTINGS (RFC 9113 §3.4).
                    if self.handshake == HandshakePhase::WaitingFirstSettings {
                        match frame {
                            Frame::Settings {
                                ack: false,
                                payload,
                            } => match self.apply_peer_settings(payload) {
                                Ok(()) => {
                                    encode_settings_ack(&mut self.out_buf);
                                    self.handshake = HandshakePhase::Ready;
                                    self.pump_outbound_data();
                                }
                                Err(H2Error::Connection(code)) => {
                                    self.fail_connection(code);
                                }
                                Err(H2Error::Stream(sid, code)) => {
                                    self.reset_stream(sid, code);
                                }
                            },
                            _ => {
                                self.fail_connection(ErrorCode::ProtocolError);
                            }
                        }
                        frame_reader.consume_frame(header);
                        continue;
                    }

                    // Enforce RFC 9113 §6.10: while awaiting CONTINUATION, no other frame or
                    // stream may interleave.
                    if let Some(ref pending) = self.pending_continuation {
                        match frame {
                            Frame::Continuation {
                                stream_id,
                                end_headers,
                                fragment,
                            } if stream_id == pending.stream_id => {
                                self.handle_continuation(stream_id, end_headers, fragment, resp_rx);
                            }
                            _ => {
                                self.fail_connection(ErrorCode::ProtocolError);
                            }
                        }
                        frame_reader.consume_frame(header);
                        continue;
                    }

                    match frame {
                        Frame::Headers {
                            stream_id,
                            end_stream,
                            end_headers,
                            fragment,
                        } => {
                            self.handle_headers(
                                stream_id,
                                end_stream,
                                end_headers,
                                fragment,
                                resp_rx,
                            );
                        }
                        Frame::Continuation { .. } => {
                            self.fail_connection(ErrorCode::ProtocolError);
                        }
                        Frame::Data {
                            stream_id,
                            end_stream,
                            data,
                        } => {
                            let wire_len = header.length as usize;
                            self.handle_data(stream_id, end_stream, wire_len, data, resp_rx);
                        }
                        Frame::Settings { ack, payload } => {
                            if !ack {
                                match self.apply_peer_settings(payload) {
                                    Ok(()) => {
                                        encode_settings_ack(&mut self.out_buf);
                                        self.pump_outbound_data();
                                    }
                                    Err(H2Error::Connection(code)) => {
                                        self.fail_connection(code);
                                    }
                                    Err(H2Error::Stream(sid, code)) => {
                                        self.reset_stream(sid, code);
                                    }
                                }
                            }
                        }
                        Frame::Ping { ack, opaque_data } => {
                            if !ack {
                                encode_ping(&mut self.out_buf, true, opaque_data);
                            }
                        }
                        Frame::WindowUpdate {
                            stream_id,
                            increment,
                        } => {
                            self.handle_window_update(stream_id, increment);
                        }
                        Frame::RstStream { stream_id, .. } => {
                            if stream_id > self.last_client_stream_id {
                                self.fail_connection(ErrorCode::ProtocolError);
                            } else {
                                self.streams.remove(&stream_id);
                            }
                        }
                        Frame::GoAway { .. } => {
                            self.peer_goaway = true;
                        }
                        Frame::Priority { .. } | Frame::Unknown { .. } => {}
                    }
                    frame_reader.consume_frame(header);
                }
            }
        }

        ProcessOutcome {
            progressed,
            hit_cap: false,
        }
    }

    fn apply_peer_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        let old_initial_window = self.peer_settings.initial_window_size;
        self.peer_settings.decode_and_apply(payload)?;
        let new_initial_window = self.peer_settings.initial_window_size;
        if new_initial_window != old_initial_window {
            let delta = i64::from(new_initial_window) - i64::from(old_initial_window);
            for stream in self.streams.values_mut() {
                stream
                    .send_window
                    .adjust(delta)
                    .map_err(H2Error::Connection)?;
            }
        }
        Ok(())
    }

    fn handle_headers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        fragment: &[u8],
        resp_rx: &mut Option<UnboundedReceiver<(u32, Response)>>,
    ) {
        if stream_id.is_multiple_of(2) {
            self.fail_connection(ErrorCode::ProtocolError);
            return;
        }

        let is_trailers = if stream_id <= self.last_client_stream_id {
            match self.streams.get(&stream_id) {
                Some(st) => match st.recv {
                    StreamRecvState::ReceivingBody { .. } => true,
                    StreamRecvState::HalfClosedRemote => {
                        self.fail_connection(ErrorCode::StreamClosed);
                        return;
                    }
                },
                None => {
                    self.fail_connection(ErrorCode::StreamClosed);
                    return;
                }
            }
        } else {
            false
        };

        if !end_headers {
            if fragment.len() > MAX_COMPRESSED_HEADER_BLOCK {
                self.fail_connection(ErrorCode::EnhanceYourCalm);
                return;
            }
            self.pending_continuation = Some(PendingHeaderBlock {
                stream_id,
                end_stream,
                is_trailers,
                buf: fragment.to_vec(),
            });
            return;
        }

        self.finish_header_block(stream_id, end_stream, is_trailers, fragment, resp_rx);
    }

    fn handle_continuation(
        &mut self,
        stream_id: u32,
        end_headers: bool,
        fragment: &[u8],
        resp_rx: &mut Option<UnboundedReceiver<(u32, Response)>>,
    ) {
        let Some(mut pending) = self.pending_continuation.take() else {
            self.fail_connection(ErrorCode::ProtocolError);
            return;
        };

        if pending.buf.len().saturating_add(fragment.len()) > MAX_COMPRESSED_HEADER_BLOCK {
            self.fail_connection(ErrorCode::EnhanceYourCalm);
            return;
        }
        pending.buf.extend_from_slice(fragment);

        if !end_headers {
            self.pending_continuation = Some(pending);
            return;
        }

        self.finish_header_block(
            stream_id,
            pending.end_stream,
            pending.is_trailers,
            &pending.buf,
            resp_rx,
        );
    }

    fn finish_header_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        is_trailers: bool,
        block: &[u8],
        resp_rx: &mut Option<UnboundedReceiver<(u32, Response)>>,
    ) {
        if is_trailers {
            let trailers_res = match decode_h2_trailers(&mut self.decoder, block) {
                Ok(res) => res,
                Err(code) => {
                    self.fail_connection(code);
                    return;
                }
            };
            if !end_stream {
                self.reset_stream(stream_id, ErrorCode::ProtocolError);
                return;
            }
            if let Err(code) = trailers_res {
                self.reset_stream(stream_id, code);
                return;
            }
            self.finish_stream_receive(stream_id, resp_rx);
            return;
        }

        // New client stream: always decode HPACK first so dynamic table stays in sync.
        let parsed = match decode_h2_request(&mut self.decoder, block) {
            Ok(res) => res,
            Err(code) => {
                self.fail_connection(code);
                return;
            }
        };

        self.last_client_stream_id = stream_id;

        if self.goaway_sent.is_some() || self.peer_goaway {
            encode_rst_stream(&mut self.out_buf, stream_id, ErrorCode::RefusedStream);
            return;
        }

        if self.streams.len() >= H2_MAX_CONCURRENT_STREAMS as usize {
            encode_rst_stream(&mut self.out_buf, stream_id, ErrorCode::RefusedStream);
            return;
        }

        let parsed = match parsed {
            Ok(req) => req,
            Err(RequestReject::Reset(code)) => {
                encode_rst_stream(&mut self.out_buf, stream_id, code);
                return;
            }
            Err(RequestReject::HttpStatus(status)) => {
                self.send_immediate_status(stream_id, status, !end_stream);
                return;
            }
        };

        if end_stream {
            if let Some(expected_cl) = parsed.expected_content_length
                && expected_cl != 0
            {
                encode_rst_stream(&mut self.out_buf, stream_id, ErrorCode::ProtocolError);
                return;
            }
            self.dispatch_request(stream_id, parsed.is_head, parsed.request, resp_rx);
        } else {
            if parsed.expect_100_continue {
                write_status_only_frame(
                    &self.encoder,
                    Status::Continue,
                    None,
                    stream_id,
                    false,
                    self.peer_settings.max_frame_size as usize,
                    &mut self.out_buf,
                );
            }
            self.streams.insert(
                stream_id,
                StreamState {
                    recv: StreamRecvState::ReceivingBody {
                        request: Box::new(parsed.request),
                        expected_content_length: parsed.expected_content_length,
                    },
                    send: StreamSendState::Idle,
                    is_head: parsed.is_head,
                    send_window: SendWindow::new(self.peer_settings.initial_window_size),
                    recv_window: i64::from(DEFAULT_INITIAL_WINDOW_SIZE),
                    unacked_recv: 0,
                    queued_for_send: false,
                },
            );
        }
    }

    fn handle_data(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        wire_len: usize,
        data: &[u8],
        resp_rx: &mut Option<UnboundedReceiver<(u32, Response)>>,
    ) {
        // RFC 9113 §6.9.1: flow control counts the entire DATA frame payload (including padding).
        if wire_len > 0 {
            if self.conn_recv_window < wire_len as i64 {
                self.fail_connection(ErrorCode::FlowControlError);
                return;
            }
            self.conn_recv_window -= wire_len as i64;
            self.conn_unacked_recv = self.conn_unacked_recv.saturating_add(wire_len as u32);
            if self.conn_unacked_recv >= CONN_WINDOW_UPDATE_THRESHOLD {
                let credit = self.conn_unacked_recv;
                self.conn_unacked_recv = 0;
                encode_window_update(&mut self.out_buf, 0, credit);
                self.conn_recv_window += i64::from(credit);
            }
        }

        if stream_id > self.last_client_stream_id {
            self.fail_connection(ErrorCode::ProtocolError);
            return;
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            encode_rst_stream(&mut self.out_buf, stream_id, ErrorCode::StreamClosed);
            return;
        };

        if wire_len > 0 {
            if stream.recv_window < wire_len as i64 {
                self.reset_stream(stream_id, ErrorCode::FlowControlError);
                return;
            }
            stream.recv_window -= wire_len as i64;
            stream.unacked_recv = stream.unacked_recv.saturating_add(wire_len as u32);
        }

        match &mut stream.recv {
            StreamRecvState::HalfClosedRemote => {
                self.reset_stream(stream_id, ErrorCode::StreamClosed);
                return;
            }
            StreamRecvState::ReceivingBody {
                request,
                expected_content_length,
            } => {
                let new_len = request.body.len().saturating_add(data.len());
                if new_len > MAX_REQUEST_BODY_SIZE {
                    self.streams.remove(&stream_id);
                    self.send_immediate_status(stream_id, Status::PayloadTooLarge, !end_stream);
                    return;
                }
                if let Some(expected) = *expected_content_length
                    && new_len > expected
                {
                    self.reset_stream(stream_id, ErrorCode::ProtocolError);
                    return;
                }
                if !data.is_empty() {
                    request.body.extend_from_slice(data);
                }
            }
        }

        if end_stream {
            self.finish_stream_receive(stream_id, resp_rx);
        } else if let Some(stream) = self.streams.get_mut(&stream_id)
            && stream.unacked_recv >= STREAM_WINDOW_UPDATE_THRESHOLD
        {
            let credit = stream.unacked_recv;
            stream.unacked_recv = 0;
            encode_window_update(&mut self.out_buf, stream_id, credit);
            stream.recv_window += i64::from(credit);
        }
    }

    fn finish_stream_receive(
        &mut self,
        stream_id: u32,
        resp_rx: &mut Option<UnboundedReceiver<(u32, Response)>>,
    ) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        let is_head = stream.is_head;
        let prev = std::mem::replace(&mut stream.recv, StreamRecvState::HalfClosedRemote);
        let StreamRecvState::ReceivingBody {
            request,
            expected_content_length,
        } = prev
        else {
            return;
        };
        if let Some(expected) = expected_content_length
            && request.body.len() != expected
        {
            self.reset_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }
        self.dispatch_request(stream_id, is_head, *request, resp_rx);
    }

    fn handle_window_update(&mut self, stream_id: u32, increment: u32) {
        if stream_id == 0 {
            if let Err(code) = self.conn_send_window.adjust(i64::from(increment)) {
                self.fail_connection(code);
                return;
            }
            self.pump_outbound_data();
            return;
        }

        if stream_id > self.last_client_stream_id {
            self.fail_connection(ErrorCode::ProtocolError);
            return;
        }

        if let Some(stream) = self.streams.get_mut(&stream_id) {
            if let Err(code) = stream.send_window.adjust(i64::from(increment)) {
                self.reset_stream(stream_id, code);
                return;
            }
            self.pump_outbound_data();
        }
    }

    fn send_immediate_status(&mut self, stream_id: u32, status: Status, reset_remote: bool) {
        let allow = (status == Status::MethodNotAllowed).then_some(SUPPORTED_METHODS_ALLOW);
        write_status_only_frame(
            &self.encoder,
            status,
            allow,
            stream_id,
            true,
            self.peer_settings.max_frame_size as usize,
            &mut self.out_buf,
        );
        if reset_remote {
            encode_rst_stream(&mut self.out_buf, stream_id, ErrorCode::NoError);
        }
    }

    fn reset_stream(&mut self, stream_id: u32, code: ErrorCode) {
        self.streams.remove(&stream_id);
        encode_rst_stream(&mut self.out_buf, stream_id, code);
    }

    /// Queue response `HEADERS` (and as much `DATA` as flow-control windows allow) for an async
    /// stream task delivered via `resp_rx`.
    pub(super) fn handle_stream_response(&mut self, stream_id: u32, response: Response) {
        if self.fatal_close {
            return;
        }
        let Some(is_head) = self.streams.get(&stream_id).map(|s| s.is_head) else {
            return;
        };
        self.emit_response(stream_id, is_head, response);
    }

    /// Directly encode `HEADERS` in place into `out_buf` and immediately frame `DATA`; only
    /// inserts into `self.streams` + `self.blocked_streams` when flow control or
    /// `OUT_BUF_HIGH_WATER` defers remaining body bytes.
    fn emit_response(&mut self, stream_id: u32, is_head: bool, response: Response) {
        let mut prev_stream = self.streams.remove(&stream_id);
        if let Some(ref mut st) = prev_stream {
            st.send = StreamSendState::Idle;
        }

        let max_frame = self.peer_settings.max_frame_size as usize;
        let emit_body = write_response_headers_frame(
            &self.encoder,
            &response,
            stream_id,
            is_head,
            max_frame,
            &mut self.out_buf,
        );

        if !emit_body {
            return;
        }

        let mut send_window = prev_stream.as_ref().map_or(
            SendWindow::new(self.peer_settings.initial_window_size),
            |s| s.send_window,
        );
        let mut offset = 0usize;

        while offset < response.body.len()
            && self.conn_send_window.available() > 0
            && send_window.available() > 0
            && self.pending_write_len() < OUT_BUF_HIGH_WATER
        {
            let rem = response.body.len() - offset;
            let allowed = rem
                .min(send_window.available())
                .min(self.conn_send_window.available())
                .min(max_frame);
            if allowed == 0 {
                break;
            }
            let end = offset + allowed;
            let end_stream = end == response.body.len();
            encode_data(
                &mut self.out_buf,
                stream_id,
                end_stream,
                &response.body[offset..end],
            );
            offset = end;
            send_window.consume(allowed);
            self.conn_send_window.consume(allowed);
        }

        if offset < response.body.len() {
            let mut st = prev_stream.unwrap_or(StreamState {
                recv: StreamRecvState::HalfClosedRemote,
                send: StreamSendState::Idle,
                is_head,
                send_window,
                recv_window: i64::from(DEFAULT_INITIAL_WINDOW_SIZE),
                unacked_recv: 0,
                queued_for_send: false,
            });
            st.send_window = send_window;
            st.send = StreamSendState::SendingBody {
                body: response.body,
                offset,
            };
            st.queued_for_send = true;
            self.streams.insert(stream_id, st);
            self.blocked_streams.push_back(stream_id);
        }
    }

    /// Emit pending `DATA` chunks across streams waiting in `self.blocked_streams` (`O(blocked)`,
    /// zero allocations). Returns `true` if any `DATA` bytes were staged into `out_buf`.
    pub(super) fn pump_outbound_data(&mut self) -> bool {
        if self.fatal_close
            || self.blocked_streams.is_empty()
            || self.conn_send_window.available() == 0
            || self.pending_write_len() >= OUT_BUF_HIGH_WATER
        {
            return false;
        }

        let max_frame = self.peer_settings.max_frame_size as usize;
        let to_visit = self.blocked_streams.len();
        let mut emitted_any = false;

        for _ in 0..to_visit {
            if self.conn_send_window.available() == 0
                || self.pending_write_len() >= OUT_BUF_HIGH_WATER
            {
                break;
            }
            let Some(sid) = self.blocked_streams.pop_front() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&sid) else {
                continue;
            };
            stream.queued_for_send = false;

            let mut done = false;
            let mut still_has_body = false;

            while self.conn_send_window.available() > 0
                && (self.out_buf.len() - self.write_pos) < OUT_BUF_HIGH_WATER
            {
                let StreamSendState::SendingBody {
                    ref body,
                    ref mut offset,
                } = stream.send
                else {
                    break;
                };

                let rem = body.len() - *offset;
                let allowed = rem
                    .min(stream.send_window.available())
                    .min(self.conn_send_window.available())
                    .min(max_frame);
                if allowed == 0 {
                    still_has_body = true;
                    break;
                }

                let end = *offset + allowed;
                let end_stream = end == body.len();
                encode_data(&mut self.out_buf, sid, end_stream, &body[*offset..end]);
                *offset = end;
                stream.send_window.consume(allowed);
                self.conn_send_window.consume(allowed);
                emitted_any = true;

                if end_stream {
                    done = true;
                    break;
                }
                still_has_body = true;
            }

            if done {
                self.streams.remove(&sid);
            } else if still_has_body {
                stream.queued_for_send = true;
                self.blocked_streams.push_back(sid);
            }
        }

        emitted_any
    }
}
