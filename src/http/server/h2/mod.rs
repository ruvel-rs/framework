//! Tokio full-duplex HTTP/2 connection driver (`serve_h2`).

mod conn;
mod flow;
mod request;
mod response;
mod stream;

use std::future::poll_fn;
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::http::parser::h2::{FrameReader, Settings};
use crate::http::{Kernel, Request, Response};

use super::idle::IdleTracker;
use conn::{H2Conn, MAX_FRAMES_PER_TURN, OUT_BUF_HIGH_WATER};

/// Bound per-poll-turn async response channel drains so `drive_write` always flushes before
/// Tokio's cooperative budget can preempt mid-write.
const MAX_RECVS_PER_TURN: usize = 64;

/// Upgraded HTTP/1.1 request handed off to stream 1 during cleartext `Upgrade: h2c`.
pub(crate) struct H2Upgrade {
    pub(crate) request: Request,
    pub(crate) is_head: bool,
    pub(crate) peer_settings: Settings,
}

enum DriveOutcome {
    Done,
    TimedOut,
}

fn drive_write<S: AsyncWrite + Unpin>(
    socket: &mut S,
    conn: &mut H2Conn,
    need_flush: &mut bool,
    cx: &mut Context<'_>,
) -> Result<(), ()> {
    while conn.write_pos < conn.out_buf.len() {
        match Pin::new(&mut *socket).poll_write(cx, &conn.out_buf[conn.write_pos..]) {
            Poll::Ready(Ok(0)) => return Err(()),
            Poll::Ready(Ok(n)) => {
                conn.write_pos += n;
                *need_flush = true;
            }
            Poll::Ready(Err(err)) if err.kind() == ErrorKind::Interrupted => continue,
            Poll::Ready(Err(_)) => return Err(()),
            Poll::Pending => return Ok(()),
        }
    }
    if conn.write_pos > 0 {
        conn.out_buf.clear();
        conn.write_pos = 0;
    }
    if *need_flush {
        loop {
            match Pin::new(&mut *socket).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    *need_flush = false;
                    break;
                }
                Poll::Ready(Err(err)) if err.kind() == ErrorKind::Interrupted => continue,
                Poll::Ready(Err(_)) => return Err(()),
                Poll::Pending => break,
            }
        }
    }
    Ok(())
}

/// Drive a single HTTP/2 connection (over TLS ALPN, prior-knowledge cleartext, or `Upgrade: h2c`)
/// into `kernel`.
pub(crate) async fn serve_h2<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: S,
    kernel: Arc<Kernel>,
    keep_alive_timeout: Duration,
    mut frame_reader: FrameReader,
    upgrade: Option<H2Upgrade>,
) {
    let mut resp_rx: Option<UnboundedReceiver<(u32, Response)>> = None;
    let mut conn = H2Conn::new(kernel, upgrade, &mut resp_rx);
    let mut idle = IdleTracker::new(keep_alive_timeout);
    let mut idle_sleep = std::pin::pin!(None::<tokio::time::Sleep>);
    let mut peer_eof = false;
    let mut need_flush = false;

    let outcome = poll_fn(|cx| {
        // 1. Flush any staged outbound frames first.
        if drive_write(&mut socket, &mut conn, &mut need_flush, cx).is_err() {
            return Poll::Ready(DriveOutcome::Done);
        }

        // Pump flow-controlled DATA if write space opened up.
        if conn.pending_write_len() < OUT_BUF_HIGH_WATER && conn.pump_outbound_data() {
            idle.note_activity();
        }

        let mut hit_turn_cap = false;

        // 2. Drain completed async stream handler responses (only when the lazy channel exists).
        if let Some(rx) = resp_rx.as_mut() {
            let mut recvs = 0usize;
            while conn.pending_write_len() < OUT_BUF_HIGH_WATER {
                if recvs >= MAX_RECVS_PER_TURN {
                    hit_turn_cap = true;
                    break;
                }
                match rx.poll_recv(cx) {
                    Poll::Ready(Some((sid, resp))) => {
                        conn.handle_stream_response(sid, resp);
                        idle.note_activity();
                        recvs += 1;
                    }
                    Poll::Ready(None) | Poll::Pending => break,
                }
            }
        }
        if conn.pending_write_len() >= OUT_BUF_HIGH_WATER {
            hit_turn_cap = true;
        }

        // 3. Process previously-buffered frames, then read from the socket.
        //    Cap work per turn to `MAX_FRAMES_PER_TURN` / `OUT_BUF_HIGH_WATER` / 1 full read so
        //    sibling connections never wait behind giant bursts, while always ensuring `poll_read`
        //    reaches `Poll::Pending` (edge-triggered epoll registration) when the socket is drained.
        if !conn.fatal_close && conn.pending_write_len() < OUT_BUF_HIGH_WATER {
            let mut frames_budget = MAX_FRAMES_PER_TURN;
            if !frame_reader.buffered().is_empty() {
                let res = conn.process_buffered(&mut frame_reader, &mut resp_rx, frames_budget);
                if res.progressed {
                    idle.note_activity();
                }
                if res.hit_cap || conn.pending_write_len() >= OUT_BUF_HIGH_WATER {
                    hit_turn_cap = true;
                    frames_budget = 0;
                }
            }

            if !peer_eof
                && !conn.fatal_close
                && frames_budget > 0
                && conn.pending_write_len() < OUT_BUF_HIGH_WATER
            {
                loop {
                    let dst = frame_reader.prepare_read();
                    let dst_cap = dst.len();
                    let mut read_buf = ReadBuf::new(dst);
                    match Pin::new(&mut socket).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                peer_eof = true;
                                if !conn.is_handshake_complete()
                                    || frame_reader.has_partial_frame()
                                    || conn.has_pending_continuation()
                                {
                                    conn.fatal_close = true;
                                }
                                break;
                            }
                            frame_reader.advance_filled(n);
                            let res = conn.process_buffered(
                                &mut frame_reader,
                                &mut resp_rx,
                                frames_budget,
                            );
                            idle.note_activity();
                            if conn.fatal_close {
                                break;
                            }
                            if res.hit_cap
                                || conn.pending_write_len() >= OUT_BUF_HIGH_WATER
                                || n == dst_cap
                            {
                                hit_turn_cap = true;
                                break;
                            }
                            // Partial read with all frames processed: loop once more so `poll_read`
                            // returns `Poll::Pending` and registers the edge-triggered read waker.
                        }
                        Poll::Ready(Err(err)) if err.kind() == ErrorKind::Interrupted => continue,
                        Poll::Ready(Err(_)) => return Poll::Ready(DriveOutcome::Done),
                        Poll::Pending => break,
                    }
                }
            }
        }

        // 4. Immediately flush all frames queued during steps 2 or 3 before yielding.
        if (conn.has_pending_write() || need_flush)
            && drive_write(&mut socket, &mut conn, &mut need_flush, cx).is_err()
        {
            return Poll::Ready(DriveOutcome::Done);
        }

        // 5. Check connection completion conditions once outbound frames are flushed.
        if !conn.has_pending_write() && !need_flush {
            if conn.should_close_after_drain() {
                return Poll::Ready(DriveOutcome::Done);
            }
            if peer_eof && conn.is_idle() {
                return Poll::Ready(DriveOutcome::Done);
            }
        }

        // 6. Fair round-robin yield when a turn cap or blocked-send remainder exists after flush.
        if !conn.has_pending_write()
            && !need_flush
            && (hit_turn_cap || conn.has_blocked_send_streams())
        {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        // 7. Lazily poll the jittered idle timer ONLY while zero streams are active.
        if !peer_eof
            && !conn.fatal_close
            && conn.is_idle()
            && !conn.has_pending_write()
            && !need_flush
            && idle.poll_idle(idle_sleep.as_mut(), cx).is_ready()
        {
            return Poll::Ready(DriveOutcome::TimedOut);
        }

        Poll::Pending
    })
    .await;

    if matches!(outcome, DriveOutcome::TimedOut) {
        conn.queue_graceful_goaway();
    }
    if conn.has_pending_write() || need_flush {
        let mut flush_flag = true;
        let _ = poll_fn(|cx| {
            if drive_write(&mut socket, &mut conn, &mut flush_flag, cx).is_err() {
                return Poll::Ready(());
            }
            if !conn.has_pending_write() && !flush_flag {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    let _ = socket.shutdown().await;
}
