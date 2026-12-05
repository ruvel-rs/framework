//! Buffered, vectored, and error response serialization helpers for TCP connections.

use std::future::poll_fn;
use std::io::{ErrorKind, IoSlice};
use std::pin::Pin;
use std::task::Poll;

use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::http::{Response, Status};

pub(super) const HTTP_100_CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// Writes `buf` completely and flushes in the same `poll_fn` without an extra `.await` state
/// transition on streams like `TcpStream` where `poll_flush` completes synchronously.
pub(super) async fn write_all_and_flush<S: AsyncWrite + Unpin>(
    socket: &mut S,
    mut buf: &[u8],
) -> bool {
    let mut flushing = false;
    poll_fn(|cx| {
        loop {
            if !flushing {
                while !buf.is_empty() {
                    match Pin::new(&mut *socket).poll_write(cx, buf) {
                        Poll::Ready(Ok(0)) => return Poll::Ready(false),
                        Poll::Ready(Ok(n)) => buf = &buf[n..],
                        Poll::Ready(Err(err)) if err.kind() == ErrorKind::Interrupted => continue,
                        Poll::Ready(Err(_)) => return Poll::Ready(false),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                flushing = true;
            }
            match Pin::new(&mut *socket).poll_flush(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(true),
                Poll::Ready(Err(err)) if err.kind() == ErrorKind::Interrupted => continue,
                Poll::Ready(Err(_)) => return Poll::Ready(false),
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await
}

pub(super) async fn flush_response_buffer<S: AsyncWrite + Unpin>(
    socket: &mut S,
    buf: &[u8],
    len: &mut usize,
) -> bool {
    let n = *len;
    if n == 0 {
        return true;
    }
    *len = 0;
    write_all_and_flush(socket, &buf[..n]).await
}

pub(super) async fn write_error_and_close<S: AsyncWrite + Unpin>(
    socket: &mut S,
    response_buffer: &[u8],
    resp_len: usize,
    status: Status,
    allow: Option<&str>,
) {
    let mut pending = resp_len;
    if !flush_response_buffer(socket, response_buffer, &mut pending).await {
        return;
    }

    let mut frame = [0u8; 256];
    if let Some(len) = Response::write_error_to_slice(status, allow, &mut frame) {
        let _ = write_all_and_flush(socket, &frame[..len]).await;
    }
    let _ = socket.shutdown().await;
}

async fn write_all_vectored_pair<S: AsyncWrite + Unpin>(
    socket: &mut S,
    mut head: &[u8],
    mut body: &[u8],
) -> bool {
    while !head.is_empty() && !body.is_empty() {
        let bufs = [IoSlice::new(head), IoSlice::new(body)];
        match socket.write_vectored(&bufs).await {
            Ok(0) => return false,
            Ok(n) => {
                if n >= head.len() {
                    body = &body[n - head.len()..];
                    head = &[];
                } else {
                    head = &head[n..];
                }
            }
            Err(_) => return false,
        }
    }
    let rem = if !head.is_empty() { head } else { body };
    write_all_and_flush(socket, rem).await
}

pub(super) async fn write_response_buffered<S: AsyncWrite + Unpin>(
    socket: &mut S,
    response_buffer: &mut [u8],
    resp_len: &mut usize,
    response: &Response,
    is_head: bool,
) -> bool {
    let avail = response_buffer.len().saturating_sub(*resp_len);
    if (is_head || response.body.len() < avail)
        && let Some(written) =
            response.write_to_slice_for(&mut response_buffer[*resp_len..], is_head)
    {
        *resp_len += written;
        return true;
    }
    let had_pending = *resp_len > 0;
    if !flush_response_buffer(socket, response_buffer, resp_len).await {
        return false;
    }
    if had_pending
        && (is_head || response.body.len() < response_buffer.len())
        && let Some(written) = response.write_to_slice_for(response_buffer, is_head)
    {
        *resp_len = written;
        return true;
    }
    if let Some((head_len, emit_body)) = response.write_head_to_slice(response_buffer, is_head) {
        if !emit_body {
            *resp_len = head_len;
            return true;
        }
        return write_all_vectored_pair(socket, &response_buffer[..head_len], &response.body).await;
    }
    write_all_and_flush(socket, &response.to_bytes_for(is_head)).await
}

pub(super) fn inspect_connection_tokens<'a>(values: impl Iterator<Item = &'a str>) -> (bool, bool) {
    let mut close = false;
    let mut keep_alive = false;
    for value in values {
        for token in value.split(',') {
            let trimmed = token.trim();
            if trimmed.eq_ignore_ascii_case("close") {
                close = true;
            } else if trimmed.eq_ignore_ascii_case("keep-alive") {
                keep_alive = true;
            }
        }
    }
    (close, keep_alive)
}
