//! Native Tokio HTTP/1.x TCP server, connection driver, policy validator, and cached clock.

pub(crate) mod date;
#[cfg(feature = "http2")]
mod h2;
mod idle;
mod io;
#[cfg(feature = "tls")]
pub(crate) mod tls;
pub(crate) mod validate;

use std::error::Error;
use std::future::poll_fn;
use std::io::ErrorKind;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::constants::RESPONSE_BUFFER_SIZE;
use crate::http::parser::h1;
use crate::http::{Kernel, Method, Request, Status, Version};

use idle::{IdlePolicy, NoTimeout, ReadOutcome, WithIdleTimeout};
use io::{
    HTTP_100_CONTINUE, flush_response_buffer, inspect_connection_tokens, write_all_and_flush,
    write_error_and_close, write_response_buffered,
};
use validate::{SUPPORTED_METHODS_ALLOW, ServerPolicy};

/// Native HTTP/1.x server driving accepted TCP sockets into an [`http::Kernel`](Kernel).
pub(crate) struct Server {
    kernel: Arc<Kernel>,
    tcp_no_delay: bool,
    keep_alive_timeout: Duration,
    #[cfg(feature = "tls")]
    tls: Option<tls::TlsConfig>,
}

impl Server {
    pub(crate) fn new(
        kernel: Arc<Kernel>,
        tcp_no_delay: bool,
        keep_alive_timeout: Duration,
    ) -> Self {
        Self {
            kernel,
            tcp_no_delay,
            keep_alive_timeout,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    #[cfg(feature = "tls")]
    pub(crate) fn with_tls(mut self, tls: Option<tls::TlsConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub(crate) async fn serve(self, listener: TcpListener) -> Result<(), Box<dyn Error>> {
        let _date_ticker = date::start_server_ticker();

        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = self.tls {
            return serve_tls_loop(
                listener,
                self.kernel,
                self.tcp_no_delay,
                self.keep_alive_timeout,
                tls_cfg,
            )
            .await;
        }

        loop {
            let socket = accept_next_socket(&listener, self.tcp_no_delay).await;
            let kernel_clone = Arc::clone(&self.kernel);
            let keep_alive_timeout = self.keep_alive_timeout;

            if keep_alive_timeout.is_zero() {
                tokio::spawn(serve_connection_with::<NoTimeout, _>(
                    socket,
                    kernel_clone,
                    Duration::ZERO,
                    #[cfg(feature = "http2")]
                    true,
                ));
            } else {
                tokio::spawn(serve_connection_with::<WithIdleTimeout, _>(
                    socket,
                    kernel_clone,
                    keep_alive_timeout,
                    #[cfg(feature = "http2")]
                    true,
                ));
            }
        }
    }
}

async fn accept_next_socket(listener: &TcpListener, tcp_no_delay: bool) -> TcpStream {
    loop {
        match tokio::task::unconstrained(listener.accept()).await {
            Ok((socket, _)) => {
                let _ = socket.set_nodelay(tcp_no_delay);
                return socket;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => {
                // Brief backoff on transient resource exhaustion (e.g. EMFILE/ENFILE).
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

#[cfg(feature = "tls")]
async fn serve_tls_loop(
    listener: TcpListener,
    kernel: Arc<Kernel>,
    tcp_no_delay: bool,
    keep_alive_timeout: Duration,
    tls_cfg: tls::TlsConfig,
) -> Result<(), Box<dyn Error>> {
    let acceptor = tls_cfg.acceptor();
    let handshake_timeout = tls_cfg.handshake_timeout();

    loop {
        let socket = accept_next_socket(&listener, tcp_no_delay).await;
        let acceptor = acceptor.clone();
        let kernel = Arc::clone(&kernel);

        tokio::spawn(async move {
            let tls_stream = if handshake_timeout.is_zero() {
                match acceptor.accept(socket).await {
                    Ok(stream) => stream,
                    Err(_) => return,
                }
            } else {
                match tokio::time::timeout(handshake_timeout, acceptor.accept(socket)).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(_)) | Err(_) => return,
                }
            };

            #[cfg(feature = "http2")]
            if tls_stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                h2::serve_h2(
                    tls_stream,
                    kernel,
                    keep_alive_timeout,
                    crate::http::parser::h2::FrameReader::new(),
                    None,
                )
                .await;
                return;
            }

            serve_connection(tls_stream, kernel, keep_alive_timeout).await;
        });
    }
}

#[cfg(any(test, feature = "tls"))]
async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    socket: S,
    kernel: Arc<Kernel>,
    keep_alive_timeout: Duration,
) {
    if keep_alive_timeout.is_zero() {
        serve_connection_with::<NoTimeout, _>(
            socket,
            kernel,
            Duration::ZERO,
            #[cfg(feature = "http2")]
            false,
        )
        .await;
    } else {
        serve_connection_with::<WithIdleTimeout, _>(
            socket,
            kernel,
            keep_alive_timeout,
            #[cfg(feature = "http2")]
            false,
        )
        .await;
    }
}

#[cfg(feature = "http2")]
const HTTP_101_SWITCHING_H2C: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

#[cfg(feature = "http2")]
fn try_extract_h2c_upgrade(req: &mut Request) -> Option<crate::http::parser::h2::Settings> {
    let mut has_h2c = false;
    for val in req.headers.get_all("Upgrade") {
        if val
            .split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("h2c"))
        {
            has_h2c = true;
            break;
        }
    }
    if !has_h2c {
        return None;
    }

    let mut conn_has_upgrade = false;
    let mut conn_has_h2_settings = false;
    for val in req.headers.get_all("Connection") {
        for tok in val.split(',') {
            let trimmed = tok.trim();
            if trimmed.eq_ignore_ascii_case("upgrade") {
                conn_has_upgrade = true;
            } else if trimmed.eq_ignore_ascii_case("http2-settings") {
                conn_has_h2_settings = true;
            }
        }
    }
    if !conn_has_upgrade || !conn_has_h2_settings {
        return None;
    }

    let decoded = {
        let mut settings_iter = req.headers.get_all("HTTP2-Settings");
        let raw_settings = settings_iter.next()?.trim();
        if settings_iter.next().is_some() {
            return None;
        }
        crate::http::parser::h2::decode_base64url(raw_settings.as_bytes())?
    };
    let mut peer_settings = crate::http::parser::h2::Settings::new();
    peer_settings.decode_and_apply(&decoded).ok()?;

    req.headers.remove("Upgrade");
    req.headers.remove("HTTP2-Settings");
    req.headers.remove("Connection");
    req.version = Version::Http2;
    Some(peer_settings)
}

async fn serve_connection_with<P: IdlePolicy, S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: S,
    kernel: Arc<Kernel>,
    keep_alive_timeout: Duration,
    #[cfg(feature = "http2")] allow_h2c: bool,
) {
    let mut conn = h1::Conn::new();
    let mut response_buffer = vec![0u8; RESPONSE_BUFFER_SIZE];
    let mut resp_len = 0usize;
    let mut idle = P::new_tracker(keep_alive_timeout);
    let mut idle_sleep = std::pin::pin!(P::new_sleep_slot());
    #[cfg(feature = "http2")]
    let mut sniff_h2c = allow_h2c;

    'connection: loop {
        let mut close_connection = false;
        let mut handled_any = false;

        #[cfg(feature = "http2")]
        let skip_h1_drain = if sniff_h2c {
            let buf = conn.buffered();
            if buf.len() >= crate::http::parser::h2::PREFACE.len() {
                if &buf[..crate::http::parser::h2::PREFACE.len()]
                    == crate::http::parser::h2::PREFACE
                {
                    let (raw_buf, pos, filled) = conn.into_buffered_parts();
                    drop(response_buffer);
                    let reader =
                        crate::http::parser::h2::FrameReader::from_parts(raw_buf, pos, filled);
                    h2::serve_h2(socket, kernel, keep_alive_timeout, reader, None).await;
                    return;
                }
                sniff_h2c = false;
                false
            } else if crate::http::parser::h2::PREFACE.starts_with(buf) {
                true
            } else {
                sniff_h2c = false;
                false
            }
        } else {
            false
        };
        #[cfg(not(feature = "http2"))]
        let skip_h1_drain = false;

        // Drain every complete request already buffered in `conn` (pipelining).
        if !skip_h1_drain {
            loop {
                let frame = match conn.try_next_request_with::<ServerPolicy>() {
                    Ok(Some(frame)) => frame,
                    Ok(None) => break,
                    Err(status) => {
                        let allow =
                            (status == Status::MethodNotAllowed).then_some(SUPPORTED_METHODS_ALLOW);
                        write_error_and_close(
                            &mut socket,
                            &response_buffer,
                            resp_len,
                            status,
                            allow,
                        )
                        .await;
                        break 'connection;
                    }
                };

                #[cfg_attr(not(feature = "http2"), allow(unused_mut))]
                let (mut req, is_head, keep_alive, is_http10) = {
                    let raw = conn.request(frame);
                    let is_head = raw.method() == Some(Method::Head);
                    let keep_alive = raw.keep_alive();
                    match Request::from_h1(raw) {
                        Ok(req) => {
                            let is_http10 = req.version == Version::Http1_0;
                            (req, is_head, keep_alive, is_http10)
                        }
                        Err(status) => {
                            write_error_and_close(
                                &mut socket,
                                &response_buffer,
                                resp_len,
                                status,
                                None,
                            )
                            .await;
                            break 'connection;
                        }
                    }
                };
                conn.consume(frame);
                handled_any = true;
                #[cfg(feature = "http2")]
                {
                    sniff_h2c = false;
                }

                #[cfg(feature = "http2")]
                if allow_h2c
                    && !is_http10
                    && req.body.is_empty()
                    && req.headers.has_connection()
                    && let Some(peer_settings) = try_extract_h2c_upgrade(&mut req)
                {
                    if !flush_response_buffer(&mut socket, &response_buffer, &mut resp_len).await {
                        break 'connection;
                    }
                    if !write_all_and_flush(&mut socket, HTTP_101_SWITCHING_H2C).await {
                        break 'connection;
                    }
                    let (raw_buf, pos, filled) = conn.into_buffered_parts();
                    drop(response_buffer);
                    let reader =
                        crate::http::parser::h2::FrameReader::from_parts(raw_buf, pos, filled);
                    h2::serve_h2(
                        socket,
                        kernel,
                        keep_alive_timeout,
                        reader,
                        Some(h2::H2Upgrade {
                            request: req,
                            is_head,
                            peer_settings,
                        }),
                    )
                    .await;
                    return;
                }

                let req_wants_close = !keep_alive;

                // Hybrid flush-on-Pending dispatch:
                // If prior pipelined responses are buffered, probe the future once with the real
                // task waker. Keep batching on Poll::Ready; flush buffered bytes immediately on
                // Poll::Pending so a slow request cannot stall already-finished responses.
                let mut fut = kernel.handle(req);
                let mut response = if resp_len > 0 {
                    match poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await {
                        Poll::Ready(resp) => resp,
                        Poll::Pending => {
                            if !flush_response_buffer(&mut socket, &response_buffer, &mut resp_len)
                                .await
                            {
                                break 'connection;
                            }
                            fut.await
                        }
                    }
                } else {
                    fut.await
                };

                let (res_wants_close, res_has_keep_alive) = if response.headers.has_connection() {
                    inspect_connection_tokens(response.headers.get_all("Connection"))
                } else {
                    (false, false)
                };
                if req_wants_close && !res_wants_close {
                    response.headers.insert_trusted("Connection", "close");
                } else if is_http10 && keep_alive && !res_wants_close && !res_has_keep_alive {
                    response.headers.insert_trusted("Connection", "keep-alive");
                }

                if !write_response_buffered(
                    &mut socket,
                    &mut response_buffer,
                    &mut resp_len,
                    &response,
                    is_head,
                )
                .await
                {
                    break 'connection;
                }

                if req_wants_close || res_wants_close {
                    close_connection = true;
                    break;
                }
            }
        }

        // Batched flush: flush any queued responses before awaiting more socket reads.
        if !flush_response_buffer(&mut socket, &response_buffer, &mut resp_len).await {
            break 'connection;
        }
        if close_connection {
            let _ = socket.shutdown().await;
            break 'connection;
        }
        if handled_any {
            P::note_activity(&mut idle);
        }

        // Emit interim `100 Continue` if the in-progress request requested it.
        if conn.take_expect_100_continue()
            && !write_all_and_flush(&mut socket, HTTP_100_CONTINUE).await
        {
            break 'connection;
        }

        // Prepare buffer capacity for current phase and read from socket with lazy idle timeout.
        conn.prepare_read();
        match P::read(&mut conn, &mut socket, &mut idle, idle_sleep.as_mut()).await {
            ReadOutcome::Read(0) => break 'connection, // Client closed connection
            ReadOutcome::Read(_) => {}
            ReadOutcome::TimedOut => {
                if conn.is_idle() {
                    let _ = socket.shutdown().await;
                } else {
                    write_error_and_close(
                        &mut socket,
                        &response_buffer,
                        resp_len,
                        Status::RequestTimeout,
                        None,
                    )
                    .await;
                }
                break 'connection;
            }
            ReadOutcome::Err => break 'connection, // Network error
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::KEEP_ALIVE_TIMEOUT_SECS;
    use crate::http::Response;
    use crate::routing::Router;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Context;
    use tokio::io::{AsyncReadExt, DuplexStream, ReadBuf};

    struct CountingStream {
        inner: DuplexStream,
        write_calls: Arc<AtomicUsize>,
    }

    impl AsyncRead for CountingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CountingStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
                self.write_calls.fetch_add(1, Ordering::SeqCst);
            }
            res
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    async fn run_pipelined_with_write_count(
        kernel: Arc<Kernel>,
        wire_bytes: &[u8],
    ) -> (usize, String) {
        let (mut client, server_io) = tokio::io::duplex(64 * 1024);
        client.write_all(wire_bytes).await.unwrap();
        client.shutdown().await.unwrap();

        let write_calls = Arc::new(AtomicUsize::new(0));
        let counting = CountingStream {
            inner: server_io,
            write_calls: Arc::clone(&write_calls),
        };
        let task = tokio::spawn(serve_connection(
            counting,
            kernel,
            Duration::from_secs(KEEP_ALIVE_TIMEOUT_SECS as u64),
        ));

        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        task.await.unwrap();

        (
            write_calls.load(Ordering::SeqCst),
            String::from_utf8(received).unwrap(),
        )
    }

    #[tokio::test]
    async fn hybrid_write_strategy_coalesces_bursts_and_flushes_on_pending_or_cap() {
        let mut router = Router::new();
        router.get("/fast", |_req| async { Response::ok().text("ok") });
        router.get("/medium", |_req| async {
            Response::ok().text("x".repeat(512))
        });
        router.get("/slow", |_req| async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Response::ok().text("slow")
        });
        let kernel = Arc::new(Kernel::new(Arc::new(router)));

        // 1. Burst of 16 fast pipelined requests (< RESPONSE_BUFFER_SIZE) -> 1 write call.
        let burst = "GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(16);
        let (writes, text) =
            run_pipelined_with_write_count(Arc::clone(&kernel), burst.as_bytes()).await;
        assert_eq!(text.matches("HTTP/1.1 200 OK\r\n").count(), 16);
        assert_eq!(
            writes, 1,
            "16 fast pipelined responses should coalesce into a single write call"
        );

        // 2. [fast, fast, slow, fast] -> 2 write calls: [fast, fast] flushed on slow's
        //    Poll::Pending, then [slow, fast] coalesced together.
        let mixed = b"GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n\
                      GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n\
                      GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n\
                      GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let (writes, text) = run_pipelined_with_write_count(Arc::clone(&kernel), mixed).await;
        assert_eq!(text.matches("HTTP/1.1 200 OK\r\n").count(), 4);
        assert_eq!(
            writes, 2,
            "expected 2 writes: [fast, fast] flushed on slow Pending, then [slow, fast]"
        );

        // 3. Burst exceeding RESPONSE_BUFFER_SIZE triggers intermediate high-water flushes
        //    while still coalescing within each chunk.
        let medium_burst = "GET /medium HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(16);
        let (writes, text) = run_pipelined_with_write_count(kernel, medium_burst.as_bytes()).await;
        assert_eq!(text.matches("HTTP/1.1 200 OK\r\n").count(), 16);
        assert!(
            (2..16).contains(&writes),
            "expected batched high-water flushes in 2..16 writes, got {writes}"
        );
    }

    #[tokio::test]
    async fn idle_timeout_closes_idle_keep_alive_and_returns_408_mid_request() {
        let mut router = Router::new();
        router.get("/ping", |_req| async { Response::ok().text("pong") });
        router.get("/slow", |_req| async {
            tokio::time::sleep(Duration::from_millis(90)).await;
            Response::ok().text("done")
        });
        let kernel = Arc::new(Kernel::new(Arc::new(router)));

        // 1. Keep-alive connection closes cleanly after idle timeout with no extra bytes.
        {
            let (mut client, server_io) = tokio::io::duplex(4096);
            let task = tokio::spawn(serve_connection(
                server_io,
                Arc::clone(&kernel),
                Duration::from_millis(60),
            ));
            client
                .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();

            let mut received = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut received))
                .await
                .expect("idle connection should close on timeout")
                .unwrap();
            task.await.unwrap();

            let text = String::from_utf8(received).unwrap();
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(text.ends_with("\r\n\r\npong"));
            assert!(!text.contains("408 Request Timeout"));
        }

        // 2. Partial request stalling past timeout receives 408 Request Timeout + Connection: close.
        {
            let (mut client, server_io) = tokio::io::duplex(4096);
            let task = tokio::spawn(serve_connection(
                server_io,
                Arc::clone(&kernel),
                Duration::from_millis(60),
            ));
            client
                .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n")
                .await
                .unwrap();

            let mut received = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut received))
                .await
                .expect("stalled partial request should time out")
                .unwrap();
            task.await.unwrap();

            let text = String::from_utf8(received).unwrap();
            assert!(text.starts_with("HTTP/1.1 408 Request Timeout\r\n"));
            assert!(text.contains("Connection: close\r\n"));
        }

        // 3. Slow handler exceeding idle timeout does NOT cause the next keep-alive read to
        //    expire immediately; a follow-up request still succeeds.
        {
            let (mut client, server_io) = tokio::io::duplex(4096);
            let task = tokio::spawn(serve_connection(
                server_io,
                Arc::clone(&kernel),
                Duration::from_millis(50),
            ));
            client
                .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();

            let mut buf = [0u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(std::str::from_utf8(&buf[..n]).unwrap().ends_with("done"));

            // Send second request within the fresh 50ms idle window after `/slow` completes.
            tokio::time::sleep(Duration::from_millis(15)).await;
            client
                .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut rest = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut rest))
                .await
                .unwrap()
                .unwrap();
            task.await.unwrap();
            assert!(String::from_utf8(rest).unwrap().ends_with("pong"));
        }
    }

    #[tokio::test]
    async fn options_asterisk_returns_204_over_wire_and_preserves_keep_alive() {
        use crate::http::{BoxFuture, Middleware, Next};

        struct CorsGlobalMiddleware;
        impl Middleware for CorsGlobalMiddleware {
            fn handle<'a>(&'a self, request: Request, next: Next) -> BoxFuture<'a, Response> {
                Box::pin(async move {
                    next.run(request)
                        .await
                        .header("Access-Control-Allow-Origin", "*")
                })
            }
        }

        let mut router = Router::new();
        router.get("/ping", |_req| async { Response::ok().text("pong") });
        let kernel = Arc::new(Kernel::new(Arc::new(router)));
        kernel.set_global_middleware(vec![Arc::new(CorsGlobalMiddleware)]);

        // 1. HTTP/1.1 `OPTIONS *` followed by `GET /ping` over the same persistent connection.
        {
            let (_writes, text) = run_pipelined_with_write_count(
                Arc::clone(&kernel),
                b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\n\r\n\
                  GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;

            let (first_head, rest) = text
                .split_once("\r\n\r\n")
                .expect("expected first HTTP response head terminator");
            assert!(first_head.starts_with("HTTP/1.1 204 No Content\r\n"));
            assert!(
                first_head.contains("Allow: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, TRACE")
            );
            assert!(first_head.contains("Access-Control-Allow-Origin: *"));
            assert!(first_head.contains("Date: "));
            assert!(!first_head.contains("Content-Length:"));
            assert!(!first_head.contains("Content-Type:"));

            assert!(rest.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(rest.ends_with("\r\n\r\npong"));
        }

        // 2. HTTP/1.0 `OPTIONS *` without Host still returns `204 No Content` + `Allow` + `Date`.
        {
            let (mut client, server_io) = tokio::io::duplex(4096);
            let task = tokio::spawn(serve_connection(
                server_io,
                kernel,
                Duration::from_secs(KEEP_ALIVE_TIMEOUT_SECS as u64),
            ));
            client
                .write_all(b"OPTIONS * HTTP/1.0\r\n\r\n")
                .await
                .unwrap();
            let mut received = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            task.await.unwrap();

            let text = String::from_utf8(received).unwrap();
            let (head, body) = text
                .split_once("\r\n\r\n")
                .expect("expected HTTP/1.0 response head terminator");
            assert!(head.starts_with("HTTP/1.1 204 No Content\r\n"));
            assert!(head.contains("Allow: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, TRACE"));
            assert!(head.contains("Access-Control-Allow-Origin: *"));
            assert!(head.contains("Connection: close"));
            assert!(head.contains("Date: "));
            assert!(!head.contains("Content-Length:"));
            assert!(!head.contains("Content-Type:"));
            assert!(body.is_empty());
        }
    }
}
