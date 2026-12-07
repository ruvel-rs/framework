#![cfg(feature = "http2")]

use std::collections::HashMap;
use std::time::Duration;

use ruvel::foundation::Application;
use ruvel::http::Response;
use ruvel::http::parser::h2::{
    ErrorCode, Frame, FrameHeader, FrameReader, FrameType, HpackDecoder, HpackEncoder, PREFACE,
    encode_data, encode_headers_block, encode_ping, encode_rst_stream, encode_settings_ack,
    encode_window_update,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct TestH2Client {
    stream: TcpStream,
    reader: FrameReader,
    encoder: HpackEncoder,
    decoder: HpackDecoder,
}

#[derive(Default)]
struct StreamResponse {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    data_frames: usize,
    done: bool,
}

impl StreamResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

impl TestH2Client {
    async fn connect_prior_knowledge(addr: std::net::SocketAddr) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("connect TCP");
        let mut preface_and_settings = Vec::new();
        preface_and_settings.extend_from_slice(PREFACE);
        FrameHeader {
            length: 0,
            frame_type: FrameType::Settings,
            flags: 0,
            stream_id: 0,
        }
        .encode(&mut preface_and_settings);
        stream
            .write_all(&preface_and_settings)
            .await
            .expect("send h2 preface");
        stream.flush().await.expect("flush preface");

        Self {
            stream,
            reader: FrameReader::new(),
            encoder: HpackEncoder::new(),
            decoder: HpackDecoder::new(4096),
        }
    }

    async fn send_request(
        &mut self,
        stream_id: u32,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) {
        let mut block = Vec::new();
        self.encoder
            .encode_header(&mut block, b":method", method.as_bytes());
        self.encoder.encode_header(&mut block, b":scheme", b"http");
        self.encoder
            .encode_header(&mut block, b":authority", b"localhost");
        self.encoder
            .encode_header(&mut block, b":path", path.as_bytes());
        for &(k, v) in extra_headers {
            self.encoder
                .encode_header(&mut block, k.as_bytes(), v.as_bytes());
        }

        let mut wire = Vec::new();
        encode_headers_block(&mut wire, stream_id, body.is_empty(), &block, 16_384);
        self.stream.write_all(&wire).await.expect("write headers");

        if !body.is_empty() {
            let mut offset = 0usize;
            while offset < body.len() {
                let end = (offset + 16_384).min(body.len());
                wire.clear();
                encode_data(&mut wire, stream_id, end == body.len(), &body[offset..end]);
                self.stream.write_all(&wire).await.expect("write data");
                offset = end;
            }
        }
        self.stream.flush().await.expect("flush request");
    }

    async fn read_until_streams_done(
        &mut self,
        expected_streams: &[u32],
    ) -> (HashMap<u32, StreamResponse>, Vec<u32>) {
        let mut responses: HashMap<u32, StreamResponse> = expected_streams
            .iter()
            .map(|&sid| (sid, StreamResponse::default()))
            .collect();
        let mut completion_order = Vec::new();

        while responses.values().any(|r| !r.done) {
            let dst = self.reader.prepare_read();
            let n = tokio::time::timeout(Duration::from_secs(3), self.stream.read(dst))
                .await
                .expect("timed out reading h2 frames")
                .expect("read ok");
            assert!(n > 0, "unexpected EOF while waiting for h2 responses");
            self.reader.advance_filled(n);

            while let Some(hdr) = self.reader.peek_complete_header().expect("valid h2 frame") {
                let payload = self.reader.current_payload(hdr).to_vec();
                self.reader.consume_frame(hdr);
                let frame = Frame::decode(hdr, &payload).expect("decode frame");
                match frame {
                    Frame::Settings { ack: false, .. } => {
                        let mut ack = Vec::new();
                        encode_settings_ack(&mut ack);
                        self.stream.write_all(&ack).await.expect("write ack");
                        self.stream.flush().await.expect("flush ack");
                    }
                    Frame::Headers {
                        stream_id,
                        end_stream,
                        fragment,
                        ..
                    } => {
                        if let Some(entry) = responses.get_mut(&stream_id) {
                            self.decoder
                                .decode(fragment, |k, v| {
                                    entry.headers.push((
                                        String::from_utf8_lossy(k).into_owned(),
                                        String::from_utf8_lossy(v).into_owned(),
                                    ));
                                })
                                .expect("decode response headers");
                            if end_stream && !entry.done {
                                entry.done = true;
                                completion_order.push(stream_id);
                            }
                        }
                    }
                    Frame::Data {
                        stream_id,
                        end_stream,
                        data,
                    } => {
                        if !data.is_empty() {
                            let mut wu = Vec::new();
                            encode_window_update(&mut wu, 0, data.len() as u32);
                            if !end_stream {
                                encode_window_update(&mut wu, stream_id, data.len() as u32);
                            }
                            self.stream
                                .write_all(&wu)
                                .await
                                .expect("write window updates");
                            self.stream.flush().await.expect("flush window updates");
                        }
                        if let Some(entry) = responses.get_mut(&stream_id) {
                            entry.body.extend_from_slice(data);
                            entry.data_frames += 1;
                            if end_stream && !entry.done {
                                entry.done = true;
                                completion_order.push(stream_id);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        (responses, completion_order)
    }
}

#[tokio::test]
async fn http2_core_multiplexing_flow_control_and_dual_protocol_server() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local addr");

    let app = Application::configure("")
        .with_routing(|routing| {
            routing.web(|router| {
                router.get("/hello", |req| async move {
                    Response::ok().text(format!("hello:{:?}", req.version))
                });
                router.head("/hello", |_req| async { Response::ok().text("ignored") });
                router.get("/fast", |_req| async { Response::ok().text("fast") });
                router.get("/slow", |_req| async {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    Response::ok().text("slow")
                });
                router.post("/echo", |req| async move { Response::ok().bytes(req.body) });
            });
        })
        .create();

    let server_task = tokio::spawn(async move {
        let _ = app.serve(listener).await;
    });

    // 1. Prior-knowledge GET returns 200, date header, and Version::Http2.
    {
        let mut client = TestH2Client::connect_prior_knowledge(addr).await;
        client.send_request(1, "GET", "/hello", &[], b"").await;
        let (resps, _) = client.read_until_streams_done(&[1]).await;
        let r1 = &resps[&1];
        assert_eq!(r1.header(":status"), Some("200"));
        assert!(r1.header("date").is_some());
        assert_eq!(r1.body, b"hello:Http2");

        // HEAD response suppresses DATA frames.
        client.send_request(3, "HEAD", "/hello", &[], b"").await;
        let (resps, _) = client.read_until_streams_done(&[3]).await;
        let r3 = &resps[&3];
        assert_eq!(r3.header(":status"), Some("200"));
        assert_eq!(r3.data_frames, 0);
        assert!(r3.body.is_empty());

        // 404 & 405 with `allow`.
        client.send_request(5, "GET", "/missing", &[], b"").await;
        client.send_request(7, "DELETE", "/fast", &[], b"").await;
        let (resps, _) = client.read_until_streams_done(&[5, 7]).await;
        assert_eq!(resps[&5].header(":status"), Some("404"));
        assert_eq!(resps[&7].header(":status"), Some("405"));
        assert!(resps[&7].header("allow").is_some());
    }

    // 2. Multiplexed concurrency: stream 1 (/slow) does not block stream 3 (/fast).
    {
        let mut client = TestH2Client::connect_prior_knowledge(addr).await;
        client.send_request(1, "GET", "/slow", &[], b"").await;
        client.send_request(3, "GET", "/fast", &[], b"").await;
        let (resps, order) = client.read_until_streams_done(&[1, 3]).await;
        assert_eq!(order, vec![3, 1]);
        assert_eq!(resps[&3].body, b"fast");
        assert_eq!(resps[&1].body, b"slow");
    }

    // 3. Flow control: POST body > 65,535 bytes echoed back across WINDOW_UPDATE exchanges.
    {
        let mut client = TestH2Client::connect_prior_knowledge(addr).await;
        let payload = vec![b'A'; 100_000];
        // Split body sends across a read pump so server WINDOW_UPDATEs replenish our send window.
        let mut hdr_block = Vec::new();
        client
            .encoder
            .encode_header(&mut hdr_block, b":method", b"POST");
        client
            .encoder
            .encode_header(&mut hdr_block, b":scheme", b"http");
        client
            .encoder
            .encode_header(&mut hdr_block, b":authority", b"localhost");
        client
            .encoder
            .encode_header(&mut hdr_block, b":path", b"/echo");
        let mut wire = Vec::new();
        encode_headers_block(&mut wire, 1, false, &hdr_block, 16_384);
        // First 48 KiB fits inside initial 65,535 window
        encode_data(&mut wire, 1, false, &payload[..16_384]);
        encode_data(&mut wire, 1, false, &payload[16_384..32_768]);
        encode_data(&mut wire, 1, false, &payload[32_768..49_152]);
        client
            .stream
            .write_all(&wire)
            .await
            .expect("write first body chunks");
        client.stream.flush().await.expect("flush first chunks");

        // Send remaining 50,848 bytes (server already sent WINDOW_UPDATEs for first 48 KiB)
        wire.clear();
        let mut off = 49_152;
        while off < payload.len() {
            let end = (off + 16_384).min(payload.len());
            encode_data(&mut wire, 1, end == payload.len(), &payload[off..end]);
            off = end;
        }
        client
            .stream
            .write_all(&wire)
            .await
            .expect("write remaining body chunks");
        client.stream.flush().await.expect("flush remaining chunks");

        let (resps, _) = client.read_until_streams_done(&[1]).await;
        assert_eq!(resps[&1].header(":status"), Some("200"));
        assert_eq!(resps[&1].body.len(), payload.len());
        assert_eq!(resps[&1].body, payload);
    }

    // 4. PING -> PING ACK and RST_STREAM cancellation.
    {
        let mut client = TestH2Client::connect_prior_knowledge(addr).await;
        client.send_request(1, "GET", "/slow", &[], b"").await;
        let mut ctrl = Vec::new();
        encode_rst_stream(&mut ctrl, 1, ErrorCode::Cancel);
        let opaque = *b"ruvelh2!";
        encode_ping(&mut ctrl, false, opaque);
        client
            .stream
            .write_all(&ctrl)
            .await
            .expect("write rst + ping");
        client.stream.flush().await.expect("flush rst + ping");

        let mut got_ping_ack = false;
        while !got_ping_ack {
            let dst = client.reader.prepare_read();
            let n = tokio::time::timeout(Duration::from_secs(2), client.stream.read(dst))
                .await
                .expect("ping ack timeout")
                .expect("read ok");
            assert!(n > 0);
            client.reader.advance_filled(n);
            while let Some(hdr) = client.reader.peek_complete_header().expect("valid frame") {
                let payload = client.reader.current_payload(hdr).to_vec();
                client.reader.consume_frame(hdr);
                if let Frame::Ping {
                    ack: true,
                    opaque_data,
                } = Frame::decode(hdr, &payload).expect("decode")
                {
                    assert_eq!(opaque_data, opaque);
                    got_ping_ack = true;
                }
            }
        }
    }

    // 5. Invalid preface triggers GOAWAY(PROTOCOL_ERROR) (when preface starts valid then fails
    //    first SETTINGS frame).
    {
        let mut stream = TcpStream::connect(addr).await.expect("connect bad h2");
        let mut bad = Vec::new();
        bad.extend_from_slice(PREFACE);
        // Send PING instead of required initial SETTINGS frame -> PROTOCOL_ERROR
        encode_ping(&mut bad, false, [1; 8]);
        stream.write_all(&bad).await.expect("write bad frame");
        stream.flush().await.expect("flush bad frame");

        let mut reader = FrameReader::new();
        let mut got_goaway = None;
        while got_goaway.is_none() {
            let dst = reader.prepare_read();
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(dst))
                .await
                .expect("goaway timeout")
                .expect("read ok");
            if n == 0 {
                break;
            }
            reader.advance_filled(n);
            while let Some(hdr) = reader.peek_complete_header().expect("valid frame") {
                let payload = reader.current_payload(hdr).to_vec();
                reader.consume_frame(hdr);
                if let Frame::GoAway { error_code, .. } =
                    Frame::decode(hdr, &payload).expect("decode")
                {
                    got_goaway = Some(error_code);
                }
            }
        }
        assert_eq!(got_goaway, Some(ErrorCode::ProtocolError));
    }

    // 6. Plain HTTP/1.1 keep-alive still works on the exact same listener.
    {
        let mut h1 = TcpStream::connect(addr).await.expect("connect h1");
        h1.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write h1");
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), h1.read_to_end(&mut resp))
            .await
            .expect("read h1")
            .expect("read ok");
        let text = String::from_utf8(resp).expect("UTF-8");
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.ends_with("\r\n\r\nhello:Http1_1"));
    }

    // 7. Cleartext `Upgrade: h2c` returns `101 Switching Protocols` then serves stream 1 over h2.
    {
        let mut up = TcpStream::connect(addr).await.expect("connect h2c upgrade");
        up.write_all(
            b"GET /hello HTTP/1.1\r\n\
              Host: localhost\r\n\
              Connection: Upgrade, HTTP2-Settings\r\n\
              Upgrade: h2c\r\n\
              HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n",
        )
        .await
        .expect("write h2c upgrade");
        up.flush().await.expect("flush h2c upgrade");

        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        let head_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(2), up.read(&mut chunk))
                .await
                .expect("101 timeout")
                .expect("read 101");
            assert!(n > 0);
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let status_head = std::str::from_utf8(&buf[..head_end]).expect("UTF-8 101");
        assert!(status_head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));

        // Send client HTTP/2 preface + empty SETTINGS frame after 101.
        let mut h2_init = Vec::new();
        h2_init.extend_from_slice(PREFACE);
        FrameHeader {
            length: 0,
            frame_type: FrameType::Settings,
            flags: 0,
            stream_id: 0,
        }
        .encode(&mut h2_init);
        up.write_all(&h2_init).await.expect("write h2 init");
        up.flush().await.expect("flush h2 init");

        let mut client = TestH2Client {
            stream: up,
            reader: FrameReader::with_initial(buf[head_end..].to_vec()),
            encoder: HpackEncoder::new(),
            decoder: HpackDecoder::new(4096),
        };
        let (resps, _) = client.read_until_streams_done(&[1]).await;
        assert_eq!(resps[&1].header(":status"), Some("200"));
        assert_eq!(resps[&1].body, b"hello:Http2");
    }

    server_task.abort();
}
