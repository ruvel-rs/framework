#![cfg(feature = "tls")]

use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use ruvel::foundation::Application;
use ruvel::http::{TlsConfig, TlsError, rustls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

const TEST_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBejCCASCgAwIBAgIUfhTO7n1poYwjSEA/k0hiXAnVedkwCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIwNjAwMzcwMloYDzIxMjYxMTEy\n\
MDAzNzAyWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n\
PQMBBwNCAAR2ibIrQIgyFq1RC4jQeH6e0BoHr01GlI3fshBnBfyI9zC18ZFbLtQ+\n\
6g5fGN1aahm1VFNfFCQ4GJJ7qGHPGFwgo04wTDAdBgNVHQ4EFgQU+nZGFe5ckExV\n\
BbNX5FJci4OilwQwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhv\n\
c3SHBH8AAAEwCgYIKoZIzj0EAwIDSAAwRQIgdK7FWxsFgEfvBTLY9Fk6VMI2cucA\n\
LwRlXy5ClqcMWCYCIQD9yqrTMtmIARKK+avMO/gcXTPl+EzT1RHelpOHbcbzAA==\n\
-----END CERTIFICATE-----\n";

const TEST_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg/Wo7JnA8S+FIuLws\n\
bOjAhyC+jtiOghrVIV67ebbPZwehRANCAAR2ibIrQIgyFq1RC4jQeH6e0BoHr01G\n\
lI3fshBnBfyI9zC18ZFbLtQ+6g5fGN1aahm1VFNfFCQ4GJJ7qGHPGFwg\n\
-----END PRIVATE KEY-----\n";

fn test_tls_connector() -> TlsConnector {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(TEST_CERT_PEM)
        .collect::<Result<Vec<_>, _>>()
        .expect("valid test cert PEM");
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert).expect("add root cert");
    }
    #[allow(deprecated)]
    let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(ring_provider)
        .with_safe_default_protocol_versions()
        .expect("supported TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

#[test]
fn tls_config_parses_valid_pem_and_rejects_invalid_pem() {
    let cfg = TlsConfig::from_pem_bytes(TEST_CERT_PEM, TEST_KEY_PEM).expect("valid PEM config");
    assert_eq!(
        cfg.server_config().alpn_protocols,
        vec![b"http/1.1".to_vec()]
    );

    assert!(matches!(
        TlsConfig::from_pem_bytes(b"", TEST_KEY_PEM),
        Err(TlsError::Pem(_))
    ));
    assert!(matches!(
        TlsConfig::from_pem_bytes(TEST_CERT_PEM, b""),
        Err(TlsError::Pem(_))
    ));
}

#[tokio::test]
async fn https_server_handles_keep_alive_plaintext_rejection_and_handshake_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");

    let app = Application::configure("")
        .with_tls_pem(TEST_CERT_PEM, TEST_KEY_PEM)
        .expect("valid test TLS PEM")
        .tls_handshake_timeout(Duration::from_millis(80))
        .with_routing(|routing| {
            routing.web(|router| {
                router.get("/hello", |_req| async { "hello over tls" });
            });
        })
        .create();

    let server_task = tokio::spawn(async move {
        let _ = app.serve(listener).await;
    });

    let connector = test_tls_connector();

    // 1. Plaintext HTTP sent to the TLS port fails cleanly without taking down the server.
    {
        let mut plain = TcpStream::connect(addr).await.expect("connect plaintext");
        plain
            .write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write plaintext bytes");
        let mut buf = [0u8; 256];
        let res = tokio::time::timeout(Duration::from_secs(2), plain.read(&mut buf))
            .await
            .expect("plaintext rejection should not hang");
        assert!(matches!(res, Ok(0) | Err(_)));
    }

    // 2. Stalled client holding socket open without sending ClientHello is closed on timeout.
    {
        let mut stalled = TcpStream::connect(addr).await.expect("connect stalled");
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut buf))
            .await
            .expect("stalled TLS client should be closed by handshake timeout");
        assert!(matches!(res, Ok(0) | Err(_)));
    }

    // 3. Valid TLS client completes HTTP/1.1 keep-alive GET + OPTIONS * over one TLS stream.
    {
        let tcp = TcpStream::connect(addr).await.expect("connect TLS client");
        let server_name = ServerName::try_from("localhost").expect("valid DNS server name");
        let mut tls_stream = connector
            .connect(server_name, tcp)
            .await
            .expect("TLS handshake succeeds");

        tls_stream
            .write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write GET /hello");
        tls_stream.flush().await.expect("flush GET");

        let mut first_buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(2), tls_stream.read(&mut chunk))
                .await
                .expect("read GET response")
                .expect("TLS read ok");
            assert!(n > 0, "unexpected EOF reading first TLS response");
            first_buf.extend_from_slice(&chunk[..n]);
            if first_buf
                .windows(b"hello over tls".len())
                .any(|w| w == b"hello over tls")
            {
                break;
            }
        }
        let first_text = String::from_utf8(first_buf).expect("UTF-8 response");
        assert!(first_text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(first_text.ends_with("\r\n\r\nhello over tls"));

        tls_stream
            .write_all(b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write OPTIONS *");
        tls_stream.flush().await.expect("flush OPTIONS *");

        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), tls_stream.read_to_end(&mut rest))
            .await
            .expect("read OPTIONS * response")
            .expect("read_to_end ok");
        let rest_text = String::from_utf8(rest).expect("UTF-8 OPTIONS response");
        assert!(rest_text.starts_with("HTTP/1.1 204 No Content\r\n"));
        assert!(rest_text.contains("Allow: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, TRACE"));
    }

    server_task.abort();
}
