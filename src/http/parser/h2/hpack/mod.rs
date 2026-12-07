//! RFC 7541 HPACK header compression and decompression.

pub mod decoder;
pub mod encoder;
pub mod huffman;
pub mod integer;
pub mod table;

pub use decoder::Decoder;
pub use encoder::Encoder;
pub use huffman::{decode_huffman, encode_huffman, encoded_bit_len};
pub use integer::{decode_int, encode_int};
pub use table::{DynamicTable, ENTRY_OVERHEAD, STATIC_TABLE};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::parser::h2::ErrorCode;

    fn hex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert!(clean.len().is_multiple_of(2));
        clean
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
                let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    fn decode_all(dec: &mut Decoder, bytes: &[u8]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        dec.decode(bytes, |k, v| {
            out.push((
                String::from_utf8(k.to_vec()).unwrap(),
                String::from_utf8(v.to_vec()).unwrap(),
            ));
        })
        .unwrap();
        out
    }

    #[test]
    fn rfc7541_appendix_c1_integers() {
        // C.1.1: Encoding 10 using a 5-bit prefix -> 0x0a
        let mut buf = Vec::new();
        encode_int(&mut buf, 0x00, 5, 10);
        assert_eq!(buf, [0x0a]);
        assert_eq!(decode_int(&buf, 5), Ok((10, 1)));

        // C.1.2: Encoding 1337 using a 5-bit prefix -> 1f 9a 0a
        buf.clear();
        encode_int(&mut buf, 0x00, 5, 1337);
        assert_eq!(buf, [0x1f, 0x9a, 0x0a]);
        assert_eq!(decode_int(&buf, 5), Ok((1337, 3)));

        // C.1.3: Encoding 42 starting at an octet boundary -> 0x2a
        buf.clear();
        encode_int(&mut buf, 0x00, 8, 42);
        assert_eq!(buf, [0x2a]);
        assert_eq!(decode_int(&buf, 8), Ok((42, 1)));
    }

    #[test]
    fn rfc7541_appendix_c2_header_fields() {
        let mut dec = Decoder::new(4096);
        // C.2.1: Literal Header Field with Indexing (`custom-key: custom-header`)
        let c21 = hex("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572");
        assert_eq!(
            decode_all(&mut dec, &c21),
            vec![("custom-key".into(), "custom-header".into())]
        );
        assert_eq!(dec.table().size(), 55);

        // C.2.2: Literal Header Field without Indexing (`:path: /sample/path`)
        let c22 = hex("040c 2f73 616d 706c 652f 7061 7468");
        assert_eq!(
            decode_all(&mut dec, &c22),
            vec![(":path".into(), "/sample/path".into())]
        );
        assert_eq!(dec.table().size(), 55);

        // C.2.3: Literal Header Field Never Indexed (`password: secret`)
        let c23 = hex("1008 7061 7373 776f 7264 0673 6563 7265 74");
        assert_eq!(
            decode_all(&mut dec, &c23),
            vec![("password".into(), "secret".into())]
        );
        assert_eq!(dec.table().size(), 55);

        // C.2.4: Indexed Header Field (`:method: GET`)
        let c24 = hex("82");
        assert_eq!(
            decode_all(&mut dec, &c24),
            vec![(":method".into(), "GET".into())]
        );
    }

    #[test]
    fn rfc7541_appendix_c3_requests_without_huffman() {
        let mut dec = Decoder::new(4096);

        // C.3.1 First Request
        let r1 = hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d");
        assert_eq!(
            decode_all(&mut dec, &r1),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
            ]
        );
        assert_eq!(dec.table().size(), 57);

        // C.3.2 Second Request
        let r2 = hex("8286 84be 5808 6e6f 2d63 6163 6865");
        assert_eq!(
            decode_all(&mut dec, &r2),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
                ("cache-control".into(), "no-cache".into()),
            ]
        );
        assert_eq!(dec.table().size(), 110);

        // C.3.3 Third Request
        let r3 = hex("8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65");
        assert_eq!(
            decode_all(&mut dec, &r3),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "https".into()),
                (":path".into(), "/index.html".into()),
                (":authority".into(), "www.example.com".into()),
                ("custom-key".into(), "custom-value".into()),
            ]
        );
        assert_eq!(dec.table().size(), 164);
    }

    #[test]
    fn rfc7541_appendix_c4_requests_with_huffman() {
        let mut dec = Decoder::new(4096);

        // C.4.1
        let r1 = hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
        assert_eq!(
            decode_all(&mut dec, &r1),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
            ]
        );
        assert_eq!(dec.table().size(), 57);

        // C.4.2
        let r2 = hex("8286 84be 5886 a8eb 1064 9cbf");
        assert_eq!(
            decode_all(&mut dec, &r2),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
                ("cache-control".into(), "no-cache".into()),
            ]
        );
        assert_eq!(dec.table().size(), 110);

        // C.4.3
        let r3 = hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf");
        assert_eq!(
            decode_all(&mut dec, &r3),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "https".into()),
                (":path".into(), "/index.html".into()),
                (":authority".into(), "www.example.com".into()),
                ("custom-key".into(), "custom-value".into()),
            ]
        );
        assert_eq!(dec.table().size(), 164);
    }

    #[test]
    fn rfc7541_appendix_c6_responses_with_huffman_and_eviction() {
        let mut dec = Decoder::new(256);

        // C.6.1
        let r1 = hex("4882 6402 5885 aec3 771a 4b61 96d0 7abe\
             9410 54d4 44a8 2005 9504 0b81 66e0 82a6\
             2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8\
             e9ae 82ae 43d3");
        assert_eq!(
            decode_all(&mut dec, &r1),
            vec![
                (":status".into(), "302".into()),
                ("cache-control".into(), "private".into()),
                ("date".into(), "Mon, 21 Oct 2013 20:13:21 GMT".into()),
                ("location".into(), "https://www.example.com".into()),
            ]
        );
        assert_eq!(dec.table().size(), 222);

        // C.6.2
        let r2 = hex("4883 640e ffc1 c0bf");
        assert_eq!(
            decode_all(&mut dec, &r2),
            vec![
                (":status".into(), "307".into()),
                ("cache-control".into(), "private".into()),
                ("date".into(), "Mon, 21 Oct 2013 20:13:21 GMT".into()),
                ("location".into(), "https://www.example.com".into()),
            ]
        );
        assert_eq!(dec.table().size(), 222);

        // C.6.3
        let r3 = hex("88c1 6196 d07a be94 1054 d444 a820 0595\
             040b 8166 e084 a62d 1bff c05a 839b d9ab\
             77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b\
             3960 d5af 2708 7f36 72c1 ab27 0fb5 291f\
             9587 3160 65c0 03ed 4ee5 b106 3d50 07");
        assert_eq!(
            decode_all(&mut dec, &r3),
            vec![
                (":status".into(), "200".into()),
                ("cache-control".into(), "private".into()),
                ("date".into(), "Mon, 21 Oct 2013 20:13:22 GMT".into()),
                ("location".into(), "https://www.example.com".into()),
                ("content-encoding".into(), "gzip".into()),
                (
                    "set-cookie".into(),
                    "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1".into()
                ),
            ]
        );
        assert_eq!(dec.table().size(), 215);
    }

    #[test]
    fn huffman_rejects_invalid_padding_and_eos() {
        let mut out = Vec::new();
        // > 7 bits of 1-padding (single 0xff byte) -> CompressionError
        assert_eq!(
            decode_huffman(&[0xff], &mut out),
            Err(ErrorCode::CompressionError)
        );
        // Non-1 trailing padding bit after 5-bit '0' (00000_000) -> CompressionError
        out.clear();
        assert_eq!(
            decode_huffman(&[0x00], &mut out),
            Err(ErrorCode::CompressionError)
        );
        // Embedded 30-bit EOS (0xff, 0xff, 0xff, 0xff) -> CompressionError
        out.clear();
        assert_eq!(
            decode_huffman(&[0xff, 0xff, 0xff, 0xff], &mut out),
            Err(ErrorCode::CompressionError)
        );
    }

    #[test]
    fn encoder_roundtrips_with_decoder() {
        let enc = Encoder::new();
        let mut block = Vec::new();
        enc.encode_status(&mut block, 200);
        enc.encode_header(&mut block, b"content-type", b"application/json");
        enc.encode_header(&mut block, b"x-custom", b"hello-world");

        let mut dec = Decoder::new(4096);
        assert_eq!(
            decode_all(&mut dec, &block),
            vec![
                (":status".into(), "200".into()),
                ("content-type".into(), "application/json".into()),
                ("x-custom".into(), "hello-world".into()),
            ]
        );
    }
}
