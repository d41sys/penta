//! Bounded HTTP `Content-Encoding` decompression (`gzip`, `deflate`, `br`, `identity`)
//! with decompression-bomb limits and binary-body guards inspired by ARTEX (`traffic/encoding.go`).

use std::io::Read;

use brotli_decompressor::Decompressor as BrotliDecoder;
use domain::HeaderList;
use flate2::bufread;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_MAX_DECODED_BYTES: usize = 4 * 1024 * 1024;

/// The most codings one `Content-Encoding` may stack.
const MAX_CODINGS: usize = 4;

#[derive(Debug, Error)]
pub enum EncodingError {
    #[error("decoded payload exceeded {limit} byte safety limit")]
    LimitExceeded { limit: usize },
    #[error("unsupported content-encoding '{0}'")]
    UnsupportedEncoding(String),
    #[error("malformed chunked transfer body: {0}")]
    MalformedChunked(String),
    #[error("decompression failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("bytes follow the end of the {0} stream")]
    TrailingData(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedBody {
    pub encoding: String,
    pub bytes: Vec<u8>,
    pub was_compressed: bool,
}

/// Detect binary payloads (images, PDFs, protobuf, null-heavy blobs) so FTS indexing skips them.
#[must_use]
pub fn is_likely_binary(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample_len = bytes.len().min(512);
    let sample = &bytes[..sample_len];
    let non_text = sample
        .iter()
        .filter(|&&b| b == 0 || (b < 0x09) || (b > 0x0d && b < 0x20))
        .count();
    non_text.saturating_mul(10) > sample_len
}

/// Decode an HTTP body according to `Content-Encoding` (including comma-separated multi-layer
/// encodings in reverse order), enforcing a strict `max_decoded_bytes` cap to defeat zip/gzip/brotli bombs.
pub fn decode_http_body(
    content_encoding: Option<&str>,
    raw: &[u8],
    max_decoded_bytes: usize,
) -> Result<DecodedBody, EncodingError> {
    let encodings: Vec<String> = content_encoding
        .map(|s| {
            s.split(',')
                .map(|part| part.trim().to_ascii_lowercase())
                .filter(|part| !part.is_empty() && part != "identity")
                .collect()
        })
        .unwrap_or_default();

    if encodings.is_empty() || raw.is_empty() {
        if raw.len() > max_decoded_bytes {
            return Err(EncodingError::LimitExceeded {
                limit: max_decoded_bytes,
            });
        }
        return Ok(DecodedBody {
            encoding: "identity".to_string(),
            bytes: raw.to_vec(),
            was_compressed: false,
        });
    }
    if encodings.len() > MAX_CODINGS {
        return Err(EncodingError::UnsupportedEncoding(
            "excessive content-encoding chain".to_string(),
        ));
    }

    let mut current = raw.to_vec();
    for enc in encodings.iter().rev() {
        current = match enc.as_str() {
            "gzip" | "x-gzip" => {
                read_bounded(MultiGzDecoder::new(current.as_slice()), max_decoded_bytes)?
            }
            "br" | "brotli" => read_bounded(
                BrotliDecoder::new(current.as_slice(), 4096),
                max_decoded_bytes,
            )?,
            "deflate" => {
                match read_bounded(ZlibDecoder::new(current.as_slice()), max_decoded_bytes) {
                    Ok(out) => out,
                    Err(EncodingError::LimitExceeded { limit }) => {
                        return Err(EncodingError::LimitExceeded { limit });
                    }
                    Err(_) => {
                        read_bounded(DeflateDecoder::new(current.as_slice()), max_decoded_bytes)?
                    }
                }
            }
            other => return Err(EncodingError::UnsupportedEncoding(other.to_string())),
        };
    }

    Ok(DecodedBody {
        encoding: encodings.join(", "),
        bytes: current,
        was_compressed: true,
    })
}

/// The first `max` bytes of what `raw` unpacks to under `content_encoding`, and whether there
/// was more. Nothing past `max` is held, so a bomb costs what the prefix costs.
///
/// # Errors
/// The coding is not one of ours (with 0), or the data is broken (with the bytes unpacked
/// before it was seen to be).
pub fn decode_prefix(
    content_encoding: &str,
    raw: &[u8],
    max: usize,
) -> Result<(Vec<u8>, bool), (EncodingError, usize)> {
    fn read(reader: impl Read, max: usize) -> (Vec<u8>, std::io::Result<usize>) {
        let mut out = Vec::new();
        // One byte over tells a longer stream from one that ends here.
        let result = reader.take(max as u64 + 1).read_to_end(&mut out);
        (out, result)
    }
    let codings: Vec<String> = content_encoding
        .split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty() && part != "identity")
        .collect();
    if codings.len() > MAX_CODINGS {
        let why = "excessive content-encoding chain".to_string();
        return Err((EncodingError::UnsupportedEncoding(why), 0));
    }
    let mut current = std::borrow::Cow::Borrowed(raw);
    let mut cut = false;
    for coding in codings.iter().rev() {
        let (mut out, mut result) = match coding.as_str() {
            "gzip" | "x-gzip" => read(MultiGzDecoder::new(&*current), max),
            "br" | "brotli" => read(BrotliDecoder::new(&*current, 4096), max),
            "deflate" => read(ZlibDecoder::new(&*current), max),
            other => {
                return Err((EncodingError::UnsupportedEncoding(other.to_string()), 0));
            }
        };
        if coding == "deflate" && result.is_err() && out.is_empty() {
            (out, result) = read(DeflateDecoder::new(&*current), max);
        }
        // A stage fed a cut prefix ends early, which says nothing about the data.
        if let Err(e) = result
            && !cut
            && out.len() <= max
        {
            return Err((e.into(), out.len()));
        }
        cut |= out.len() > max;
        out.truncate(max);
        current = out.into();
    }
    Ok((current.into_owned(), cut))
}

/// Unpack a compressed message body in place: decodes per `Content-Encoding`, removes that
/// header and sets `Content-Length` to the new length. Returns whether it unpacked; when the
/// encoding is absent, unknown, or fails to decode within `max_decoded_bytes`, bytes and
/// headers stay as they were.
pub fn unpack_body(headers: &mut HeaderList, body: &mut Vec<u8>, max_decoded_bytes: usize) -> bool {
    let encoding = headers.get_joined("content-encoding");
    let Ok(decoded) = decode_http_body(encoding.as_deref(), body, max_decoded_bytes) else {
        return false;
    };
    if !decoded.was_compressed {
        return false;
    }
    *body = decoded.bytes;
    headers.remove("content-encoding");
    headers.remove("transfer-encoding");
    headers.set("content-length", body.len().to_string());
    true
}

/// `body` unpacked per `content_encoding` for an export that has to search it for secrets;
/// `None` when any of it cannot be unpacked.
#[must_use]
pub fn unpack_for_export(content_encoding: &str, body: &[u8]) -> Option<Vec<u8>> {
    let codings: Vec<&str> = content_encoding
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity"))
        .collect();
    if codings.len() > MAX_CODINGS {
        return None;
    }
    let unpacked = codings
        .iter()
        .rev()
        .try_fold(body.to_vec(), |body, coding| {
            decode_whole_body(coding, &body, domain::blobs::MAX_BODY_BYTES).ok()
        })?;
    // A few single characters are also an empty Brotli stream; text is not lost to that.
    if unpacked.is_empty() && std::str::from_utf8(body).is_ok() {
        return Some(body.to_vec());
    }
    Some(unpacked)
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body with strict hex-size validation,
/// chunk-extension stripping, CRLF/LF delimiter support, and a hard `max_decoded_bytes` bound.
pub fn decode_chunked_body(raw: &[u8], max_decoded_bytes: usize) -> Result<Vec<u8>, EncodingError> {
    const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;

    if raw.is_empty() {
        return Err(EncodingError::MalformedChunked(
            "empty chunked body".to_string(),
        ));
    }

    let mut out = Vec::new();
    let mut pos = 0_usize;

    loop {
        let Some(rel_nl) = raw[pos..].iter().position(|&b| b == b'\n') else {
            return Err(EncodingError::MalformedChunked(
                "unterminated chunk size line".to_string(),
            ));
        };
        let line = strip_trailing_cr(&raw[pos..pos + rel_nl]);
        if line.len() > MAX_CHUNK_LINE_BYTES {
            return Err(EncodingError::MalformedChunked(
                "chunk size line exceeded safety bound".to_string(),
            ));
        }
        pos += rel_nl + 1;

        let size_part = match line.iter().position(|&b| b == b';') {
            Some(idx) => &line[..idx],
            None => line,
        };
        let size_str = std::str::from_utf8(size_part)
            .map_err(|_| EncodingError::MalformedChunked("non-UTF-8 chunk size".to_string()))?
            .trim_matches(|c: char| c == ' ' || c == '\t');
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EncodingError::MalformedChunked(format!(
                "invalid hex chunk size '{size_str}'"
            )));
        }

        let chunk_size = usize::from_str_radix(size_str, 16).map_err(|_| {
            EncodingError::MalformedChunked(format!("overflowing chunk size '{size_str}'"))
        })?;

        if chunk_size == 0 {
            loop {
                let Some(trailer_nl) = raw[pos..].iter().position(|&b| b == b'\n') else {
                    return Err(EncodingError::MalformedChunked(
                        "unterminated chunked trailer section".to_string(),
                    ));
                };
                let trailer_line = strip_trailing_cr(&raw[pos..pos + trailer_nl]);
                if trailer_line.len() > MAX_CHUNK_LINE_BYTES {
                    return Err(EncodingError::MalformedChunked(
                        "chunk trailer line exceeded safety bound".to_string(),
                    ));
                }
                pos += trailer_nl + 1;
                if trailer_line.is_empty() {
                    return Ok(out);
                }
            }
        }

        let Some(next_total) = out.len().checked_add(chunk_size) else {
            return Err(EncodingError::LimitExceeded {
                limit: max_decoded_bytes,
            });
        };
        if next_total > max_decoded_bytes {
            return Err(EncodingError::LimitExceeded {
                limit: max_decoded_bytes,
            });
        }

        let Some(data_end) = pos.checked_add(chunk_size) else {
            return Err(EncodingError::MalformedChunked(
                "chunk payload offset overflow".to_string(),
            ));
        };
        if data_end > raw.len() {
            return Err(EncodingError::MalformedChunked(
                "truncated chunk payload".to_string(),
            ));
        }

        out.extend_from_slice(&raw[pos..data_end]);
        pos = data_end;

        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if raw[pos..].starts_with(b"\n") {
            pos += 1;
        } else {
            return Err(EncodingError::MalformedChunked(
                "missing CRLF/LF chunk terminator".to_string(),
            ));
        }
    }
}

fn strip_trailing_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Decode compressed text for FTS5 indexing / UI preview, returning empty string for binary
/// payloads or payloads that exceed `DEFAULT_MAX_DECODED_BYTES`.
#[must_use]
pub fn decode_body_for_text(content_encoding: Option<&str>, raw: &[u8]) -> String {
    let bytes = match decode_http_body(content_encoding, raw, DEFAULT_MAX_DECODED_BYTES) {
        Ok(decoded) => decoded.bytes,
        Err(EncodingError::LimitExceeded { .. }) => return String::new(),
        Err(_) => {
            if raw.len() > DEFAULT_MAX_DECODED_BYTES {
                return String::new();
            }
            raw.to_vec()
        }
    };
    text_of(&bytes)
}

fn text_of(bytes: &[u8]) -> String {
    if is_likely_binary(bytes) {
        return String::new();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// The text at the start of a body of which only the start was kept: what of it decodes, up to
/// [`DEFAULT_MAX_DECODED_BYTES`].
#[must_use]
pub(crate) fn decode_cut_body_for_text(content_encoding: Option<&str>, raw: &[u8]) -> String {
    let mut reader: Box<dyn Read + '_> = Box::new(raw);
    for coding in content_encoding
        .unwrap_or_default()
        .rsplit(',')
        .take(MAX_CODINGS)
    {
        reader = match coding.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => reader,
            "gzip" | "x-gzip" => Box::new(MultiGzDecoder::new(reader)),
            "deflate" => Box::new(ZlibDecoder::new(reader)),
            "br" | "brotli" => Box::new(BrotliDecoder::new(reader, 4096)),
            _ => return String::new(),
        };
    }
    let mut out = Vec::new();
    // The stream ends early by construction; what was read before that stays in `out`.
    let _ = reader
        .take(DEFAULT_MAX_DECODED_BYTES as u64)
        .read_to_end(&mut out);
    text_of(&out)
}

/// Decode `body` under the single coding `coding`, refusing anything that would leave a byte
/// unread: every gzip member is decoded, and nothing may follow the end of a stream. For bodies
/// that have to be searched whole.
pub(crate) fn decode_whole_body(
    coding: &str,
    body: &[u8],
    limit: usize,
) -> Result<Vec<u8>, EncodingError> {
    match coding.to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => read_bounded(MultiGzDecoder::new(body), limit),
        "deflate" => {
            let mut zlib = bufread::ZlibDecoder::new(body);
            let (decoded, rest) = match read_bounded(&mut zlib, limit) {
                Ok(decoded) => (decoded, zlib.into_inner()),
                Err(EncodingError::Io(_)) => {
                    let mut raw = bufread::DeflateDecoder::new(body);
                    let decoded = read_bounded(&mut raw, limit)?;
                    (decoded, raw.into_inner())
                }
                Err(other) => return Err(other),
            };
            if rest.is_empty() {
                Ok(decoded)
            } else {
                Err(EncodingError::TrailingData("deflate"))
            }
        }
        "br" | "brotli" => {
            let mut brotli = BrotliDecoder::new(body, 4096);
            let decoded = read_bounded(&mut brotli, limit)?;
            // Bytes it buffered past the end are reported only by one more read.
            if brotli.read(&mut [0_u8])? != 0 || !brotli.get_ref().is_empty() {
                return Err(EncodingError::TrailingData("br"));
            }
            Ok(decoded)
        }
        other => Err(EncodingError::UnsupportedEncoding(other.to_string())),
    }
}

/// The body reader History search uses: the blob of `hash`, decoded to its last byte.
#[must_use]
pub fn stored_body_reader(blobs: domain::BlobStore) -> domain::BodyReader {
    std::sync::Arc::new(move |hash, content_encoding| {
        let mut body = blobs.get(hash).ok()?;
        let codings = content_encoding.unwrap_or_default();
        // Applied in order, so undone from the last.
        for coding in codings.rsplit(',').map(str::trim) {
            if !coding.is_empty() && !coding.eq_ignore_ascii_case("identity") && !body.is_empty() {
                body = decode_whole_body(coding, &body, domain::blobs::MAX_BODY_BYTES).ok()?;
            }
        }
        Some(body)
    })
}

fn read_bounded<R: Read>(reader: R, limit: usize) -> Result<Vec<u8>, EncodingError> {
    let mut out = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    reader.take(cap).read_to_end(&mut out)?;
    if out.len() > limit {
        return Err(EncodingError::LimitExceeded { limit });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use std::io::Write;

    #[test]
    fn an_export_unpacks_a_body_whole_or_not_at_all() -> Result<(), std::io::Error> {
        let gzip = |text: &[u8]| -> Result<Vec<u8>, std::io::Error> {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(text)?;
            enc.finish()
        };
        let two = [gzip(b"one ")?, gzip(b"two")?].concat();
        assert_eq!(
            unpack_for_export("GZIP", &two).as_deref(),
            Some(&b"one two"[..])
        );
        let twice = gzip(&gzip(b"deep")?)?;
        assert_eq!(
            unpack_for_export("gzip, gzip", &twice).as_deref(),
            Some(&b"deep"[..])
        );
        assert_eq!(
            unpack_for_export("identity", b"as is").as_deref(),
            Some(&b"as is"[..])
        );
        let trailing = [gzip(b"one")?, b"key=1".to_vec()].concat();
        assert_eq!(unpack_for_export("gzip", &trailing), None);
        assert_eq!(unpack_for_export("br", b"37445"), None);
        assert_eq!(unpack_for_export("br", b"7").as_deref(), Some(&b"7"[..]));
        assert_eq!(unpack_for_export("zstd", b"x"), None);
        Ok(())
    }

    #[test]
    fn unpack_body_decodes_content_encoding_split_across_lines() -> Result<(), std::io::Error> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"plain text")?;
        let mut body = enc.finish()?;
        let mut headers: HeaderList = [
            ("Content-Encoding", "identity"),
            ("Content-Encoding", "gzip"),
            ("Content-Length", "99"),
        ]
        .into_iter()
        .collect();
        assert!(unpack_body(
            &mut headers,
            &mut body,
            DEFAULT_MAX_DECODED_BYTES
        ));
        assert_eq!(body, b"plain text");
        assert!(!headers.contains("content-encoding"));
        assert_eq!(headers.get("content-length"), Some("10"));
        Ok(())
    }

    #[test]
    fn decodes_gzip_deflate_brotli_guards_binary_and_blocks_zip_bombs()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"{\"status\":\"ok\",\"token\":\"jwt-sample\"}")?;
        let gz_bytes = gz.finish()?;

        let decoded = decode_http_body(Some("gzip"), &gz_bytes, DEFAULT_MAX_DECODED_BYTES)?;
        assert!(decoded.was_compressed);
        assert_eq!(
            String::from_utf8(decoded.bytes)?,
            "{\"status\":\"ok\",\"token\":\"jwt-sample\"}"
        );

        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(b"hello-deflate")?;
        let zl_bytes = zl.finish()?;
        let decoded_deflate =
            decode_http_body(Some("deflate"), &zl_bytes, DEFAULT_MAX_DECODED_BYTES)?;
        assert_eq!(decoded_deflate.bytes, b"hello-deflate");

        // Valid RFC 7932 Brotli uncompressed meta-block for "hello-brotli" (12 bytes) + empty last block
        let br_bytes: &[u8] = &[
            0xb0, 0x00, 0x10, b'h', b'e', b'l', b'l', b'o', b'-', b'b', b'r', b'o', b't', b'l',
            b'i', 0x03,
        ];
        let decoded_br = decode_http_body(Some("br"), br_bytes, DEFAULT_MAX_DECODED_BYTES)?;
        assert_eq!(decoded_br.bytes, b"hello-brotli");

        // Binary body guard
        assert!(is_likely_binary(&[
            0x89, b'P', b'N', b'G', 0x00, 0x00, 0x01, 0x02
        ]));
        assert!(!is_likely_binary(b"{\"hello\":\"world\"}"));

        // Decompression bomb guard
        let mut bomb = GzEncoder::new(Vec::new(), Compression::best());
        bomb.write_all(&vec![b'A'; 4096])?;
        let bomb_bytes = bomb.finish()?;
        assert!(matches!(
            decode_http_body(Some("gzip"), &bomb_bytes, 256),
            Err(EncodingError::LimitExceeded { limit: 256 })
        ));
        Ok(())
    }

    #[test]
    fn enforces_max_decoded_bytes_on_identity_and_empty_encoding()
    -> Result<(), Box<dyn std::error::Error>> {
        let payload = vec![b'x'; 512];
        assert!(matches!(
            decode_http_body(None, &payload, 256),
            Err(EncodingError::LimitExceeded { limit: 256 })
        ));
        assert!(matches!(
            decode_http_body(Some(""), &payload, 256),
            Err(EncodingError::LimitExceeded { limit: 256 })
        ));
        assert!(matches!(
            decode_http_body(Some("identity"), &payload, 256),
            Err(EncodingError::LimitExceeded { limit: 256 })
        ));
        let ok = decode_http_body(Some("identity"), &payload, 512)?;
        assert_eq!(ok.bytes.len(), 512);
        assert!(!ok.was_compressed);
        Ok(())
    }

    #[test]
    fn decode_body_for_text_returns_empty_on_decompression_bomb_and_oversized_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        // Gzip bomb exceeding DEFAULT_MAX_DECODED_BYTES (4 MiB) compresses to just a few KiB
        let mut bomb = GzEncoder::new(Vec::new(), Compression::best());
        let chunk = vec![b'A'; 64 * 1024];
        for _ in 0..80 {
            bomb.write_all(&chunk)?;
        }
        let bomb_bytes = bomb.finish()?;
        assert!(bomb_bytes.len() < 64 * 1024);
        assert!(decode_body_for_text(Some("gzip"), &bomb_bytes).is_empty());

        // Oversized identity body must also return empty string
        let oversized_raw = vec![b'B'; DEFAULT_MAX_DECODED_BYTES + 16];
        assert!(decode_body_for_text(None, &oversized_raw).is_empty());
        assert!(decode_body_for_text(Some("identity"), &oversized_raw).is_empty());
        Ok(())
    }

    #[test]
    fn decodes_multi_layer_deflate_then_gzip_and_blocks_multi_layer_bomb()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(b"layered-secret-body")?;
        let deflated = zl.finish()?;

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&deflated)?;
        let double_encoded = gz.finish()?;

        let decoded = decode_http_body(
            Some("deflate, gzip"),
            &double_encoded,
            DEFAULT_MAX_DECODED_BYTES,
        )?;
        assert!(decoded.was_compressed);
        assert_eq!(decoded.encoding, "deflate, gzip");
        assert_eq!(decoded.bytes, b"layered-secret-body");

        // Multi-layer bomb rejected
        let mut zl_bomb = ZlibEncoder::new(Vec::new(), Compression::best());
        zl_bomb.write_all(&vec![b'Z'; 4096])?;
        let deflated_bomb = zl_bomb.finish()?;
        let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::best());
        gz_bomb.write_all(&deflated_bomb)?;
        let double_bomb = gz_bomb.finish()?;
        assert!(matches!(
            decode_http_body(Some("deflate, gzip"), &double_bomb, 256),
            Err(EncodingError::LimitExceeded { limit: 256 })
        ));
        Ok(())
    }

    #[test]
    fn decode_chunked_body_handles_extensions_delimiters_and_rejects_malformed_or_bombs()
    -> Result<(), Box<dyn std::error::Error>> {
        // Standard CRLF + hex + chunk extensions + trailers
        let wire = b"5;ext=1;foo=bar\r\nhello\r\n0A\r\n world!!!!\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let decoded = decode_chunked_body(wire, 1024)?;
        assert_eq!(decoded, b"hello world!!!!");

        // LF-only delimiters
        let lf_wire = b"4\ntest\n3;ext\n123\n0\n\n";
        assert_eq!(decode_chunked_body(lf_wire, 1024)?, b"test123");

        // Malformed hex (plus sign, minus sign, non-hex, empty)
        assert!(matches!(
            decode_chunked_body(b"+5\r\nhello\r\n0\r\n\r\n", 1024),
            Err(EncodingError::MalformedChunked(_))
        ));
        assert!(matches!(
            decode_chunked_body(b"-5\r\nhello\r\n0\r\n\r\n", 1024),
            Err(EncodingError::MalformedChunked(_))
        ));
        assert!(matches!(
            decode_chunked_body(b"zz\r\nhello\r\n0\r\n\r\n", 1024),
            Err(EncodingError::MalformedChunked(_))
        ));
        assert!(matches!(
            decode_chunked_body(b"\r\n0\r\n\r\n", 1024),
            Err(EncodingError::MalformedChunked(_))
        ));

        // Overflowing hex chunk size
        assert!(matches!(
            decode_chunked_body(b"ffffffffffffffffffffffff\r\nabc\r\n0\r\n\r\n", 1024),
            Err(EncodingError::MalformedChunked(_))
        ));

        // Chunked bomb rejected before allocation/reading
        assert!(matches!(
            decode_chunked_body(b"1000\r\nabc", 256),
            Err(EncodingError::LimitExceeded { limit: 256 })
        ));
        assert!(matches!(
            decode_chunked_body(b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n", 8),
            Err(EncodingError::LimitExceeded { limit: 8 })
        ));

        // Truncated payload / missing delimiter / unterminated trailer
        assert!(matches!(
            decode_chunked_body(b"5\r\nhel", 1024),
            Err(EncodingError::MalformedChunked(_))
        ));
        assert!(matches!(
            decode_chunked_body(b"5\r\nhelloX0\r\n\r\n", 1024),
            Err(EncodingError::MalformedChunked(_))
        ));
        assert!(matches!(
            decode_chunked_body(b"0\r\n", 1024),
            Err(EncodingError::MalformedChunked(_))
        ));
        Ok(())
    }
}
