//! Bounded HTTP `Content-Encoding` decompression (`gzip`, `deflate`, `br`, `identity`)
//! with decompression-bomb limits and binary-body guards inspired by ARTEX (`traffic/encoding.go`).

use std::io::Read;

use brotli_decompressor::Decompressor as BrotliDecoder;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_MAX_DECODED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum EncodingError {
    #[error("decoded payload exceeded {limit} byte safety limit")]
    LimitExceeded { limit: usize },
    #[error("unsupported content-encoding '{0}'")]
    UnsupportedEncoding(String),
    #[error("decompression failed: {0}")]
    Io(#[from] std::io::Error),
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
        return Ok(DecodedBody {
            encoding: "identity".to_string(),
            bytes: raw.to_vec(),
            was_compressed: false,
        });
    }
    if encodings.len() > 4 {
        return Err(EncodingError::UnsupportedEncoding(
            "excessive content-encoding chain".to_string(),
        ));
    }

    let mut current = raw.to_vec();
    for enc in encodings.iter().rev() {
        current = match enc.as_str() {
            "gzip" | "x-gzip" => {
                read_bounded(GzDecoder::new(current.as_slice()), max_decoded_bytes)?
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

/// Decode compressed text for FTS5 indexing / UI preview, returning empty string for binary payloads.
#[must_use]
pub fn decode_body_for_text(content_encoding: Option<&str>, raw: &[u8]) -> String {
    let bytes = match decode_http_body(content_encoding, raw, DEFAULT_MAX_DECODED_BYTES) {
        Ok(decoded) => decoded.bytes,
        Err(_) => raw.to_vec(),
    };
    if is_likely_binary(&bytes) {
        return String::new();
    }
    String::from_utf8_lossy(&bytes).into_owned()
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
}
