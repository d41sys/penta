//! Bounded HTTP `Content-Encoding` decompression (`gzip`, `deflate`, `identity`)
//! with decompression-bomb limits inspired by ARTEX (`traffic/encoding.go`).

use std::io::Read;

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

/// Decode an HTTP body according to `Content-Encoding`, enforcing a strict `max_decoded_bytes`
/// cap to defeat zip/gzip bombs.
pub fn decode_http_body(
    content_encoding: Option<&str>,
    raw: &[u8],
    max_decoded_bytes: usize,
) -> Result<DecodedBody, EncodingError> {
    let enc = content_encoding
        .map(|s| s.split(',').next().unwrap_or(s).trim().to_ascii_lowercase())
        .unwrap_or_default();

    if enc.is_empty() || enc == "identity" || raw.is_empty() {
        return Ok(DecodedBody {
            encoding: if enc.is_empty() {
                "identity".to_string()
            } else {
                enc
            },
            bytes: raw.to_vec(),
            was_compressed: false,
        });
    }

    let bytes = match enc.as_str() {
        "gzip" | "x-gzip" => read_bounded(GzDecoder::new(raw), max_decoded_bytes)?,
        "deflate" => match read_bounded(ZlibDecoder::new(raw), max_decoded_bytes) {
            Ok(out) => out,
            Err(EncodingError::LimitExceeded { limit }) => {
                return Err(EncodingError::LimitExceeded { limit });
            }
            Err(_) => read_bounded(DeflateDecoder::new(raw), max_decoded_bytes)?,
        },
        other => return Err(EncodingError::UnsupportedEncoding(other.to_string())),
    };

    Ok(DecodedBody {
        encoding: enc,
        bytes,
        was_compressed: true,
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
    fn decodes_gzip_and_deflate_and_blocks_zip_bombs() -> Result<(), Box<dyn std::error::Error>> {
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
