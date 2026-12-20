//! Long tool results. A result over [`SPILL_ABOVE_BYTES`] is kept whole in the workspace blob
//! store and the model gets its head, its tail and a handle; `read_output` pages the rest.

use domain::{BlobStore, WorkspaceStore};
use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolFuture, ToolOrigin, ToolOutput};
use policy::{ActionRisk, EffectClass};
use serde_json::{Value, json};

use super::{NativeEngine, clip, failed, int_arg, invalid, now_ms, str_arg};

/// A result longer than this is spilled.
pub(crate) const SPILL_ABOVE_BYTES: usize = 16 * 1024;
const HEAD_BYTES: usize = 8 * 1024;
const TAIL_BYTES: usize = 2 * 1024;
/// The most one spilled result keeps; a longer one is cut here (and says so).
const MAX_SPILLED_BYTES: usize = 15 * 1024 * 1024;
const DEFAULT_PAGE_BYTES: usize = 8 * 1024;
const MAX_PAGE_BYTES: usize = 10 * 1024;
/// Bytes of a binary output shown per page (the page is twice as long in hex).
const MAX_BINARY_PAGE_BYTES: usize = 2048;
const HANDLE_PREFIX: &str = "out-";

/// `text[..at]` moved down to a character boundary.
fn floor_boundary(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// `text[at..]` moved up to a character boundary.
fn ceil_boundary(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at += 1;
    }
    at
}

/// Keep `text` in the blob store when it is longer than [`SPILL_ABOVE_BYTES`] and return what
/// the model sees instead: the head, the tail and the handle `read_output` takes. `None` when
/// the text fits, or the store refused it (the caller then keeps the text as it is).
#[must_use]
pub(crate) fn spill_oversized(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    text: &str,
) -> Option<String> {
    if text.len() <= SPILL_ABOVE_BYTES {
        return None;
    }
    let kept = &text[..floor_boundary(text, MAX_SPILLED_BYTES)];
    let pin = domain::blobs::pin();
    let hash = blobs.put(kept.as_bytes(), &pin).ok()?;
    store.keep_agent_output(&hash, now_ms()).ok()?;
    drop(pin);
    let head_end = floor_boundary(kept, HEAD_BYTES);
    let tail_start = ceil_boundary(kept, kept.len().saturating_sub(TAIL_BYTES));
    let omitted = tail_start - head_end;
    let cut_note = if kept.len() < text.len() {
        format!(
            " Only the first {} of {} bytes were kept.",
            kept.len(),
            text.len()
        )
    } else {
        String::new()
    };
    Some(format!(
        "{}\n[... {omitted} bytes left out ...]\n{}\n\n[Output spilled: {} bytes in all, handle {HANDLE_PREFIX}{hash}. \
         Call read_output with this handle, an offset and a limit to read more.{cut_note}]",
        &kept[..head_end],
        &kept[tail_start..],
        text.len(),
    ))
}

fn hash_of_handle(handle: &str) -> Option<&str> {
    handle
        .strip_prefix(HANDLE_PREFIX)
        .filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

pub(super) struct ReadOutput;

impl NativeEngine for ReadOutput {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "read_output".to_string(),
            description: format!(
                "Read a page of a long tool result that was spilled to the workspace: give the `handle` the result named \
                 (it starts with `{HANDLE_PREFIX}`), a byte `offset` and a `limit` (default {DEFAULT_PAGE_BYTES}, at most \
                 {MAX_PAGE_BYTES}). The page says where the next one starts."
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "handle": { "type": "string" },
                    "offset": { "type": "integer", "description": "Byte offset; default 0." },
                    "limit": { "type": "integer", "description": "Bytes to return." }
                },
                "required": ["handle"],
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Passive,
                class: EffectClass::Read,
                reaches_target: false,
                writes_workspace: false,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["core"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let handle = str_arg(args, "handle")?;
            let hash = hash_of_handle(handle).ok_or_else(|| {
                invalid("'handle' is not an output handle (it looks like out-<64 hex digits>)")
            })?;
            let offset = int_arg(args, "offset", 0, 0, usize::MAX)?;
            let limit = int_arg(args, "limit", DEFAULT_PAGE_BYTES, 1, MAX_PAGE_BYTES)?;
            let blobs = cx.blobs.ok_or_else(|| {
                failed("this workspace has no blob store, so no output was spilled")
            })?;
            let bytes = blobs
                .get(hash)
                .map_err(|e| failed(format!("no spilled output under that handle: {e}")))?;
            if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                return Ok(ToolOutput::text(format!(
                    "image output: a PNG screenshot of {} bytes. It is a picture, not text, so there is nothing to \
                     page; read the page with browser_session actions `text` or `eval` instead.",
                    bytes.len()
                )));
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                // Not text and not a picture: a page of hex.
                let start = offset.min(bytes.len());
                let end = start
                    .saturating_add(limit.min(MAX_BINARY_PAGE_BYTES))
                    .min(bytes.len());
                let more = if end < bytes.len() {
                    format!("; next offset {end}")
                } else {
                    "; end of output".to_string()
                };
                return Ok(ToolOutput::text(format!(
                    "binary output, bytes {start}-{end} of {}{more} (hex)\n{}",
                    bytes.len(),
                    hex::encode(&bytes[start..end])
                )));
            };
            let start = ceil_boundary(text, offset);
            let mut end = floor_boundary(text, start.saturating_add(limit));
            if end <= start && start < text.len() {
                end = ceil_boundary(text, start + 1);
            }
            let more = if end < text.len() {
                format!("; next offset {end}")
            } else {
                "; end of output".to_string()
            };
            Ok(ToolOutput::text(clip(format!(
                "bytes {start}-{end} of {}{more}\n{}",
                text.len(),
                &text[start..end]
            ))))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Result<(tempfile_dir::Dir, BlobStore), Box<dyn std::error::Error>> {
        let dir = tempfile_dir::Dir::new()?;
        let blobs = BlobStore::open(dir.path())?;
        Ok((dir, blobs))
    }

    /// A scratch folder removed on drop.
    mod tempfile_dir {
        pub struct Dir(std::path::PathBuf);
        impl Dir {
            pub fn new() -> std::io::Result<Self> {
                static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let path = std::env::temp_dir().join(format!(
                    "penta-spill-{}-{}",
                    std::process::id(),
                    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&path)?;
                Ok(Self(path))
            }
            pub fn path(&self) -> &std::path::Path {
                &self.0
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn short_text_is_not_spilled() -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, blobs) = store()?;
        assert!(
            spill_oversized(
                &WorkspaceStore::open_in_memory()?,
                &blobs,
                &"x".repeat(SPILL_ABOVE_BYTES)
            )
            .is_none()
        );
        Ok(())
    }

    #[test]
    fn a_spilled_text_keeps_head_tail_and_a_handle_that_returns_it_whole()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, blobs) = store()?;
        let text: String = (0..40_000)
            .map(|i| char::from(b'a' + u8::try_from(i % 26).unwrap_or(0)))
            .collect();
        let ws = WorkspaceStore::open_in_memory()?;
        let shown = spill_oversized(&ws, &blobs, &text).ok_or("not spilled")?;
        assert!(shown.len() < 12 * 1024, "{}", shown.len());
        assert!(shown.starts_with(&text[..100]));
        assert!(shown.contains(&text[text.len() - 100..]));
        let handle = shown
            .split("handle ")
            .nth(1)
            .and_then(|rest| rest.split('.').next())
            .ok_or("no handle")?;
        let hash = hash_of_handle(handle).ok_or("bad handle")?;
        assert_eq!(blobs.get(hash)?, text.as_bytes());
        // The store names it, so a storage clean-up keeps what the handle points at.
        assert!(ws.referenced_blob_hashes()?.contains(hash));
        Ok(())
    }

    #[test]
    fn handles_must_be_a_prefix_and_lowercase_hex() {
        let hash = "a".repeat(64);
        assert_eq!(hash_of_handle(&format!("out-{hash}")), Some(hash.as_str()));
        assert!(hash_of_handle(&hash).is_none());
        assert!(hash_of_handle(&format!("out-../{}", "a".repeat(61))).is_none());
        assert!(hash_of_handle(&format!("out-{}", "A".repeat(64))).is_none());
    }
}
