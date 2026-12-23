//! Screenshots attached to findings (`0032_finding_attachments`): the file as attached lives in
//! the blob store, its caption, alternative text and masks in a row. A row keeps its blob; when
//! the row goes, with the attachment or its finding, the blob is queued for removal.

use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{DeletedTraffic, StoreError, WorkspaceStore};
use crate::blobs::{BlobError, BlobStore};
use crate::screenshot::{ImageError, ImageFormat, ImageSanitizer, MaskRect, Screenshot};

pub(super) const MIGRATION_0032_NAME: &str = "0032_finding_attachments";
pub(super) const MIGRATION_0032_SQL: &str = r#"
CREATE TABLE finding_attachments (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    blob_hash TEXT NOT NULL,
    format TEXT NOT NULL,
    file_name TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    caption TEXT NOT NULL,
    alt_text TEXT NOT NULL,
    masks_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_finding_attachments_finding ON finding_attachments(finding_id);
CREATE INDEX idx_finding_attachments_blob ON finding_attachments(blob_hash);
CREATE TRIGGER finding_attachments_of_gone_finding AFTER DELETE ON findings BEGIN
    DELETE FROM finding_attachments WHERE finding_id = OLD.id;
END;
CREATE TRIGGER finding_attachment_blob_gone AFTER DELETE ON finding_attachments BEGIN
    INSERT OR REPLACE INTO blob_removal_retries (hash, due_ms) VALUES (OLD.blob_hash, 0);
END;
"#;

/// The longest caption, in characters.
pub const MAX_CAPTION_CHARS: usize = 500;
/// The longest alternative text, in characters.
pub const MAX_ALT_TEXT_CHARS: usize = 1_000;
/// The longest file name kept, in characters.
const MAX_FILE_NAME_CHARS: usize = 200;
/// The most masks on one screenshot.
pub const MAX_MASKS: usize = 200;

/// A screenshot attached to a finding, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingAttachment {
    pub id: String,
    pub finding_id: String,
    /// The file as attached: unmasked, with whatever metadata it came with.
    pub blob_hash: String,
    pub format: ImageFormat,
    pub file_name: String,
    /// The size of the upright image, which `masks` are rectangles of.
    pub width: u32,
    pub height: u32,
    pub caption: String,
    pub alt_text: String,
    pub masks: Vec<MaskRect>,
    pub created_at_ms: i64,
}

/// A file to attach.
#[derive(Debug, Clone, Copy)]
pub struct NewAttachment<'a> {
    pub finding_id: &'a str,
    pub file_name: &'a str,
    pub bytes: &'a [u8],
}

/// Why an attachment could not be stored or made fit to leave the workspace.
#[derive(Debug, Error)]
pub enum AttachmentError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Blob(#[from] BlobError),
    #[error(transparent)]
    Image(#[from] ImageError),
    #[error("no screenshot '{0}'")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    /// An export stops at this: nothing of the file leaves.
    #[error("screenshot '{file_name}' ({id}) of finding {finding} cannot be exported: {reason}")]
    Export {
        id: String,
        file_name: String,
        finding: String,
        reason: String,
    },
}

impl From<rusqlite::Error> for AttachmentError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.into())
    }
}

fn new_id(finding_id: &str, hash: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let seed = format!(
        "{finding_id}\0{hash}\0{nanos}\0{}\0{seq}",
        std::process::id()
    );
    format!(
        "shot-{}",
        crate::screenshot::letters(&blake3::hash(seed.as_bytes()).as_bytes()[..8])
    )
}

/// The last component of `name`, without control characters.
fn plain_file_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let clean: String = last
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FILE_NAME_CHARS)
        .collect();
    if clean.trim().is_empty() {
        "screenshot".to_string()
    } else {
        clean
    }
}

fn map_row(row: &Row<'_>) -> rusqlite::Result<FindingAttachment> {
    let format: String = row.get(3)?;
    let masks: String = row.get(9)?;
    let text = |at: usize, what: &str| {
        rusqlite::Error::FromSqlConversionFailure(at, rusqlite::types::Type::Text, what.into())
    };
    Ok(FindingAttachment {
        id: row.get(0)?,
        finding_id: row.get(1)?,
        blob_hash: row.get(2)?,
        format: match format.as_str() {
            "png" => ImageFormat::Png,
            "jpeg" => ImageFormat::Jpeg,
            _ => return Err(text(3, "unknown image format")),
        },
        file_name: row.get(4)?,
        width: row.get(5)?,
        height: row.get(6)?,
        caption: row.get(7)?,
        alt_text: row.get(8)?,
        // A mask that cannot be read is never taken as no mask.
        masks: serde_json::from_str(&masks).map_err(|_| text(9, "unreadable masks"))?,
        created_at_ms: row.get(10)?,
    })
}

const COLUMNS: &str = "id, finding_id, blob_hash, format, file_name, width, height, caption, \
                       alt_text, masks_json, created_at_ms";

impl WorkspaceStore {
    /// Attach the PNG or JPEG `file` to its finding, kept as it is. It is decoded once first, so
    /// a file that could not be exported is refused now.
    pub fn add_finding_attachment(
        &self,
        file: NewAttachment<'_>,
        blobs: &BlobStore,
        sanitizer: &dyn ImageSanitizer,
        created_at_ms: i64,
    ) -> Result<FindingAttachment, AttachmentError> {
        let read = sanitizer.sanitize(file.bytes, &[])?;
        let pin = crate::blobs::pin();
        let hash = blobs.put(file.bytes, &pin)?;
        let attachment = FindingAttachment {
            id: new_id(file.finding_id, &hash),
            finding_id: file.finding_id.to_string(),
            blob_hash: hash,
            format: read.format,
            file_name: plain_file_name(file.file_name),
            width: read.image.width(),
            height: read.image.height(),
            caption: String::new(),
            alt_text: String::new(),
            masks: Vec::new(),
            created_at_ms,
        };
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let known = tx
            .query_row(
                "SELECT 1 FROM findings WHERE id = ?1",
                params![attachment.finding_id],
                |_| Ok(()),
            )
            .optional()?;
        if known.is_none() {
            return Err(StoreError::FindingNotFound(attachment.finding_id).into());
        }
        tx.execute(
            &format!(
                "INSERT INTO finding_attachments ({COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', '', '[]', ?8)"
            ),
            params![
                attachment.id,
                attachment.finding_id,
                attachment.blob_hash,
                match attachment.format {
                    ImageFormat::Png => "png",
                    ImageFormat::Jpeg => "jpeg",
                },
                attachment.file_name,
                attachment.width,
                attachment.height,
                attachment.created_at_ms,
            ],
        )?;
        tx.commit()?;
        drop(pin);
        Ok(attachment)
    }

    /// Every screenshot, or those of one finding, oldest first.
    pub fn list_finding_attachments(
        &self,
        finding_id: Option<&str>,
    ) -> Result<Vec<FindingAttachment>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM finding_attachments
             WHERE ?1 IS NULL OR finding_id = ?1
             ORDER BY finding_id, created_at_ms, rowid"
        ))?;
        let rows = stmt.query_map(params![finding_id], map_row)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn finding_attachment(&self, id: &str) -> Result<FindingAttachment, AttachmentError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.query_row(
            &format!("SELECT {COLUMNS} FROM finding_attachments WHERE id = ?1"),
            params![id],
            map_row,
        )
        .optional()?
        .ok_or_else(|| AttachmentError::NotFound(id.to_string()))
    }

    /// Replace the masks of a screenshot: rectangles of its upright image.
    pub fn set_attachment_masks(
        &self,
        id: &str,
        masks: &[MaskRect],
    ) -> Result<(), AttachmentError> {
        let held = self.finding_attachment(id)?;
        if masks.len() > MAX_MASKS {
            return Err(AttachmentError::Invalid(format!(
                "a screenshot holds at most {MAX_MASKS} masks"
            )));
        }
        if let Some(mask) = masks.iter().find(|m| !m.fits(held.width, held.height)) {
            return Err(AttachmentError::Invalid(format!(
                "the mask {}x{} at {},{} is not inside the {}x{} image",
                mask.width, mask.height, mask.x, mask.y, held.width, held.height
            )));
        }
        let json = serde_json::to_string(masks).map_err(StoreError::from)?;
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "UPDATE finding_attachments SET masks_json = ?2 WHERE id = ?1",
            params![id, json],
        )?;
        Ok(())
    }

    /// Set what a report says under a screenshot and in its place.
    pub fn set_attachment_text(
        &self,
        id: &str,
        caption: &str,
        alt_text: &str,
    ) -> Result<(), AttachmentError> {
        let (caption, alt_text) = (caption.trim(), alt_text.trim());
        if caption.chars().count() > MAX_CAPTION_CHARS
            || alt_text.chars().count() > MAX_ALT_TEXT_CHARS
        {
            return Err(AttachmentError::Invalid(format!(
                "a caption holds at most {MAX_CAPTION_CHARS} characters and the alternative \
                 text {MAX_ALT_TEXT_CHARS}"
            )));
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = conn.execute(
            "UPDATE finding_attachments SET caption = ?2, alt_text = ?3 WHERE id = ?1",
            params![id, caption, alt_text],
        )?;
        if changed == 0 {
            return Err(AttachmentError::NotFound(id.to_string()));
        }
        Ok(())
    }

    /// Remove a screenshot, and its file unless something else still names it.
    pub fn remove_finding_attachment(
        &self,
        id: &str,
        blobs: &BlobStore,
    ) -> Result<DeletedTraffic, AttachmentError> {
        let gone = {
            let conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            conn.execute("DELETE FROM finding_attachments WHERE id = ?1", params![id])?
        };
        if gone == 0 {
            return Err(AttachmentError::NotFound(id.to_string()));
        }
        Ok(self.finish_blob_removals(blobs)?)
    }

    /// Whether `hash` is the file of a screenshot: unmasked, so it goes to no model and no MCP
    /// client.
    pub fn is_attachment_blob(&self, hash: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM finding_attachments WHERE blob_hash = ?1)",
            params![hash],
            |row| row.get(0),
        )?)
    }
}

impl FindingAttachment {
    /// The screenshot as it may leave the workspace: read, decoded, masked and written afresh.
    ///
    /// # Errors
    /// [`AttachmentError::Export`], which names the screenshot, when any of that fails.
    pub fn sanitized(
        &self,
        blobs: &BlobStore,
        sanitizer: &dyn ImageSanitizer,
    ) -> Result<Screenshot, AttachmentError> {
        let fail = |reason: String| AttachmentError::Export {
            id: self.id.clone(),
            file_name: self.file_name.clone(),
            finding: self.finding_id.clone(),
            reason,
        };
        let bytes = blobs
            .get(&self.blob_hash)
            .map_err(|e| fail(e.to_string()))?;
        let read = sanitizer
            .sanitize(&bytes, &self.masks)
            .map_err(|e| fail(e.0))?;
        if (read.image.width(), read.image.height()) != (self.width, self.height) {
            return Err(fail("the file is not the size it was attached at".into()));
        }
        Ok(Screenshot {
            attachment_id: self.id.clone(),
            caption: self.caption.clone(),
            alt_text: self.alt_text.clone(),
            image: read.image,
        })
    }
}
