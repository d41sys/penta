//! What the pane keeps in the workspace: its rules, notes and requests ([`Saved`]) and what the
//! last scan found ([`SavedScan`]), each as one JSON value in the workspace's key-value table.
//!
//! A change writes its document whole. Writes of one document go through a [`Writer`]: they
//! run on a thread of their own, and only the newest of the writes waiting reaches the store,
//! so two quick changes never land in the wrong order.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde::de::DeserializeOwned;
use weft::kit::Tone;

use super::model::{Saved, SavedScan};
use crate::App;
use crate::host::Host;

pub const SAVED_KEY: &str = "privacy.v1";
pub const SCAN_KEY: &str = "privacy.scan.v1";

/// Orders the writes of one document: each gets a number, and a write older than one already
/// done is dropped.
#[derive(Clone, Default)]
pub struct Writer {
    done: Arc<Mutex<u64>>,
    next: Arc<AtomicU64>,
}

impl Writer {
    /// Writes `doc` under `key`.
    pub fn write(&self, app: &App, key: &'static str, doc: &impl Serialize) {
        let Some(host) = app.host.clone() else {
            return;
        };
        let json = serde_json::to_string(doc).map_err(|e| e.to_string());
        let seq = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        app.spawn(
            host.privacy_write(key, json, seq, Arc::clone(&self.done)),
            |app, _, result| {
                if let Err(e) = result {
                    app.toast(Tone::Danger, app.format("privacy.not_saved", &[("e", &e)]));
                }
            },
        );
    }
}

impl Host {
    fn privacy_write(
        &self,
        key: &'static str,
        json: Result<String, String>,
        seq: u64,
        done: Arc<Mutex<u64>>,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            let json = json?;
            let now = crate::host::now_ms();
            tokio::task::spawn_blocking(move || {
                let mut last = done.lock().map_err(|e| e.to_string())?;
                if seq <= *last {
                    return Ok(());
                }
                store.set_kv(key, &json, now).map_err(|e| e.to_string())?;
                *last = seq;
                Ok(())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// The pane's saved rules and its last scan, read and parsed off the UI thread. A value
    /// that is not there is the default; one that does not parse is an error, not a reset.
    pub fn privacy_load(
        &self,
    ) -> impl Future<Output = Result<(Saved, SavedScan), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let read = |key: &str| -> Result<Option<String>, String> {
                    store.get_kv(key).map_err(|e| e.to_string())
                };
                Ok((
                    parse(SAVED_KEY, read(SAVED_KEY)?)?,
                    parse(SCAN_KEY, read(SCAN_KEY)?)?,
                ))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

fn parse<T: DeserializeOwned + Default>(key: &str, json: Option<String>) -> Result<T, String> {
    match json {
        None => Ok(T::default()),
        Some(json) => {
            serde_json::from_str(&json).map_err(|e| format!("The saved {key} is not readable: {e}"))
        }
    }
}
