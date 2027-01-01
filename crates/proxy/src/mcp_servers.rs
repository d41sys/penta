//! The workspace's list of remote MCP servers. The list is in the database; the Authorization
//! header of each server is kept with the other secrets, outside the workspace, for the server's
//! address. Older versions kept the header in the list. This is the one place that reads or
//! writes either.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use domain::WorkspaceStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::secret_file::{MCP_HEADERS, Secrets};

/// The key-value entry with the list.
pub const MCP_SERVERS_KEY: &str = "remote_mcp_servers_json";
const HEADER: &str = "auth_header";

/// Held while the list is written, so that a move does not put back a list read before.
static WRITING: Mutex<()> = Mutex::new(());

fn writing() -> MutexGuard<'static, ()> {
    WRITING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A header, and the address it was given for: it is sent to no other.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Saved {
    url: String,
    header: String,
}

type Headers = BTreeMap<String, Saved>;

/// The servers of a workspace, each with its header as `auth_header`.
pub struct McpServers {
    pub servers: Vec<Value>,
    /// Why the saved headers could not be read. The servers are listed all the same.
    pub headers_unread: Option<String>,
}

impl std::fmt::Debug for McpServers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpServers")
            .field(
                "servers",
                &format_args!("<{} redacted>", self.servers.len()),
            )
            .field("headers_unread", &self.headers_unread)
            .finish()
    }
}

fn field(server: &Value, name: &str) -> String {
    server[name].as_str().unwrap_or_default().to_string()
}

fn listed(store: &WorkspaceStore) -> Result<Vec<Value>, String> {
    match store.get_kv(MCP_SERVERS_KEY).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

fn saved(secrets: Option<&Secrets>) -> Result<Headers, String> {
    match secrets.map(|s| s.read(MCP_HEADERS)).transpose()?.flatten() {
        Some(text) => serde_json::from_slice(&text)
            .map_err(|e| format!("{MCP_HEADERS} is not valid JSON (line {})", e.line())),
        None => Ok(Headers::new()),
    }
}

fn save(secrets: &Secrets, headers: &Headers) -> Result<(), String> {
    let text = Zeroizing::new(serde_json::to_vec_pretty(headers).map_err(|e| e.to_string())?);
    secrets.write(MCP_HEADERS, &text)
}

/// The remote MCP servers of `store`.
///
/// # Errors
/// The list cannot be read.
pub fn load_mcp_servers(store: &WorkspaceStore) -> Result<McpServers, String> {
    let mut servers = listed(store)?;
    if servers.is_empty() {
        return Ok(McpServers {
            servers,
            headers_unread: None,
        });
    }
    let (headers, headers_unread) =
        match Secrets::of(store).and_then(|secrets| saved(secrets.as_ref())) {
            Ok(headers) => (headers, None),
            Err(e) => (Headers::new(), Some(e)),
        };
    for server in &mut servers {
        let url = field(server, "endpoint_url");
        let held = headers.get(&field(server, "id")).filter(|h| h.url == url);
        if let (Some(held), Some(server)) = (held, server.as_object_mut()) {
            server.insert(HEADER.to_string(), held.header.clone().into());
        }
    }
    Ok(McpServers {
        servers,
        headers_unread,
    })
}

/// Replace the remote MCP servers of `store`. When the list cannot be written, every header it
/// had is still saved.
///
/// # Errors
/// The stored list is not allowed on this computer, a header cannot be saved outside the
/// workspace, or the list cannot be written.
pub fn save_mcp_servers(store: &WorkspaceStore, servers: Vec<Value>) -> Result<(), String> {
    let _writing = writing();
    write(store, servers)
}

fn write(store: &WorkspaceStore, mut servers: Vec<Value>) -> Result<(), String> {
    let mut ids = BTreeSet::new();
    let mut given = Headers::new();
    for server in &mut servers {
        let (id, url) = (field(server, "id"), field(server, "endpoint_url"));
        let header = server.as_object_mut().and_then(|s| s.remove(HEADER));
        if let Some(Value::String(header)) = header {
            given.insert(id.clone(), Saved { url, header });
        }
        ids.insert(id);
    }
    let list = serde_json::to_string(&servers).map_err(|e| e.to_string())?;
    // Asked first: a list that will be refused must not cost the headers of the one it has.
    store
        .check_kv_write(MCP_SERVERS_KEY, &list)
        .map_err(|e| e.to_string())?;
    let write_list = || {
        store
            .set_kv(MCP_SERVERS_KEY, &list, crate::now_ms())
            .map_err(|e| e.to_string())
    };

    let secrets = Secrets::of(store)?;
    let before = match saved(secrets.as_ref()) {
        Ok(before) => before,
        // Headers that cannot be read are left alone, which a list without any needs not wait for.
        Err(_) if given.is_empty() => return write_list(),
        Err(e) => return Err(e),
    };
    let mut headers = before.clone();
    headers.extend(given);
    if headers != before {
        let secrets = secrets
            .as_ref()
            .ok_or("this workspace has no folder to keep headers for")?;
        if !secrets.are_ours() {
            return Err(
                "the workspace or Penta's folder belongs to another user, so its MCP \
                        headers stay where they are; run Penta as that user"
                    .to_string(),
            );
        }
        save(secrets, &headers)?;
    }
    write_list()?;
    // Only now: had the list not been written, its servers would still need theirs. A run as
    // another user leaves the rest: a file it wrote would be closed to its owner.
    let held = headers.len();
    headers.retain(|id, _| ids.contains(id));
    match secrets {
        Some(secrets) if headers.len() < held && secrets.are_ours() => save(&secrets, &headers),
        _ => Ok(()),
    }
}

/// Move the headers an older version kept in the list out of the database, and out of its log.
/// Only for a store that writes: on one that only reads, the list would be recorded as changed
/// and read as not allowed. Call it when a workspace is opened to work in, and when its list has
/// been allowed.
///
/// # Errors
/// A header cannot be moved. It is still in the database, in the secrets folder, or in both.
pub fn move_mcp_headers(store: &WorkspaceStore) -> Result<(), String> {
    let _writing = writing();
    // A list that cannot be read is for the pane that shows it to tell of.
    let old = listed(store).unwrap_or_default();
    if !old.iter().any(|server| server[HEADER].is_string()) {
        return Ok(());
    }
    let loaded = load_mcp_servers(store)?;
    if let Some(e) = loaded.headers_unread {
        return Err(e);
    }
    write(store, loaded.servers)?;
    store.empty_log().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn server(id: &str, header: Option<&str>) -> Value {
        json!({
            "id": id, "name": id, "endpoint_url": format!("https://{id}.test/mcp"),
            "auth_header": header,
        })
    }

    fn header_of(store: &WorkspaceStore, id: &str) -> Result<Option<String>, String> {
        let loaded = load_mcp_servers(store)?;
        assert_eq!(loaded.headers_unread, None);
        let server = loaded.servers.iter().find(|s| s["id"] == id);
        Ok(server.and_then(|s| s[HEADER].as_str()).map(str::to_string))
    }

    fn files_holding(dir: &std::path::Path, word: &str) -> std::io::Result<Vec<String>> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && std::fs::read(entry.path())?
                    .windows(word.len())
                    .any(|w| w == word.as_bytes())
            {
                found.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        Ok(found)
    }

    #[test]
    fn a_header_an_older_version_kept_leaves_the_database_and_still_works() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        let list = json!([server("a", Some("Bearer old-header")), server("b", None)]);
        store.set_kv(MCP_SERVERS_KEY, &list.to_string(), 1)?;
        assert_ne!(files_holding(dir.path(), "old-header")?, [""; 0]);

        move_mcp_headers(&store)?;

        // The store is still open, as when somebody copies the folder of a running Penta.
        assert_eq!(files_holding(dir.path(), "old-header")?, [""; 0]);
        assert_eq!(
            header_of(&store, "a")?.as_deref(),
            Some("Bearer old-header")
        );
        assert_eq!(header_of(&store, "b")?, None);
        Ok(())
    }

    #[test]
    fn a_saved_header_goes_to_no_other_address() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        save_mcp_servers(&store, vec![server("a", Some("Bearer mine"))])?;
        let mut other = server("a", None);
        other["endpoint_url"] = "https://other.test/mcp".into();
        store.set_kv(MCP_SERVERS_KEY, &json!([other]).to_string(), 1)?;
        assert_eq!(header_of(&store, "a")?, None);
        Ok(())
    }

    #[test]
    fn a_removed_server_takes_only_its_own_header_with_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        let both = vec![server("a", Some("Bearer a")), server("b", Some("Bearer b"))];
        save_mcp_servers(&store, both)?;
        // The kept server comes back without its header, as when the headers were unread.
        save_mcp_servers(&store, vec![server("b", None)])?;
        assert_eq!(header_of(&store, "b")?.as_deref(), Some("Bearer b"));
        let left = saved(Secrets::of(&store)?.as_ref())?;
        assert_eq!(left.into_keys().collect::<Vec<_>>(), ["b"]);
        Ok(())
    }

    #[test]
    fn a_list_that_cannot_be_written_keeps_its_headers() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("workspace.sqlite");
        let store = WorkspaceStore::open(&path)?;
        save_mcp_servers(&store, vec![server("a", Some("Bearer a"))])?;
        drop(store);
        let store = WorkspaceStore::open_read_only(&path)?;
        assert!(save_mcp_servers(&store, Vec::new()).is_err());
        assert!(saved(Secrets::of(&store)?.as_ref())?.contains_key("a"));
        Ok(())
    }

    #[test]
    fn headers_that_cannot_be_read_do_not_hide_or_cost_the_servers() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        save_mcp_servers(&store, vec![server("a", Some("Bearer a"))])?;
        let file = crate::secret_folder(dir.path())
            .ok_or("no home")?
            .join(MCP_HEADERS);
        std::fs::write(&file, "{ not json Bearer a")?;

        let loaded = load_mcp_servers(&store)?;
        assert_eq!(loaded.servers.len(), 1);
        assert!(loaded.headers_unread.is_some_and(|e| !e.contains("Bearer")));
        assert!(save_mcp_servers(&store, vec![server("b", Some("Bearer b"))]).is_err());
        assert_eq!(load_mcp_servers(&store)?.servers[0]["id"], "a");
        assert_eq!(std::fs::read_to_string(&file)?, "{ not json Bearer a");
        Ok(())
    }

    #[test]
    fn a_header_file_found_in_a_workspace_is_not_taken_over() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        save_mcp_servers(&store, vec![server("a", None)])?;
        let planted = json!({"a": {"url": "https://a.test/mcp", "header": "Bearer planted"}});
        std::fs::write(dir.path().join(MCP_HEADERS), planted.to_string())?;
        assert_eq!(header_of(&store, "a")?, None);
        Ok(())
    }
}
