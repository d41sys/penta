//! Hosts generated CSRF / clickjacking PoC pages on a loopback origin and opens them in the
//! testing browser. A separate origin matters: a PoC opened from `file://` or from the target
//! itself does not show what a cross-site attacker page can do.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::DesktopState;

/// PoC pages are served under this name, not `127.0.0.1`: browsers ignore ports when
/// deciding whether two pages are the same site, so a PoC on the loopback IP would count as
/// same-site with a loopback target and SameSite cookies would make CSRF look exploitable.
/// Chromium resolves `*.localhost` to loopback itself; the testing browser bypasses the proxy
/// for this host only.
pub(crate) const POC_HOST: &str = "penta-poc.localhost";

const MAX_PAGES: usize = 32;
const MAX_PAGE_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct PocHost {
    addr: Option<SocketAddr>,
    pages: Arc<std::sync::Mutex<BTreeMap<String, String>>>,
    next: u64,
}

static HOST: LazyLock<Mutex<PocHost>> = LazyLock::new(|| Mutex::new(PocHost::default()));

fn page_response(pages: &BTreeMap<String, String>, request_line: &str) -> String {
    let path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let (status, body) = match path.strip_prefix("/poc/").and_then(|id| pages.get(id)) {
        Some(html) => ("200 OK", html.as_str()),
        None => ("404 Not Found", "Not found"),
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn ensure_server(host: &mut PocHost) -> Result<SocketAddr, String> {
    if let Some(addr) = host.addr {
        return Ok(addr);
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let pages = Arc::clone(&host.pages);
    tauri::async_runtime::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let pages = Arc::clone(&pages);
            tauri::async_runtime::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&buf[..n]);
                let line = head.lines().next().unwrap_or_default().to_string();
                let reply = {
                    let guard = pages
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    page_response(&guard, &line)
                };
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    host.addr = Some(addr);
    Ok(addr)
}

/// Serve `html` at `http://penta-poc.localhost:<port>/poc/<id>` and return that URL.
async fn host_poc_page(html: String) -> Result<String, String> {
    if html.len() > MAX_PAGE_BYTES {
        return Err("PoC page is larger than 1 MiB".into());
    }
    let mut host = HOST.lock().await;
    let addr = ensure_server(&mut host).await?;
    host.next += 1;
    let id = format!("{}.html", host.next);
    {
        let mut pages = host
            .pages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while pages.len() >= MAX_PAGES {
            let Some(oldest) = pages.keys().next().cloned() else {
                break;
            };
            pages.remove(&oldest);
        }
        pages.insert(id.clone(), html);
    }
    Ok(format!("http://{POC_HOST}:{}/poc/{id}", addr.port()))
}

/// Host `html` and open it in the proxied testing browser.
#[tauri::command]
pub(crate) async fn open_poc_in_testing_browser(
    state: tauri::State<'_, Arc<DesktopState>>,
    html: String,
) -> Result<String, String> {
    let url = host_poc_page(html).await?;
    crate::testing_browser::open_testing_browser(state, Some(url.clone())).await?;
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_known_pages_and_404s_the_rest() {
        let pages = BTreeMap::from([("1.html".to_string(), "<p>hi</p>".to_string())]);
        let ok = page_response(&pages, "GET /poc/1.html HTTP/1.1");
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
        assert!(ok.contains("Content-Length: 9\r\n"));
        assert!(ok.ends_with("<p>hi</p>"));
        assert!(page_response(&pages, "GET /poc/2.html HTTP/1.1").starts_with("HTTP/1.1 404"));
        assert!(page_response(&pages, "GET /etc/passwd HTTP/1.1").starts_with("HTTP/1.1 404"));
    }
}
