//! `penta-cli ingest` in all eight scanner formats, `penta-cli import-har` and `penta-cli import-burp`.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{WorkspaceLayout, WorkspaceStore};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Work {
    dir: PathBuf,
    ws: String,
}

impl Work {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "penta-import-cli-{tag}-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir)?;
        let ws = dir.join("ws").to_string_lossy().into_owned();
        let out = run(&["init", &ws, "--scope", "127.0.0.1"])?;
        assert!(out.status.success(), "{}", text(&out));
        Ok(Self { dir, ws })
    }

    fn file(&self, name: &str, content: &str) -> Result<String, std::io::Error> {
        let path = self.dir.join(name);
        fs::write(&path, content)?;
        Ok(path.to_string_lossy().into_owned())
    }

    fn store(&self) -> Result<WorkspaceStore, Box<dyn std::error::Error>> {
        let layout = WorkspaceLayout::from_root(Path::new(&self.ws));
        Ok(WorkspaceStore::open(&layout.db_file)?)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run(args: &[&str]) -> Result<Output, std::io::Error> {
    crate::cli().args(args).output()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn ingest_accepts_all_eight_scanner_formats() -> TestResult {
    let work = Work::new("ingest")?;
    let cases = [
        (
            "nmap",
            "nmap_xml",
            r#"<nmaprun><host><address addr="10.10.0.5" addrtype="ipv4"/><port protocol="tcp" portid="22" state="open" name="ssh"/></host></nmaprun>"#,
        ),
        (
            "nuclei",
            "nuclei_jsonl",
            r#"{"template-id":"t","info":{"name":"N","severity":"low"},"host":"a.test","matched-at":"https://a.test/"}"#,
        ),
        (
            "httpx",
            "httpx_json",
            r#"{"url":"https://a.test","host":"a.test","status_code":200}"#,
        ),
        (
            "ffuf",
            "ffuf_json",
            r#"{"results":[{"url":"https://a.test/admin","status":403}]}"#,
        ),
        (
            "capa",
            "capa_json",
            r#"{"meta":{"sample":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","path":"/s/a.exe"}},"rules":{"inject APC":{"meta":{"name":"inject APC","attack":[{"id":"T1055","technique":"Process Injection","tactic":"Defense Evasion"}]}}}}"#,
        ),
        (
            "floss",
            "floss_json",
            r#"{"metadata":{"file_path":"/s/b.bin"},"strings":{"decoded_strings":[{"string":"https://c2.test/beacon"}]}}"#,
        ),
        (
            "trivy",
            "trivy_json",
            r#"{"SchemaVersion":2,"ArtifactName":"app:1","Results":[{"Target":"Cargo.lock","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"x","InstalledVersion":"1","Severity":"HIGH"}]}]}"#,
        ),
        (
            "sarif",
            "sarif",
            r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"results":[{"ruleId":"r1","level":"error","message":{"text":"bad"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.rs"},"region":{"startLine":1}}}]}]}]}"#,
        ),
    ];
    for (format, reported, content) in cases {
        let input = work.file(format, content)?;
        let out = run(&[
            "ingest",
            "--workspace",
            &work.ws,
            "--format",
            format,
            "--input",
            &input,
            "--json",
        ])?;
        assert!(out.status.success(), "{format}: {}", text(&out));
        let report: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(report["format"], reported, "{format}");
        let added = ["assets_added", "findings_added"]
            .iter()
            .map(|k| report[*k].as_u64().unwrap_or(0))
            .sum::<u64>();
        assert!(added > 0, "{format}: {report}");
    }
    Ok(())
}

#[test]
fn an_alert_channel_hears_of_an_ingested_finding_once_and_is_shown_masked() -> TestResult {
    let work = Work::new("alerts")?;
    let webhook = TcpListener::bind("127.0.0.1:0")?;
    let address = format!("http://{}/hook/S3CRET", webhook.local_addr()?);
    let (send, got) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for sock in webhook.incoming() {
            let Ok(mut sock) = sock else { break };
            let (mut request, mut buf) = (Vec::new(), [0_u8; 4096]);
            while !request.ends_with(b"}") {
                match sock.read(&mut buf) {
                    Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            // Before the answer: the command may end as soon as it has that.
            let _ = send.send(String::from_utf8_lossy(&request).into_owned());
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let added = crate::cli()
        .args(["alerts", "add", "--workspace", &work.ws, "team"])
        .args(["--kind", "webhook", "--address-env", "HOOK"])
        .env("HOOK", &address)
        .output()?;
    assert!(added.status.success(), "{}", text(&added));
    assert!(!text(&added).contains("S3CRET"), "{}", text(&added));

    let scan = work.file(
        "scan.jsonl",
        r#"{"template-id":"t","info":{"name":"Open admin","severity":"high"},"host":"a.test","matched-at":"https://a.test/"}"#,
    )?;
    let ingest = [
        "ingest",
        "--workspace",
        &work.ws,
        "--format",
        "nuclei",
        "--input",
        &scan,
    ];
    for _ in 0..2 {
        let out = run(&ingest)?;
        assert!(out.status.success(), "{}", text(&out));
    }
    let heard: Vec<String> = got.try_iter().collect();
    assert_eq!(heard.len(), 1, "{heard:?}");
    assert!(heard[0].contains("Open admin"), "{}", heard[0]);

    // More than one pass takes: all of them are told of before the command ends.
    let many: String = (0..501)
        .map(|i| {
            format!(
                r#"{{"template-id":"t{i}","info":{{"name":"Issue {i}","severity":"high"}},"host":"a.test","matched-at":"https://a.test/{i}"}}"#
            ) + "\n"
        })
        .collect();
    let many = work.file("many.jsonl", &many)?;
    let out = run(&[
        "ingest",
        "--workspace",
        &work.ws,
        "--format",
        "nuclei",
        "--input",
        &many,
    ])?;
    assert!(out.status.success(), "{}", text(&out));
    assert!(!work.store()?.finding_alerts_waiting()?);
    assert!(got.try_iter().count() >= 2);

    let list = run(&["alerts", "list", "--workspace", &work.ws, "--json"])?;
    let shown: Value = serde_json::from_slice(&list.stdout)?;
    assert_eq!(shown["deliveries"][0]["status"], "sent");
    assert!(!text(&list).contains("S3CRET"), "{}", text(&list));
    Ok(())
}

const HAR_ENTRY: &str = r#"{"startedDateTime":"2024-01-02T03:04:05Z","request":{"method":"GET","url":"https://a.test/x"},"response":{"status":200,"content":{"text":"hi"}}}"#;

#[test]
fn import_har_reports_what_failed_and_exits_nonzero() -> TestResult {
    let work = Work::new("har")?;
    let file = work.file(
        "a.har",
        &format!(r#"{{"log":{{"entries":[{HAR_ENTRY},{{"request":{{}}}}]}}}}"#),
    )?;
    let out = run(&["import-har", "--workspace", &work.ws, "--file", &file])?;
    assert!(!out.status.success());
    let said = text(&out);
    assert!(
        said.contains("1 imported, 0 already imported, 1 failed"),
        "{said}"
    );
    assert!(said.contains("entry 2: missing startedDateTime"), "{said}");
    assert_eq!(work.store()?.list_traffic(10)?.len(), 1);

    let file = work.file(
        "b.har",
        &format!(r#"{{"log":{{"entries":[{HAR_ENTRY}]}}}}"#),
    )?;
    let out = run(&[
        "import-har",
        "--workspace",
        &work.ws,
        "--file",
        &file,
        "--json",
    ])?;
    assert!(out.status.success(), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        (&report["imported"], &report["duplicates"]),
        (&0.into(), &1.into())
    );
    Ok(())
}

#[test]
fn import_burp_imports_items_and_refuses_an_entity_dtd() -> TestResult {
    let work = Work::new("burp")?;
    let items = r#"<?xml version="1.0"?><items><item><time>Tue Jan 10 10:00:00 GMT 2023</time><url>https://a.test/login</url><method>GET</method><request base64="false">GET /login HTTP/1.1</request><status>200</status><response base64="false">HTTP/1.1 200 OK</response></item></items>"#;
    let file = work.file("items.xml", items)?;
    let out = run(&["import-burp", "--workspace", &work.ws, "--file", &file])?;
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("1 imported"), "{}", text(&out));
    assert_eq!(work.store()?.list_traffic(10)?[0].path, "/login");

    let dtd = items.replace("<items>", r#"<!DOCTYPE items [<!ENTITY x "y">]><items>"#);
    let file = work.file("dtd.xml", &dtd)?;
    let out = run(&["import-burp", "--workspace", &work.ws, "--file", &file])?;
    assert!(!out.status.success());
    assert!(text(&out).contains("DOCTYPE"), "{}", text(&out));
    assert_eq!(work.store()?.list_traffic(10)?.len(), 1);
    Ok(())
}

#[test]
fn import_burp_scope_changes_nothing_until_confirmed_and_is_then_enforced() -> TestResult {
    let work = Work::new("scope")?;
    let file = work.file(
        "scope.json",
        r#"{"target":{"scope":{"advanced_mode":true,
            "include":[{"enabled":true,"host":"^added\\.test$","protocol":"https"}],
            "exclude":[{"enabled":true,"host":"127\\.0\\.0\\.1","file":"^/logout"}]}}}"#,
    )?;
    let replay = |path: &str| {
        run(&[
            "replay",
            "--workspace",
            &work.ws,
            "--url",
            &format!("http://127.0.0.1:1{path}"),
        ])
    };
    let preview = run(&["import-burp", "--workspace", &work.ws, "--file", &file])?;
    assert!(preview.status.success(), "{}", text(&preview));
    let said = text(&preview);
    for part in [
        "include https /^added",
        "added\\.test",
        "exclude",
        "/logout",
        "Nothing changed",
        "--apply-scope",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert_eq!(work.store()?.get_kv("desktop_scope")?, None);
    assert!(!text(&replay("/logout")?).contains("out of scope"));

    let applied = run(&[
        "import-burp",
        "--workspace",
        &work.ws,
        "--file",
        &file,
        "--apply-scope",
    ])?;
    assert!(applied.status.success(), "{}", text(&applied));
    assert!(
        text(&applied).contains("Added 2 scope rule(s)"),
        "{}",
        text(&applied)
    );
    let saved: Value =
        serde_json::from_str(&work.store()?.get_kv("desktop_scope")?.ok_or("not saved")?)?;
    // No copy of penta.yaml's hosts, so later edits to them still count.
    assert_eq!(saved.get("allow"), None, "{saved}");
    let said = text(&applied);
    assert!(
        said.contains("penta.yaml") && said.contains("desktop app"),
        "{said}"
    );
    let added = run(&[
        "replay",
        "--workspace",
        &work.ws,
        "--url",
        "https://added.test/",
    ])?;
    assert!(
        text(&added).contains("outside workspace scope"),
        "{}",
        text(&added)
    );
    assert_eq!(saved["rules"].as_array().map(Vec::len), Some(2));
    let denied = replay("/logout")?;
    assert!(!denied.status.success());
    assert!(text(&denied).contains("scope"), "{}", text(&denied));

    let again = run(&[
        "import-burp",
        "--workspace",
        &work.ws,
        "--file",
        &file,
        "--apply-scope",
    ])?;
    assert!(
        text(&again).contains("Added 0 scope rule(s)"),
        "{}",
        text(&again)
    );
    Ok(())
}

/// A server on loopback that answers every request.
fn serve() -> Result<u16, std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let _ = sock.read(&mut [0_u8; 8192]);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    Ok(port)
}

/// Whether each URL was refused by scope, sent through `replay` and through `mcp serve`.
fn refused(work: &Work, urls: &[String]) -> Result<Vec<(bool, bool)>, Box<dyn std::error::Error>> {
    let mut child = crate::cli()
        .args(["mcp", "serve", "--workspace", &work.ws])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("stdin")?;
    for (id, url) in urls.iter().enumerate() {
        let call = serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "send_http", "arguments": {"url": url}}});
        writeln!(stdin, "{call}")?;
    }
    drop(stdin);
    let out = child.wait_with_output()?;
    assert!(out.status.success(), "{}", text(&out));
    let by_mcp = String::from_utf8(out.stdout)?
        .lines()
        .map(|line| {
            let reply: Value = serde_json::from_str(line)?;
            let said = reply["result"]["content"][0]["text"].to_string();
            let error = reply["result"]["isError"] == true;
            assert!(
                !error || said.contains("scope") || said.contains("denylist"),
                "{said}"
            );
            Ok(error)
        })
        .collect::<Result<Vec<_>, serde_json::Error>>()?;
    let mut found = Vec::new();
    for (url, mcp) in urls.iter().zip(by_mcp) {
        let out = run(&["replay", "--workspace", &work.ws, "--url", url])?;
        let said = text(&out);
        assert!(
            out.status.success() || said.contains("scope") || said.contains("denylist"),
            "{url}: {said}"
        );
        found.push((!out.status.success(), mcp));
    }
    Ok(found)
}

#[test]
fn an_exclude_that_blocks_every_host_is_said_before_the_rules() -> TestResult {
    let work = Work::new("every-host")?;
    let preview = |exclude: &str| -> Result<String, Box<dyn std::error::Error>> {
        let scope = work.file(
            "scope.json",
            &format!(
                r#"{{"target":{{"scope":{{"include":[{{"enabled":true,"host":"^a\\.test$"}}],"exclude":[{exclude}]}}}}}}"#
            ),
        )?;
        let out = run(&["import-burp", "--workspace", &work.ws, "--file", &scope])?;
        assert!(out.status.success(), "{}", text(&out));
        Ok(text(&out))
    };
    for (exclude, warning) in [
        (r#""host":"""#, "blocks every host"),
        (r#""host":"","file":"logout""#, "blocks every host"),
        (r#""host":"","file":"^/.*""#, "blocks every host"),
        (r#""host":".*","file":"logout""#, "blocks every host"),
        (r#""host":"^.*$""#, "blocks every host"),
        (r#""host":".+","file":"^/.*""#, "blocks every host"),
        (r#""file":"^\\/.*""#, "blocks every host"),
        (r#""port":"^8080$""#, "blocks every host on port 8080"),
        (r#""protocol":"http""#, "blocks every host over http"),
        (
            r#""protocol":"https","host":".*","port":"^8443$""#,
            "blocks every host over https on port 8443",
        ),
    ] {
        let said = preview(&format!(r#"{{"enabled":true,{exclude}}}"#))?;
        let warned = said
            .find(&format!("{warning}\n"))
            .ok_or_else(|| format!("{exclude}: {said}"))?;
        let rule = said.find("\n  exclude ").ok_or_else(|| said.clone())?;
        assert!(warned < rule, "{exclude}: {said}");
    }
    // An exclude that leaves something of a host reachable says nothing of the kind.
    for exclude in [
        r#"{"enabled":true,"host":"","file":"^/logout"}"#,
        r#"{"enabled":true,"host":"","file":"^/$"}"#,
        r#"{"enabled":true,"host":"\\."}"#,
        r#"{"enabled":true,"host":"^[0-9.]+$"}"#,
        r#"{"enabled":false,"host":""}"#,
    ] {
        let said = preview(exclude)?;
        assert!(!said.contains("every host"), "{exclude}: {said}");
    }
    Ok(())
}

#[test]
fn the_scope_preview_spells_out_control_characters() -> TestResult {
    let work = Work::new("preview")?;
    let file = work.file(
        "scope.json",
        r#"{"target":{"scope":{"include":[{"enabled":true,"host":"^a\u001b[2K$","protocol":"x\r  include .*"}],"exclude":[]}}}"#,
    )?;
    let out = run(&["import-burp", "--workspace", &work.ws, "--file", &file])?;
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(!said.contains(['\u{1b}', '\r']), "{said:?}");
    assert!(said.contains("\\u{d}"), "{said}");
    Ok(())
}

#[test]
fn a_saved_scope_only_narrows_what_the_cli_and_mcp_may_reach() -> TestResult {
    let work = Work::new("narrow")?;
    let port = serve()?;
    let home = format!("http://127.0.0.1:{port}/");
    let logout = format!("{home}logout");
    // Loopback by another name, which penta.yaml does not list.
    let other = format!("http://localhost:{port}/");
    let save = |scope: Value| -> TestResult {
        work.store()?
            .set_kv("desktop_scope", &scope.to_string(), 0)?;
        Ok(())
    };
    let urls = [home, logout, other];

    save(serde_json::json!({
        "allow": ["localhost"], "deny": [], "allow_loopback_lab": true,
        "rules": [
            {"kind": "include", "host": "localhost"},
            {"kind": "exclude", "host": "127.0.0.1", "path": "/logout"},
        ],
    }))?;
    assert_eq!(
        refused(&work, &urls)?,
        [(false, false), (true, true), (true, true)]
    );

    save(serde_json::json!({
        "allow": [], "deny": ["127.0.0.1"], "allow_loopback_lab": false, "rules": [],
    }))?;
    assert_eq!(refused(&work, &urls[..1])?, [(true, true)]);
    Ok(())
}

#[test]
fn replay_and_race_send_the_host_typed_on_the_command_line() -> TestResult {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/", listener.local_addr()?);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for mut socket in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = std::io::Read::read(&mut socket, &mut buf).unwrap_or(0);
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
            let _ = std::io::Write::write_all(
                &mut socket,
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let work = Work::new("host")?;
    let host = "Host: internal.example";
    let replayed = run(&[
        "replay",
        "--workspace",
        &work.ws,
        "--url",
        &url,
        "--header",
        host,
    ])?;
    assert!(replayed.status.success(), "{}", text(&replayed));
    let raced = run(&[
        "workflow",
        "race",
        "--workspace",
        &work.ws,
        "--url",
        &url,
        "--header",
        host,
    ])?;
    assert!(raced.status.success(), "{}", text(&raced));
    let sent: Vec<String> = rx.try_iter().collect();
    assert!(sent.len() > 1, "{sent:?}");
    for request in &sent {
        assert!(request.contains("host: internal.example"), "{request}");
    }
    Ok(())
}

#[test]
fn import_api_takes_a_collection_without_printing_its_credentials() -> TestResult {
    let work = Work::new("api")?;
    let collection = r#"{"info":{"name":"c"},
        "auth":{"type":"bearer","bearer":[{"key":"token","value":"tok-s3cret"}]},
        "item":[
            {"name":"in","request":{"method":"GET","url":"http://127.0.0.1:9/in?key=q-s3cret"}},
            {"name":"out","request":{"method":"POST","url":"https://elsewhere.test/out",
                "body":{"mode":"raw","raw":"{\"password\":\"b-s3cret\"}"}}},
            {"name":"bot","request":{"url":"http://127.0.0.1:9/bot{{token}}/send"}},
            {"name":"var","request":{"url":"http://127.0.0.1:9/{{mis\u009bsing}}"}},
            {"name":"base","request":{"url":"{{baseUrl}}/based"}}
        ],
        "variable":[{"key":"token","value":"p-s3cret"}]}"#;
    let file = work.file("c.json", collection)?;
    for extra in [&[][..], &["--json"]] {
        let args = [
            &["import-api", "--workspace", &work.ws, "--file", &file][..],
            &["--base-url", "http://127.0.0.1:7"],
            extra,
        ]
        .concat();
        let out = run(&args)?;
        let said = text(&out);
        assert!(
            !out.status.success(),
            "one request was not taken into the map: {said}"
        );
        assert!(!said.contains("s3cret"), "{said}");
        assert!(said.contains("POST https://elsewhere.test/out"), "{said}");
        assert!(said.contains("missing"), "{said}");
        assert!(!said.contains('\u{9b}'), "a control a terminal obeys");
        assert!(
            said.contains("http://127.0.0.1:9/bot{token}/send"),
            "{said}"
        );
        assert!(said.contains("http://127.0.0.1:7/based"), "{said}");
        assert!(!said.contains("baseUrl"), "{said}");
    }
    let graph = format!("{:?}", work.store()?.load_asset_graph()?);
    assert!(graph.contains("endpoint:127.0.0.1:9:GET:/in"), "{graph}");
    assert!(!graph.contains("s3cret"), "{graph}");
    Ok(())
}
