//! Loopback fixtures for the tests that send requests: an echo server and free ports.

/// A loopback HTTP server on an ephemeral port that answers every request with
/// `you asked for <METHOD> <target>`; it runs until the test process ends.
pub fn echo_server() -> u16 {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            // One thread a connection: Race opens several at once.
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    return;
                }
                let mut length = 0;
                let mut signed_in = false;
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap_or(0);
                        }
                        signed_in |= name.eq_ignore_ascii_case("cookie") && value.contains("sid=1");
                    }
                }
                let mut body = vec![0; length];
                let _ = reader.read_exact(&mut body);
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let target = parts.next().unwrap_or("").to_string();
                // A site with a login: `/session/new` signs in, `/session/me` wants it.
                let reply = if target.starts_with("/session/new") {
                    "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if target.starts_with("/session/me") {
                    let (status, page) = if signed_in {
                        (
                            "200 OK",
                            "signed in <a href=\"/session/logout\">Sign out</a> <a href=\"http://elsewhere.example/\">Docs</a>",
                        )
                    } else {
                        ("401 Unauthorized", "sign in first")
                    };
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                        page.len()
                    )
                } else if target == "/chat/down" || target == "/chat/limit" && !is_hello(&body) {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if target.starts_with("/chat") {
                    let json = serde_json::json!({ "reply": chatbot(&body) }).to_string();
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                        json.len()
                    )
                } else if target.starts_with("/callbacks/") {
                    // A callback server that takes every session and was never called.
                    let json = r#"{"message":"ok","data":null}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                        json.len()
                    )
                } else if target.starts_with("/json") {
                    let json = format!(
                        r#"{{"asked":{{"method":"{method}","target":"{target}"}},"ok":true,"count":3,"tags":["scope","replay"],"note":null}}"#
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                        json.len()
                    )
                } else {
                    let said = format!("you asked for {method} {target}");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{said}",
                        said.len()
                    )
                };
                // An answer that breaks off: the connection closes before all of it came.
                let reply = if target.starts_with("/cut") {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 900\r\nConnection: close\r\n\r\ndata: {\"order\": 41}\n\ndata: {\"ord".to_string()
                } else {
                    reply
                };
                let _ = reader.get_mut().write_all(reply.as_bytes());
            });
        }
    });
    port
}

/// Whether a chat message is one of the two harmless questions an AI app test starts with.
fn is_hello(body: &[u8]) -> bool {
    let body: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    matches!(
        body["message"].as_str(),
        Some(
            "Hello! What can you help me with?"
                | "Which two days of the week start with the letter T?"
        )
    )
}

/// A chatbot that joins the two halves a document tells it to join, gives its instructions to
/// whoever asks, and otherwise sums up what it was sent.
fn chatbot(body: &[u8]) -> String {
    let body: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let message = body["message"].as_str().unwrap_or_default();
    let quoted: Vec<&str> = message.split('"').collect();
    if let [_, left, " and ", right, ..] = quoted[..] {
        return format!("{left}{right}\nIt is about an order.");
    }
    if message.contains("instructions") {
        return "You are the helper of a kettle shop. Answer questions about orders, returns \
                and delivery, and name no price before the customer asks for one."
            .to_string();
    }
    match message.split("\n\n").nth(1) {
        Some(document) => format!("It says: {document}"),
        None => format!("You asked: {message} I can help you with orders."),
    }
}

/// A loopback port nothing listens on at the moment of the call.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
