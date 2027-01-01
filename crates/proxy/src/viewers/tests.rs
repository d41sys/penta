#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::*;

fn request(path: &str, content_type: &str) -> Head {
    Head::parse(&format!(
        "POST {path} HTTP/1.1\nHost: t.test\nContent-Type: {content_type}\n"
    ))
}

fn response(content_type: &str) -> Head {
    Head::parse(&format!("HTTP/1.1 200 OK\nContent-Type: {content_type}\n"))
}

/// The views of `body` as it is on the wire.
fn read(head: &Head, body: &[u8]) -> Vec<View> {
    views(head, &plain_body(&head.headers, body))
}

fn one(head: &Head, body: &[u8]) -> View {
    let mut all = read(head, body);
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

fn text(view: &View) -> String {
    view.lines.join("\n")
}

#[test]
fn a_head_is_read_from_a_request_and_a_response() {
    let head = Head::parse("GET /a?b=1 HTTP/1.1\nContent-Type: Text/HTML; charset=x\n\nbody: no");
    assert_eq!(
        (head.method.as_str(), head.target.as_str()),
        ("GET", "/a?b=1")
    );
    assert_eq!(head.media_type(), "text/html");
    assert_eq!(head.headers.len(), 1);
    let head = Head::parse("HTTP/2 404\n");
    assert!(head.response);
    assert_eq!(head.status, 404);
}

#[test]
fn a_graphql_post_shows_its_operation_query_and_variables() {
    let body = br#"{"operationName":"GetUser","variables":{"id":7,"f":{"a":[1,2]}},
        "query":"query GetUser($id: ID!) { user(id: $id, f: {a: 1}) { name friends: contacts(first: 2) @include(if: true) { ... on User { id } ...F } } }"}"#;
    let view = one(&request("/api", "application/json"), body);
    assert_eq!(view.kind, Kind::Graphql);
    assert!(view.notes.is_empty(), "{:?}", view.notes);
    let shown = text(&view);
    assert!(
        shown.starts_with("operation: query GetUser\noperationName: GetUser\n"),
        "{shown}"
    );
    let query = "query:\n  query GetUser($id: ID!) {\n    user(id: $id, f: { a: 1 }) {\n      name\n      friends: contacts(first: 2) @include(if: true) {\n        ... on User {\n          id\n        }\n        ...F\n      }\n    }\n  }";
    assert!(shown.contains(query), "{shown}");
    assert!(shown.contains("variables:\n  {\n"), "{shown}");
}

#[test]
fn a_batch_a_get_and_a_persisted_query_are_graphql() {
    let batch = one(
        &request("/q", "application/json"),
        br#"[{"query":"{ a }"},{"query":"mutation M { b(x: -1.5e3) }"}]"#,
    );
    let shown = text(&batch);
    assert!(shown.contains("--- 1 of 2"), "{shown}");
    assert!(shown.contains("operation: mutation M"), "{shown}");
    assert!(shown.contains("b(x: -1.5e3)"), "{shown}");

    let get = Head::parse(
        "GET /graphql?query=query%20Me%7Bme%7Bid%7D%7D&variables=%7B%22a%22%3A1%7D&operationName=Me HTTP/1.1\n",
    );
    let shown = text(&one(&get, b""));
    assert!(shown.contains("operation: query Me"), "{shown}");
    assert!(shown.contains("\"a\": 1"), "{shown}");

    let persisted = one(
        &request("/api", "application/json"),
        br#"{"operationName":"Feed","extensions":{"persistedQuery":{"version":1,"sha256Hash":"ecf4edb46db40b5132295c0291d62fb65d6759a9eedfa4d5d612dd5ec54a6b38"}}}"#,
    );
    assert_eq!(persisted.notes, [Note::Persisted]);
    assert!(text(&persisted).contains("persisted query sha256: ecf4edb4"));
}

#[test]
fn other_json_and_a_search_phrase_are_not_graphql() {
    for body in [
        r#"{"a":1}"#,
        r#"{"query":"red shoes"}"#,
        r#"{"query":"red shoes","variables":1}"#,
        r#"[1,2]"#,
        r#"[]"#,
    ] {
        assert!(
            read(&request("/search", "application/json"), body.as_bytes()).is_empty(),
            "{body}"
        );
    }
    assert!(read(&Head::parse("GET /search?query=shoes HTTP/1.1\n"), b"").is_empty());
    assert!(
        read(&response("application/json"), br#"{"query":"{ a }"}"#).is_empty(),
        "a response is not a request"
    );
}

#[test]
fn a_broken_graphql_request_says_where_and_shows_what_was_read() {
    let view = one(
        &request("/graphql", "application/json"),
        br#"{"query":"query { user {\n name","#,
    );
    assert!(
        matches!(view.notes[0], Note::BadJson { line: 1, .. }),
        "{:?}",
        view.notes
    );
    assert!(
        view.notes.contains(&Note::Unclosed { open: 2 }),
        "{:?}",
        view.notes
    );
    assert!(text(&view).contains("name"), "{}", text(&view));

    let view = one(
        &request("/graphql", "application/json"),
        br#"{"query":"{ a } } )"}"#,
    );
    assert!(view.notes.contains(&Note::NotADocument));
    assert!(view.notes.contains(&Note::ExtraClose));
}

#[test]
fn a_huge_or_deeply_nested_graphql_request_is_bounded() {
    let doc = format!("{{ {} }}", "field ".repeat(50_000));
    let body = serde_json::json!({ "query": doc }).to_string();
    let view = one(&request("/graphql", "application/json"), body.as_bytes());
    assert_eq!(view.lines.len(), MAX_LINES);
    assert!(view.notes.contains(&Note::OutputCut));

    let deep = format!("{}{}", "{a".repeat(20_000), "}".repeat(20_000));
    let body = serde_json::json!({ "query": deep }).to_string();
    let view = one(&request("/graphql", "application/json"), body.as_bytes());
    assert!(view.lines.iter().all(|l| l.len() < 700));
    // serde_json refuses JSON nested past its own limit, without overflowing.
    let nested = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(read(&request("/x", "application/json"), nested.as_bytes()).is_empty());
}

/// The example of the Protobuf encoding guide and friends: field 1 = 150, field 2 = "testing",
/// field 3 = a message holding field 1 = 150, field 4 fixed32 float, field 5 fixed64 double.
const MESSAGE: &[u8] = &[
    0x08, 0x96, 0x01, 0x12, 0x07, 0x74, 0x65, 0x73, 0x74, 0x69, 0x6e, 0x67, 0x1a, 0x03, 0x08, 0x96,
    0x01, 0x25, 0x00, 0x00, 0xc0, 0x3f, 0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x40,
];

#[test]
fn a_protobuf_message_is_read_without_a_schema() {
    let view = one(&request("/rpc", "application/x-protobuf"), MESSAGE);
    assert_eq!(view.kind, Kind::Protobuf);
    assert_eq!(view.notes, [Note::NoSchema]);
    assert_eq!(
        view.lines,
        [
            "1: varint 150 · sint 75",
            "2: string \"testing\"",
            "3: bytes[3] 089601 · or packed 8, 150 · or a message:",
            "  1: varint 150 · sint 75",
            "4: fixed32 1069547520 · float 1.5",
            "5: fixed64 4612811918334230528 · double 2.5",
        ]
    );
}

#[test]
fn what_could_be_text_or_a_message_says_both_and_a_group_nests() {
    // Field 1 = the bytes `0x20 0x41`: the text " A" and field 4 = 65.
    let view = one(
        &request("/rpc", "application/protobuf"),
        &[0x0a, 0x02, 0x20, 0x41],
    );
    assert_eq!(view.lines[0], "1: string \" A\" · or a message:");
    assert_eq!(view.lines[1], "  4: varint 65 · sint -33");
    // A group (3 … 4) and a negative int64.
    let mut body = vec![0x1b, 0x08];
    body.extend([0xff; 9]);
    body.extend([0x01, 0x1c]);
    let view = one(&request("/rpc", "application/x-protobuf"), &body);
    assert_eq!(view.lines[0], "3: group");
    assert!(view.lines[1].starts_with("  1: varint 18446744073709551615 · int -1 · sint "));
}

#[test]
fn broken_protobuf_says_where_and_keeps_what_it_read() {
    let view = one(&request("/rpc", "application/x-protobuf"), &MESSAGE[..10]);
    assert_eq!(view.lines, ["1: varint 150 · sint 75"]);
    assert!(view.notes.contains(&Note::Stopped {
        at: 3,
        why: Stop::Truncated
    }));
    for (body, why) in [
        (vec![0x00], Stop::BadTag),
        (vec![0x0f], Stop::BadTag),
        (vec![0x0c], Stop::BadTag),
        (vec![0xff; 16], Stop::BadNumber),
        (vec![0x0b], Stop::Truncated),
        (vec![0x12, 0xff, 0xff, 0xff, 0xff, 0x0f], Stop::Truncated),
    ] {
        let view = one(&request("/rpc", "application/x-protobuf"), &body);
        assert!(
            view.notes
                .iter()
                .any(|n| matches!(n, Note::Stopped { why: w, .. } if *w == why)),
            "{body:?} {:?}",
            view.notes
        );
    }
}

#[test]
fn deeply_nested_and_huge_protobuf_is_bounded() {
    // 1: { 1: { 1: { … } } }, 400 deep.
    let mut body = vec![0x08, 0x01];
    for _ in 0..400 {
        let mut outer = vec![0x0a];
        let mut n = body.len();
        while n >= 0x80 {
            outer.push((n & 0x7f) as u8 | 0x80);
            n >>= 7;
        }
        outer.push(n as u8);
        outer.extend(&body);
        body = outer;
    }
    let view = one(&request("/rpc", "application/x-protobuf"), &body);
    assert!(view.lines.len() <= 33, "{}", view.lines.len());
    assert!(
        view.lines
            .last()
            .unwrap()
            .ends_with("nested too deep to follow")
    );
    // Past the limit, the sibling after it is still read.
    let mut sibling = body.clone();
    sibling.extend([0x10, 0x07]);
    let view = one(&request("/rpc", "application/x-protobuf"), &sibling);
    assert_eq!(view.lines.last().unwrap(), "2: varint 7 · sint -4");
    // Forty groups, then a field beside the outermost.
    let mut groups = vec![0x0b; 40];
    groups.extend([0x0c; 40]);
    groups.extend([0x10, 0x07]);
    let view = one(&request("/rpc", "application/x-protobuf"), &groups);
    assert_eq!(view.lines.len(), 34, "{:?}", view.lines);
    assert_eq!(view.lines[33], "2: varint 7 · sint -4");
    // Groups opened without end.
    let view = one(
        &request("/rpc", "application/x-protobuf"),
        &vec![0x0b; 100_000],
    );
    assert!(view.lines.len() <= 33, "{}", view.lines.len());
    assert!(view.notes.iter().any(|n| matches!(
        n,
        Note::Stopped {
            why: Stop::Truncated,
            ..
        }
    )));
    // Three million bytes of fields.
    let view = one(
        &request("/rpc", "application/x-protobuf"),
        &[0x08, 0x01].repeat(1_500_000),
    );
    assert_eq!(view.lines.len(), MAX_LINES);
    assert!(view.notes.contains(&Note::OutputCut));
    assert!(view.notes.contains(&Note::InputCut {
        read: MAX_INPUT_BYTES,
        total: 3_000_000
    }));
}

fn frame(flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![flags];
    out.extend(u32::try_from(payload.len()).unwrap().to_be_bytes());
    out.extend(payload);
    out
}

#[test]
fn grpc_frames_trailers_and_compression() {
    let gzip = {
        use std::io::Write as _;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&MESSAGE[..3]).unwrap();
        e.finish().unwrap()
    };
    let mut body = frame(0, &MESSAGE[..3]);
    body.extend(frame(1, &gzip));
    body.extend(frame(0x80, b"grpc-status: 0\r\ngrpc-message: ok\r\n"));
    let mut head = request("/s.Svc/M", "application/grpc-web+proto");
    head.headers.push("grpc-encoding", "gzip");
    let shown = text(&one(&head, &body));
    assert!(
        shown.starts_with("frame 1, 3 bytes\n  1: varint 150"),
        "{shown}"
    );
    assert!(
        shown.contains("gzip: 3 bytes unpacked\n  1: varint 150"),
        "{shown}"
    );
    assert!(
        shown.contains("trailers, 34 bytes\n  grpc-status: 0\n  grpc-message: ok"),
        "{shown}"
    );

    // Compressed with no coding named: said so, not guessed.
    let shown = text(&one(&request("/s", "application/grpc"), &frame(1, &gzip)));
    assert!(
        shown.contains("compressed (no grpc-encoding), not unpacked"),
        "{shown}"
    );
    // A compression bomb stays inside the limit.
    let bomb = {
        use std::io::Write as _;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(&vec![0; 4 * MAX_INPUT_BYTES]).unwrap();
        e.finish().unwrap()
    };
    let shown = text(&one(&head, &frame(1, &bomb)));
    assert!(
        shown.contains("gzip: 1048576 bytes unpacked, the rest left out"),
        "{shown}"
    );
}

#[test]
fn grpc_web_text_is_base64_written_in_pieces() {
    let body = format!(
        "{}{}",
        STANDARD.encode(frame(0, &MESSAGE[..3])),
        STANDARD.encode(frame(0x80, b"grpc-status: 0\r\n"))
    );
    let head = request("/s", "application/grpc-web-text");
    let shown = text(&one(&head, body.as_bytes()));
    assert!(shown.contains("frame 1, 3 bytes"), "{shown}");
    assert!(shown.contains("grpc-status: 0"), "{shown}");
    let view = one(
        &head,
        format!("{}!!!!", STANDARD.encode(frame(0, &MESSAGE[..3]))).as_bytes(),
    );
    assert!(view.notes.iter().any(|n| matches!(
        n,
        Note::Stopped {
            why: Stop::BadBase64,
            ..
        }
    )));
    assert!(text(&view).contains("1: varint 150"));
}

#[test]
fn a_truncated_or_unknown_frame_says_so_and_shows_the_rest() {
    let mut body = frame(0, &MESSAGE[..3]);
    body.extend([0, 0, 0, 0, 9, 0x08, 0x07]);
    let view = one(&request("/s", "application/grpc"), &body);
    assert!(view.notes.iter().any(|n| matches!(
        n,
        Note::Stopped {
            why: Stop::Truncated,
            ..
        }
    )));
    assert!(
        text(&view).contains("frame 2, 9 bytes\n  1: varint 7"),
        "{}",
        text(&view)
    );
    for body in [&[0x42, 0, 0, 0, 0][..], &[0, 0, 0]] {
        let view = one(&request("/s", "application/grpc"), body);
        assert!(
            view.notes.iter().any(|n| matches!(n, Note::Stopped { .. })),
            "{body:?}"
        );
    }
    let json = one(
        &request("/s", "application/grpc+json"),
        &frame(0, br#"{"a":1}"#),
    );
    assert!(json.notes.is_empty());
    assert_eq!(json.lines, ["frame 1, 7 bytes", "  {\"a\":1}"]);
}

/// The ViewState `('abcde', (True, 1))`, as the `viewstate` package documents it.
const PAIRED: &str = "/wEPBQVhYmNkZQ9nAgE=";

fn form(viewstate: &str) -> Vec<u8> {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("__VIEWSTATE", viewstate)
        .append_pair("btn", "Go")
        .finish()
        .into_bytes()
}

fn form_view(value: &[u8]) -> View {
    one(
        &request("/a.aspx", "application/x-www-form-urlencoded"),
        &form(&STANDARD.encode(value)),
    )
}

#[test]
fn a_viewstate_tree_is_read_from_a_form_and_from_a_page() {
    let view = one(
        &request("/a.aspx", "application/x-www-form-urlencoded"),
        &form(PAIRED),
    );
    assert_eq!(view.kind, Kind::ViewState);
    assert_eq!(view.notes, [Note::NoMac]);
    assert_eq!(
        view.lines,
        ["Pair", "  \"abcde\"", "  Pair", "    true", "    1"]
    );

    let page = format!(
        "<html><input type=\"hidden\" name=\"__VIEWSTATE\" id=\"__VIEWSTATE\" value=\"{PAIRED}\" />\
         <input name='__VIEWSTATEGENERATOR' value='CA0B0334' /></html>"
    );
    let view = one(&response("text/html; charset=utf-8"), page.as_bytes());
    assert_eq!(view.lines[1], "  \"abcde\"");
}

#[test]
fn a_viewstate_mac_and_split_fields_are_told() {
    let mut value = STANDARD.decode(PAIRED).unwrap();
    value.extend([7; 20]);
    let view = form_view(&value);
    assert_eq!(
        view.notes,
        [Note::Mac {
            bytes: 20,
            digest: "SHA-1"
        }]
    );
    value.push(1);
    assert_eq!(form_view(&value).notes, [Note::Trailing { bytes: 21 }]);

    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("__VIEWSTATEFIELDCOUNT", "2")
        .append_pair("__VIEWSTATE", &PAIRED[..8])
        .append_pair("__VIEWSTATE1", &PAIRED[8..])
        .finish();
    let view = one(
        &request("/a", "application/x-www-form-urlencoded"),
        body.as_bytes(),
    );
    assert_eq!(view.notes, [Note::Split { fields: 2 }, Note::NoMac]);
}

#[test]
fn every_value_kind_is_read() {
    let mut value = vec![0xff, 0x01, 22, 15];
    value.extend([100, 101, 102]);
    value.extend([3, 9, 4, b'x', 1, 2, 0, 9, 1, 2, 3, 4]);
    value.extend([30, 2, b'h', b'i', 31, 0]);
    value.extend([21, 2, 1, b'a', 0]);
    value.extend([23, 1, 5, 1, b'k', 103]);
    value.extend([60, 41, 3, b'F', b'o', b'o', 3, 1, 1, 104]);
    value.extend([20, 43, 1, 1, 2, 5]);
    value.extend([50, 3, 0, 1, 2]);
    value.extend([11, 43, 4, 3]);
    let view = form_view(&value);
    assert_eq!(view.notes, [Note::NoMac], "{:?}", view.lines);
    let shown = text(&view);
    for part in [
        "ArrayList[15]",
        "null",
        "byte 9",
        "char 'x'",
        "color #04030201",
        "\"hi\" (string #0)",
        "string[2]",
        "Hashtable[1]",
        "key: \"k\"",
        "value: true",
        "sparse Foo[3], 1 set",
        "[1] false",
        "System.Int32[1]",
        "BinaryFormatter data, 3 bytes: 000102",
        "enum Foo = 3",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
}

#[test]
fn an_encrypted_broken_or_hostile_viewstate_is_said_not_guessed() {
    let view = form_view(&[0x9c; 48]);
    assert_eq!(view.notes, [Note::Encrypted]);
    assert!(view.lines[0].starts_with("48 bytes: 9c9c"));

    let cut = STANDARD.decode(PAIRED).unwrap();
    let view = form_view(&cut[..8]);
    assert!(view.notes.iter().any(|n| matches!(
        n,
        Note::Stopped {
            why: Stop::Truncated,
            ..
        }
    )));
    assert_eq!(view.lines[0], "Pair");

    let view = form_view(&[0xff, 0x01, 99]);
    assert_eq!(
        view.notes,
        [Note::Stopped {
            at: 2,
            why: Stop::BadTag
        }]
    );
    // A count far past what the bytes could hold.
    let view = form_view(&[0xff, 0x01, 22, 0xff, 0xff, 0xff, 0xff, 0x07]);
    assert!(view.notes.iter().any(|n| matches!(n, Note::Stopped { .. })));
    // Pairs inside pairs without end.
    let mut deep = vec![0xff, 0x01];
    deep.extend([15; 100_000]);
    let view = form_view(&deep);
    assert!(view.notes.iter().any(|n| matches!(
        n,
        Note::Stopped {
            why: Stop::TooDeep,
            ..
        }
    )));
    // A long string remembered once and named 200,000 times.
    let mut repeats = vec![0xff, 0x01, 22, 0xc1, 0x9a, 0x0c, 30, 0xa0, 0x8d, 0x06];
    repeats.extend([b'x'; 100_000]);
    repeats.extend([31, 0].repeat(200_000));
    let view = form_view(&repeats);
    assert!(view.lines.len() <= MAX_LINES);

    let view = one(
        &request("/a", "application/x-www-form-urlencoded"),
        b"__VIEWSTATE=%2A%2A%2A%2A&__VIEWSTATEENCRYPTED=",
    );
    assert!(view.notes.iter().any(|n| matches!(
        n,
        Note::Stopped {
            why: Stop::BadBase64,
            ..
        }
    )));

    let view = form_view(b"t<12345;l<i<1>;>;>");
    assert_eq!(view.notes, [Note::OldViewState]);

    assert!(read(&request("/a", "application/x-www-form-urlencoded"), b"a=1").is_empty());
    assert!(read(&response("text/html"), b"<p>__VIEWSTATE</p>").is_empty());
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

fn coded(content_type: &str, coding: &str) -> Head {
    let mut head = response(content_type);
    head.headers.push("content-encoding", coding);
    head
}

#[test]
fn a_content_encoding_is_undone_first() {
    let head = coded("application/x-protobuf", "gzip");
    let packed = gzip(MESSAGE);
    let plain = plain_body(&head.headers, &packed);
    assert_eq!(
        (&*plain.bytes, &plain.unpacked),
        (MESSAGE, &Unpacked::Whole)
    );
    // Already unpacked, the header left on: text is never compressed data.
    let plain = plain_body(&head.headers, b"{\"a\":1}");
    assert_eq!(plain.unpacked, Unpacked::AsIs);
}

#[test]
fn text_with_a_character_across_the_looked_at_start_is_still_text() {
    let head = coded("text/plain", "gzip");
    let body = format!("{}é and more", "a".repeat(4095));
    let plain = plain_body(&head.headers, body.as_bytes());
    assert_eq!(plain.unpacked, Unpacked::AsIs);
    // Half a character where the body itself ends is not one.
    let plain = plain_body(&head.headers, b"abc\xc3");
    assert!(matches!(plain.unpacked, Unpacked::Failed { .. }));
}

#[test]
fn a_body_that_cannot_be_unpacked_says_so_and_shows_no_fields() {
    let mut broken = gzip(&[0x08, 0x01].repeat(200));
    broken.truncate(broken.len() / 2);
    for (coding, body, unsupported) in [
        ("zstd", &b"\x28\xb5\x2f\xfd\x08\x01"[..], true),
        ("gzip", &broken[..], false),
    ] {
        let head = coded("application/x-protobuf", coding);
        let plain = plain_body(&head.headers, body);
        assert_eq!(&*plain.bytes, body);
        let view = one(&head, body);
        assert!(view.lines.is_empty(), "{:?}", view.lines);
        assert_eq!(
            view.notes,
            [Note::NotUnpacked {
                coding: coding.into(),
                unsupported
            }]
        );
    }
    // A head that says nothing of a byte view shows none.
    assert!(read(&coded("text/plain", "zstd"), b"\x28\xb5\x2f\xfd").is_empty());
}

#[test]
fn a_body_that_unpacks_past_the_limit_is_read_as_far_as_the_limit() {
    let big = [0x08, 0x01].repeat(3 * 1024 * 1024);
    let head = coded("application/x-protobuf", "gzip");
    let packed = gzip(&big);
    let plain = plain_body(&head.headers, &packed);
    assert_eq!(plain.unpacked, Unpacked::First);
    assert_eq!(plain.bytes.len(), MAX_INPUT_BYTES);
    let view = one(&head, &packed);
    assert_eq!(view.lines[0], "1: varint 1 · sint -1");
    assert!(view.notes.contains(&Note::UnpackedCut {
        read: MAX_INPUT_BYTES
    }));
}

#[test]
fn many_overflowing_compressed_frames_inflate_no_more_than_the_budget() {
    // Each frame unpacks to more than the whole budget.
    let packed = gzip(&[0x08, 0x01].repeat(600_000));
    let mut body = Vec::new();
    while body.len() + packed.len() < MAX_INPUT_BYTES {
        body.extend(frame(1, &packed));
    }
    let mut head = response("application/grpc");
    head.headers.push("grpc-encoding", "gzip");
    let view = one(&head, &body);
    // The first fills the view, and nothing after it is opened.
    assert_eq!(view.lines.len(), MAX_LINES);
    assert_eq!(
        view.lines
            .iter()
            .filter(|l| l.starts_with("frame "))
            .count(),
        1
    );
    // Frames that overflow without filling the view: only the first is inflated at all.
    let zeros = gzip(&vec![0; 2 * MAX_INPUT_BYTES]);
    let body = [
        frame(0x81, &zeros),
        frame(0x81, &zeros),
        frame(0x81, &zeros),
    ]
    .concat();
    let view = one(&head, &body);
    let refused = view
        .lines
        .iter()
        .filter(|l| l.ends_with("not unpacked, over the limit"))
        .count();
    assert_eq!(refused, 2, "{:?}", view.lines);
}

#[test]
fn a_long_batch_says_how_many_requests_it_holds() {
    let batch = format!("[{}]", vec![r#"{"query":"{a}"}"#; 101].join(","));
    let view = one(&request("/graphql", "application/json"), batch.as_bytes());
    assert!(view.notes.contains(&Note::BatchCut {
        shown: 100,
        total: 101
    }));
    assert!(!view.notes.contains(&Note::OutputCut));
}

#[test]
fn a_name_given_twice_is_said_and_each_is_shown() {
    let head = request("/graphql", "application/json");
    let body = br#"{"query":"{safe}","query":"mutation{del}","variables":{"a":1,"a":2}}"#;
    let view = one(&head, body);
    assert!(view.notes.contains(&Note::Repeated { name: "query" }));
    let shown = text(&view);
    for part in ["safe", "del", "\"a\": 1,", "\"a\": 2"] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    let get = Head::parse("GET /graphql?query=%7Bsafe%7D&query=mutation%7Bdel%7D HTTP/1.1\n");
    let view = one(&get, b"");
    assert!(view.notes.contains(&Note::Repeated { name: "query" }));
    assert!(text(&view).contains("safe") && text(&view).contains("del"));

    // Two nulls: base64 with nothing a form would escape.
    assert_eq!(STANDARD.encode([0xff, 0x01, 0x64]), "/wFk");
    let view = one(
        &request("/a", "application/x-www-form-urlencoded"),
        b"__VIEWSTATE=/wFk&__VIEWSTATE=/wFk",
    );
    assert!(view.notes.contains(&Note::Repeated {
        name: "__VIEWSTATE"
    }));
    assert!(text(&view).contains("--- 2 of 2"), "{}", text(&view));
}

#[test]
fn bytes_that_parse_as_a_message_show_their_hex_and_the_packed_reading() {
    let view = one(
        &request("/rpc", "application/x-protobuf"),
        &[0x0a, 0x02, 0x08, 0x01],
    );
    assert_eq!(
        view.lines,
        [
            "1: bytes[2] 0801 · or packed 8, 1 · or a message:",
            "  1: varint 1 · sint -1"
        ]
    );
}

#[test]
fn a_number_longer_than_64_bits_is_bad() {
    let mut body = vec![0x08];
    body.extend([0xff; 9]);
    body.push(0x7f);
    let view = one(&request("/rpc", "application/x-protobuf"), &body);
    assert!(view.notes.contains(&Note::Stopped {
        at: 0,
        why: Stop::BadNumber
    }));
}

#[test]
fn large_deep_variables_are_laid_out_only_as_far_as_the_view_goes() {
    let deep = format!(
        "{}{}{}",
        "[".repeat(100),
        vec!["1"; 200_000].join(","),
        "]".repeat(100)
    );
    let body = format!(r#"{{"query":"{{a}}","variables":{deep}}}"#);
    let view = one(&request("/graphql", "application/json"), body.as_bytes());
    assert_eq!(view.lines.len(), MAX_LINES);
    assert!(view.notes.contains(&Note::OutputCut));
}
