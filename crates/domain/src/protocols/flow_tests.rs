//! Loading a capture, cutting it into messages, guessing fields, editing and fuzz values.
//! Every capture is built here, byte by byte.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::capture::{Capture, Dir, Transport};
use super::fields::{
    Anchor, Edit, Kind, Sample, apply_edits, decode_known, infer_schema, read_fields,
};
use super::framing::{Framing, LengthPrefix, MAX_MESSAGES, infer};
use super::{MAX_PACKETS, fuzz, text_to_bytes};

/// A frame: Ethernet, IPv4, TCP with `seq` and `flags` (0x18 = PSH+ACK, 0x02 = SYN).
fn tcp_frame(
    src: ([u8; 4], u16),
    dst: ([u8; 4], u16),
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut f = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00];
    let total = (20 + 20 + payload.len()) as u16;
    f.extend_from_slice(&[0x45, 0]);
    f.extend_from_slice(&total.to_be_bytes());
    f.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
    f.extend_from_slice(&src.0);
    f.extend_from_slice(&dst.0);
    f.extend_from_slice(&src.1.to_be_bytes());
    f.extend_from_slice(&dst.1.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&[0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    f.extend_from_slice(payload);
    f
}

fn pcap(frames: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    out.extend_from_slice(&65_535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    for (ts_us, frame) in frames {
        out.extend_from_slice(&((ts_us / 1_000_000) as u32).to_le_bytes());
        out.extend_from_slice(&((ts_us % 1_000_000) as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(frame);
    }
    out
}

/// One message of the test protocol: length (bytes after it), sequence, command, text.
fn msg(seq: u16, cmd: u8, text: &str) -> Vec<u8> {
    let mut body = seq.to_be_bytes().to_vec();
    body.push(cmd);
    body.extend_from_slice(text.as_bytes());
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

const CLIENT: [u8; 4] = [10, 0, 0, 1];
const SERVER: [u8; 4] = [10, 0, 0, 2];

/// Two conversations of four requests and four replies each. In the first, the first two
/// requests share a segment; in the second, the second request is cut across two segments.
fn conversation_capture() -> Vec<u8> {
    let texts = ["hello", "ab", "payload-three", "z"];
    let mut frames: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut t = 1_000_000u64;
    for (conv, port) in [40_001u16, 40_002].into_iter().enumerate() {
        let c = (CLIENT, port);
        let s = (SERVER, 7_000);
        let mut cseq = 1_000u32;
        let mut sseq = 5_000u32;
        frames.push((t, tcp_frame(c, s, cseq - 1, 0x02, &[])));
        frames.push((t + 1, tcp_frame(s, c, sseq - 1, 0x02, &[])));
        let requests: Vec<Vec<u8>> = texts
            .iter()
            .enumerate()
            .map(|(i, x)| msg(i as u16 + 1, if i % 2 == 0 { 1 } else { 2 }, x))
            .collect();
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        if conv == 0 {
            chunks.push([requests[0].clone(), requests[1].clone()].concat());
            chunks.push(requests[2].clone());
            chunks.push(requests[3].clone());
        } else {
            chunks.push(requests[0].clone());
            let (a, b) = requests[1].split_at(3);
            chunks.push(a.to_vec());
            chunks.push([b.to_vec(), requests[2].clone()].concat());
            chunks.push(requests[3].clone());
        }
        for chunk in &chunks {
            t += 10;
            frames.push((t, tcp_frame(c, s, cseq, 0x18, chunk)));
            cseq += chunk.len() as u32;
            // The same segment again: a retransmission.
            if conv == 1 && chunk.len() == requests[0].len() {
                frames.push((
                    t + 1,
                    tcp_frame(c, s, cseq - chunk.len() as u32, 0x18, chunk),
                ));
            }
        }
        for (i, x) in texts.iter().enumerate() {
            t += 10;
            let reply = msg(i as u16 + 1, 0x80 | if i % 2 == 0 { 1 } else { 2 }, x);
            frames.push((t, tcp_frame(s, c, sseq, 0x18, &reply)));
            sseq += reply.len() as u32;
        }
        t += 1_000;
    }
    pcap(&frames)
}

fn loaded() -> Capture {
    Capture::from_bytes(&conversation_capture()).expect("loads")
}

#[test]
fn a_pcap_of_two_conversations_loads_into_flows_streams_and_messages() {
    let cap = loaded();
    assert_eq!(cap.flows.len(), 2);
    assert!(cap.flows.iter().all(|f| f.transport == Transport::Tcp));
    assert_eq!(cap.flows[0].a, "10.0.0.1:40001");
    assert_eq!(cap.flows[0].b, "10.0.0.2:7000");
    assert!(
        cap.notes.iter().any(|n| n.contains("retransmitted")),
        "the repeated segment is dropped and said so: {:?}",
        cap.notes
    );
    let streams = cap.streams();
    assert_eq!(streams.len(), 4);
    let first = &streams[0];
    assert_eq!((first.flow, first.dir), (0, Dir::Forward));
    assert_eq!(
        first.data.len(),
        10 + 7 + 18 + 6,
        "four requests, in sequence order"
    );

    let as_captured = cap.messages(&Framing::AsCaptured);
    // First conversation: 3 request segments and 4 replies; second: 4 and 4 (the repeat is dropped).
    assert_eq!(as_captured.list.len(), 7 + 8);
}

#[test]
fn the_framing_is_inferred_and_cuts_every_stream_into_its_messages() {
    let cap = loaded();
    let streams = cap.streams();
    let data: Vec<&[u8]> = streams.iter().map(|s| s.data.as_slice()).collect();
    let sizes: Vec<usize> = cap.segments.iter().map(|s| s.data.len()).collect();
    let found = infer(&data, &sizes).expect("a framing is found");
    assert_eq!(
        found.framing,
        Framing::LengthPrefix(LengthPrefix {
            offset: 0,
            width: 2,
            big: true,
            adjust: 2
        })
    );
    assert!(
        found.why.contains("2-byte big endian length"),
        "{}",
        found.why
    );
    let cut = cap.messages(&found.framing);
    assert!(cut.notes.is_empty(), "{:?}", cut.notes);
    assert_eq!(cut.list.len(), 16);
    assert_eq!(cut.list[0].data, msg(1, 1, "hello"));
    assert_eq!(
        cut.list[1].data,
        msg(2, 2, "ab"),
        "a segment holding two messages is cut in two"
    );
    let split_one = cut
        .list
        .iter()
        .filter(|m| m.flow == 1 && m.dir == Dir::Forward)
        .nth(1)
        .expect("second request of the second conversation");
    assert_eq!(
        split_one.data,
        msg(2, 2, "ab"),
        "a message cut across two segments is joined"
    );
}

#[test]
fn length_of_and_counter_fields_are_found_and_explained() {
    let cap = loaded();
    let framing = Framing::LengthPrefix(LengthPrefix {
        offset: 0,
        width: 2,
        big: true,
        adjust: 2,
    });
    let all = cap.messages(&framing);
    let forward: Vec<Sample<'_>> = all
        .list
        .iter()
        .filter(|m| m.dir == Dir::Forward)
        .map(|m| Sample {
            flow: m.flow,
            bytes: &m.data,
        })
        .collect();
    // Without being told the framing, the length field is still found.
    let schema = infer_schema(&forward, &Framing::AsCaptured);
    let length = schema
        .specs
        .iter()
        .find(|s| matches!(s.kind, Kind::Length { minus: 2 }))
        .expect("length");
    assert_eq!((length.anchor, length.len), (Anchor::Start(0), 2));
    assert!(length.why.contains("minus 2 in 8 of 8"), "{}", length.why);
    let counter = schema
        .specs
        .iter()
        .find(|s| matches!(s.kind, Kind::Counter { step: 1 }))
        .expect("counter");
    assert_eq!((counter.anchor, counter.len), (Anchor::Start(2), 2));
    assert!(counter.why.contains("by 1"), "{}", counter.why);
    let command = schema
        .specs
        .iter()
        .find(|s| s.kind == Kind::Enum)
        .expect("command byte is an enum");
    assert_eq!(command.anchor, Anchor::Start(4));

    let fields = read_fields(forward[0].bytes, &schema);
    let covered: usize = fields.iter().map(|f| f.len).sum();
    assert_eq!(
        covered,
        forward[0].bytes.len(),
        "the fields cover the whole message"
    );
    let c = fields
        .iter()
        .find(|f| f.name == "counter")
        .expect("counter field");
    assert_eq!(c.range(), 2..4);
    assert_eq!(&forward[0].bytes[c.range()], &[0, 1]);
    assert_eq!(c.value, "1");
    let payload = fields.last().expect("payload");
    assert_eq!(payload.name, "payload");
    assert_eq!(
        payload.range().end,
        10,
        "the tail runs to the end of the message"
    );
}

#[test]
fn an_edit_keeps_the_length_field_right_unless_it_is_what_was_edited() {
    let cap = loaded();
    let framing = Framing::LengthPrefix(LengthPrefix {
        offset: 0,
        width: 2,
        big: true,
        adjust: 2,
    });
    let all = cap.messages(&framing);
    let forward: Vec<Sample<'_>> = all
        .list
        .iter()
        .filter(|m| m.dir == Dir::Forward)
        .map(|m| Sample {
            flow: m.flow,
            bytes: &m.data,
        })
        .collect();
    let schema = infer_schema(&forward, &framing);
    let original = msg(1, 1, "hello");
    let edit = Edit {
        offset: 5,
        len: 5,
        with: b"a much longer value".to_vec(),
    };
    let sent = apply_edits(&original, std::slice::from_ref(&edit), &schema, true).expect("edited");
    assert_eq!(sent, msg(1, 1, "a much longer value"));
    let unfixed = apply_edits(&original, &[edit], &schema, false).expect("edited");
    assert_eq!(&unfixed[..2], &original[..2], "no fix-up asked for");
    let own = Edit {
        offset: 0,
        len: 2,
        with: vec![0xff, 0xff],
    };
    let sent = apply_edits(&original, &[own], &schema, true).expect("edited");
    assert_eq!(
        &sent[..2],
        &[0xff, 0xff],
        "a length field the user set is left alone"
    );
    assert!(
        apply_edits(
            &original,
            &[Edit {
                offset: 9,
                len: 5,
                with: vec![]
            }],
            &schema,
            true
        )
        .is_err()
    );
}

#[test]
fn a_checksum_at_the_end_is_found_and_put_right_after_an_edit() {
    let sum = |body: &[u8]| body.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    let make = |text: &str| {
        let mut m = vec![0xaa, 0x55];
        m.extend_from_slice(text.as_bytes());
        m.push(sum(&m));
        m
    };
    let owned: Vec<Vec<u8>> = ["on", "off", "toggle", "status", "reset", "ping"]
        .iter()
        .map(|t| make(t))
        .collect();
    let samples: Vec<Sample<'_>> = owned.iter().map(|m| Sample { flow: 0, bytes: m }).collect();
    let schema = infer_schema(&samples, &Framing::AsCaptured);
    let spec = schema
        .specs
        .iter()
        .find(|s| matches!(s.kind, Kind::Checksum(_)))
        .expect("checksum");
    assert_eq!(spec.anchor, Anchor::End(1));
    let sent = apply_edits(
        &owned[0],
        &[Edit {
            offset: 2,
            len: 2,
            with: b"start".to_vec(),
        }],
        &schema,
        true,
    )
    .expect("edit");
    assert_eq!(sent, make("start"));
}

#[test]
fn text_protocols_split_at_their_delimiter() {
    let stream = b"HELO a\r\nMAIL b\r\nQUIT\r\n".to_vec();
    let found = infer(&[&stream], &[]).expect("found");
    assert_eq!(found.framing, Framing::Delimiter(b"\r\n".to_vec()));
    assert_eq!(found.framing.split(&stream).ranges.len(), 3);
}

#[test]
fn modbus_and_http_are_decoded_where_the_crate_knows_them() {
    let adu = [0, 7, 0, 0, 0, 6, 1, 3, 0, 0, 0, 2];
    let (name, fields) = decode_known(&adu).expect("modbus");
    assert_eq!(name, "Modbus TCP");
    assert_eq!(fields[4].value, "3 (read holding registers)");
    let (name, fields) = decode_known(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\nbody").expect("http");
    assert_eq!(name, "HTTP/1");
    assert_eq!(
        fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["request line", "Host", "body"]
    );
    assert!(decode_known(&[1, 2, 3]).is_none());
}

#[test]
fn hostile_captures_are_bounded_errors_or_truncations() {
    let good = conversation_capture();
    // Cut inside a record: what came before is kept and the cut is said.
    let cut = Capture::from_bytes(&good[..good.len() - 7]).expect("a cut capture loads");
    assert!(cut.truncated);
    // A record that claims four gigabytes.
    let mut huge = good.clone();
    huge[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(Capture::from_bytes(&huge).is_err());
    // Cut inside the first record: nothing to show.
    assert!(Capture::from_bytes(&good[..24 + 20]).is_err());
    // A pcapng whose block length is no length.
    let mut ng = vec![
        0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0,
    ];
    ng.extend_from_slice(&[0xff; 8]);
    ng.extend_from_slice(&[28, 0, 0, 0]);
    ng.extend_from_slice(&[6, 0, 0, 0, 0xfd, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    assert!(Capture::from_bytes(&ng).is_err());
    // Far more packets than the bound: the first MAX_PACKETS are read.
    let frame = tcp_frame((CLIENT, 1), (SERVER, 2), 1, 0x18, b"x");
    let many = pcap(&vec![(0, frame); MAX_PACKETS + 50]);
    let cap = Capture::from_bytes(&many).expect("loads");
    assert!(cap.truncated);
    assert_eq!(cap.packet_count, MAX_PACKETS);
    // Over the size bound.
    assert!(Capture::from_bytes(&vec![0u8; super::MAX_CAPTURE_BYTES + 1]).is_err());
}

#[test]
fn a_framing_that_cannot_go_on_stops_with_a_reason() {
    let framing = Framing::LengthPrefix(LengthPrefix {
        offset: 0,
        width: 4,
        big: true,
        adjust: 4,
    });
    let split = framing.split(&[0xff, 0xff, 0xff, 0xff, 1, 2, 3]);
    assert!(
        split
            .problem
            .as_deref()
            .unwrap_or("")
            .contains("cannot be a length")
    );
    assert_eq!(split.ranges.len(), 1, "the rest is kept as one piece");
    let tiny = Framing::Fixed(1).split(&vec![0; MAX_MESSAGES + 10]);
    assert_eq!(tiny.ranges.len(), MAX_MESSAGES);
    assert!(tiny.problem.is_some());
}

#[test]
fn pasted_hex_and_base64_become_bytes() {
    assert_eq!(
        text_to_bytes("00 01 0x02\n# note\n03, 04").expect("hex"),
        [0, 1, 2, 3, 4]
    );
    assert_eq!(text_to_bytes("AAECAw==").expect("base64"), [0, 1, 2, 3]);
    assert!(text_to_bytes("zz yy !").is_err());
    assert!(text_to_bytes("  ").is_err());
}

#[test]
fn fuzz_cases_are_few_distinct_and_the_same_each_time() {
    let a = fuzz::cases(&[0x00, 0x0a]);
    assert_eq!(a, fuzz::cases(&[0x00, 0x0a]));
    assert!(a.len() > 20 && a.len() <= fuzz::MAX_CASES);
    let mut values: Vec<_> = a.iter().map(|c| c.value.clone()).collect();
    values.sort();
    values.dedup();
    assert_eq!(values.len(), a.len());
    assert!(a.iter().all(|c| c.value != [0x00, 0x0a]));
    assert!(
        a.iter()
            .any(|c| c.label.starts_with("signed max") && c.value == [0x7f, 0xff])
    );
}

#[test]
fn websocket_style_messages_stay_whole() {
    let cap = Capture::from_messages(
        [
            (1, Dir::Forward, b"ping".to_vec()),
            (2, Dir::Reverse, b"pong".to_vec()),
        ],
        "client",
        "server",
    );
    let m = cap.messages(&Framing::Fixed(2));
    assert_eq!(m.list.len(), 2, "frames are not cut again");
    assert_eq!(m.list[1].dir, Dir::Reverse);
}

#[test]
fn a_huge_field_makes_only_cases_that_fit_and_a_far_length_field_cannot_overflow() {
    let huge = vec![7u8; 4 * 1024 * 1024];
    let cases = fuzz::cases(&huge);
    assert!(!cases.is_empty());
    assert!(cases.iter().all(|c| c.value.len() <= 8 * 1024));

    let far = LengthPrefix {
        offset: usize::MAX,
        width: 4,
        big: true,
        adjust: 0,
    };
    let framing = Framing::LengthPrefix(far);
    assert!(!framing.describe().is_empty());
    let split = framing.split(&[0u8; 32]);
    assert!(
        split.problem.is_some(),
        "the stream is left uncut, with a reason"
    );
}
