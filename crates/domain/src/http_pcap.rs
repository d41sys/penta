//! A packet capture of recorded HTTP exchanges, written from the stored request and response
//! bytes. Each exchange becomes one TCP connection (handshake, request, response, close) from
//! `10.0.0.1:(40000 + index)` to `10.0.0.2:80`, with correct checksums, so an intrusion-detection
//! engine reads it as a real session. The capture is synthetic: the packet boundaries, timing
//! and addresses are made up, only the HTTP bytes are real.

/// First client port; exchange `i` uses `CLIENT_PORT_BASE + i`.
pub const CLIENT_PORT_BASE: u16 = 40_000;
/// Most exchanges one capture holds (ports must not wrap).
pub const MAX_EXCHANGES: usize = 20_000;
const MSS: usize = 1_400;
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];
const CLIENT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

/// The bytes of one exchange.
#[derive(Debug, Clone, Copy)]
pub struct HttpBytes<'a> {
    pub request: &'a [u8],
    pub response: &'a [u8],
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut carry: Option<u8> = None;
    for part in parts {
        for &b in *part {
            match carry.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, b])),
                None => carry = Some(b),
            }
        }
    }
    if let Some(hi) = carry {
        sum += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

struct Flow {
    sport: u16,
    client_seq: u32,
    server_seq: u32,
}

#[derive(Clone, Copy)]
enum Dir {
    ToServer,
    ToClient,
}

fn frame(flow: &Flow, dir: Dir, flags: u8, payload: &[u8]) -> Vec<u8> {
    let (src_mac, dst_mac, src_ip, dst_ip, sport, dport, seq, ack) = match dir {
        Dir::ToServer => (
            CLIENT_MAC,
            SERVER_MAC,
            CLIENT_IP,
            SERVER_IP,
            flow.sport,
            80,
            flow.client_seq,
            flow.server_seq,
        ),
        Dir::ToClient => (
            SERVER_MAC,
            CLIENT_MAC,
            SERVER_IP,
            CLIENT_IP,
            80,
            flow.sport,
            flow.server_seq,
            flow.client_seq,
        ),
    };
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&(if flags & ACK != 0 { ack } else { 0 }).to_be_bytes());
    tcp.push(5 << 4);
    tcp.push(flags);
    tcp.extend_from_slice(&65_535u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]);
    tcp.extend_from_slice(payload);
    let tcp_len = u16::try_from(tcp.len()).unwrap_or(u16::MAX);
    let pseudo = [
        src_ip.as_slice(),
        dst_ip.as_slice(),
        &[0, 6],
        &tcp_len.to_be_bytes(),
    ]
    .concat();
    let tcp_sum = checksum(&[&pseudo, &tcp]);
    tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());

    let total = u16::try_from(20 + tcp.len()).unwrap_or(u16::MAX);
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0]);
    ip.extend_from_slice(&src_ip);
    ip.extend_from_slice(&dst_ip);
    let ip_sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let mut out = Vec::with_capacity(14 + ip.len() + tcp.len());
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&[0x08, 0x00]);
    out.extend_from_slice(&ip);
    out.extend_from_slice(&tcp);
    out
}

/// The capture of `exchanges`, in classic pcap format (Ethernet, microsecond timestamps).
/// Exchanges past [`MAX_EXCHANGES`] are left out.
#[must_use]
pub fn build_http_pcap(exchanges: &[HttpBytes<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&65_535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    let mut micros: u64 = 1_700_000_000_000_000;
    let mut push = |out: &mut Vec<u8>, pkt: Vec<u8>| {
        micros += 1_000;
        out.extend_from_slice(&u32::try_from(micros / 1_000_000).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&u32::try_from(micros % 1_000_000).unwrap_or(0).to_le_bytes());
        let len = u32::try_from(pkt.len()).unwrap_or(0);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&pkt);
    };
    for (i, ex) in exchanges.iter().take(MAX_EXCHANGES).enumerate() {
        let mut flow = Flow {
            sport: CLIENT_PORT_BASE + u16::try_from(i).unwrap_or(0),
            client_seq: 1_000,
            server_seq: 5_000,
        };
        push(&mut out, frame(&flow, Dir::ToServer, SYN, &[]));
        flow.client_seq += 1;
        push(&mut out, frame(&flow, Dir::ToClient, SYN | ACK, &[]));
        flow.server_seq += 1;
        push(&mut out, frame(&flow, Dir::ToServer, ACK, &[]));
        for chunk in ex.request.chunks(MSS) {
            push(&mut out, frame(&flow, Dir::ToServer, PSH | ACK, chunk));
            flow.client_seq = flow
                .client_seq
                .wrapping_add(u32::try_from(chunk.len()).unwrap_or(0));
            push(&mut out, frame(&flow, Dir::ToClient, ACK, &[]));
        }
        for chunk in ex.response.chunks(MSS) {
            push(&mut out, frame(&flow, Dir::ToClient, PSH | ACK, chunk));
            flow.server_seq = flow
                .server_seq
                .wrapping_add(u32::try_from(chunk.len()).unwrap_or(0));
            push(&mut out, frame(&flow, Dir::ToServer, ACK, &[]));
        }
        push(&mut out, frame(&flow, Dir::ToClient, FIN | ACK, &[]));
        flow.server_seq += 1;
        push(&mut out, frame(&flow, Dir::ToServer, FIN | ACK, &[]));
        flow.client_seq += 1;
        push(&mut out, frame(&flow, Dir::ToClient, ACK, &[]));
    }
    out
}

/// The exchange index an alert's client port belongs to.
#[must_use]
pub fn exchange_of_port(port: u16) -> Option<usize> {
    port.checked_sub(CLIENT_PORT_BASE).map(usize::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pkt {
        src_port: u16,
        payload: Vec<u8>,
        ip_ok: bool,
        tcp_ok: bool,
    }

    fn read(pcap: &[u8]) -> Vec<Pkt> {
        assert_eq!(&pcap[..4], &0xa1b2_c3d4u32.to_le_bytes());
        let mut pos = 24;
        let mut out = Vec::new();
        while pos < pcap.len() {
            let len =
                u32::from_le_bytes([pcap[pos + 8], pcap[pos + 9], pcap[pos + 10], pcap[pos + 11]])
                    as usize;
            let data = &pcap[pos + 16..pos + 16 + len];
            pos += 16 + len;
            let ip = &data[14..34];
            let tcp = &data[34..];
            let pseudo = [
                &ip[12..16],
                &ip[16..20],
                &[0, 6][..],
                &u16::try_from(tcp.len()).unwrap_or(0).to_be_bytes()[..],
            ]
            .concat();
            out.push(Pkt {
                src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
                payload: tcp[20..].to_vec(),
                ip_ok: checksum(&[ip]) == 0,
                tcp_ok: checksum(&[&pseudo, tcp]) == 0,
            });
        }
        out
    }

    #[test]
    fn each_exchange_is_one_session_whose_bytes_and_checksums_are_intact() {
        let big = vec![b'a'; 3_100];
        let req0 = b"GET /api/products/search?q=%27 HTTP/1.1\r\nHost: t\r\n\r\n";
        let resp0 = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom";
        let req1: Vec<u8> = [b"POST /x HTTP/1.1\r\nHost: t\r\n\r\n".as_slice(), &big].concat();
        let pcap = build_http_pcap(&[
            HttpBytes {
                request: req0,
                response: resp0,
            },
            HttpBytes {
                request: &req1,
                response: b"HTTP/1.1 200 OK\r\n\r\n",
            },
        ]);
        let pkts = read(&pcap);
        assert!(pkts.iter().all(|p| p.ip_ok && p.tcp_ok));
        let sent = |port: u16, client: bool| -> Vec<u8> {
            pkts.iter()
                .filter(|p| {
                    if client {
                        p.src_port == port
                    } else {
                        p.src_port == 80
                    }
                })
                .flat_map(|p| p.payload.clone())
                .collect()
        };
        assert_eq!(sent(CLIENT_PORT_BASE, true), req0);
        assert_eq!(sent(CLIENT_PORT_BASE + 1, true), req1);
        assert_eq!(exchange_of_port(CLIENT_PORT_BASE + 1), Some(1));
        assert_eq!(exchange_of_port(80), None);
    }
}
