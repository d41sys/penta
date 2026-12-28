"""Write lab.pcap (HTTP, DNS, FTP, Modbus/TCP) and modbus.bin. Stdlib only."""
import base64
import struct
import sys

CLIENT, SERVER = bytes([10, 0, 2, 15]), bytes([10, 0, 2, 2])
PASSWORD = "not-a-real-password"


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(src, dst, proto, segment, checksum_at):
    pseudo = src + dst + struct.pack("!BBH", 0, proto, len(segment))
    value = checksum(pseudo + segment) or 0xFFFF
    segment = segment[:checksum_at] + struct.pack("!H", value) + segment[checksum_at + 2:]
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 1, 0x4000, 64, proto,
                         0, src, dst)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return bytes.fromhex("020000000002020000000001") + b"\x08\x00" + header + segment


def tcp_stream(sport, dport, messages):
    """A full TCP session; messages are (from_client, payload)."""
    seq = {True: 1000, False: 9000}

    def frame(from_client, flags, payload=b""):
        ports = (sport, dport) if from_client else (dport, sport)
        ack = seq[not from_client] if flags & 0x10 else 0
        segment = struct.pack("!HHIIBBHHH", *ports, seq[from_client], ack, 0x50, flags,
                              64240, 0, 0) + payload
        seq[from_client] += len(payload) + (1 if flags & 0x03 else 0)
        src, dst = (CLIENT, SERVER) if from_client else (SERVER, CLIENT)
        return ipv4(src, dst, 6, segment, 16)

    yield frame(True, 0x02)
    yield frame(False, 0x12)
    yield frame(True, 0x10)
    for from_client, payload in messages:
        yield frame(from_client, 0x18, payload)
        yield frame(not from_client, 0x10)
    yield frame(True, 0x11)
    yield frame(False, 0x11)
    yield frame(True, 0x10)


def dns_query():
    name = b"synthetic-record-0001.lab-data".hex()
    labels = [name[i:i + 30] for i in range(0, len(name), 30)] + ["exfil", "lab", "invalid"]
    qname = b"".join(bytes([len(x)]) + x.encode() for x in labels) + b"\0"
    dns = struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!2H", 16, 1)
    udp = struct.pack("!4H", 40053, 53, 8 + len(dns), 0) + dns
    return ipv4(CLIENT, SERVER, 17, udp, 6)


def modbus(tx, pdu):
    return struct.pack("!HHHB", tx, 0, len(pdu) + 1, 1) + pdu


WRITES = [
    modbus(1, struct.pack("!BHH", 0x05, 0x0001, 0xFF00)),
    modbus(2, struct.pack("!BHH", 0x06, 0x0010, 0x1234)),
    modbus(3, struct.pack("!BHHBB", 0x0F, 0x0000, 8, 1, 0xFF)),
    modbus(4, struct.pack("!BHHBHH", 0x10, 0x0020, 2, 4, 0xDEAD, 0xBEEF)),
]


def main(out_dir):
    basic = base64.b64encode(("labadmin:" + PASSWORD).encode()).decode()
    request = ("GET /lab/search?q=1%27%20UNION%20SELECT%20name,hash%20FROM%20users-- HTTP/1.1\r\n"
               "Host: shop.lab.invalid\r\nAuthorization: Basic " + basic + "\r\n\r\n").encode()
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n"
    frames = list(tcp_stream(40080, 80, [(True, request), (False, response)]))
    frames.append(dns_query())
    frames += tcp_stream(40021, 21, [
        (False, b"220 lab ftp\r\n"), (True, b"USER labuser\r\n"), (False, b"331 password\r\n"),
        (True, b"PASS " + PASSWORD.encode() + b"\r\n"), (False, b"230 ok\r\n")])
    # A write response echoes the request (FC 05/06) or its address and count.
    frames += tcp_stream(40502, 502, [(True, WRITES[0]), (False, WRITES[0]),
                                      (True, WRITES[1]), (False, WRITES[1])])
    pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, frame in enumerate(frames):
        pcap += struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame
    with open(out_dir + "/lab.pcap", "wb") as f:
        f.write(pcap)
    with open(out_dir + "/modbus.bin", "wb") as f:
        f.write(b"".join(WRITES))


if __name__ == "__main__":
    main(*sys.argv[1:])
