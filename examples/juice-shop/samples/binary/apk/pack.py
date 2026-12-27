"""Encode AndroidManifest.xml as Android binary XML and zip it with classes.dex."""
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile

NS = "http://schemas.android.com/apk/res/android"
RES_IDS = {
    "label": 0x01010001,
    "name": 0x01010003,
    "debuggable": 0x0101000F,
    "exported": 0x01010010,
    "minSdkVersion": 0x0101020C,
    "versionCode": 0x0101021B,
    "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270,
    "allowBackup": 0x01010280,
    "usesCleartextTraffic": 0x010104EC,
}
NONE = 0xFFFFFFFF


def chunk(kind, header_size, body):
    return struct.pack("<HHI", kind, header_size, 8 + len(body)) + body


def encode(source):
    root = ET.parse(source).getroot()
    # Attribute names with a resource id must lead the string pool.
    strings = sorted(RES_IDS, key=RES_IDS.get)

    def index(text):
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    def node(element):
        attrs = []
        for key, value in element.attrib.items():
            android = key.startswith("{%s}" % NS)
            name = key.split("}")[-1]
            if value in ("true", "false"):
                raw, kind, data = NONE, 0x12, NONE if value == "true" else 0
            elif value.isdigit():
                raw, kind, data = NONE, 0x10, int(value)
            else:
                raw = data = index(value)
                kind = 0x03
            attrs.append((RES_IDS.get(name, NONE) if android else NONE,
                          struct.pack("<IIIHBBI", index(NS) if android else NONE,
                                      index(name), raw, 8, 0, kind, data)))
        attrs.sort(key=lambda a: a[0])
        tag = index(element.tag)
        start = struct.pack("<IIIIHHHHHH", 1, NONE, NONE, tag, 20, 20, len(attrs), 0, 0, 0)
        out = chunk(0x0102, 16, start + b"".join(a[1] for a in attrs))
        for child in element:
            out += node(child)
        return out + chunk(0x0103, 16, struct.pack("<IIII", 1, NONE, NONE, tag))

    namespace = struct.pack("<IIII", 1, NONE, index("android"), index(NS))
    body = chunk(0x0100, 16, namespace) + node(root) + chunk(0x0101, 16, namespace)

    offsets, data = [], b""
    for text in strings:
        offsets.append(len(data))
        data += struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\0\0"
    data += b"\0" * (-len(data) % 4)
    pool = struct.pack("<IIIII", len(strings), 0, 0, 28 + 4 * len(strings), 0)
    pool += struct.pack("<%dI" % len(offsets), *offsets) + data
    ids = [RES_IDS[n] for n in sorted(RES_IDS, key=RES_IDS.get)]
    res_map = struct.pack("<%dI" % len(ids), *ids)
    return chunk(0x0003, 8, chunk(0x0001, 28, pool) + chunk(0x0180, 8, res_map) + body)


def main(source, dex, apk, axml_out):
    axml = encode(source)
    with open(axml_out, "wb") as out:
        out.write(axml)
    with open(dex, "rb") as f:
        dex_bytes = f.read()
    with zipfile.ZipFile(apk, "w") as z:
        for name, data in (("AndroidManifest.xml", axml), ("classes.dex", dex_bytes)):
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)


if __name__ == "__main__":
    main(*sys.argv[1:])
