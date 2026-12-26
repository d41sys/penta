"""uImage header + gzip'd "kernel", padded to 64 KiB, then the SquashFS root."""
import gzip
import struct
import sys
import zlib


def main(squashfs, out):
    kernel = gzip.compress(b"Penta lab kernel placeholder. telnetd enabled.\n" * 64, mtime=0)
    fields = [0x27051956, 0, 0, len(kernel), 0x80000000, 0x80000000, zlib.crc32(kernel),
              5, 2, 2, 1, b"penta-lab-firmware"]
    fields[1] = zlib.crc32(struct.pack(">7I4B32s", *fields))
    image = struct.pack(">7I4B32s", *fields) + kernel
    image += b"\xff" * (-len(image) % 0x10000)
    with open(squashfs, "rb") as f:
        image += f.read()
    with open(out, "wb") as f:
        f.write(image)


if __name__ == "__main__":
    main(*sys.argv[1:])
