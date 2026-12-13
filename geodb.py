"""Pinned DB-IP December 2026 country table. No network or alternate data sources.

A release stores the starts of every non-overlapping, gap-free range in
byte planes, plus a palette of countries. The original CSV stays in Git.
The canonical uncompressed bytes are pinned independently of zlib version.
"""
from bisect import bisect_left, bisect_right
import csv
import hashlib
from pathlib import Path
import socket
import sys
import zlib

CSV_SHA = "e6737dffa9fa0b5586ae25ccfebfd8fcc3d81bcc85e842735d414495a1c50fa0"
RAW_SHA = "f0dc858d16d6a1571b9fe2311501d2a2ef5ad03e94b11e34dbf80bdbd7ab432a"
V4_COUNT, V6_COUNT, CODES = 366769, 344474, 251
MAGIC = b"VMGEO1"
RAW_BYTES = len(MAGIC) + CODES * 2 + V4_COUNT * 5 + V6_COUNT * 17


def path_for(root):
    packed = Path(root) / "data" / "country.vmg"
    return packed if packed.exists() else packed.with_suffix(".csv")


def _planes(rows, width):
    return b"".join(rows[i::width] for i in range(width))


def _compile(path):
    palette = {}
    # Byte planes compress common prefixes and the long zero runs in IPv6.
    starts, codes = {4: bytearray(), 6: bytearray()}, {4:bytearray(), 6:bytearray()}
    next_ip = {4:0, 6:0}
    with Path(path).open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != CSV_SHA:
            raise ValueError("Incorrect source country database.")
        source.seek(0)
        for left, right, country in csv.reader(line.decode("ascii") for line in source):
            family = 6 if ":" in left else 4
            af = socket.AF_INET6 if family == 6 else socket.AF_INET
            raw = socket.inet_pton(af, left)
            end = int.from_bytes(socket.inet_pton(af, right), "big")
            if (int.from_bytes(raw, "big") != next_ip[family] or end < next_ip[family] or
                    len(country) != 2 or not country.isalpha() or not country.isupper()):
                raise ValueError("Invalid country code, range, gap or overlap.")
            next_ip[family] = end + 1
            starts[family].extend(raw)
            codes[family].append(palette.setdefault(country, len(palette)))
    if (next_ip != {4:1 << 32, 6:1 << 128} or len(palette) != CODES or
            len(codes[4]) != V4_COUNT or len(codes[6]) != V6_COUNT):
        raise ValueError("Incomplete country source.")
    return b"".join([MAGIC, "".join(palette).encode("ascii"), _planes(starts[4], 4),
                     codes[4], _planes(starts[6], 16), codes[6]])


def _validate(raw):
    if len(raw) != RAW_BYTES or hashlib.sha256(raw).hexdigest() != RAW_SHA:
        raise ValueError("Invalid country table digest.")
    return raw


def compile_csv(path):
    return zlib.compress(_validate(_compile(path)), 9)


def unpack(path):
    with Path(path).open("rb") as f:
        encoded = f.read(RAW_BYTES + 1)
    if len(encoded) > RAW_BYTES:
        raise ValueError("Country database too large.")
    decoder = zlib.decompressobj()
    try:
        raw = decoder.decompress(encoded, RAW_BYTES + 1)
    except zlib.error as exc:
        raise ValueError("Corrupt country database.") from exc
    if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError("Invalid country database framing.")
    return _validate(raw)


def verified(path):
    try:
        if path.suffix == ".vmg":
            unpack(path)
            return True
        with path.open("rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest() == CSV_SHA
    except (OSError, ValueError):
        return False


def _starts(raw, pos, count, width):
    data = bytearray(count * width)
    for i in range(width):
        # All input is network byte order. Rebuild native unsigned integers.
        dst = width - i - 1 if sys.byteorder == "little" else i
        data[dst::width] = raw[pos:pos + count]
        pos += count
    return memoryview(data).cast('I' if width == 4 else 'Q')


class Index:
    def __init__(self, raw):
        pos = len(MAGIC)
        self.palette = tuple(raw[i:i+2].decode("ascii") for i in range(pos, pos+CODES*2, 2))
        self.country_codes = frozenset(self.palette)
        pos += CODES * 2
        self.v4 = _starts(raw, pos, V4_COUNT, 4)
        pos += V4_COUNT*4
        self.codes4 = raw[pos:pos + V4_COUNT]
        pos += V4_COUNT
        self.high = _starts(raw, pos, V6_COUNT, 8)
        pos += 8*V6_COUNT
        self.low = _starts(raw, pos, V6_COUNT, 8)
        pos += 8*V6_COUNT
        self.codes6 = raw[pos:]

    def lookup(self, addr):
        value = int(addr)
        if addr.version == 4:
            return self.palette[self.codes4[bisect_right(self.v4, value) - 1]]
        high, low = value >> 64, value & ((1 << 64) - 1)
        end = bisect_right(self.high, high)
        if self.high[end - 1] == high and self.low[end - 1] > low:
            begin = bisect_left(self.high, high, 0, end)
            end = bisect_right(self.low, low, begin, end)
        return self.palette[self.codes6[end - 1]]
