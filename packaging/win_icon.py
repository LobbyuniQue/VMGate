"""Draw the console's three-stroke VMGate mark into a multi-resolution Windows icon."""
import struct
import zlib


def _chunk(name, data):
    return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))


def _png(n):
    data = bytearray()
    for y in range(n):
        data.append(0)
        for x in range(n):
            filled = ink = 0
            for sy in (.25, .75):
                v = (y+sy)*38/n
                for sx in (.25, .75):
                    u = (x+sx)*38/n
                    if max(0, abs(u-19)-9)**2 + max(0, abs(v-19)-9)**2 <= 100:
                        filled += 1
                        if ((11 <= v < 21 and abs(u-11.5-(v-16)*.36) < 2.05) or
                            (11 <= v < 27 and abs(u-19+(v-19)*.36) < 2.05) or
                            (11 <= v < 21 and abs(u-26.5+(v-16)*.36) < 2.05)):
                            ink += 1
            data.extend((a*(filled-ink) + b*ink)//max(filled, 1)
                        for a, b in zip((145,235,195), (16,58,49)))
            data.append(255*filled//4)
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">2I5B", n, n, 8, 6, 0, 0, 0))
            + _chunk(b"IDAT", zlib.compress(data, 9)) + _chunk(b"IEND", b""))


def icon():
    sizes = (16, 24, 32, 48, 64, 128, 256)
    body, directory = bytearray(), bytearray(struct.pack("<HHH", 0, 1, len(sizes)))
    for n in sizes:
        data = _png(n)
        directory.extend(struct.pack("<4B2H2I", n % 256, n % 256, 0, 0, 1, 32,
                                     len(data), 6 + 16*len(sizes) + len(body)))
        body.extend(data)
    return bytes(directory+body)
