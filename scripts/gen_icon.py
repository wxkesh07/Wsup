"""Generate WSUP desktop icons (pure-python PNG encoder, no Pillow needed).
Design: dark rounded square, cyan diamond + core dot (abstract key/qubit motif).
Outputs 32/128/256 PNGs and a multi-size .ico embedding PNGs."""
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "apps" / "desktop" / "src-tauri" / "icons"
OUT.mkdir(parents=True, exist_ok=True)

BG = (11, 14, 20)
DIAMOND = (91, 157, 255)
CORE = (230, 235, 245)


def render(size: int) -> bytes:
    rows = []
    c = (size - 1) / 2
    r_in = size * 0.16
    r_out = size * 0.34
    for y in range(size):
        row = bytearray()
        row.append(0)
        for x in range(size):
            # rounded-rect mask
            dx = max(r_in - x, x - (size - 1 - r_in), 0)
            dy = max(r_in - y, y - (size - 1 - r_in), 0)
            inside = dx == 0 and dy == 0 or (dx * dx + dy * dy) <= r_in * r_in or (x >= r_in and x < size - r_in) or (y >= r_in and y < size - r_in)
            if not inside:
                row += bytes((0, 0, 0, 0))
                continue
            d = max(abs(x - c), abs(y - c)) + 0.5 * min(abs(x - c), abs(y - c))
            if d < size * 0.07:
                px = CORE
            elif d < r_out:
                px = DIAMOND
            else:
                px = BG
            row += bytes((*px, 255))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw))
    png += chunk(b"IEND", b"")
    return png


sizes = {32: "32x32.png", 128: "128x128.png", 256: "128x128@2x.png"}
pngs = {}
for size, name in sizes.items():
    data = render(size)
    pngs[size] = data
    (OUT / name).write_bytes(data)
    print(name, len(data))

# ICO with PNG-compressed entries (32, 128, 256)
images = [(32, pngs[32]), (128, pngs[128]), (256, pngs[256])]
header = struct.pack("<HHH", 0, 1, len(images))
offset = 6 + 16 * len(images)
body = b""
entries = b""
for size, data in images:
    entries += struct.pack("<BBBBHHII", size if size < 256 else 0, size if size < 256 else 0, 0, 0, 1, 32, len(data), offset)
    body += data
    offset += len(data)
(OUT / "icon.ico").write_bytes(header + entries + body)
print("icon.ico", (OUT / "icon.ico").stat().st_size)
