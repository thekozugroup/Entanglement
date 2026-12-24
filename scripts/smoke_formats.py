"""Just enough PNG and QR to check plugin output with the standard library.

The QR reader is written against ISO/IEC 18004 and shares no code with the
encoder under test. It reads versions 1 to 6 and does not correct errors: the
module matrix it gets is exact.
"""

import struct
import zlib


def png_encode(width, height, pixel):
    """An 8-bit RGBA PNG; `pixel(x, y)` returns four byte values."""

    def chunk(kind, data):
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    rows = b"".join(
        b"\0" + bytes(value for x in range(width) for value in pixel(x, y)) for y in range(height)
    )
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">2I5B", width, height, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def png_decode(data):
    """Return (width, height, pixel) of an 8-bit, non-interlaced RGB or RGBA
    PNG; `pixel(x, y)` returns four values (alpha 255 for RGB)."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    offset, idat, header = 8, b"", None
    while offset < len(data):
        (length,) = struct.unpack_from(">I", data, offset)
        kind, body = data[offset + 4 : offset + 8], data[offset + 8 : offset + 8 + length]
        (crc,) = struct.unpack_from(">I", data, offset + 8 + length)
        if crc != zlib.crc32(kind + body):
            raise ValueError(f"bad CRC in {kind!r}")
        if kind == b"IHDR":
            header = struct.unpack(">2I5B", body)
        elif kind == b"IDAT":
            idat += body
        offset += 12 + length
    width, height, depth, colour, _, _, interlace = header
    if depth != 8 or colour not in (2, 6) or interlace:
        raise ValueError(f"unsupported PNG: depth {depth}, colour type {colour}")
    bpp = 4 if colour == 6 else 3
    stride = width * bpp
    raw = zlib.decompress(idat)
    if len(raw) != (stride + 1) * height:
        raise ValueError("wrong amount of image data")
    previous, rows = bytearray(stride), []
    for y in range(height):
        kind = raw[y * (stride + 1)]
        row = bytearray(raw[y * (stride + 1) + 1 : (y + 1) * (stride + 1)])
        for i in range(stride):
            left = row[i - bpp] if i >= bpp else 0
            up = previous[i]
            corner = previous[i - bpp] if i >= bpp else 0
            if kind == 1:
                row[i] = (row[i] + left) & 255
            elif kind == 2:
                row[i] = (row[i] + up) & 255
            elif kind == 3:
                row[i] = (row[i] + (left + up) // 2) & 255
            elif kind == 4:
                guess = left + up - corner
                nearest = min((left, up, corner), key=lambda value: abs(guess - value))
                row[i] = (row[i] + nearest) & 255
            elif kind != 0:
                raise ValueError(f"unknown filter {kind}")
        rows.append(bytes(row))
        previous = row

    def pixel(x, y):
        value = rows[y][x * bpp : (x + 1) * bpp]
        return tuple(value) if bpp == 4 else (*value, 255)

    return width, height, pixel


# Data codewords per block, for versions 1 to 6 and each error correction level.
_BLOCKS = {
    "L": [[19], [34], [55], [80], [108], [68] * 2],
    "M": [[16], [28], [44], [32] * 2, [43] * 2, [27] * 4],
    "Q": [[13], [22], [17] * 2, [24] * 2, [15] * 2 + [16] * 2, [19] * 4],
    "H": [[9], [16], [13] * 2, [9] * 4, [11] * 2 + [12] * 2, [15] * 4],
}
_LEVELS = {0b01: "L", 0b00: "M", 0b11: "Q", 0b10: "H"}
_MASKS = (
    lambda i, j: (i + j) % 2,
    lambda i, j: i % 2,
    lambda i, j: j % 3,
    lambda i, j: (i + j) % 3,
    lambda i, j: (i // 2 + j // 3) % 2,
    lambda i, j: (i * j) % 2 + (i * j) % 3,
    lambda i, j: ((i * j) % 2 + (i * j) % 3) % 2,
    lambda i, j: ((i + j) % 2 + (i * j) % 3) % 2,
)
_ALPHANUMERIC = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


def _format_word(value):
    """The 15 bits of format information for a 5-bit value."""
    remainder = value << 10
    for bit in range(14, 9, -1):
        if remainder >> bit & 1:
            remainder ^= 0x537 << (bit - 10)
    return ((value << 10) | remainder) ^ 0x5412


def _check_patterns(matrix, size):
    """The finder and timing patterns a reader needs to find the symbol."""
    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        for i in range(7):
            for j in range(7):
                ring = max(abs(i - 3), abs(j - 3))
                if matrix[top + i][left + j] != ("0" if ring == 2 else "1"):
                    raise ValueError("finder pattern is wrong")
    for i in range(8, size - 8):
        want = "1" if i % 2 == 0 else "0"
        if matrix[6][i] != want or matrix[i][6] != want:
            raise ValueError("timing pattern is wrong")


def _is_function(size, i, j):
    finders = (i <= 8 and j <= 8) or (i <= 8 and j >= size - 8) or (i >= size - 8 and j <= 8)
    alignment = size >= 25 and abs(i - (size - 7)) <= 2 and abs(j - (size - 7)) <= 2
    return finders or alignment or i == 6 or j == 6


def qr_decode(matrix):
    """Read a QR symbol given as rows of '0' and '1' without a quiet zone and
    return (text, error correction level)."""
    size = len(matrix)
    version = (size - 17) // 4
    if size != 17 + 4 * version or not 1 <= version <= 6:
        raise ValueError(f"cannot read a symbol of {size} modules")
    if any(len(row) != size or set(row) - {"0", "1"} for row in matrix):
        raise ValueError("the matrix is not square or not binary")
    _check_patterns(matrix, size)

    # Format information, the copy around the top-left finder.
    places = [(8, j) for j in (0, 1, 2, 3, 4, 5, 7, 8)] + [(i, 8) for i in (7, 5, 4, 3, 2, 1, 0)]
    read = int("".join(matrix[i][j] for i, j in places), 2)
    values = [value for value in range(32) if _format_word(value) == read]
    if not values:
        raise ValueError("unreadable format information")
    level, mask = _LEVELS[values[0] >> 3], _MASKS[values[0] & 7]

    bits = []
    upward = True
    column = size - 1
    while column > 0:
        if column == 6:
            column -= 1
        for i in range(size - 1, -1, -1) if upward else range(size):
            for j in (column, column - 1):
                if not _is_function(size, i, j):
                    bits.append(int(matrix[i][j]) ^ (mask(i, j) == 0))
        upward = not upward
        column -= 2
    codewords = [int("".join(map(str, bits[i : i + 8])), 2) for i in range(0, len(bits) - 7, 8)]

    # Data codewords are interleaved across the blocks; longer blocks come last.
    lengths = _BLOCKS[level][version - 1]
    blocks = [[] for _ in lengths]
    stream = iter(codewords)
    for position in range(max(lengths)):
        for block, length in zip(blocks, lengths):
            if position < length:
                block.append(next(stream))
    data = "".join(f"{word:08b}" for block in blocks for word in block)

    offset = 0

    def take(count):
        nonlocal offset
        if offset + count > len(data):
            raise ValueError("the data ends inside a segment")
        offset += count
        return int(data[offset - count : offset], 2)

    text = bytearray()
    while len(data) - offset >= 4:
        mode = take(4)
        if mode == 0:
            break
        if mode == 1:
            left = take(10)
            while left:
                digits = min(left, 3)
                text += str(take((4, 7, 10)[digits - 1])).zfill(digits).encode()
                left -= digits
        elif mode == 2:
            left = take(9)
            while left >= 2:
                first, second = divmod(take(11), 45)
                text += (_ALPHANUMERIC[first] + _ALPHANUMERIC[second]).encode()
                left -= 2
            if left:
                text += _ALPHANUMERIC[take(6)].encode()
        elif mode == 4:
            text += bytes(take(8) for _ in range(take(8)))
        else:
            raise ValueError(f"unsupported segment mode {mode}")
    return text.decode("utf-8"), level
