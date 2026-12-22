"""Encodes a manifest tree into Android binary XML. Used ONLY to create inert test/demo APKs."""
import struct

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def build(tree: dict) -> bytes:
    """tree = {'tag':..., 'attrs': {'android:name': 'x', 'package': 'y', 'flag': True}, 'children': [...]}"""
    strings = []

    def sid(x: str) -> int:
        if x not in strings:
            strings.append(x)
        return strings.index(x)

    sid("android"); sid(ANDROID_NS)
    body = bytearray()
    body += struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, sid("android"), sid(ANDROID_NS))

    def emit(el):
        attrs = el.get("attrs", {})
        name_i = sid(el["tag"])
        enc = b""
        for k, v in attrs.items():
            ns = sid(ANDROID_NS) if k.startswith("android:") else 0xFFFFFFFF
            an = sid(k.split(":", 1)[-1])
            if isinstance(v, bool):
                enc += struct.pack("<IIIHBBI", ns, an, 0xFFFFFFFF, 8, 0, 0x12, 0xFFFFFFFF if v else 0)
            elif isinstance(v, int):
                enc += struct.pack("<IIIHBBI", ns, an, 0xFFFFFFFF, 8, 0, 0x10, v & 0xFFFFFFFF)
            else:
                si = sid(str(v))
                enc += struct.pack("<IIIHBBI", ns, an, si, 8, 0, 0x03, si)
        size = 36 + len(enc)
        body.extend(struct.pack("<HHIIIIIHHHHHH", 0x0102, 16, size, 1, 0xFFFFFFFF, 0xFFFFFFFF, name_i,
                                20, 20, len(attrs), 0, 0, 0))
        body.extend(enc)
        for c in el.get("children", []):
            emit(c)
        body.extend(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, name_i))

    emit(tree)
    body += struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, sid("android"), sid(ANDROID_NS))

    data = b"".join(struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00" for s in strings)
    offs, o = [], 0
    for s in strings:
        offs.append(o)
        o += 2 + len(s) * 2 + 2
    pad = (-len(data)) % 4
    data += b"\x00" * pad
    sstart = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 0x0001, 28, sstart + len(data), len(strings), 0, 0, sstart, 0)
    pool += b"".join(struct.pack("<I", x) for x in offs) + data
    out = pool + bytes(body)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(out)) + out
