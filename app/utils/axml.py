"""Minimal Android binary-XML (AXML) reader. Only reads bytes; validates every chunk size."""
import struct
from typing import List, Optional


class AxmlError(ValueError):
    pass


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _s32(b, o):
    return struct.unpack_from("<i", b, o)[0]


def _read_pool(b: bytes, off: int, size: int) -> List[str]:
    count, flags, sstart = _u32(b, off + 8), _u32(b, off + 16), _u32(b, off + 20)
    if count > 200000:
        raise AxmlError("String pool too large")
    utf8 = bool(flags & 0x100)
    offsets = [_u32(b, off + 28 + 4 * i) for i in range(count)]
    base, out = off + sstart, []
    for o in offsets:
        p = base + o
        if p >= off + size:
            raise AxmlError("Bad string offset")
        if utf8:
            n = b[p]; p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | b[p]; p += 1
            n2 = b[p]; p += 1
            if n2 & 0x80:
                n2 = ((n2 & 0x7F) << 8) | b[p]; p += 1
            out.append(b[p:p + n2].decode("utf-8", "replace"))
        else:
            n = _u16(b, p); p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | _u16(b, p); p += 2
            out.append(b[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def parse(data: bytes) -> dict:
    """Return the root element as {'tag','attrs','children'}."""
    if len(data) < 8 or _u16(data, 0) != 0x0003:
        raise AxmlError("Not a binary XML file")
    total = min(_u32(data, 4), len(data))
    pos, strings, stack, root = 8, [], [], None

    def s(i: int) -> Optional[str]:
        return strings[i] if 0 <= i < len(strings) else None

    while pos + 8 <= total:
        ctype, hsize, size = _u16(data, pos), _u16(data, pos + 2), _u32(data, pos + 4)
        if size < 8 or hsize < 8 or hsize > size or pos + size > len(data):
            raise AxmlError("Corrupt chunk size")
        if ctype == 0x0001:
            strings = _read_pool(data, pos, size)
        elif ctype == 0x0102:  # start element
            name_i = _s32(data, pos + 20)
            a_start, a_size, a_count = _u16(data, pos + 24), _u16(data, pos + 26), _u16(data, pos + 28)
            if a_count > 2000 or a_size < 20:
                raise AxmlError("Bad attribute table")
            attrs, ap = {}, pos + 16 + a_start
            for _ in range(a_count):
                if ap + 20 > pos + size:
                    raise AxmlError("Attribute out of range")
                an, raw, dtype, val = _s32(data, ap + 4), _s32(data, ap + 8), data[ap + 15], _u32(data, ap + 16)
                key = s(an) or f"attr_{an}"
                if dtype == 0x03:
                    v = s(val if raw == -1 else raw)
                elif dtype == 0x12:
                    v = val != 0
                elif dtype in (0x10, 0x11):
                    v = struct.unpack("<i", struct.pack("<I", val))[0]
                elif dtype == 0x01:
                    v = f"@0x{val:x}"
                else:
                    v = val
                attrs[key] = v
                ap += a_size
            el = {"tag": s(name_i) or "?", "attrs": attrs, "children": []}
            if stack:
                stack[-1]["children"].append(el)
            else:
                root = el
            stack.append(el)
        elif ctype == 0x0103:
            if stack:
                stack.pop()
        pos += size
    if root is None:
        raise AxmlError("No root element")
    return root


def summarise(root: dict) -> dict:
    """Pull the fields the analyser needs out of the manifest tree."""
    if root["tag"] != "manifest":
        raise AxmlError("Root element is not <manifest>")
    info = {"package": root["attrs"].get("package"), "version_name": root["attrs"].get("versionName"),
            "version_code": root["attrs"].get("versionCode"), "min_sdk": None, "target_sdk": None,
            "permissions": [], "application": {}, "components": {"activity": [], "service": [],
                                                                  "receiver": [], "provider": []}}
    for ch in root["children"]:
        t, a = ch["tag"], ch["attrs"]
        if t == "uses-permission":
            if a.get("name"):
                info["permissions"].append(a["name"])
        elif t == "uses-sdk":
            info["min_sdk"], info["target_sdk"] = a.get("minSdkVersion"), a.get("targetSdkVersion")
        elif t == "application":
            info["application"] = dict(a)
            for comp in ch["children"]:
                if comp["tag"] in info["components"]:
                    actions, cats = [], []
                    for f in comp["children"]:
                        if f["tag"] == "intent-filter":
                            for x in f["children"]:
                                if x["tag"] == "action":
                                    actions.append(x["attrs"].get("name"))
                                elif x["tag"] == "category":
                                    cats.append(x["attrs"].get("name"))
                    info["components"][comp["tag"]].append({
                        "name": comp["attrs"].get("name"), "exported": comp["attrs"].get("exported"),
                        "permission": comp["attrs"].get("permission"), "actions": actions,
                        "categories": cats})
    return info
