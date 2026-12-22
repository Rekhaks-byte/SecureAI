"""Tiny DER reader: finds the first X.509 certificate inside a PKCS#7 signature block."""
from datetime import datetime
from typing import List, Optional

OIDS = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.7": "L", "2.5.4.8": "ST"}


class Node:
    def __init__(self, tag, content, children):
        self.tag, self.content, self.children = tag, content, children


def _parse(b: bytes, depth=0) -> List[Node]:
    out, i = [], 0
    while i + 2 <= len(b):
        tag, ln = b[i], b[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7F
            if n == 0 or n > 4 or i + n > len(b):
                break
            ln = int.from_bytes(b[i:i + n], "big")
            i += n
        if i + ln > len(b):
            break
        content = b[i:i + ln]
        kids = []
        if (tag & 0x20) and depth < 12:
            kids = _parse(content, depth + 1)
        out.append(Node(tag, content, kids))
        i += ln
    return out


def _oid(c: bytes) -> str:
    parts = [c[0] // 40, c[0] % 40]
    v = 0
    for x in c[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def _name(n: Node) -> str:
    items = []
    for rdn in n.children:
        for atv in rdn.children:
            if len(atv.children) == 2:
                items.append(f"{OIDS.get(_oid(atv.children[0].content), 'OID')}="
                             f"{atv.children[1].content.decode('utf-8', 'replace')}")
    return ", ".join(items)


def _time(n: Node) -> Optional[str]:
    t = n.content.decode("ascii", "ignore")
    try:
        if n.tag == 0x17:
            return datetime.strptime(t, "%y%m%d%H%M%SZ").strftime("%Y-%m-%d")
        return datetime.strptime(t, "%Y%m%d%H%M%SZ").strftime("%Y-%m-%d")
    except ValueError:
        return None


def _find_cert(nodes: List[Node]) -> Optional[Node]:
    for n in nodes:
        if n.tag == 0x30 and len(n.children) == 3 and n.children[0].tag == 0x30 and n.children[2].tag == 0x03:
            tbs = [c for c in n.children[0].children]
            if any(c.tag == 0x30 and len(c.children) == 2 and c.children[0].tag in (0x17, 0x18) for c in tbs):
                return n
        r = _find_cert(n.children)
        if r:
            return r
    return None


def parse_certificate(blob: bytes) -> Optional[dict]:
    try:
        cert = _find_cert(_parse(blob))
        if not cert:
            return None
        kids = cert.children[0].children
        if kids and kids[0].tag == 0xA0:
            kids = kids[1:]
        # serial, sigalg, issuer, validity, subject
        issuer, validity, subject = kids[2], kids[3], kids[4]
        sub, iss = _name(subject), _name(issuer)
        return {"subject": sub, "issuer": iss, "not_before": _time(validity.children[0]),
                "not_after": _time(validity.children[1]), "self_signed": sub == iss,
                "debug_certificate": "android debug" in sub.lower()}
    except Exception:
        return None
