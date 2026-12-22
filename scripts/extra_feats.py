import re
from urllib.parse import urlparse

def extra(u):
    try:
        p = urlparse(u)
        h = p.hostname or ""
        path = p.path or ""
        toks = [t for t in re.split(r"[.\-]", h) if t]
        vowels = sum(c in "aeiou" for c in h)
        segs = path.split("/")
        return [max([len(t) for t in toks] or [0]), len(toks), vowels / max(len(h), 1),
                sum(c.isupper() for c in u), u.count("%"), u.count("="), u.count("&"),
                path.count("."), int(bool(re.search(r"\.(php|exe|zip|apk|html?)$", path.lower()))),
                max([len(s) for s in segs] or [0])]
    except Exception:
        return [0] * 10