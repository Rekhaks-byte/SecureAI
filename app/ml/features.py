"""URL lexical feature extractor. Pure standard library; never touches the network.
Used identically by the training script and the API (no train-serve skew)."""
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

KEYWORDS = ["login", "signin", "verify", "account", "update", "secure", "banking", "password",
            "confirm", "wallet", "suspend", "billing", "payment", "support", "refund", "recover"]
BRANDS = ["paypal", "google", "apple", "microsoft", "amazon", "facebook", "instagram", "netflix",
          "sbi", "hdfc", "icici", "paytm", "phonepe", "whatsapp", "flipkart", "gpay"]
SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "work", "rest",
                   "country", "support", "loan", "online", "site", "icu", "buzz", "cam"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
              "rb.gy", "shorturl.at", "tiny.cc"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}
SPECIAL = set("@?&=_%~#$!*+,;")

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "query_length", "num_dots", "num_subdomains",
    "num_special_chars", "num_digits", "digit_ratio", "hostname_digit_count", "num_hyphens",
    "hostname_hyphens", "has_at_symbol", "is_ip_host", "is_https", "suspicious_keyword_count",
    "url_entropy", "suspicious_tld", "is_shortener", "num_query_params", "path_depth", "has_port",
    "has_punycode", "brand_misuse", "double_slash_in_path",
]

FEATURE_LABELS = {
    "url_length": "Overall URL length", "hostname_length": "Hostname length",
    "path_length": "Path length", "query_length": "Query length", "num_dots": "Number of dots",
    "num_subdomains": "Number of subdomains", "num_special_chars": "Special characters",
    "num_digits": "Digits in URL", "digit_ratio": "Share of digits",
    "hostname_digit_count": "Digits in hostname", "num_hyphens": "Hyphens in URL",
    "hostname_hyphens": "Hyphens in hostname", "has_at_symbol": "Contains @ symbol",
    "is_ip_host": "IP address as host", "is_https": "Uses HTTPS",
    "suspicious_keyword_count": "Suspicious keywords (login, verify, ...)",
    "url_entropy": "Character entropy", "suspicious_tld": "Risky top-level domain",
    "is_shortener": "Link-shortening service", "num_query_params": "Query parameters",
    "path_depth": "Path depth", "has_port": "Explicit port", "has_punycode": "Punycode hostname",
    "brand_misuse": "Brand name used outside its own domain",
    "double_slash_in_path": "Double slash in path",
}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


import re as _re


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def extract_features(url: str) -> dict:
    https_flag = int(url.strip().lower().startswith("https://"))
    url = _re.sub(r"^[a-z][a-z0-9+.-]*://", "", url.strip(), flags=_re.I)
    url = _re.sub(r"^www\.", "", url, flags=_re.I)
    parts = urlsplit("//" + url)
    host = (parts.hostname or "").lower()
    path, query = parts.path or "", parts.query or ""
    low = url.lower()
    ip = _is_ip(host)
    reg = host if ip else registered_domain(host)
    reg_label = reg.split(".")[0]
    tld = host.rsplit(".", 1)[-1] if "." in host and not ip else ""
    if ip:
        subs = []
    else:
        n_reg = len(reg.split("."))
        subs = [s for s in host.split(".")[:-n_reg] if s and s != "www"]
    try:
        port = parts.port
    except ValueError:
        port = None
    digits = sum(ch.isdigit() for ch in url)
    f = {
        "url_length": len(url), "hostname_length": len(host), "path_length": len(path),
        "query_length": len(query), "num_dots": url.count("."), "num_subdomains": len(subs),
        "num_special_chars": sum(ch in SPECIAL for ch in url), "num_digits": digits,
        "digit_ratio": digits / max(1, len(url)),
        "hostname_digit_count": sum(ch.isdigit() for ch in host),
        "num_hyphens": url.count("-"), "hostname_hyphens": host.count("-"),
        "has_at_symbol": int("@" in url), "is_ip_host": int(ip),
        "is_https": https_flag,
        "suspicious_keyword_count": sum(k in low for k in KEYWORDS),
        "url_entropy": entropy(url), "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "is_shortener": int(host in SHORTENERS),
        "num_query_params": len([p for p in query.split("&") if p]),
        "path_depth": len([p for p in path.split("/") if p]), "has_port": int(port is not None),
        "has_punycode": int("xn--" in host),
        "brand_misuse": int(any(b in (host + path).lower() and b != reg_label for b in BRANDS)),
        "double_slash_in_path": int("//" in path),
    }
    return {k: f[k] for k in FEATURE_NAMES}


def feature_vector(url: str) -> list:
    f = extract_features(url)
    f["is_https"] = 0
    from app.ml.extra_feats import extra
    return [float(f[k]) for k in FEATURE_NAMES] + [float(v) for v in extra(url)]
