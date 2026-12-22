import difflib
import re

LEET1 = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s", "@": "a"})
LEET2 = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s", "@": "a"})
MIN_FUZZY = 5
RATIO = 0.85
BRANDS = ["sbi", "pnb", "hdfc", "hdfcbank", "icici", "icicibank", "axisbank", "kotak", "paytm", "phonepe",
          "gpay", "npci", "irctc", "uidai", "aadhaar", "epfo", "parivahan", "flipkart"]
OFFICIAL = ["sbi.co.in", "onlinesbi.sbi", "sbicard.com", "sbilife.in", "hdfcbank.com", "hdfclife.com",
            "hdfcsec.com", "icicibank.com", "icicidirect.com", "iciciprulife.com", "axisbank.com", "kotak.com",
            "pnbindia.in", "paytm.com", "paytmmall.com", "phonepe.com", "npci.org.in", "irctc.co.in",
            "uidai.gov.in", "epfindia.gov.in", "parivahan.gov.in", "flipkart.com", "gov.in", "nic.in"]


def _official(host):
    return any(host == d or host.endswith("." + d) for d in OFFICIAL)


def check_host(host):
    """Return ("lookalike", brand), ("brand", brand) or None."""
    host = (host or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or _official(host):
        return None
    tokens = [t for t in re.split(r"[^a-z0-9]+", host) if t]
    for t in tokens:
        if t in BRANDS:
            continue
        for v in {t.translate(LEET1), t.translate(LEET2)}:
            if v != t and v in BRANDS:
                return ("lookalike", v)
        if len(t) >= MIN_FUZZY:
            for b in BRANDS:
                if len(b) >= MIN_FUZZY and difflib.SequenceMatcher(None, t, b).ratio() >= RATIO:
                    return ("lookalike", b)
    for t in tokens:
        if t in BRANDS:
            return ("brand", t)
    return None
