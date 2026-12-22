"""Writes a SYNTHETIC url,label dataset so the pipeline runs end to end.
Metrics on this data do NOT measure real-world accuracy. Use real data (see prepare_phiusiil.py)."""
import csv
import random
import string
from pathlib import Path

random.seed(42)
OUT = Path(__file__).resolve().parents[1] / "data" / "sample_synthetic_urls.csv"

LEGIT_DOMAINS = ["wikipedia.org", "github.com", "stackoverflow.com", "python.org", "mozilla.org",
                 "bbc.co.uk", "nytimes.com", "amazon.in", "flipkart.com", "irctc.co.in",
                 "nptel.ac.in", "vtu.ac.in", "kaggle.com", "medium.com", "docs.python.org",
                 "developer.android.com", "microsoft.com", "apple.com", "google.com", "linkedin.com",
                 "coursera.org", "udemy.com", "reddit.com", "youtube.com", "who.int", "gov.in"]
LEGIT_PATHS = ["", "/", "/about", "/docs/{w}", "/wiki/{w}", "/blog/{w}-{w2}", "/products/{w}",
               "/account/security", "/help/{w}", "/security/overview", "/search?q={w}", "/news/{n}",
               "/courses/{w}", "/login", "/user/{w}/settings", "/download/{w}"]
WORDS = ["python", "machine", "learning", "network", "design", "report", "history", "science",
         "android", "kotlin", "guide", "intro", "tutorial", "release", "notes", "privacy"]
BRANDS = ["paypal", "google", "apple", "microsoft", "amazon", "netflix", "sbi", "hdfc", "paytm", "icici"]
KW = ["login", "verify", "secure", "account", "update", "signin", "confirm", "banking", "wallet"]
TLDS = ["tk", "ml", "ga", "xyz", "top", "click", "online", "site", "icu", "buzz"]


def rnd(n, chars=string.ascii_lowercase + string.digits):
    return "".join(random.choice(chars) for _ in range(n))


def legit():
    d = random.choice(LEGIT_DOMAINS)
    host = ("www." + d) if random.random() < 0.5 else d
    p = random.choice(LEGIT_PATHS).format(w=random.choice(WORDS), w2=random.choice(WORDS),
                                          n=random.randint(1, 99999))
    scheme = "https" if random.random() < 0.93 else "http"
    return f"{scheme}://{host}{p}"


def phish():
    t = random.randint(0, 5)
    b, k1, k2, tld = random.choice(BRANDS), random.choice(KW), random.choice(KW), random.choice(TLDS)
    if t == 0:
        return f"http://{b}-{k1}.{k2}-{rnd(5)}.{tld}/{k1}.php?id={random.randint(1000, 99999)}"
    if t == 1:
        ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{random.choice(['bank','secure','wallet'])}/{k1}.php?u={rnd(6)}"
    if t == 2:
        return f"https://{b}.{k1}.{k2}-{random.choice(KW)}.{rnd(6)}.{tld}/{k2}"
    if t == 3:
        return f"http://{rnd(random.randint(8, 14))}.{tld}/{k1}/{rnd(10)}?token={rnd(16)}"
    if t == 4:
        return f"https://{b}.com@{rnd(7)}-{k1}.{tld}/{k2}"
    return f"http://{rnd(4)}{b}{random.randint(10, 99)}.{tld}/{k1}-{k2}/index.html"


def main():
    rows = {(legit(), "legitimate") for _ in range(3500)} | {(phish(), "phishing") for _ in range(3500)}
    seen, out = set(), []
    for u, l in rows:
        if u not in seen:
            seen.add(u)
            out.append((u, l))
    random.shuffle(out)
    OUT.parent.mkdir(exist_ok=True)
    with open(OUT, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label"])
        w.writerows(out)
    print(f"Wrote {len(out)} rows to {OUT}")


if __name__ == "__main__":
    main()
