from app.ml.features import extract_features, feature_vector
from app.ml.model_store import store
from app.security.validators import validate_url
from app.services import risk_engine as re_

RULES = [  # (id, label, weight, predicate)
    ("ip_host", "IP address used as host", 25, lambda f: f["is_ip_host"]),
    ("at_symbol", "Contains @ symbol", 20, lambda f: f["has_at_symbol"]),
    ("brand_misuse", "Brand name outside its own domain", 20, lambda f: f["brand_misuse"]),
    ("punycode", "Punycode (xn--) hostname", 15, lambda f: f["has_punycode"]),
    ("many_keywords", "Several credential keywords", 15, lambda f: f["suspicious_keyword_count"] >= 2),
    ("many_subdomains", "Excessive subdomains", 15, lambda f: f["num_subdomains"] >= 3),
    ("risky_tld", "Risky top-level domain", 12, lambda f: f["suspicious_tld"]),
    ("shortener", "Link-shortening service", 10, lambda f: f["is_shortener"]),
    ("many_hyphens", "Many hyphens in hostname", 10, lambda f: f["hostname_hyphens"] >= 2),
    ("no_https", "Not using HTTPS", 8, lambda f: not f["is_https"]),
    ("long_url", "Very long URL", 8, lambda f: f["url_length"] >= 100),
    ("host_digits", "Digits in hostname", 8, lambda f: f["hostname_digit_count"] >= 4),
    ("one_keyword", "One credential keyword", 6, lambda f: f["suspicious_keyword_count"] == 1),
    ("two_subdomains", "Two subdomains", 6, lambda f: f["num_subdomains"] == 2),
    ("high_entropy", "High character entropy", 6, lambda f: f["url_entropy"] > 4.6),
    ("double_slash", "Double slash in path", 5, lambda f: f["double_slash_in_path"]),
]

RECS = {
    re_.SAFE: ["No strong warning signs, but stay careful with links you did not expect."],
    re_.SUSPICIOUS: ["Be careful: verify the sender before opening.", "Type the official website address yourself."],
    re_.HIGH: ["Do not enter passwords, OTPs or card details.", "Do not open this link."],
    re_.CRITICAL: ["Do not open this link.", "Never enter passwords, OTPs or card details here.",
                   "Report it to the sender's official support or cybercrime.gov.in."],
}


def rule_scan(f: dict):
    hits = [{"id": i, "label": l, "weight": w} for i, l, w, p in RULES if p(f)]
    return min(100, sum(h["weight"] for h in hits)), hits


def _scan_core(raw: str) -> dict:
    v = validate_url(raw)
    url = v["url"]
    f = extract_features(url)
    vec = feature_vector(url)
    rscore, hits = rule_scan(f)
    prob = store.predict_proba(vec)
    score, cap = re_.combine_url_score(prob, rscore, len(hits))
    # MODEL-ONLY CAP: the model alone cannot make a link look dangerous
    if prob is not None and rscore == 0 and score > 29:
        score = 29
        cap = 'Score limited: the link shows no warning signs of its own; only the model flagged it.'
    level = re_.level_for(score)
    prediction = "PHISHING" if level in (re_.HIGH, re_.CRITICAL) else \
        "SUSPICIOUS" if level == re_.SUSPICIOUS else "LEGITIMATE"
    reasons = [h["label"] for h in sorted(hits, key=lambda h: -h["weight"])[:5]]
    if prob is not None and prob >= 0.5:
        reasons.append(f"Machine-learning model estimates {prob:.0%} phishing probability")
    if v["scheme_assumed"]:
        reasons.append("No scheme given: https was assumed")
    if cap:
        reasons.append(cap)
    return {
        "scan_type": "url", "target": url, "prediction": prediction, "risk_score": score,
        "risk_level": level, "confidence": round(prob, 4) if prob is not None else None,
        "analysis_method": "ML_CLASSIFICATION + RULES" if prob is not None else "RULES_ONLY",
        "reasons": reasons or ["No suspicious indicators found"], "indicators": hits,
        "explanation": store.explain(vec), "recommendations": RECS[level],
        "metadata": {"rule_score": rscore, "model_probability": prob, "scheme_assumed": v["scheme_assumed"],
                     "capped": bool(cap), "model_loaded": store.available,
                     "synthetic_model": store.meta.get("is_synthetic") if store.available else None,
                     "features": f},
    }


from urllib.parse import urlparse

TRUSTED = {
    "google.com", "youtube.com", "wikipedia.org", "microsoft.com", "apple.com", "amazon.in", "amazon.com",
    "flipkart.com", "github.com", "python.org", "whatsapp.com", "facebook.com", "instagram.com", "linkedin.com",
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com", "npci.org.in",
    "paytm.com", "phonepe.com", "irctc.co.in", "gov.in", "nic.in",
}


def _is_trusted(host: str) -> bool:
    if not host or "xn--" in host:
        return False
    return any(host == d or host.endswith("." + d) for d in TRUSTED)


from app.services.lookalike import check_host


def _apply_lookalike(r, host):
    hit = check_host(host)
    if not hit:
        return
    kind, brand = hit
    floor = 70 if kind == "lookalike" else (60 if r["indicators"] else 0)
    if kind == "lookalike":
        label = "Looks like a fake copy of the " + brand.upper() + " name"
    else:
        label = "Uses the name " + brand.upper() + " but is not its official website"
    r["reasons"] = [label] + [x for x in r["reasons"] if x != "No suspicious indicators found"]
    r["indicators"].append({"id": "indian_brand", "label": label, "weight": floor})
    r["metadata"]["brand_check"] = {"kind": kind, "brand": brand}
    if floor and r["risk_score"] < floor:
        lv = re_.level_for(floor)
        r["risk_score"], r["risk_level"] = floor, lv
        r["prediction"] = "PHISHING" if lv in (re_.HIGH, re_.CRITICAL) else "SUSPICIOUS"
        r["recommendations"] = RECS[lv]


def scan_url(raw: str) -> dict:
    r = _scan_core(raw)
    host = (urlparse(r["target"]).hostname or "").lower()
    if _is_trusted(host):
        sc = min(r["risk_score"], 10)
        lv = re_.level_for(sc)
        r["risk_score"], r["risk_level"] = sc, lv
        r["prediction"] = "LEGITIMATE"
        r["reasons"] = ["Well-known website on the trusted list"]
        r["recommendations"] = RECS[lv]
        r["metadata"]["trusted_domain"] = True
    else:
        _apply_lookalike(r, host)
    return r
