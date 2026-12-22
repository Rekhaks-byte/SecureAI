import re
from urllib.parse import urlparse

from app.security.validators import InvalidInput
from app.services import risk_engine as re_
from app.services.url_service import RECS, scan_url

FL = re.I | re.S
LINK_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
TLDS = "com|in|net|org|io|ly|tk|xyz|top|info|biz|online|site|club|link|live|shop|app|cc|gl|gd|page|click|vip|icu|cyou|ga|ml|cf|gq|ws|store|fun|cloud|pw|co"
BARE_RE = re.compile(r"(?<![@\w.-])(?:[a-z0-9-]+\.)+(?:" + TLDS + r")\b(?:/[^\s<>\"']*)?", re.I)
EVASION_RE = re.compile(r"\b(?:[A-Za-z]+[01][A-Za-z]+|[A-Za-z]{2,}[01])\b")
SHORTENERS = {"bit.ly", "cutt.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy", "shorturl.at",
              "ow.ly", "buff.ly", "tiny.cc", "rebrand.ly", "t.ly", "bitly.com", "s.id", "v.gd", "lnkd.in"}
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})

GROUPS = {
    "urgency": (15, r"urgent|immediately|within \d+ ?(hours|hrs|minutes)|last chance|expires? (today|soon)|act now|suspended|blocked|hurry"),
    "credentials": (25, r"\botp\b|password|\bpin\b|cvv|card number|net ?banking|kyc|aadhaar|verify your (account|identity)"),
    "money_lure": (20, r"you (have )?won|lottery|prize|reward|cashback|refund|free gift|claim (your|now)"
                       r"|credited.{0,60}(withdraw|redeem|claim)|withdraw (now|direct|today|it)|redeem|congrats|congratulations"
                       r"|loan.{0,40}approved|approved.{0,40}loan|pre-?approved|(zero|no) documents?|instant (loan|cash)"),
    "impersonation": (15, r"\bbank\b|\bsbi\b|\bhdfc\b|\bicici\b|paytm|income tax|customs|courier|\bcbi\b|police|support team"),
    "call_to_action": (10, r"click|tap|login|log in|update now|call now|download|install"),
    "job_lure": (15, r"internship|hiring|vacanc|job offer|part[- ]?time|work from home|registration fee|training fee|earn (up to )?(rs|inr)|per (day|week)"),
    "chat_move": (15, r"whats ?app|telegram|reply (with )?[\"']?hi\b"),
    "upi_trick": (35, r"enter (your |the )?(upi )?pin|pin to receive|collect request|approve (the |this )?(collect )?request|to receive (the )?(money|payment|refund|cashback)"),
    "pressure": (10, r"\bfast\b|many users|limited (time|slots?|seats|period)|valid time|today only|don'?t miss|last date"),
}
GROUPS["investment_lure"] = (20, r"guaranteed (returns?|profit)|double your money|trading tips|stock tips|crypto (signal|investment)|daily profit|invest(ing)? (now|today)")
GROUPS["challan_lure"] = (20, r"e-?challan|traffic (challan|fine)|\brto\b|parivahan|vehicle (challan|fine)")
LABELS = {
    "money_lure": "Wording: money, loan or reward lure",
    "job_lure": "Wording: job or internship offer",
    "chat_move": "Wording: asks you to move to WhatsApp or Telegram",
    "upi_trick": "Wording: asks for your UPI PIN or a request approval to receive money",
    "pressure": "Wording: time or crowd pressure",
}
LABELS["investment_lure"] = "Wording: investment or trading promise"
LABELS["challan_lure"] = "Wording: traffic challan or RTO notice"
CC = "cybercrime" + ".gov.in"
COMMON = ["If money was lost, call 1930 at once and report on " + CC + ".",
          "Report the number or message on Chakshu (Sanchar Saathi portal)."]
SCAM_STEPS = {
    "Bank or KYC scam": ["Do not click the link or share OTP, PIN, CVV or Aadhaar details.",
                         "Banks never ask for these by message. Call the number printed on your card or passbook."] + COMMON,
    "UPI or payment request scam": ["Delete the request without approving it. Block the sender."] + COMMON,
    "Fake job or internship scam": ["Do not pay a registration or training fee.",
                                    "Check the company on its official website, typed by you, before replying."] + COMMON,
    "Fake loan scam": ["Do not pay any fee before a loan is paid out.",
                       "Take loans only from lenders listed on the RBI website, and do not install loan apps from links."] + COMMON,
    "Fake officer or courier scam": ["Police, CBI or customs never arrest anyone over a call or video call and never ask for money.",
                                     "Hang up, do not stay on the video call, and do not transfer money."] + COMMON,
    "Prize, refund or reward scam": ["You cannot win a prize you did not enter. Do not pay a fee to claim it.",
                                     "Do not click the link or share bank details."] + COMMON,
    "Fake traffic challan (RTO) scam": ["Do not click the link or pay through it.",
                                        "Check any challan only on the official Parivahan website, typed by you."] + COMMON,
    "Investment scam": ["No one can guarantee profit. Do not send money to a stranger or a group.",
                        "Invest only through SEBI-registered brokers and apps."] + COMMON,
}


UPI_TIPS = ["Your UPI PIN is only for SENDING money. Never enter it to receive money.", "Decline any collect request you did not expect. Do not approve it.", "If you already approved or entered your PIN, call 1930 and your bank immediately."]
LURES = {"upi_trick", "money_lure", "credentials", "job_lure", "impersonation", "urgency", "pressure"}
LURES |= {"investment_lure", "challan_lure"}
RISKY_TLDS = {"tk", "xyz", "top", "click", "vip", "icu", "cyou", "ga", "ml", "cf", "gq", "ws", "fun", "pw", "site", "online", "club", "link", "shop", "cc"}


# Extra scam wording. Weights are own choices, not measured (patch_msgwords).
GROUPS["arrest_threat"] = (35, r"digital arrest|under arrest|you will be arrested|arrest warrant|money laundering|(do not|don'?t) tell (anyone|your family)|stay on (the )?(video )?(call|line)")
GROUPS["utility_threat"] = (25, r"(electricity|power|gas|water) (connection|supply|service).{0,40}(cut|disconnect|discontinu|terminat)|unpaid (electricity |power )?bill")
GROUPS["otp_ask"] = (20, r"(?<!never )(?<!not )(?<!n't )\b(share|send|tell|give|read out)\b (the |this |your |that )?otp\b")
GROUPS["send_back"] = (30, r"(accidentally|mistakenly|by mistake).{0,40}(sent|transferred|paid)|(sent|transferred).{0,30}(by mistake|wrong number)|(send|return|transfer|refund) (it|the money|the amount|that) back|please (return|refund) (the )?(money|amount)")
LABELS["arrest_threat"] = "Wording: arrest threat or order to stay on the call"
LABELS["utility_threat"] = "Wording: threat to cut electricity or other service"
LABELS["otp_ask"] = "Wording: asks you to share an OTP"
LABELS["send_back"] = "Wording: says money was sent by mistake and asks for it back"
LURES = LURES | {"arrest_threat", "utility_threat", "otp_ask", "send_back"}


def mask_digits(text: str) -> str:
    return re.sub(r"\d{4,}", lambda m: "*" * len(m.group()), text)


def normalize(text: str) -> str:
    def fix(m):
        w = m.group(0)
        return w.translate(LEET) if re.search(r"[A-Za-z]", w) else w
    return re.sub(r"\S+", fix, text).lower()


def host_path(link: str):
    p = urlparse(link if "://" in link else "http://" + link)
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host, (p.path or "") + (("?" + p.query) if p.query else "")


def is_short(host: str, path: str) -> bool:
    return host in SHORTENERS or (len(host) <= 7 and len(path.strip("/")) >= 5)


def _highlights(text, hit_groups):
    out, seen = [], set()
    for g in hit_groups:
        item = GROUPS.get(g["id"])
        if not item:
            continue
        for m in re.finditer(item[1], text, FL):
            w = m.group().strip()
            if w and len(w) <= 40 and w.lower() not in seen:
                seen.add(w.lower())
                out.append({"text": w, "group": g["id"]})
    return out[:30]


def _scam_type(text, hit_groups, otp_notice):
    names = {g["id"] for g in hit_groups}
    if otp_notice or not names:
        return None
    if "upi_trick" in names:
        return "UPI or payment request scam"
    if "challan_lure" in names:
        return "Fake traffic challan (RTO) scam"
    if "investment_lure" in names:
        return "Investment scam"
    if "job_lure" in names:
        return "Fake job or internship scam"
    if re.search(r"loan|instant cash|pre-?approved", text, FL):
        return "Fake loan scam"
    if re.search(r"customs|\bcbi\b|police|income tax|courier", text, FL):
        return "Fake officer or courier scam"
    if "credentials" in names or "impersonation" in names:
        return "Bank or KYC scam"
    if "money_lure" in names:
        return "Prize, refund or reward scam"
    if "short_link" in names:
        return "Suspicious hidden link"
    return "Suspicious message"


def _add_steps(res):
    steps = SCAM_STEPS.get(res.get("scam_type"))
    if steps:
        res["recommendations"] = list(res["recommendations"]) + steps
        res["what_to_do"] = steps


def scan_message(text: str) -> dict:
    text = (text or "").strip()
    if not text:
        raise InvalidInput("Message is empty.")
    if len(text) > 5000:
        raise InvalidInput("Message is too long (5,000 characters max).")
    norm = normalize(text)
    hit_groups = []
    for name, (w, pat) in GROUPS.items():
        if re.search(pat, text, FL) or re.search(pat, norm, FL):
            hit_groups.append({"id": name, "label": LABELS.get(name, f"Wording: {name.replace('_', ' ')}"), "weight": w})
    plain = LINK_RE.sub(" ", text)
    clean = BARE_RE.sub(" ", plain)
    if len(EVASION_RE.findall(clean)) >= 2:
        hit_groups.append({"id": "evasion", "label": "Letters swapped with digits to dodge filters", "weight": 20})
    full = [l.rstrip(".,);") for l in dict.fromkeys(LINK_RE.findall(text))]
    bare = [b.rstrip(".,);!?:") for b in dict.fromkeys(BARE_RE.findall(plain))]
    links = (full + ["http://" + b for b in bare])[:5]
    short = any(is_short(*host_path(l)) for l in links)
    risky = any((host_path(l)[0] or "").rsplit(".", 1)[-1] in RISKY_TLDS for l in links)
    names = {g["id"] for g in hit_groups}
    if short:
        hit_groups.append({"id": "short_link", "label": "Shortened or very short link hides the real website", "weight": 25})
        if names & LURES:
            hit_groups.append({"id": "lure_short_link", "label": "Lure wording together with a hidden link", "weight": 20})
    if risky and (names & LURES):
        hit_groups.append({"id": "lure_risky_link", "label": "Lure wording together with a link on a cheap, risky address type", "weight": 25})
    if "job_lure" in names and "chat_move" in names:
        hit_groups.append({"id": "job_chat", "label": "Job or internship offer that moves you to a chat app", "weight": 15})
    text_score = min(100, sum(g["weight"] for g in hit_groups))
    link_results = []
    for l in links:
        try:
            link_results.append(scan_url(l.rstrip(".,);")))
        except Exception:
            pass
    unverified = short or risky or bool(bare)
    if link_results:
        top = max(link_results, key=lambda r: r["risk_score"])
        blend = 0.65 * top["risk_score"] + 0.35 * text_score
        raw = re_.clamp(max(blend, text_score) if unverified else blend)
        signals = len(hit_groups) + len(top["indicators"]) + (1 if (top["confidence"] or 0) >= 0.5 else 0)
    else:
        raw, signals = min(text_score, 59), len(hit_groups)
    score, cap = re_.apply_corroboration(raw, signals)
    if not link_results:
        score = min(score, 59)
    otp_notice = False
    if (not links and re.search(r"\botp\b", text, FL) and re.search(r"(do not|don'?t|never) share", text, FL)
            and {g["id"] for g in hit_groups} <= {"credentials", "call_to_action", "impersonation"}):
        score, otp_notice = 10, True
    level = re_.level_for(score)
    reasons = [g["label"] for g in hit_groups]
    if otp_notice:
        reasons = ["Looks like a genuine OTP notice. Never tell your OTP to anyone."]
    if link_results:
        reasons.append(f"Worst link scored {top['risk_score']} ({top['risk_level']})" if top['risk_level'] == level else (f"The link in this message looks safe (score {top['risk_score']}); the warning comes from the wording" if top['risk_level'] == "SAFE" else f"Worst link scored {top['risk_score']} ({top['risk_level']}); the overall result also counts the wording"))
    if cap:
        reasons.append(cap)
    result = {
        "scan_type": "message", "target": mask_digits(text)[:120], "prediction":
            "PHISHING" if level in (re_.HIGH, re_.CRITICAL) else "SUSPICIOUS" if level == re_.SUSPICIOUS else "LEGITIMATE",
        "risk_score": score, "risk_level": level, "confidence": None,
        "analysis_method": "TEXT_RULES + URL_PIPELINE" if link_results else "TEXT_RULES",
        "reasons": reasons or ["No suspicious wording or links found"], "indicators": hit_groups,
        "explanation": None, "recommendations": ((UPI_TIPS + list(RECS[level])) if (level in (re_.SUSPICIOUS, re_.HIGH, re_.CRITICAL) and any(g["id"] == "upi_trick" for g in hit_groups)) else RECS[level]), "scam_type": (_scam_type(text, hit_groups, otp_notice) if level in (re_.HIGH, re_.CRITICAL, re_.SUSPICIOUS) else None), "highlights": (_highlights(text, hit_groups) if level in (re_.SUSPICIOUS, re_.HIGH, re_.CRITICAL) else []),
        "metadata": {"links_found": links, "link_scores": [r["risk_score"] for r in link_results],
                     "text_score": text_score, "bare_links": bare},
    }
    _add_steps(result)
    return result
