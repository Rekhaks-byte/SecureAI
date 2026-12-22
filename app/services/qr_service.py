import re

from app.security.validators import InvalidInput
from app.services import risk_engine as re_
from app.services.message_service import LINK_RE, mask_digits, scan_message
from app.services.url_service import RECS, scan_url

ACTION = {"javascript": 60, "data": 50, "intent": 45, "file": 40, "upi": 30, "sms": 20, "wifi": 15, "tel": 15}


def scan_qr(payload: str) -> dict:
    p = (payload or "").strip()
    if not p:
        raise InvalidInput("QR payload is empty.")
    if len(p) > 4096:
        raise InvalidInput("QR payload is too long.")
    low = p.lower()
    scheme = low.split(":", 1)[0] if ":" in low else ""
    if low.startswith(("http://", "https://")):
        r = scan_url(p)
        r.update(scan_type="qr")
        r["metadata"]["payload_type"] = "URL"
        return r
    if scheme in ACTION:
        score = ACTION[scheme]
        level = re_.level_for(min(score, 59))
        return {"scan_type": "qr", "target": mask_digits(p)[:120], "prediction": "ACTION_PAYLOAD",
                "risk_score": min(score, 59), "risk_level": level, "confidence": None,
                "analysis_method": "ACTION_SCHEME_RULES",
                "reasons": [f"QR contains a '{scheme}:' action, not a web page"],
                "indicators": [{"id": scheme, "label": f"{scheme}: action", "weight": score}],
                "explanation": None, "recommendations": RECS[level] + ["Only continue if you trust the source."],
                "metadata": {"payload_type": "ACTION", "scheme": scheme}}
    if LINK_RE.search(p):
        r = scan_message(p)
        r.update(scan_type="qr")
        r["metadata"]["payload_type"] = "TEXT_WITH_LINK"
        return r
    return {"scan_type": "qr", "target": mask_digits(p)[:120], "prediction": "PLAIN_TEXT", "risk_score": 0,
            "risk_level": re_.SAFE, "confidence": None, "analysis_method": "PAYLOAD_CLASSIFIER",
            "reasons": ["QR contains plain text only"], "indicators": [], "explanation": None,
            "recommendations": ["Shown as text; nothing is opened."], "metadata": {"payload_type": "PLAIN_TEXT"}}
