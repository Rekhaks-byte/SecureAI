import json
import logging
import urllib.request

from app.core.config import settings
from app.utils.permissions import PERMS, describe

log = logging.getLogger("secureai.assistant")
GENERAL = {
    "phishing": "Phishing tricks you into sharing passwords, OTPs or card details. Check the real domain, never share OTPs, and type the official address yourself.",
    "qr": "A QR code hides its link. SecureAI decodes it first and never opens anything automatically.",
    "apk": "Install apps only from the official store. SecureAI's APK result is a static risk score, not a malware verdict.",
}


def _fallback(question: str, scan: dict | None) -> str:
    q = (question or "").upper()
    hits = [describe(p) for p in PERMS if p in q]
    parts = [f"{h['name']}: {h['description']}" for h in hits]
    if scan:
        parts.append(f"This scan is {scan['risk_level']} (score {scan['risk_score']}/100).")
        parts.append("Why: " + "; ".join(scan.get("reasons", [])[:4]) + ".")
        parts.append("What to do: " + " ".join(scan.get("recommendations", [])[:2]))
    else:
        low = question.lower()
        parts += [v for k, v in GENERAL.items() if k in low] or [
            "Ask me about a scan result, a permission name, phishing, QR codes or APK files."]
    return " ".join(parts)


def answer(question: str, scan: dict | None) -> dict:
    if settings.llm_api_key:
        try:
            ctx = ""
            if scan:
                ctx = json.dumps({k: scan.get(k) for k in ("scan_type", "risk_score", "risk_level", "reasons")})
            body = {"model": settings.llm_model, "messages": [
                {"role": "system", "content": "You explain security scan results simply. The risk engine's verdict is authoritative; never contradict it."},
                {"role": "user", "content": f"Scan: {ctx}\nQuestion: {question}"}]}
            req = urllib.request.Request(settings.llm_api_url, json.dumps(body).encode(), {
                "Content-Type": "application/json", "Authorization": f"Bearer {settings.llm_api_key}"})
            with urllib.request.urlopen(req, timeout=15) as r:
                return {"answer": json.loads(r.read())["choices"][0]["message"]["content"], "source": "llm"}
        except Exception:
            log.exception("LLM call failed - using fallback")
    return {"answer": _fallback(question, scan), "source": "local"}
