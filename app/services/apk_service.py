import hashlib
import re
import zipfile

from app.core.errors import AppError
from app.services import risk_engine as re_
from app.utils import axml
from app.utils.der import parse_certificate
from app.utils.permissions import SENSITIVE_CATS, describe, short

MAX_ENTRIES, MAX_UNCOMPRESSED, DEX_SCAN = 5000, 1_500_000_000, 25 * 1024 * 1024
P, S, C, M = "permissions", "special_access", "code", "manifest"

# Own choices, not measured: whole words in the file name that scam APKs often use.
LURE_WORDS = {"kyc", "challan", "parivahan", "rto", "aadhaar", "aadhar", "pmkisan", "refund",
              "reward", "lucky", "prize", "cashback", "electricity", "loan", "bank",
              "sbi", "hdfc", "icici", "paytm"}


def _lure(name):
    toks = re.split(r"[^a-z0-9]+", (name or "").lower())
    return any(t in LURE_WORDS for t in toks)


PLAIN = {
    "sms_read": "It can read your text messages, including bank OTPs.",
    "sms_send": "It can send text messages, which can cost you money.",
    "sms_combo": "It can read and send SMS and use the internet, which is how OTP-stealing apps work.",
    "accessibility": "It can read your screen and tap for you, which scam apps use to take control.",
    "device_admin": "It can make itself a device administrator, which makes it hard to remove.",
    "notif_listener": "It can read all your notifications, including OTP alerts.",
    "overlay": "It can draw fake screens over other apps, such as a fake bank login.",
    "install_pkgs": "It can ask to install other apps on your phone.",
    "sms_receiver": "It is set up to catch incoming text messages.",
    "many_sensitive": "It asks for access to many private things (messages, contacts, location, microphone).",
    "no_signature": "It has no signature, so nobody can show who made it.",
    "debug_cert": "It is signed with a test certificate, not by a real publisher.",
    "su_binary": "It looks for root access to the phone.",
    "dyn_code": "It can load extra code after install, which can hide what it really does.",
    "hidden_app": "It has no app icon but asks for risky permissions, so it may be hiding.",
    "all_files": "It can access all files on your phone.",
    "call_log": "It can read your call history.",
    "lure_name": "The file name looks like a bait name used in scams (for example KYC, challan or a bank name).",
    "combo_takeover": "It can read your screen and draw over other apps, a pattern used by banking trojans.",
    "combo_otp_theft": "It can read both your SMS and your notifications, a pattern used to steal OTPs.",
    "contacts": "It can read your contacts.",
    "mic": "It can record audio from your phone.",
    "location": "It can see your exact location.",
    "query_pkgs": "It can see a list of every app installed on your phone.",
    "many_dangerous": "It asks for many risky permissions at once.",
    "keyguard": "It can turn off your lock screen.",
    "boot": "It starts by itself every time the phone is switched on.",
    "runtime_exec": "It can run system commands on your phone.",
    "sms_api": "Its code can send text messages.",
    "debuggable": "It is a test build, not a finished app.",
    "cleartext": "It can send data over the internet without protection.",
    "backup": "Its private data can be copied out through phone backups.",
}


def _ctx(info, strings, sig):
    perms = {short(p) for p in info["permissions"]}
    cats = {describe(p)["category"] for p in perms}
    comps = info["components"]
    acts = [c for k in comps.values() for c in k]
    app = info["application"]
    launcher = any("android.intent.category.LAUNCHER" in (c["categories"] or []) for c in comps["activity"])
    dangerous = sum(1 for p in perms if describe(p)["severity"] >= 2)
    return perms, cats, comps, acts, app, launcher, dangerous


def _indicators(info, strings, sig, filename=None):
    perms, cats, comps, acts, app, launcher, dangerous = _ctx(info, strings, sig)
    svc_perm = {c["permission"] and short(c["permission"]) for c in comps["service"]}
    all_actions = {a for c in acts for a in (c["actions"] or [])}
    sms_recv = any("android.provider.Telephony.SMS_RECEIVED" in (c["actions"] or []) for c in comps["receiver"])
    I = [  # (id, label, group, weight, triggered)
        ("sms_read", "Can read/receive SMS", P, 12, bool(perms & {"READ_SMS", "RECEIVE_SMS"})),
        ("sms_send", "Can send SMS", P, 10, "SEND_SMS" in perms),
        ("sms_combo", "SMS read + send + internet", P, 18,
         bool(perms & {"READ_SMS", "RECEIVE_SMS"}) and "SEND_SMS" in perms and "INTERNET" in perms),
        ("many_sensitive", "Many sensitive data sources", P, 12, len(cats & SENSITIVE_CATS) >= 3),
        ("call_log", "Reads call log", P, 6, "READ_CALL_LOG" in perms),
        ("contacts", "Reads contacts", P, 4, "READ_CONTACTS" in perms),
        ("mic", "Records audio", P, 5, "RECORD_AUDIO" in perms),
        ("location", "Precise location", P, 4, "ACCESS_FINE_LOCATION" in perms),
        ("all_files", "Access to all files", P, 6, "MANAGE_EXTERNAL_STORAGE" in perms),
        ("query_pkgs", "Lists all installed apps", P, 5, "QUERY_ALL_PACKAGES" in perms),
        ("many_dangerous", "Many dangerous permissions", P, 6, dangerous >= 6),
        ("keyguard", "Can disable lock screen", P, 6, "DISABLE_KEYGUARD" in perms),
        ("accessibility", "Accessibility service", S, 18,
         "BIND_ACCESSIBILITY_SERVICE" in perms | svc_perm or "android.accessibilityservice.AccessibilityService" in all_actions),
        ("device_admin", "Device administrator", S, 15, bool({"BIND_DEVICE_ADMIN"} & (perms | svc_perm))),
        ("notif_listener", "Notification listener", S, 10,
         "BIND_NOTIFICATION_LISTENER_SERVICE" in perms | svc_perm),
        ("overlay", "Draw-over-apps permission", S, 8, "SYSTEM_ALERT_WINDOW" in perms),
        ("install_pkgs", "Can request app installs", S, 8, "REQUEST_INSTALL_PACKAGES" in perms),
        ("sms_receiver", "Exported SMS receiver", S, 8, sms_recv),
        ("boot", "Starts on boot", S, 5, "RECEIVE_BOOT_COMPLETED" in perms),
        ("dyn_code", "Dynamic code loading (DexClassLoader)", C, 10, "dyn" in strings),
        ("runtime_exec", "Runs shell commands (Runtime.exec)", C, 8, "exec" in strings),
        ("su_binary", "References su binary (root)", C, 12, "su" in strings),
        ("sms_api", "Uses SmsManager API", C, 6, "smsmgr" in strings),
        ("debuggable", "Debuggable build", M, 8, app.get("debuggable") is True),
        ("no_signature", "No signature found", M, 10, not sig["v1"] and not sig["v2"]),
        ("hidden_app", "No launcher icon + many dangerous permissions", M, 6, not launcher and dangerous >= 3),
        ("debug_cert", "Signed with Android debug certificate", M, 6,
         bool(sig["cert"] and sig["cert"]["debug_certificate"])),
        ("cleartext", "Allows cleartext HTTP traffic", M, 4, app.get("usesCleartextTraffic") is True),
        ("backup", "Backup allowed with sensitive permissions", M, 3,
         app.get("allowBackup") is True and len(cats & SENSITIVE_CATS) >= 2),
    ]
    perm_all = perms | svc_perm
    I += [
        ("lure_name", "Filename looks like a lure", "filename", 8, _lure(filename)),
        ("combo_takeover", "Can read the screen and draw over other apps", "combo", 15,
         "BIND_ACCESSIBILITY_SERVICE" in perm_all and "SYSTEM_ALERT_WINDOW" in perms),
        ("combo_otp_theft", "Can read SMS and notifications", "combo", 12,
         bool(perms & {"READ_SMS", "RECEIVE_SMS"}) and "BIND_NOTIFICATION_LISTENER_SERVICE" in perm_all),
    ]
    return I


def analyse_apk(path: str, filename: str = None) -> dict:
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise AppError("invalid_file", "File is not a valid APK (ZIP) archive.", 400)
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES or sum(i.file_size for i in infos) > MAX_UNCOMPRESSED:
            raise AppError("invalid_file", "Archive rejected (too many entries or too large).", 400)
        names = [i.filename for i in infos]
        if "AndroidManifest.xml" not in names:
            raise AppError("invalid_file", "No AndroidManifest.xml: not an APK.", 400)
        try:
            info = axml.summarise(axml.parse(zf.read("AndroidManifest.xml")))
        except axml.AxmlError as e:
            raise AppError("invalid_file", f"Manifest could not be read: {e}", 400)
        strings = set()
        for n in names:
            if n.endswith(".dex") and n.startswith("classes"):
                data = zf.open(n).read(DEX_SCAN)
                if b"DexClassLoader" in data:
                    strings.add("dyn")
                if b"Ljava/lang/Runtime;" in data and b"exec" in data:
                    strings.add("exec")
                if b"/system/bin/su" in data or b"/system/xbin/su" in data:
                    strings.add("su")
                if b"Landroid/telephony/SmsManager;" in data:
                    strings.add("smsmgr")
        meta_files = [n for n in names if n.startswith("META-INF/")]
        v1 = any(n.upper().endswith((".RSA", ".DSA", ".EC")) for n in meta_files)
        v2 = False
        try:
            with open(path, "rb") as fh:
                fh.seek(max(0, zf.start_dir - 16))
                v2 = fh.read(16) == b"APK Sig Block 42"
        except Exception:
            pass
        cert = None
        for n in meta_files:
            if n.upper().endswith((".RSA", ".DSA", ".EC")):
                cert = parse_certificate(zf.read(n))
                break
    sig = {"v1": v1, "v2": v2, "files": meta_files[:10], "cert": cert}
    allind = _indicators(info, strings, sig, filename)
    fired = [{"id": i, "label": l, "group": g, "weight": w} for i, l, g, w, t in allind if t]
    total = sum(f["weight"] for f in fired)
    groups = {f["group"] for f in fired if f["weight"] >= 5}
    score, cap = re_.combine_apk_score(total, len(groups))
    level = re_.level_for(score)
    h = open(path, "rb").read()
    reasons = [PLAIN.get(f["id"], f["label"]) for f in sorted(fired, key=lambda f: -f["weight"])[:6]] or ["No risky indicators found"]
    if cap:
        reasons.append(cap)
    return {
        "scan_type": "apk", "target": info["package"] or "unknown", "prediction": "STATIC_RISK_ANALYSIS",
        "risk_score": score, "risk_level": level, "confidence": None,
        "analysis_method": "STATIC_RISK_ANALYSIS", "reasons": reasons, "indicators": fired, "explanation": None,
        "recommendations": ["Install apps only from the official store.", "This is a risk score, not a malware verdict."]
        if level != re_.SAFE else ["No strong static risk indicators found."],
        "metadata": {"package": info["package"], "version_name": info["version_name"], "min_sdk": info["min_sdk"],
                     "target_sdk": info["target_sdk"], "raw_weight_sum": total, "evidence_groups": len(groups),
                     "indicators_in_catalogue": len(allind), "capped": bool(cap),
                     "permissions": [describe(p) for p in info["permissions"]],
                     "component_counts": {k: len(v) for k, v in info["components"].items()},
                     "signature": {"v1": v1, "v2": v2, "certificate": cert},
                     "md5": hashlib.md5(h).hexdigest(), "sha256": hashlib.sha256(h).hexdigest(),
                     "note": "Static risk analysis only. No machine-learning malware classification."},
    }
