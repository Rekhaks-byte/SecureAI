import io
import os
import tempfile
import zipfile

from app.utils.axml_builder import build

SAMPLES = {
    "safe_url": "https://www.wikipedia.org/",
    "suspicious_url": "http://account-update.example-demo.com/login",
    "phishing_url": "http://secure-paypal.login.verify-account.example-demo.tk/signin?session=839201",
    "ip_url": "http://192.0.2.45/bank/verify.php?id=77215",
    "qr_payload": "http://secure-paypal.login.verify-account.example-demo.tk/signin?session=839201",
    "scam_message": "URGENT: Your SBI account is blocked. Verify now at http://sbi-kyc-update.example-demo.tk/login OTP 482913",
}


def _perm(n):
    return {"tag": "uses-permission", "attrs": {"android:name": f"android.permission.{n}"}}


def _manifest(pkg, perms, launcher=True, extra_app=None, receivers=None, services=None):
    act = {"tag": "activity", "attrs": {"android:name": ".Main", "android:exported": True}, "children": [
        {"tag": "intent-filter", "children": [{"tag": "category", "attrs": {
            "android:name": "android.intent.category.LAUNCHER"}}]}]} if launcher else None
    app = {"tag": "application", "attrs": extra_app or {}, "children": ([act] if act else []) +
           (receivers or []) + (services or [])}
    return {"tag": "manifest", "attrs": {"package": pkg, "android:versionCode": 1},
            "children": [_perm(p) for p in perms] + [app]}


def demo_apk_path(key: str) -> str:
    if key == "benign_notes":
        t, dex, signed = _manifest("com.demo.notes", ["INTERNET", "ACCESS_NETWORK_STATE"]), b"hello", True
    elif key == "caution_social":
        t = _manifest("com.demo.social", ["INTERNET", "CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION",
                                          "READ_CONTACTS"])
        dex, signed = b"hello", True
    elif key == "malicious_pattern":
        recv = {"tag": "receiver", "attrs": {"android:name": ".Sms", "android:exported": True}, "children": [
            {"tag": "intent-filter", "children": [{"tag": "action", "attrs": {
                "android:name": "android.provider.Telephony.SMS_RECEIVED"}}]}]}
        svc = {"tag": "service", "attrs": {"android:name": ".Acc",
                                           "android:permission": "android.permission.BIND_ACCESSIBILITY_SERVICE"}}
        t = _manifest("com.test.maliciouspattern", ["INTERNET", "READ_SMS", "RECEIVE_SMS", "SEND_SMS",
                      "SYSTEM_ALERT_WINDOW", "RECEIVE_BOOT_COMPLETED"], receivers=[recv], services=[svc])
        dex, signed = b"Ldalvik/system/DexClassLoader; INERT TEST TEXT", False
    else:
        raise KeyError(key)
    fd, path = tempfile.mkstemp(suffix=".apk")
    with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(fh, "w") as z:
        z.writestr("AndroidManifest.xml", build(t))
        z.writestr("classes.dex", dex)  # text only: cannot run or install
        if signed:
            z.writestr("META-INF/CERT.SF", b"x")
            z.writestr("META-INF/CERT.RSA", b"x")
    return path
