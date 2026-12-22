"""Offline check of the new APK rules on the 3 demo APKs. Read-only."""
import os
import sys
sys.path.insert(0, r"C:\SecureAI")
from app.services.demo_service import demo_apk_path
from app.services.apk_service import analyse_apk


def scan(key, name=None):
    p = demo_apk_path(key)
    try:
        r = analyse_apk(p, name)
    finally:
        os.remove(p)
    ids = [i["id"] for i in r["indicators"]]
    return r, ids


bad = 0
for key, name in [("benign_notes", None), ("caution_social", None), ("malicious_pattern", None),
                  ("malicious_pattern", "kyc_update.apk"), ("benign_notes", "kyc_update.apk")]:
    r, ids = scan(key, name)
    print("---", key, "| filename:", name)
    print("score", r["risk_score"], r["risk_level"], "| groups", r["metadata"]["evidence_groups"])
    print("fired:", ids)
    for x in r["reasons"]:
        print("  reason:", x)
    if key == "malicious_pattern" and "combo_takeover" not in ids:
        bad += 1
    if key == "malicious_pattern" and "combo_otp_theft" in ids:
        bad += 1
    if key == "benign_notes" and ("combo_takeover" in ids or "combo_otp_theft" in ids):
        bad += 1
    if name and "lure_name" not in ids:
        bad += 1
    if not name and "lure_name" in ids:
        bad += 1
print("SELF-TEST problems:", bad, "(must be 0)")
print("CHECK OK" if bad == 0 else "CHECK FAILED")