import sys, json
sys.path.insert(0, ".")
from app.services.message_service import scan_message
msgs = [
 "Dear customer Rs 45000 credited to your account. Withdraw now, urgent KYC update, click http://bit.ly/abc123 or account will be blocked",
 "Pre-approved instant loan, no documents. Apply today only: www.fastloan-india.xyz",
 "Hi, are we meeting for lunch tomorrow?",
]
for m in msgs:
    r = scan_message(m)
    print(r["risk_level"], "|", r["scam_type"])
    print("  highlights:", [h["text"] for h in r["highlights"]])
