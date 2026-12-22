import sys
sys.path.insert(0, ".")
from app.services.message_service import scan_message
for m in ["Refund of Rs 5000 is ready. Enter your UPI PIN to receive the money.",
          "Approve the collect request on your phone to get your cashback.",
          "I sent you Rs 200 on UPI, please check.",
          "Never share your UPI PIN with anyone."]:
    r = scan_message(m)
    print(r["risk_level"], "|", r["scam_type"], "|", m[:40])
