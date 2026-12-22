import sys
sys.path.insert(0, ".")
from app.ml.model_store import store
try:
    store.load()
except Exception as e:
    print("model load warning:", e)
from app.services.message_service import scan_message

SCAMS = [
"""Hello! I'm from the Internship Department. Join our official WhatsApp group for internship updates (Technical & Non-Technical) open to all departments, all years, and all colleges. If the link doesn't work, reply with "HI" or message "LINK" on WhatsApp: 9071492728.""",
"Your account has been credited with Rs 3,000. Withdraw now during the valid time slots. Fast! Many users are redeeming today! cutt.ly/Zto9NfTs",
"Congrats, Rs 422500 L0AN APPR0VED and Withdraw Direct to Y0UR Acc T0DAY. ZER0 D0cuments Needed: OI1.in/6i8af3!7r8ica0",
"URGENT: Your SBI account is blocked. Verify now at http://sbi-kyc-update.example-demo.tk/login OTP 482913",
"Your parcel is held at the depot. Pay Rs 25 delivery fee at bit.ly/p4rcel-fee or it will be returned.",
"Dear customer your KYC expires today. Update now at tinyurl.com/kyc-now-update to avoid account block.",
"Part time job! Earn Rs 5000 per day from home. No experience needed. Message us on WhatsApp 9876543210",
"You have won a lottery prize of Rs 25 lakh. Claim now by sending your bank details.",
]
NORMAL = [
"Hi, are we meeting for lunch tomorrow?",
"Meeting moved to 3 pm. Agenda is at www.wikipedia.org",
"Rs 500 debited from A/c XX1234 at Amazon. Avl bal Rs 2000.",
"Happy birthday! Party at my place on Saturday evening.",
"Your Swiggy order is out for delivery and will arrive in 10 minutes.",
"Class tomorrow at 10. Bring your lab record and calculator.",
"Mom called, please call her back when you are free.",
"Good article on Python: en.wikipedia.org/wiki/Python",
"Your OTP for login is 123456. Do not share it with anyone.",
"Can you send me the notes on WhatsApp tonight?",
]

caught = 0
print("=== SCAM messages (should NOT be SAFE) ===")
for i, m in enumerate(SCAMS, 1):
    r = scan_message(m)
    ok = r["risk_level"] != "SAFE"
    caught += ok
    print(("PASS " if ok else "MISS ") + str(i) + ": " + r["risk_level"] + " " + str(r["risk_score"]) + " | " + "; ".join(r["reasons"])[:110])
false_alarm = 0
print("=== NORMAL messages (should be SAFE) ===")
for i, m in enumerate(NORMAL, 1):
    r = scan_message(m)
    ok = r["risk_level"] == "SAFE"
    false_alarm += (not ok)
    print(("PASS " if ok else "FALSE ALARM ") + str(i) + ": " + r["risk_level"] + " " + str(r["risk_score"]) + " | " + "; ".join(r["reasons"])[:110])
print()
print("Scams caught: %d of %d" % (caught, len(SCAMS)))
print("False alarms: %d of %d" % (false_alarm, len(NORMAL)))
