"""50 labelled English messages (25 scam, 25 normal), written by the assistant. Read-only."""
import sys
sys.path.insert(0, r"C:\SecureAI")
from app.ml.model_store import store
store.load()
from app.services.message_service import scan_message

SCAMS = [
"Dear customer, your SBI YONO account will be blocked today. Update KYC now at sbi-yono-kyc[.]xyz/login",
"Your HDFC net banking is suspended. Verify PAN and card details at hdfc-secure-update[.]top or lose access in 24 hours.",
"Your electricity connection will be cut tonight at 9:30 pm due to unpaid bill. Call 9876501234 immediately to update.",
"Rs 4,999 refund is pending on your UPI. Click bit[.]ly/upi-refund-4999 and enter your UPI PIN to receive it.",
"Congratulations! You are selected for a work from home job. Earn Rs 8000 daily by liking videos. Join Telegram now: t[.]me/earnfast99",
"Instant loan Rs 2,00,000 approved. No documents, no CIBIL check. Install our app and pay Rs 1,500 processing fee to get it today.",
"Traffic challan of Rs 500 is pending for your vehicle. Pay now at echallan-pay[.]xyz or your licence will be suspended.",
"Your parcel could not be delivered. Pay Rs 30 redelivery fee at india-post-track[.]top or it will be returned.",
"You have won Rs 25,00,000 in the KBC lucky draw. Send your bank details and Aadhaar to claim your prize today.",
"Invest Rs 10,000 and get Rs 50,000 in 7 days. Guaranteed returns from our stock tips group. WhatsApp 9123456780 now.",
"This is CBI. A parcel in your name has illegal items. You are under digital arrest. Stay on video call and do not tell anyone.",
"Your Aadhaar is linked to a money laundering case. Call this officer immediately or you will be arrested today: 9988776655.",
"Your Paytm KYC has expired. Update now at paytm-kyc-update[.]click or your wallet will be blocked.",
"Income tax refund of Rs 18,540 is ready. Claim it at income-tax-refund[.]co by entering your bank account and OTP.",
"Your SIM will be deactivated in 2 hours. Share the OTP you just received to keep your number active.",
"Dear user, your Amazon order is blocked. Verify your card details at amazon-india-verify[.]top to release it.",
"Hello, I am from Flipkart support. You won a free gift. Pay Rs 99 delivery fee at flipkart-gift[.]xyz to receive it.",
"Your PM Kisan installment is on hold. Update your Aadhaar and bank details at pmkisan-update[.]tk today.",
"Earn Rs 5000 per day typing from home. No experience needed. Pay Rs 500 registration fee to start. WhatsApp 9871234567.",
"Your ICICI card is blocked due to suspicious activity. Call 9090909090 and share your CVV and OTP to unblock it.",
"Final notice: your electricity subsidy is cancelled. Update your details at bijli-subsidy[.]xyz within 1 hour.",
"Hi, I accidentally sent you Rs 20,000 on UPI. Please send it back to this number urgently, I am in trouble.",
"Customs department: your gift parcel from abroad is held. Pay Rs 8,500 duty at customs-clear[.]top to release it.",
"Your WhatsApp will be banned today. Verify your account at whatsapp-verify[.]click and enter the 6 digit code.",
"Credit card reward points worth Rs 9,800 expire today. Redeem now at card-rewards-india[.]xyz with your card number.",
]

NORMAL = [
"Hi, are we meeting for lunch tomorrow at 1?",
"Rs 1,250 debited from A/c XX4521 on 22-10-26 at BigBazaar. Avl bal Rs 14,300. Not you? Call your bank.",
"Your OTP for login is 482910. Do not share it with anyone. It is valid for 10 minutes.",
"Your Swiggy order is out for delivery and will arrive in 12 minutes.",
"Class is moved to 11 am tomorrow. Please bring your lab record.",
"Happy Diwali! Wishing you and your family a bright and joyful year ahead.",
"Mom called. Please call her back when you are free.",
"Can you send me the project notes tonight? I will read them before the review.",
"Your Amazon package was delivered today at 4:15 pm and left with the security guard.",
"Reminder: your dentist appointment is on Monday at 5 pm. Reply YES to confirm.",
"Your train PNR 4521367890 is confirmed. Coach B2, seat 34. Happy journey.",
"Rs 5,000 credited to your account XX7788 by salary on 01-10-26. Avl bal Rs 31,200.",
"The electricity bill for September is Rs 1,430. Due date 30 Oct. Pay on the official website or at the office.",
"Meeting at 3 pm in room 204. Agenda is on the shared drive.",
"Dinner at our place on Saturday? Bring the kids, we will make biryani.",
"Your Zomato order has been placed. The restaurant is preparing your food.",
"Your mobile recharge of Rs 299 is successful. Validity 28 days. Thank you.",
"Don't forget to submit the assignment before Friday midnight.",
"Great match yesterday! Let's play again next Sunday morning.",
"Your library book is due on 28 Oct. Please return or renew it online.",
"Bank alert: never share your OTP, PIN or CVV with anyone, even if they say they are from the bank.",
"Your flight 6E 214 is on time. Boarding starts at 6:40 am at gate 12.",
"Thanks for your payment of Rs 750 to Raju Stores via UPI. Ref no 301245678912.",
"Please find the invoice attached. Let me know if you need any changes.",
"Good article on Python: en.wikipedia.org/wiki/Python",
]

def run(lst, want_safe):
    bad = []
    for i, m in enumerate(lst, 1):
        r = scan_message(m.replace("[.]", "."))
        ok = (r["risk_level"] == "SAFE") if want_safe else (r["risk_level"] != "SAFE")
        if not ok:
            bad.append((i, r["risk_level"], r["risk_score"], m[:70]))
    return bad

print("SELF-TEST counts:", len(SCAMS), "scams,", len(NORMAL), "normal (expect 25 and 25)")
missed = run(SCAMS, False)
alarms = run(NORMAL, True)
print("Scams caught: %d of %d" % (len(SCAMS) - len(missed), len(SCAMS)))
print("False alarms: %d of %d" % (len(alarms), len(NORMAL)))
for x in missed:
    print("MISSED scam", x)
for x in alarms:
    print("FALSE ALARM", x)
print("CHECK OK" if len(SCAMS) == 25 and len(NORMAL) == 25 else "CHECK FAILED")
