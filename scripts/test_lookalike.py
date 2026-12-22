import sys
sys.path.insert(0, r"C:\SecureAI")
from app.services.lookalike import check_host

FAKE = ["sbi-1ogin.xyz", "paytim-kyc.top", "paytm-kyc-update.com", "sb1-netbanking.in", "hdfcbank-verify.tk",
        "hdfc8ank.com", "icici-secure-login.xyz", "icicibank.support-kyc.in", "axisbank-rewards.click",
        "phonepe-cashback.shop", "phonepee-offer.xyz", "irctc-refund.online", "irctc-ticket-refund.co.in",
        "uidai-aadhaar-update.top", "kotak-kyc.vip", "pnb-alert.icu", "gpay-reward.xyz",
        "flipkart-sale-offer.shop", "flipkarts-sale.top", "parivahan-challan.online"]
REAL = ["swiggy.com", "zomato.com", "nykaa.com", "myntra.com", "bbc.com", "wikipedia.org", "python.org",
        "github.com", "bookmyshow.com", "cricbuzz.com", "hotstar.com", "sbicard.com", "hdfclife.com",
        "icicidirect.com", "paytmmall.com", "kotak.com", "pnbindia.in", "irctc.co.in", "uidai.gov.in",
        "flipkart.com"]
fm = [h for h in FAKE if not check_host(h)]
fr = [h for h in REAL if check_host(h)]
print("Fake names flagged:", len(FAKE) - len(fm), "of", len(FAKE), "| missed:", fm)
print("Real names wrongly flagged:", len(fr), "of", len(REAL), "|", fr)
