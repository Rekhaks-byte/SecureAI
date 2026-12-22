"""Check floor, cap and trusted list on more links. Read-only."""
import sys
sys.path.insert(0, r"C:\SecureAI")
from app.services.url_service import scan_url
from app.ml.model_store import store
store.load()

REAL = [
    "https://www[.]nykaa[.]com/", "https://www[.]zomato[.]com/", "https://www[.]bbc[.]com/news",
    "https://www[.]swiggy[.]com/", "https://www[.]myntra[.]com/", "https://www[.]hotstar[.]com/",
    "https://www[.]thehindu[.]com/", "https://www[.]ndtv[.]com/", "https://stackoverflow[.]com/questions",
    "https://in[.]bookmyshow[.]com/", "https://www[.]kotak[.]com/", "https://www[.]pnbindia[.]in/",
    "https://uidai[.]gov[.]in/", "https://en[.]wikipedia[.]org/wiki/India",
]
FAKE = [
    "http://paytm-kyc-update[.]xyz/login", "http://hdfc-netbanking-verify[.]top/login.php",
    "http://amazon-india-prize[.]click/claim", "http://203[.]0[.]113[.]5/bank/login",
    "http://secure-icici-update[.]tk/otp", "http://upi-refund-claim[.]in[.]net/verify?otp=1",
    "http://income-tax-refund[.]co/claim", "http://flipkart-lucky-draw[.]xyz/win",
    "http://sbi-1ogin[.]xyz/verify", "http://paytim[.]com/pay",
]

def run(urls):
    out = []
    for raw in urls:
        u = raw.replace("[.]", ".")
        r = scan_url(u)
        md = r["metadata"]
        out.append((r["risk_score"], r["risk_level"], round(md["model_probability"], 3), md["rule_score"], u))
    return out

print("model_loaded:", store.available)
print("SELF-TEST links:", len(REAL), "real,", len(FAKE), "fake (expect 14 and 10)")
real, fake = run(REAL), run(FAKE)
print("--- REAL SITES ---")
for x in real:
    print(x[0], x[1], "| model", x[2], "| rules", x[3], "|", x[4].replace(".", "[.]"))
print("--- FAKE LINKS ---")
for x in fake:
    print(x[0], x[1], "| model", x[2], "| rules", x[3], "|", x[4].replace(".", "[.]"))
print("SUMMARY")
print("Real sites scored 30 or more (false alarms):", sum(1 for x in real if x[0] >= 30), "of", len(real))
print("Fake links scored under 30 (missed):", sum(1 for x in fake if x[0] < 30), "of", len(fake))
print("Fake links scored under 60 (weak):", sum(1 for x in fake if x[0] < 60), "of", len(fake))
print("CHECK OK")