import sys
sys.path.insert(0, r"C:\SecureAI")
from app.services.url_service import scan_url
from app.ml.model_store import store
store.load()

links = [
    "http://secure-paypal.login.verify-account.example-demo.tk/signin?session=839201",
    "http://sbi-secure-login.xyz/verify/account.php",
    "https://www.google.com",
    "https://www.wikipedia.org/",
    "https://www.hdfcbank.com/personal",
    "https://www.nykaa.com/",
    "https://www.zomato.com/",
    "https://www.bbc.com/news",
]
print("model_loaded:", store.available)
for u in links:
    r = scan_url(u)
    md = r["metadata"]
    print(r["risk_score"], r["risk_level"], "| model", round(md["model_probability"], 3), "| rules", md["rule_score"], "|", u)