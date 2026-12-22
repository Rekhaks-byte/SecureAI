import sys
sys.path.insert(0, r"C:\SecureAI")
from app.services.url_service import scan_url
from app.ml.model_store import store
store.load()
r = scan_url("http://secure-paypal.login.verify-account.example-demo.tk/signin?session=839201")
print("model_loaded:", store.available)
print("score:", r["risk_score"], r["risk_level"], r["prediction"])
print("model_probability:", r["metadata"]["model_probability"])
print("rule_score:", r["metadata"]["rule_score"])
print("capped:", r["metadata"]["capped"])