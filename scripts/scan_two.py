import sys
sys.path.insert(0, r"C:\SecureAI")
from app.ml import features
import joblib

m = joblib.load(r"C:\SecureAI\trained_models\url_model.joblib")
model = m["model"] if isinstance(m, dict) and "model" in m else m
for u in ["https://www.google.com", "http://sbi-secure-login.xyz/verify/account.php"]:
    p = model.predict_proba([features.feature_vector(u)])[0][1]
    print(u, "-> phishing probability", round(float(p), 3))