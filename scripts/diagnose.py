"""Put this file in backend/scripts/ and run:  python scripts/diagnose.py
Prints (1) the model's phishing probability for some URLs, (2) simple dataset patterns by class."""
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.ml.features import feature_vector  # noqa: E402
from app.ml.model_store import store  # noqa: E402

store.load()
print("Model loaded:", store.available, "| selected:", store.meta.get("selected_model"))

URLS = [
    "https://www.wikipedia.org/", "https://www.wikipedia.org",
    "https://www.google.com", "https://www.google.com/",
    "https://en.wikipedia.org/wiki/Cat", "http://www.wikipedia.org",
    "https://github.com", "https://www.bbc.com/news",
]
print("\n--- model phishing probability ---")
for u in URLS:
    print(f"{store.predict_proba(feature_vector(u)):.4f}  {u}")

df = pd.read_csv(ROOT / "data" / "urls.csv")
df["ends_slash"] = df["url"].str.endswith("/")
df["has_path"] = df["url"].map(lambda u: urlsplit(u).path not in ("", "/"))
df["is_https"] = df["url"].str.startswith("https://")
df["has_www"] = df["url"].str.contains("://www.")
print("\n--- share of URLs with each property, by class ---")
print(df.groupby("label")[["ends_slash", "has_path", "is_https", "has_www"]].mean().round(3))
print("\nURL length (median) by class:")
print(df.assign(n=df["url"].str.len()).groupby("label")["n"].median())
