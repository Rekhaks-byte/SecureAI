"""Convert the PhiUSIIL CSV (UCI / Kaggle) into backend/data/urls.csv (url,label).
NOTE: in PhiUSIIL, label 1 = LEGITIMATE and label 0 = PHISHING (inverted vs. usual)."""
import sys
from pathlib import Path

import pandas as pd

src = Path(sys.argv[1])
df = pd.read_csv(src)
df = df[["URL", "label"]].rename(columns={"URL": "url"})
df["label"] = df["label"].map({1: "legitimate", 0: "phishing"})
out = Path(__file__).resolve().parents[1] / "data" / "urls.csv"
df.dropna().drop_duplicates("url").to_csv(out, index=False)
print("Wrote", out, df["label"].value_counts().to_dict())
