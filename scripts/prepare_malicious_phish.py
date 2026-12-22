"""Convert the Kaggle 'Malicious URLs dataset' (malicious_phish.csv, columns: url,type)
into backend/data/urls.csv (url,label). Keeps only benign and phishing rows.
Usage: python scripts/prepare_malicious_phish.py "C:/path/to/malicious_phish.csv"
The old data/urls.csv is saved as urls_phiusiil_backup.csv first."""
import shutil
import sys
from pathlib import Path

import pandas as pd

src = Path(sys.argv[1])
df = pd.read_csv(src)
print("Columns found:", list(df.columns))
print("Types found:", df["type"].value_counts().to_dict())
df["type"] = df["type"].astype(str).str.lower().str.strip()
df = df[df["type"].isin(["benign", "phishing"])][["url", "type"]]
df["label"] = df["type"].map({"benign": "legitimate", "phishing": "phishing"})
out = Path(__file__).resolve().parents[1] / "data" / "urls.csv"
if out.exists():
    shutil.copy(out, out.with_name("urls_phiusiil_backup.csv"))
df = df[["url", "label"]].dropna().drop_duplicates("url")
df.to_csv(out, index=False)
print("Wrote", out, df["label"].value_counts().to_dict())
