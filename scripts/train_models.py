"""Train LR / RF / GB (+XGBoost if installed), pick best by 5-fold CV F1 on the TRAIN split,
evaluate on held-out test split, save model + metadata JSON."""
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.ml.features import FEATURE_NAMES, feature_vector  # noqa: E402

POS = {"phishing", "bad", "1", "malicious"}
NEG = {"legitimate", "good", "0", "benign"}


def load():
    real, synth = ROOT / "data" / "urls.csv", ROOT / "data" / "sample_synthetic_urls.csv"
    path, is_synth = (real, False) if real.exists() else (synth, True)
    df = pd.read_csv(path).dropna()
    df["label"] = df["label"].astype(str).str.lower().str.strip()
    df = df[df["label"].isin(POS | NEG)].drop_duplicates("url")
    df = df[df["url"].str.len() <= 2048]
    df["url"] = df["url"].astype(str).str.strip()
    has_scheme = df["url"].str.match(r"^https?://", case=False)
    df["url"] = df["url"].where(has_scheme, "https://" + df["url"])
    legit = df[df["label"].isin(NEG)]
    base = legit.sample(n=min(100000, len(legit)), random_state=42).copy()
    base["url"] = base["url"].str.extract(r"^(https?://[^/?#]+)", expand=False)
    base = base.dropna(subset=["url"])
    half = len(base) // 2
    with_slash = base.iloc[:half].copy()
    with_slash["url"] = with_slash["url"] + "/"
    df = pd.concat([df, base.iloc[half:], with_slash]).drop_duplicates("url")
    df["y"] = df["label"].isin(POS).astype(int)
    return df, path, is_synth


def main():
    df, path, is_synth = load()
    print(f"Dataset: {path.name} rows={len(df)} phishing={int(df.y.sum())} legit={int((1-df.y).sum())}")
    feats, ok = [], []
    for u in df["url"]:
        try:
            feats.append(feature_vector(u))
            ok.append(True)
        except Exception:
            ok.append(False)
    df = df[np.array(ok)]
    print("skipped bad URLs:", len(ok) - len(feats))
    X = np.array(feats)
    y = df["y"].values
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    models = {
        "LogisticRegression": make_pipeline(StandardScaler(),
                                            LogisticRegression(max_iter=2000, class_weight="balanced")),
        "RandomForest": RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample",
                                               random_state=42, n_jobs=-1),
        "GradientBoosting": GradientBoostingClassifier(random_state=42),
    }
    try:
        from xgboost import XGBClassifier
        models["XGBoost"] = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                                          eval_metric="logloss", random_state=42)
    except ImportError:
        print("XGBoost not installed - skipped")
    cv = StratifiedKFold(5, shuffle=True, random_state=42)
    results = {}
    for name, m in models.items():
        cv_f1 = float(cross_val_score(m, Xtr, ytr, cv=cv, scoring="f1").mean())
        m.fit(Xtr, ytr)
        pred, proba = m.predict(Xte), m.predict_proba(Xte)[:, 1]
        results[name] = {
            "cv_f1": cv_f1, "accuracy": accuracy_score(yte, pred),
            "precision": precision_score(yte, pred), "recall": recall_score(yte, pred),
            "f1": f1_score(yte, pred), "roc_auc": roc_auc_score(yte, proba),
            "confusion_matrix": confusion_matrix(yte, pred).tolist(),
        }
        print(f"{name:20s} CV-F1={cv_f1:.4f} acc={results[name]['accuracy']:.4f} "
              f"P={results[name]['precision']:.4f} R={results[name]['recall']:.4f} "
              f"F1={results[name]['f1']:.4f} AUC={results[name]['roc_auc']:.4f}")
    best = max(results, key=lambda k: results[k]["cv_f1"])
    print("Selected:", best)
    model = models[best]
    importances = None
    est = model.steps[-1][1] if hasattr(model, "steps") else model
    if hasattr(est, "feature_importances_"):
        imp = est.feature_importances_
        importances = sorted(zip(FEATURE_NAMES, map(float, imp)), key=lambda t: -t[1])[:10]
    legit_medians = {n: float(np.median(Xtr[ytr == 0][:, i])) for i, n in enumerate(FEATURE_NAMES)}
    meta = {
        "selected_model": best, "feature_names": FEATURE_NAMES, "candidates": results,
        "dataset": {"file": path.name, "rows": int(len(df)), "train_rows": int(len(ytr)),
                    "test_rows": int(len(yte)), "phishing": int(y.sum()),
                    "legitimate": int((1 - y).sum())},
        "is_synthetic": is_synth, "top_features": importances, "legit_medians": legit_medians,
    }
    out = ROOT / "trained_models"
    out.mkdir(exist_ok=True)
    joblib.dump(model, out / "url_model.joblib")
    (out / "url_model_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print("Saved model and metadata to", out)


if __name__ == "__main__":
    main()
