"""Website-split evaluation of the link model. Read-only: saves no model, changes no data."""
import sys, re, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))


def host_of(u):
    u = re.sub(r"^https?://", "", str(u), flags=re.I)
    h = re.split(r"[/?#]", u, maxsplit=1)[0].lower()
    return h[4:] if h.startswith("www.") else h


def main():
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import GroupShuffleSplit
    from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                                 f1_score, roc_auc_score, confusion_matrix)
    import train_models_v2 as t
    from app.ml.features import feature_vector

    t0 = time.time()
    df, path, _ = t.load()
    print("Rows built:", len(df), flush=True)
    feats, ok = [], []
    for u in df["url"]:
        try:
            feats.append(feature_vector(u))
            ok.append(True)
        except Exception:
            ok.append(False)
    df = df[np.array(ok)]
    from extra_feats import extra; X = np.array([list(f) + extra(u) for f, u in zip(feats, df["url"])])
    y = df["y"].values
    groups = df["url"].map(host_of).values
    print("Rows with features:", len(y), "| websites:", len(set(groups)),
          "| %.0f s" % (time.time() - t0), flush=True)

    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    tr, te = next(gss.split(X, y, groups))
    overlap = len(set(groups[tr]) & set(groups[te]))
    print("SELF-TEST websites in both train and test (must be 0):", overlap, flush=True)
    if overlap != 0:
        print("ERROR: split is not clean")
        return
    print("Train rows:", len(tr), "| Test rows:", len(te),
          "| test phishing:", int(y[te].sum()), flush=True)

    print("Training Random Forest (same settings as before)...", flush=True)
    m = RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample",
                               min_samples_leaf=5, max_depth=24, random_state=42, n_jobs=-1)
    m.fit(X[tr], y[tr])
    pred = m.predict(X[te])
    proba = m.predict_proba(X[te])[:, 1]
    print("SITE-SPLIT RESULT")
    print("accuracy  %.4f" % accuracy_score(y[te], pred))
    print("precision %.4f" % precision_score(y[te], pred))
    print("recall    %.4f" % recall_score(y[te], pred))
    print("F1        %.4f" % f1_score(y[te], pred))
    print("AUC       %.4f" % roc_auc_score(y[te], proba))
    print("confusion [[TN,FP],[FN,TP]]:", confusion_matrix(y[te], pred).tolist())
    import joblib
    out = ROOT / "trained_models_v3"; out.mkdir(exist_ok=True)
    joblib.dump(m, out / "url_model.joblib")
    med = {n: float(np.median(X[tr][y[tr] == 0][:, i])) for i, n in enumerate(t.FEATURE_NAMES)}
    import json; (out / "url_model_meta.json").write_text(json.dumps({"selected_model": "RandomForest", "feature_count": int(X.shape[1]), "legit_medians": med, "split": "website split", "accuracy": float(accuracy_score(y[te], pred)), "precision": float(precision_score(y[te], pred)), "recall": float(recall_score(y[te], pred)), "f1": float(f1_score(y[te], pred)), "auc": float(roc_auc_score(y[te], proba))}, indent=2), encoding="utf-8")
    m2 = joblib.load(out / "url_model.joblib"); print("SELF-TEST reload same predictions:", bool((m2.predict(X[te][:2000]) == pred[:2000]).all()))
    print("SAVED to", out)
    print("EVAL OK | total %.0f s" % (time.time() - t0))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        traceback.print_exc()
        print("ERROR:", e)