import json
import logging
from typing import List, Optional

import joblib
import numpy as np

from app.core.config import settings
from app.ml.features import FEATURE_LABELS, FEATURE_NAMES

log = logging.getLogger("secureai.model")


class ModelStore:
    def __init__(self):
        self.model = None
        self.meta: dict = {}

    def load(self) -> None:
        try:
            if settings.model_path.exists() and settings.meta_path.exists():
                self.model = joblib.load(settings.model_path)
                self.meta = json.loads(settings.meta_path.read_text(encoding="utf-8"))
                log.info("Model loaded: %s", self.meta.get("selected_model"))
            else:
                log.warning("Model files not found - running in rule-only mode")
        except Exception:
            log.exception("Could not load model - rule-only mode")
            self.model, self.meta = None, {}

    @property
    def available(self) -> bool:
        return self.model is not None

    def predict_proba(self, vec: List[float]) -> Optional[float]:
        if not self.available:
            return None
        return float(self.model.predict_proba(np.array([vec]))[0][1])

    def explain(self, vec: List[float], top: int = 8) -> Optional[dict]:
        """Perturbation (occlusion) attribution: replace feature i with the legit median."""
        if not self.available:
            return None
        medians = self.meta.get("legit_medians", {})
        base = np.array(vec, dtype=float)
        rows = [base]
        for i, n in enumerate(FEATURE_NAMES):
            r = base.copy()
            r[i] = medians.get(n, 0.0)
            rows.append(r)
        probs = self.model.predict_proba(np.array(rows))[:, 1]
        p0 = float(probs[0])
        contrib = [{"name": n, "label": FEATURE_LABELS[n], "value": round(float(base[i]), 3),
                    "contribution": round(p0 - float(probs[i + 1]), 4)}
                   for i, n in enumerate(FEATURE_NAMES)]
        contrib.sort(key=lambda c: -abs(c["contribution"]))
        return {"method": "Perturbation attribution (feature replaced by legitimate-URL median)",
                "model_probability": round(p0, 4), "features": contrib[:top]}


store = ModelStore()
