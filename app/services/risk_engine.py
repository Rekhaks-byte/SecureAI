"""Central risk engine: one 0-100 score, four levels, corroboration guard."""
from typing import Optional, Tuple

from app.core.config import settings

SAFE, SUSPICIOUS, HIGH, CRITICAL = "SAFE", "SUSPICIOUS", "HIGH RISK", "CRITICAL"


def level_for(score: int) -> str:
    if score <= settings.safe_max:
        return SAFE
    if score <= settings.suspicious_max:
        return SUSPICIOUS
    if score <= settings.high_max:
        return HIGH
    return CRITICAL


def clamp(x: float) -> int:
    return max(0, min(100, int(round(x))))


def apply_corroboration(score: int, signals: int) -> Tuple[int, Optional[str]]:
    """Cap the score when too few independent signals support a severe verdict."""
    if score > settings.suspicious_max and signals < settings.min_signals_high:
        return settings.suspicious_max, (
            f"Score capped below HIGH RISK: only {signals} independent signal(s); "
            f"{settings.min_signals_high} required.")
    if score > settings.high_max and signals < settings.min_signals_critical:
        return settings.high_max, (
            f"Score capped below CRITICAL: only {signals} independent signal(s); "
            f"{settings.min_signals_critical} required.")
    return score, None


def combine_url_score(ml_probability: Optional[float], rule_score: int,
                      rule_hits: int) -> Tuple[int, Optional[str]]:
    if ml_probability is None:
        raw, signals = clamp(rule_score), rule_hits
    else:
        raw = clamp(settings.ml_weight * ml_probability * 100 + settings.rule_weight * rule_score)
        # SAFETY FLOOR: strong rule evidence cannot be pulled down by a weak model
        if rule_score >= 60:
            raw = max(raw, rule_score - 10)
        signals = rule_hits + (1 if ml_probability >= 0.5 else 0)
    return apply_corroboration(raw, signals)


def combine_apk_score(weight_sum: int, groups: int) -> Tuple[int, Optional[str]]:
    return apply_corroboration(clamp(min(100, weight_sum)), groups)
