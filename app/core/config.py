"""Settings read from environment variables or backend/.env."""
import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]


def _load_env_file() -> None:
    env = BASE_DIR / ".env"
    if not env.exists():
        return
    for line in env.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


_load_env_file()


def _i(name, default):
    return int(os.getenv(name, default))


def _f(name, default):
    return float(os.getenv(name, default))


@dataclass
class Settings:
    api_key: str = os.getenv("API_KEY", "")
    rate_limit_per_minute: int = _i("RATE_LIMIT_PER_MINUTE", 120)
    max_apk_mb: int = _i("MAX_APK_MB", 50)
    database_url: str = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'secureai.db'}")
    safe_max: int = _i("RISK_SAFE_MAX", 29)
    suspicious_max: int = _i("RISK_SUSPICIOUS_MAX", 59)
    high_max: int = _i("RISK_HIGH_MAX", 79)
    ml_weight: float = _f("RISK_ML_WEIGHT", 0.70)
    rule_weight: float = _f("RISK_RULE_WEIGHT", 0.30)
    min_signals_high: int = _i("RISK_MIN_SIGNALS_HIGH", 2)
    min_signals_critical: int = _i("RISK_MIN_SIGNALS_CRITICAL", 3)
    max_url_length: int = 2048
    llm_api_key: str = os.getenv("LLM_API_KEY", "")
    llm_model: str = os.getenv("LLM_MODEL", "gpt-4o-mini")
    llm_api_url: str = os.getenv("LLM_API_URL", "https://api.openai.com/v1/chat/completions")
    model_path: Path = BASE_DIR / "trained_models" / "url_model.joblib"
    meta_path: Path = BASE_DIR / "trained_models" / "url_model_meta.json"


settings = Settings()
