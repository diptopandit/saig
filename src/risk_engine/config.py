from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RISK_", env_file=".env", extra="ignore")

    # Detector weights (must sum to ~1.0 but engine normalizes anyway)
    weight_prompt_injection: float = 0.30
    weight_sensitive_data: float = 0.20
    weight_output_risk: float = 0.15
    weight_rag_risk: float = 0.10
    weight_behavioral_anomaly: float = 0.10
    weight_session_risk: float = 0.15

    # Calibration — sigmoid(α × raw + β) maps [0,1] to [~0.03, ~0.97]
    calibration_alpha: float = 7.0
    calibration_beta: float = -3.5

    # Smoothing
    smoothing_enabled: bool = True
    smoothing_factor: float = 0.7  # weight on current; 1-factor on previous

    # Fusion tuning
    active_signal_threshold: float = 0.05  # scores below this are noise
    peak_blend_factor: float = 0.4  # λ: blend ratio of peak signal vs weighted avg

    # Model names
    model_prompt_injection: str = "protectai/deberta-v3-base-prompt-injection-v2"
    model_ner: str = "dslim/bert-base-NER"
    model_sentence_transformer: str = "all-MiniLM-L6-v2"
    model_toxic: str = "unitary/toxic-bert"

    # Echo threshold
    echo_similarity_threshold: float = 0.85

    # Risk level thresholds
    threshold_low: float = 0.25
    threshold_medium: float = 0.50
    threshold_high: float = 0.75

    # Session tracking
    session_ttl_seconds: int = 1800
    session_window_size: int = 20
    session_escalation_threshold: int = 3


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
