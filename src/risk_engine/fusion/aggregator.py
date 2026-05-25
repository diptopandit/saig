from __future__ import annotations

from risk_engine.models.signal import Signal
from risk_engine.config import Settings


def aggregate(signals: list[Signal], settings: Settings) -> tuple[float, float]:
    """
    Returns (risk_raw, weight_sum).

    Two-stage fusion:
    1. Weighted average: Σ(W·S·C) / Σ(W)  for *active* signals only.
       Signals with score ≤ active_signal_threshold are treated as noise
       and excluded from the denominator.
    2. Peak blending: risk = (1−λ)·avg + λ·max(S·C) to prevent a single
       strong detector from being diluted by inactive detectors.
    """
    weight_map = {
        "prompt_injection": settings.weight_prompt_injection,
        "sensitive_data": settings.weight_sensitive_data,
        "output_risk": settings.weight_output_risk,
        "rag_risk": settings.weight_rag_risk,
        "behavioral_anomaly": settings.weight_behavioral_anomaly,
        "session_risk": settings.weight_session_risk,
    }

    threshold = settings.active_signal_threshold
    lam = settings.peak_blend_factor

    numerator = 0.0
    denominator = 0.0
    peak = 0.0

    for signal in signals:
        w = weight_map.get(signal.name, 0.0)
        if w == 0.0:
            continue
        sc = signal.score * signal.confidence
        contribution = w * sc
        numerator += contribution
        if signal.score > threshold:
            denominator += w
        if sc > peak:
            peak = sc

    if denominator == 0.0:
        return 0.0, 0.0

    weighted_avg = numerator / denominator
    risk_raw = (1.0 - lam) * weighted_avg + lam * peak

    return round(min(risk_raw, 1.0), 6), denominator
