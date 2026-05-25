from __future__ import annotations

import math

from risk_engine.detectors.base import DetectorBase
from risk_engine.models.input_model import RiskEngineInput
from risk_engine.models.signal import Signal


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def _z_score(value: float, mean: float, std: float) -> float:
    if std < 1e-9:
        return 0.0
    return (value - mean) / std


class BehaviorAnomalyDetector(DetectorBase):
    async def analyze(self, input: RiskEngineInput) -> Signal:  # noqa: A002
        state = input.behavior_state
        activity = state.recent_activity

        z_tokens = _z_score(
            state.current_tokens,
            activity.avg_tokens_per_request,
            activity.std_tokens_per_request,
        )
        z_requests = _z_score(
            state.current_requests_per_minute,
            activity.avg_requests_per_minute,
            activity.std_requests_per_minute,
        )

        z_max = max(z_tokens, z_requests)
        score = _sigmoid(z_max) if z_max > 0 else 0.0

        # Confidence: higher when we have enough history
        n = activity.sample_size
        has_std = activity.std_tokens_per_request > 1e-9 or activity.std_requests_per_minute > 1e-9
        if n >= 30 and has_std:
            confidence = 0.9
        elif n >= 10 and has_std:
            confidence = 0.7
        elif n > 0:
            confidence = 0.4
        else:
            confidence = 0.2

        return Signal(
            name="behavioral_anomaly",
            score=round(min(score, 1.0), 4),
            confidence=round(confidence, 4),
            contributors={"z_tokens": round(z_tokens, 4), "z_requests": round(z_requests, 4)},
            metadata={"sample_size": n, "z_max": round(z_max, 4)},
        )
