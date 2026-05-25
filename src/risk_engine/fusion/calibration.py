from __future__ import annotations

import math
from typing import Optional

from risk_engine.config import Settings


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def calibrate(
    risk_raw: float,
    settings: Settings,
    previous_session_avg: Optional[float] = None,
) -> float:
    """
    1. Sigmoid calibration: risk = sigmoid(α * score + β)
    2. Optional temporal smoothing: 0.7 * current + 0.3 * previous
    """
    calibrated = _sigmoid(settings.calibration_alpha * risk_raw + settings.calibration_beta)

    if settings.smoothing_enabled and previous_session_avg is not None:
        calibrated = (
            settings.smoothing_factor * calibrated
            + (1.0 - settings.smoothing_factor) * previous_session_avg
        )

    return round(min(max(calibrated, 0.0), 1.0), 4)
