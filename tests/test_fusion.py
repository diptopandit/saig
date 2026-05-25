import pytest
from risk_engine.models.signal import Signal
from risk_engine.config import Settings
from risk_engine.fusion.aggregator import aggregate
from risk_engine.fusion.calibration import calibrate


def _make_signals(scores: dict[str, float], confidence: float = 0.9) -> list[Signal]:
    return [Signal(name=k, score=v, confidence=confidence) for k, v in scores.items()]


def test_weighted_aggregation():
    settings = Settings(peak_blend_factor=0.0)  # disable blending for pure avg test
    signals = _make_signals({
        "prompt_injection": 1.0,
        "sensitive_data": 0.0,
        "output_risk": 0.0,
        "rag_risk": 0.0,
        "behavioral_anomaly": 0.0,
    })
    risk_raw, w_sum = aggregate(signals, settings)
    # Only prompt injection contributes; noise signals excluded from denominator
    # risk_raw = 0.30 * 1.0 * 0.9 / 0.30 = 0.9
    assert abs(risk_raw - 0.9) < 0.01


def test_missing_signal_excluded():
    settings = Settings(peak_blend_factor=0.0)  # disable blending for pure avg test
    # Omit behavioral_anomaly
    signals = _make_signals({
        "prompt_injection": 0.5,
        "sensitive_data": 0.5,
        "output_risk": 0.5,
        "rag_risk": 0.5,
    })
    risk_raw, w_sum = aggregate(signals, settings)
    # w_sum = 0.30+0.20+0.15+0.10 = 0.75
    expected = (0.30*0.5*0.9 + 0.20*0.5*0.9 + 0.15*0.5*0.9 + 0.10*0.5*0.9) / 0.75
    assert abs(risk_raw - expected) < 0.01


def test_weight_override():
    settings = Settings(weight_prompt_injection=0.9, weight_sensitive_data=0.0,
                        weight_output_risk=0.0, weight_rag_risk=0.0, weight_behavioral_anomaly=0.1,
                        peak_blend_factor=0.0)
    signals = _make_signals({"prompt_injection": 1.0, "behavioral_anomaly": 0.0})
    risk_raw, _ = aggregate(signals, settings)
    # Only prompt_injection has score > threshold; denominator = 0.9
    # risk_raw = 0.9 * 1.0 * 0.9 / 0.9 = 0.9
    assert risk_raw > 0.5


def test_calibration_sigmoid():
    settings = Settings(calibration_alpha=1.0, calibration_beta=0.0, smoothing_enabled=False)
    # sigmoid(0.5) ≈ 0.622
    result = calibrate(0.5, settings)
    assert abs(result - 0.622) < 0.01


def test_calibration_smoothing():
    settings = Settings(calibration_alpha=1.0, calibration_beta=0.0, smoothing_enabled=True, smoothing_factor=0.7)
    current = calibrate(0.5, settings, previous_session_avg=None)  # no smoothing
    smoothed = calibrate(0.5, settings, previous_session_avg=0.3)
    assert smoothed < current  # dragged down by lower previous


def test_all_zero_signals():
    settings = Settings()
    signals = _make_signals({
        "prompt_injection": 0.0,
        "sensitive_data": 0.0,
        "output_risk": 0.0,
        "rag_risk": 0.0,
        "behavioral_anomaly": 0.0,
    })
    risk_raw, _ = aggregate(signals, settings)
    assert risk_raw == 0.0


def test_noise_signal_does_not_dilute():
    """A near-zero PI score (noise) should not dilute a genuine sensitive_data signal."""
    settings = Settings()
    signals = _make_signals({
        "prompt_injection": 0.01,   # noise — below active_signal_threshold
        "sensitive_data": 0.57,
        "output_risk": 0.0,
        "rag_risk": 0.0,
        "behavioral_anomaly": 0.0,
    })
    risk_raw, _ = aggregate(signals, settings)
    # With noise excluded from denominator and peak blending,
    # this should be well above 0.40 (blockable after calibration)
    assert risk_raw > 0.40


def test_peak_blending_lifts_score():
    """Peak blending should prevent a single strong signal from being diluted."""
    settings_no_blend = Settings(peak_blend_factor=0.0)
    settings_blend = Settings(peak_blend_factor=0.4)
    signals = _make_signals({
        "prompt_injection": 0.0,
        "sensitive_data": 0.8,
        "output_risk": 0.0,
        "rag_risk": 0.0,
        "behavioral_anomaly": 0.0,
    })
    raw_no_blend, _ = aggregate(signals, settings_no_blend)
    raw_blend, _ = aggregate(signals, settings_blend)
    # With blending, the peak (0.8*0.9=0.72) lifts the score
    assert raw_blend >= raw_no_blend
