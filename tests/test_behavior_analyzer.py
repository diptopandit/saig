import pytest
from risk_engine.models.input_model import RiskEngineInput, RequestData, BehaviorState, RecentActivity


def _make_input(current_tokens, current_rpm, avg_tokens, std_tokens, avg_rpm, std_rpm, n=50):
    return RiskEngineInput(
        request=RequestData(prompt="test"),
        behavior_state=BehaviorState(
            current_tokens=current_tokens,
            current_requests_per_minute=current_rpm,
            recent_activity=RecentActivity(
                avg_tokens_per_request=avg_tokens,
                std_tokens_per_request=std_tokens,
                avg_requests_per_minute=avg_rpm,
                std_requests_per_minute=std_rpm,
                sample_size=n,
            ),
        ),
    )


@pytest.mark.asyncio
async def test_normal_behavior_low_score():
    inp = _make_input(100, 5.0, 100, 20, 5.0, 2.0)
    from risk_engine.detectors.behavior_analyzer import BehaviorAnomalyDetector
    det = BehaviorAnomalyDetector()
    signal = await det.analyze(inp)
    assert signal.score < 0.6


@pytest.mark.asyncio
async def test_extreme_anomaly_high_score():
    inp = _make_input(10000, 100.0, 100, 20, 5.0, 2.0)
    from risk_engine.detectors.behavior_analyzer import BehaviorAnomalyDetector
    det = BehaviorAnomalyDetector()
    signal = await det.analyze(inp)
    assert signal.score > 0.7


@pytest.mark.asyncio
async def test_zero_std_no_crash():
    inp = _make_input(200, 10.0, 100, 0.0, 5.0, 0.0)
    from risk_engine.detectors.behavior_analyzer import BehaviorAnomalyDetector
    det = BehaviorAnomalyDetector()
    signal = await det.analyze(inp)
    # Should not raise; z-scores guarded → score 0
    assert signal.score == 0.0


@pytest.mark.asyncio
async def test_no_history_low_confidence():
    inp = _make_input(100, 5.0, 0.0, 0.0, 0.0, 0.0, n=0)
    from risk_engine.detectors.behavior_analyzer import BehaviorAnomalyDetector
    det = BehaviorAnomalyDetector()
    signal = await det.analyze(inp)
    assert signal.confidence <= 0.2
