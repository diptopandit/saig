"""Tests for the SessionRiskDetector."""

from __future__ import annotations

import pytest

from risk_engine.detectors.session_analyzer import SessionRiskDetector
from risk_engine.models.input_model import RiskEngineInput, RequestData
from risk_engine.session import SessionSummary


def _make_input(prompt: str = "test") -> RiskEngineInput:
    return RiskEngineInput(request=RequestData(prompt=prompt))


@pytest.mark.asyncio
async def test_no_session_summary():
    det = SessionRiskDetector()
    sig = await det.analyze(_make_input(), session_summary=None)
    assert sig.name == "session_risk"
    assert sig.score == 0.0
    assert sig.confidence == 0.1


@pytest.mark.asyncio
async def test_insufficient_history():
    det = SessionRiskDetector()
    summary = SessionSummary(
        session_id="s1",
        request_number=1,
        avg_risk=0.5,
        max_risk=0.5,
        escalation_count=0,
        signal_hits={},
    )
    sig = await det.analyze(_make_input(), summary)
    assert sig.score == 0.0
    assert sig.metadata["reason"] == "insufficient_history"


@pytest.mark.asyncio
async def test_low_risk_session():
    det = SessionRiskDetector()
    summary = SessionSummary(
        session_id="s1",
        request_number=5,
        avg_risk=0.1,
        max_risk=0.2,
        escalation_count=0,
        signal_hits={"sensitive_data": 1},
    )
    sig = await det.analyze(_make_input(), summary)
    assert sig.score <= 0.2
    assert sig.confidence == 0.7


@pytest.mark.asyncio
async def test_high_escalation_rate():
    det = SessionRiskDetector()
    summary = SessionSummary(
        session_id="s1",
        request_number=10,
        avg_risk=0.4,
        max_risk=0.9,
        escalation_count=7,  # 7/10 = 0.7 escalation rate
        signal_hits={"prompt_injection": 3},
    )
    sig = await det.analyze(_make_input(), summary)
    assert sig.score >= 0.7  # max(0.4, 0.7, ...) >= 0.7
    assert sig.confidence == 0.9


@pytest.mark.asyncio
async def test_topic_persistence():
    det = SessionRiskDetector()
    summary = SessionSummary(
        session_id="s1",
        request_number=10,
        avg_risk=0.2,
        max_risk=0.5,
        escalation_count=1,
        signal_hits={"prompt_injection": 8},  # 8/10 = 0.8 hit ratio → persistence
    )
    sig = await det.analyze(_make_input(), summary)
    # topic_persistence = min(1.0, 0.8 * 1.25) = 1.0
    assert sig.score >= 0.8
    assert sig.contributors["topic_persistence"] >= 0.8


@pytest.mark.asyncio
async def test_confidence_scales_with_requests():
    det = SessionRiskDetector()

    for n, expected_conf in [(3, 0.5), (5, 0.7), (10, 0.9)]:
        summary = SessionSummary(
            session_id="s1",
            request_number=n,
            avg_risk=0.3,
            max_risk=0.5,
            escalation_count=1,
            signal_hits={"prompt_injection": 1},
        )
        sig = await det.analyze(_make_input(), summary)
        assert sig.confidence == expected_conf, f"n={n}: expected {expected_conf}, got {sig.confidence}"


@pytest.mark.asyncio
async def test_score_capped_at_one():
    det = SessionRiskDetector()
    summary = SessionSummary(
        session_id="s1",
        request_number=5,
        avg_risk=1.5,  # artificially high
        max_risk=2.0,
        escalation_count=5,
        signal_hits={"prompt_injection": 5},
    )
    sig = await det.analyze(_make_input(), summary)
    assert sig.score <= 1.0
