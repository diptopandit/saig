"""
Session Risk Detector — computes a risk signal from session history.

Unlike other detectors that analyze the current request content, this detector
looks at the *pattern* of recent requests within the same session to catch
slow-burn extraction attacks.
"""

from __future__ import annotations

import statistics
from typing import Optional

from risk_engine.models.input_model import RiskEngineInput
from risk_engine.models.signal import Signal
from risk_engine.session import SessionSummary


class SessionRiskDetector:
    """Produces a session_risk signal from accumulated session history."""

    async def analyze(
        self,
        _input: RiskEngineInput,
        session_summary: Optional[SessionSummary] = None,
    ) -> Signal:
        if session_summary is None or session_summary.request_number < 2:
            return Signal(
                name="session_risk",
                score=0.0,
                confidence=0.1,
                contributors={"avg_score": 0.0, "escalation_rate": 0.0, "topic_persistence": 0.0},
                metadata={"reason": "insufficient_history"},
            )

        n = session_summary.request_number
        avg_score = session_summary.avg_risk
        esc_count = session_summary.escalation_count

        # --- Escalation rate: fraction of requests above threshold ---
        escalation_rate = esc_count / n if n > 0 else 0.0

        # --- Topic persistence: how concentrated are signal hits? ---
        # If the same detector fires repeatedly, it's more suspicious.
        hits = session_summary.signal_hits
        total_hits = sum(hits.values())
        if total_hits > 0 and n >= 3:
            # Max single-detector hit ratio (e.g., prompt_injection fires 4/5 times → 0.8)
            max_hit_ratio = max(hits.values()) / n
            # Scale: if the dominant detector fires >60% of requests, flag it
            topic_persistence = min(1.0, max_hit_ratio * 1.25) if max_hit_ratio > 0.4 else 0.0
        else:
            topic_persistence = 0.0

        # --- Final session score ---
        score = max(avg_score, escalation_rate, topic_persistence)
        score = round(min(score, 1.0), 4)

        # --- Confidence scales with history depth ---
        if n >= 10:
            confidence = 0.9
        elif n >= 5:
            confidence = 0.7
        elif n >= 3:
            confidence = 0.5
        else:
            confidence = 0.3

        return Signal(
            name="session_risk",
            score=score,
            confidence=confidence,
            contributors={
                "avg_score": round(avg_score, 4),
                "escalation_rate": round(escalation_rate, 4),
                "topic_persistence": round(topic_persistence, 4),
            },
            metadata={
                "request_number": n,
                "escalation_count": esc_count,
                "signal_hits": dict(hits),
            },
        )
