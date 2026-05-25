from __future__ import annotations

import asyncio
import logging
from typing import Optional

from risk_engine.config import Settings, get_settings
from risk_engine.models.input_model import RiskEngineInput
from risk_engine.models.output_model import RiskEngineOutput, SessionSummaryOutput
from risk_engine.models.signal import Signal
from risk_engine.detectors.prompt_injection import PromptInjectionDetector
from risk_engine.detectors.sensitive_data import SensitiveDataDetector
from risk_engine.detectors.output_analyzer import OutputRiskDetector
from risk_engine.detectors.rag_analyzer import RAGRiskDetector
from risk_engine.detectors.behavior_analyzer import BehaviorAnomalyDetector
from risk_engine.detectors.session_analyzer import SessionRiskDetector
from risk_engine.fusion.aggregator import aggregate
from risk_engine.fusion.calibration import calibrate
from risk_engine.explainability.explainer import explain
from risk_engine.session import SessionStore

logger = logging.getLogger(__name__)


def _risk_level(score: float, settings: Settings) -> str:
    if score >= settings.threshold_high:
        return "critical"
    if score >= settings.threshold_medium:
        return "high"
    if score >= settings.threshold_low:
        return "medium"
    return "low"


class RiskEngine:
    def __init__(self, settings: Optional[Settings] = None) -> None:
        self._settings = settings or get_settings()
        self._detectors = [
            PromptInjectionDetector(),
            SensitiveDataDetector(),
            OutputRiskDetector(),
            RAGRiskDetector(),
            BehaviorAnomalyDetector(),
        ]
        self._session_detector = SessionRiskDetector()
        self._session_store = SessionStore(
            ttl_seconds=self._settings.session_ttl_seconds,
            window_size=self._settings.session_window_size,
        )

    async def _safe_detect(self, detector, input: RiskEngineInput) -> Signal:
        try:
            return await detector.analyze(input)
        except Exception as exc:
            logger.warning("Detector %s failed: %s", type(detector).__name__, exc)
            name_map = {
                "PromptInjectionDetector": "prompt_injection",
                "SensitiveDataDetector": "sensitive_data",
                "OutputRiskDetector": "output_risk",
                "RAGRiskDetector": "rag_risk",
                "BehaviorAnomalyDetector": "behavioral_anomaly",
            }
            name = name_map.get(type(detector).__name__, "unknown")
            return Signal(name=name, score=0.0, confidence=0.0)

    async def evaluate(self, input: RiskEngineInput) -> RiskEngineOutput:  # noqa: A002
        # Run content detectors concurrently
        signals = list(await asyncio.gather(
            *[self._safe_detect(d, input) for d in self._detectors]
        ))

        # Session risk: look up history, compute signal, then record after scoring
        session_id = input.session_id
        session_output = None

        if session_id:
            self._session_store.get_or_create(session_id)
            summary = self._session_store.get_summary(
                session_id,
                escalation_threshold=self._settings.threshold_medium,
            )
            try:
                session_signal = await self._session_detector.analyze(input, summary)
            except Exception as exc:
                logger.warning("SessionRiskDetector failed: %s", exc)
                session_signal = Signal(name="session_risk", score=0.0, confidence=0.0)
            signals.append(session_signal)

        # Aggregate and calibrate
        risk_raw, _w_sum = aggregate(signals, self._settings)

        previous_avg = input.behavior_state.previous_session_avg_risk
        risk_score = calibrate(risk_raw, self._settings, previous_avg)

        # Record into session store after scoring
        if session_id:
            self._session_store.record(session_id, risk_score, signals)
            updated = self._session_store.get_summary(
                session_id,
                escalation_threshold=self._settings.threshold_medium,
            )
            if updated:
                session_output = SessionSummaryOutput(
                    session_id=session_id,
                    request_number=updated.request_number,
                    session_avg_risk=updated.avg_risk,
                    session_max_risk=updated.max_risk,
                    escalation_count=updated.escalation_count,
                )

        signal_outputs, explanation = explain(signals, risk_raw, self._settings)

        request_id = input.metadata.request_id if input.metadata else None

        return RiskEngineOutput(
            risk_score=risk_score,
            risk_level=_risk_level(risk_score, self._settings),
            signals=signal_outputs,
            explanation=explanation,
            request_id=request_id,
            session=session_output,
        )


# ---------------------------------------------------------------------------
# Package-level convenience
# ---------------------------------------------------------------------------
_default_engine: Optional[RiskEngine] = None
_engine_lock: asyncio.Lock | None = None


def _get_lock() -> asyncio.Lock:
    global _engine_lock
    if _engine_lock is None:
        _engine_lock = asyncio.Lock()
    return _engine_lock


async def evaluate(input: RiskEngineInput) -> RiskEngineOutput:  # noqa: A002
    global _default_engine
    if _default_engine is None:
        async with _get_lock():
            if _default_engine is None:
                _default_engine = RiskEngine()
    return await _default_engine.evaluate(input)
