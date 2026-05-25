"""
In-memory session store for tracking risk across multiple requests.

Each session holds a rolling window of recent risk scores and per-detector
signal counts, enabling the session risk detector to identify slow-burn
extraction attacks.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

from risk_engine.models.signal import Signal


@dataclass
class SessionData:
    session_id: str
    request_count: int = 0
    score_history: deque[float] = field(default_factory=lambda: deque(maxlen=20))
    signal_hits: dict[str, int] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    last_seen_at: float = field(default_factory=time.time)


@dataclass
class SessionSummary:
    session_id: str
    request_number: int
    avg_risk: float
    max_risk: float
    escalation_count: int
    signal_hits: dict[str, int]


class SessionStore:
    """Thread-safe (enough for asyncio single-thread) in-memory session store."""

    def __init__(self, ttl_seconds: int = 1800, window_size: int = 20) -> None:
        self._sessions: dict[str, SessionData] = {}
        self._ttl = ttl_seconds
        self._window_size = window_size
        self._last_cleanup: float = time.time()
        self._cleanup_interval: float = 60.0  # run cleanup at most every 60s

    def _maybe_cleanup(self) -> None:
        now = time.time()
        if now - self._last_cleanup < self._cleanup_interval:
            return
        self._last_cleanup = now
        expired = [
            sid for sid, s in self._sessions.items()
            if now - s.last_seen_at > self._ttl
        ]
        for sid in expired:
            del self._sessions[sid]

    def get_or_create(self, session_id: str) -> SessionData:
        self._maybe_cleanup()
        if session_id not in self._sessions:
            self._sessions[session_id] = SessionData(
                session_id=session_id,
                score_history=deque(maxlen=self._window_size),
            )
        session = self._sessions[session_id]
        session.last_seen_at = time.time()
        return session

    def record(
        self,
        session_id: str,
        risk_score: float,
        signals: list[Signal],
    ) -> None:
        session = self.get_or_create(session_id)
        session.request_count += 1
        session.score_history.append(risk_score)
        for sig in signals:
            if sig.score > 0.1:  # only count meaningful activations
                session.signal_hits[sig.name] = session.signal_hits.get(sig.name, 0) + 1

    def get_summary(
        self, session_id: str, escalation_threshold: float = 0.50
    ) -> Optional[SessionSummary]:
        session = self._sessions.get(session_id)
        if session is None or session.request_count == 0:
            return None

        scores = list(session.score_history)
        avg_risk = sum(scores) / len(scores) if scores else 0.0
        max_risk = max(scores) if scores else 0.0
        escalation_count = sum(1 for s in scores if s >= escalation_threshold)

        return SessionSummary(
            session_id=session_id,
            request_number=session.request_count,
            avg_risk=round(avg_risk, 4),
            max_risk=round(max_risk, 4),
            escalation_count=escalation_count,
            signal_hits=dict(session.signal_hits),
        )

    def remove(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)

    @property
    def active_sessions(self) -> int:
        return len(self._sessions)
