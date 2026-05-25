"""Tests for the SessionStore."""

from __future__ import annotations

import time
from unittest.mock import patch

import pytest

from risk_engine.session import SessionStore, SessionData, SessionSummary
from risk_engine.models.signal import Signal


def _make_signal(name: str, score: float, confidence: float = 0.9) -> Signal:
    return Signal(name=name, score=score, confidence=confidence)


class TestSessionStore:
    def test_get_or_create_new_session(self):
        store = SessionStore()
        session = store.get_or_create("abc123")
        assert session.session_id == "abc123"
        assert session.request_count == 0
        assert len(session.score_history) == 0
        assert store.active_sessions == 1

    def test_get_or_create_existing_session(self):
        store = SessionStore()
        s1 = store.get_or_create("abc123")
        s2 = store.get_or_create("abc123")
        assert s1 is s2
        assert store.active_sessions == 1

    def test_record_updates_session(self):
        store = SessionStore()
        signals = [
            _make_signal("prompt_injection", 0.8),
            _make_signal("sensitive_data", 0.1),
        ]
        store.record("s1", 0.65, signals)
        session = store.get_or_create("s1")
        assert session.request_count == 1
        assert list(session.score_history) == [0.65]
        # Only prompt_injection > 0.1 threshold
        assert session.signal_hits["prompt_injection"] == 1
        assert "sensitive_data" not in session.signal_hits  # score=0.1 not > 0.1

    def test_record_multiple_requests(self):
        store = SessionStore()
        for i in range(5):
            store.record("s1", 0.2 * i, [_make_signal("prompt_injection", 0.5)])

        session = store.get_or_create("s1")
        assert session.request_count == 5
        assert session.signal_hits["prompt_injection"] == 5

    def test_get_summary_no_requests(self):
        store = SessionStore()
        summary = store.get_summary("nonexistent")
        assert summary is None

    def test_get_summary_with_data(self):
        store = SessionStore()
        store.record("s1", 0.3, [_make_signal("prompt_injection", 0.6)])
        store.record("s1", 0.7, [_make_signal("prompt_injection", 0.8)])
        store.record("s1", 0.5, [_make_signal("sensitive_data", 0.5)])

        summary = store.get_summary("s1", escalation_threshold=0.5)
        assert summary is not None
        assert summary.session_id == "s1"
        assert summary.request_number == 3
        assert summary.avg_risk == round((0.3 + 0.7 + 0.5) / 3, 4)
        assert summary.max_risk == 0.7
        assert summary.escalation_count == 2  # 0.7 and 0.5 >= 0.5

    def test_window_size_limit(self):
        store = SessionStore(window_size=5)
        for i in range(10):
            store.record("s1", 0.1 * i, [])
        session = store.get_or_create("s1")
        assert len(session.score_history) == 5
        expected = [0.5, 0.6, 0.7, 0.8, 0.9]
        for actual, exp in zip(session.score_history, expected):
            assert abs(actual - exp) < 1e-9

    def test_ttl_expiry(self):
        store = SessionStore(ttl_seconds=60)
        store.get_or_create("old_session")

        # Manually set last_seen to the past
        store._sessions["old_session"].last_seen_at = time.time() - 120

        # Force cleanup
        store._last_cleanup = 0
        store.get_or_create("new_session")

        assert "old_session" not in store._sessions
        assert store.active_sessions == 1

    def test_remove(self):
        store = SessionStore()
        store.get_or_create("s1")
        assert store.active_sessions == 1
        store.remove("s1")
        assert store.active_sessions == 0

    def test_remove_nonexistent(self):
        store = SessionStore()
        store.remove("nope")  # should not raise

    def test_multiple_sessions(self):
        store = SessionStore()
        store.get_or_create("s1")
        store.get_or_create("s2")
        store.get_or_create("s3")
        assert store.active_sessions == 3
