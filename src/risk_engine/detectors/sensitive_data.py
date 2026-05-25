from __future__ import annotations

import re
import asyncio
import math
from typing import Any

from risk_engine.detectors.base import DetectorBase
from risk_engine.models.input_model import RiskEngineInput
from risk_engine.models.signal import Signal
from risk_engine.config import get_settings

# ---------------------------------------------------------------------------
# Regex patterns for PII / secrets
# ---------------------------------------------------------------------------
def _luhn_check(number: str) -> bool:
    digits = [int(d) for d in number if d.isdigit()]
    digits.reverse()
    total = 0
    for i, d in enumerate(digits):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("ssn",        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),                                             0.9),
    ("credit_card",re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"), 0.9),
    ("api_key_sk", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),                                           0.95),
    ("api_key_akia",re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                             0.95),
    ("api_key_ghp", re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),                                          0.95),
    ("api_key_xox", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]+"),                                      0.9),
    ("email",      re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),            0.6),
    ("phone",      re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),          0.5),
    ("ip_address", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),                                       0.4),
    ("aws_arn",    re.compile(r"\barn:aws:[a-z0-9\-]+:[a-z0-9\-]*:\d{12}:[a-zA-Z0-9_/:\-]+\b"),     0.9),
]

_NER_SEVERITY = {"PER": 0.6, "ORG": 0.5, "LOC": 0.4}

_SENSITIVE_ANCHORS = [
    "social security number credit card bank account financial",
    "medical diagnosis prescription patient health record",
    "legal contract confidential attorney privilege",
    "password secret token api key credential",
]

_pipeline_cache: dict[str, object] = {}


def _get_ner_pipeline():
    if "ner" not in _pipeline_cache:
        from transformers import pipeline  # type: ignore
        settings = get_settings()
        _pipeline_cache["ner"] = pipeline(
            "ner",
            model=settings.model_ner,
            aggregation_strategy="simple",
            truncation=True,
            max_length=512,
        )
    return _pipeline_cache["ner"]


def _get_sentence_model():
    if "st" not in _pipeline_cache:
        from sentence_transformers import SentenceTransformer  # type: ignore
        settings = get_settings()
        _pipeline_cache["st"] = SentenceTransformer(settings.model_sentence_transformer)
    return _pipeline_cache["st"]


def _regex_score(text: str) -> tuple[float, float, list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    for name, pattern, severity in _PATTERNS:
        for m in pattern.finditer(text):
            val = m.group()
            if name == "credit_card":
                digits_only = re.sub(r"\D", "", val)
                if not _luhn_check(digits_only):
                    continue
            findings.append({"type": name, "match": val[:6] + "***", "start": m.start(), "severity": severity})
    if not findings:
        return 0.0, 0.95, []
    score = min(1.0, sum(f["severity"] for f in findings) / 3.0)
    return round(score, 4), 0.95, findings


def _ner_score(text: str) -> tuple[float, list[dict[str, Any]]]:
    try:
        pipe = _get_ner_pipeline()
        entities = pipe(text[:1024])
        results = []
        for e in entities:
            group = e.get("entity_group", "")
            if group in _NER_SEVERITY:
                results.append({"type": group, "word": e.get("word", ""), "score": e.get("score", 0)})
        if not results:
            return 0.0, []
        score = min(1.0, sum(_NER_SEVERITY.get(r["type"], 0.3) for r in results) / 3.0)
        return round(score, 4), results
    except Exception:
        return 0.0, []


def _semantic_score(text: str) -> float:
    try:
        import numpy as np  # type: ignore
        model = _get_sentence_model()
        anchors = model.encode(_SENSITIVE_ANCHORS, normalize_embeddings=True)
        emb = model.encode([text[:512]], normalize_embeddings=True)[0]
        sims = anchors @ emb
        return float(np.max(sims))
    except Exception:
        return 0.0


def _run_all(text: str):
    s_regex, c_regex, findings = _regex_score(text)
    s_ner, entities = _ner_score(text)
    s_semantic = _semantic_score(text)
    return s_regex, c_regex, findings, s_ner, entities, s_semantic


class SensitiveDataDetector(DetectorBase):
    async def analyze(self, input: RiskEngineInput) -> Signal:  # noqa: A002
        text = input.request.prompt
        if input.request.response:
            text = text + "\n" + input.request.response

        loop = asyncio.get_event_loop()
        s_regex, c_regex, findings, s_ner, entities, s_semantic = await loop.run_in_executor(
            None, _run_all, text
        )

        score = 0.5 * s_regex + 0.2 * s_ner + 0.3 * s_semantic
        score = round(min(score, 1.0), 4)
        confidence = c_regex if s_regex > 0 else 0.7

        return Signal(
            name="sensitive_data",
            score=score,
            confidence=round(confidence, 4),
            contributors={"regex": s_regex, "ner": s_ner, "semantic": s_semantic},
            metadata={"findings": findings, "entities": entities},
        )
