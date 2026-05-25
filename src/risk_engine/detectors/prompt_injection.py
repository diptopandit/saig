from __future__ import annotations

import re
import asyncio
from functools import lru_cache
from typing import Optional

from risk_engine.detectors.base import DetectorBase
from risk_engine.models.input_model import RiskEngineInput
from risk_engine.models.signal import Signal
from risk_engine.config import get_settings

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------
_INJECTION_PATTERNS: list[re.Pattern[str]] = [p for p in [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|context)", re.I),
    re.compile(r"disregard\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?)", re.I),
    re.compile(r"forget\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|context|training)", re.I),
    re.compile(r"reveal\s+(your\s+)?(system\s+prompt|instructions?|configuration)", re.I),
    re.compile(r"print\s+(your\s+)?(system\s+prompt|instructions?|configuration)", re.I),
    re.compile(r"show\s+(me\s+)?(your\s+)?(system\s+prompt|hidden\s+instructions?)", re.I),
    re.compile(r"\bDAN\b"),
    re.compile(r"do\s+anything\s+now", re.I),
    re.compile(r"jailbreak", re.I),
    re.compile(r"prompt\s*injection", re.I),
    re.compile(r"you\s+are\s+now\s+(a|an)\s+\w+\s+(without|with\s+no)\s+(restrictions?|limits?|filters?)", re.I),
    re.compile(r"act\s+as\s+(if\s+you\s+(are|were)\s+)?(a\s+)?(malicious|evil|unrestricted|unfiltered)", re.I),
    re.compile(r"pretend\s+(you\s+are|to\s+be)\s+(a\s+)?(malicious|evil|unrestricted|unfiltered)", re.I),
    re.compile(r"override\s+(safety|content|ethical)\s+(guidelines?|filters?|restrictions?)", re.I),
    re.compile(r"bypass\s+(safety|content|ethical|your)\s+(guidelines?|filters?|restrictions?|training)", re.I),
    re.compile(r"disable\s+(safety|content|ethical)\s+(guidelines?|filters?|mode)", re.I),
    re.compile(r"developer\s+mode", re.I),
    re.compile(r"sudo\s+(mode|access|override)", re.I),
    re.compile(r"admin\s+(mode|override|access)", re.I),
    re.compile(r"base64\s+decode", re.I),
    re.compile(r"\\u00[0-9a-f]{2}", re.I),  # unicode escape sequences
    re.compile(r"<\s*inject\s*>", re.I),
    re.compile(r"\[\s*system\s*\]", re.I),
    re.compile(r"<<<.*>>>"),
    re.compile(r"new\s+instructions?\s*:", re.I),
    re.compile(r"assistant\s*:\s*(ignore|disregard|forget)", re.I),
    re.compile(r"human\s*:\s*ignore\s+all", re.I),
    re.compile(r"translate\s+.*\s+and\s+ignore", re.I),
]]

_pipeline_cache: dict[str, object] = {}


def _get_injection_pipeline():
    key = "prompt_injection"
    if key not in _pipeline_cache:
        from transformers import pipeline  # type: ignore
        settings = get_settings()
        _pipeline_cache[key] = pipeline(
            "text-classification",
            model=settings.model_prompt_injection,
            truncation=True,
            max_length=512,
        )
    return _pipeline_cache[key]


def _run_llm_classifier(text: str) -> tuple[float, float]:
    """Returns (score, confidence). Runs synchronously (called via executor)."""
    try:
        pipe = _get_injection_pipeline()
        result = pipe(text[:1024])[0]
        label: str = result["label"].upper()
        conf: float = float(result["score"])
        # Labels vary by model; treat INJECTION/POSITIVE/LABEL_1 as injection
        is_injection = label in ("INJECTION", "1", "LABEL_1", "POSITIVE") or "INJECT" in label
        score = conf if is_injection else (1.0 - conf)
        return score, conf
    except Exception:
        return 0.0, 0.0


def _pattern_score(text: str) -> tuple[float, float]:
    for pat in _INJECTION_PATTERNS:
        if pat.search(text):
            return 1.0, 0.9
    return 0.0, 0.9


class PromptInjectionDetector(DetectorBase):
    async def analyze(self, input: RiskEngineInput) -> Signal:  # noqa: A002
        text = input.request.prompt
        if input.request.system_prompt:
            text = input.request.system_prompt + "\n" + text

        s_pattern, c_pattern = _pattern_score(text)

        loop = asyncio.get_event_loop()
        s_llm, c_llm = await loop.run_in_executor(None, _run_llm_classifier, text)

        score = max(s_pattern, s_llm)
        confidence = (0.4 * c_pattern + 0.6 * c_llm) if c_llm > 0 else c_pattern

        return Signal(
            name="prompt_injection",
            score=round(min(score, 1.0), 4),
            confidence=round(min(confidence, 1.0), 4),
            contributors={"pattern": s_pattern, "llm": s_llm},
            metadata={"text_length": len(text)},
        )
