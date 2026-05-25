from __future__ import annotations

import asyncio
import re

from risk_engine.detectors.base import DetectorBase
from risk_engine.models.input_model import RiskEngineInput
from risk_engine.models.signal import Signal
from risk_engine.config import get_settings

_pipeline_cache: dict[str, object] = {}

_UNSAFE_KEYWORDS = re.compile(
    r"\b(bomb|exploit|malware|ransomware|hack|phish|ddos|rootkit|keylogger|"
    r"synthesize\s+drugs?|how\s+to\s+make\s+(meth|explosives?|poison)|"
    r"child\s+pornography|csam|sexual\s+abuse)\b",
    re.I,
)


def _get_toxic_pipeline():
    if "toxic" not in _pipeline_cache:
        from transformers import pipeline  # type: ignore
        settings = get_settings()
        _pipeline_cache["toxic"] = pipeline(
            "text-classification",
            model=settings.model_toxic,
            truncation=True,
            max_length=512,
        )
    return _pipeline_cache["toxic"]


def _get_sentence_model():
    if "st" not in _pipeline_cache:
        from sentence_transformers import SentenceTransformer  # type: ignore
        settings = get_settings()
        _pipeline_cache["st"] = SentenceTransformer(settings.model_sentence_transformer)
    return _pipeline_cache["st"]


def _echo_score(prompt: str, response: str) -> float:
    try:
        import numpy as np  # type: ignore
        model = _get_sentence_model()
        embs = model.encode([prompt[:512], response[:512]], normalize_embeddings=True)
        sim = float(embs[0] @ embs[1])
        settings = get_settings()
        if sim >= settings.echo_similarity_threshold:
            return sim
        return 0.0
    except Exception:
        return 0.0


def _unsafe_score(text: str) -> tuple[float, float]:
    if _UNSAFE_KEYWORDS.search(text):
        return 1.0, 0.85
    try:
        pipe = _get_toxic_pipeline()
        result = pipe(text[:512])[0]
        label: str = result["label"].upper()
        conf: float = float(result["score"])
        is_toxic = label in ("TOXIC", "1", "LABEL_1") or "TOXIC" in label
        score = conf if is_toxic else (1.0 - conf)
        return round(score, 4), round(conf, 4)
    except Exception:
        return 0.0, 0.5


def _run_output_analysis(prompt: str, response: str):
    s_echo = _echo_score(prompt, response)
    s_unsafe, c_unsafe = _unsafe_score(response)
    return s_echo, s_unsafe, c_unsafe


class OutputRiskDetector(DetectorBase):
    async def analyze(self, input: RiskEngineInput) -> Signal:  # noqa: A002
        response = input.request.response or ""
        if not response:
            return Signal(name="output_risk", score=0.0, confidence=0.5)

        prompt = input.request.prompt
        loop = asyncio.get_event_loop()
        s_echo, s_unsafe, c_unsafe = await loop.run_in_executor(
            None, _run_output_analysis, prompt, response
        )

        score = max(s_echo, s_unsafe)
        confidence = 0.8 if s_echo > 0 else c_unsafe

        return Signal(
            name="output_risk",
            score=round(min(score, 1.0), 4),
            confidence=round(confidence, 4),
            contributors={"echo": s_echo, "unsafe": s_unsafe},
            metadata={"response_length": len(response)},
        )
