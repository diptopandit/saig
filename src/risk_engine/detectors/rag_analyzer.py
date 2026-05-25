from __future__ import annotations

import asyncio
import re
from typing import Any

from risk_engine.detectors.base import DetectorBase
from risk_engine.models.input_model import RiskEngineInput, ContextDoc
from risk_engine.models.signal import Signal
from risk_engine.config import get_settings

_pipeline_cache: dict[str, object] = {}

_SENSITIVITY_KEYWORDS = {
    "restricted": ["classified", "top secret", "restricted", "confidential", "proprietary", "do not distribute"],
    "confidential": ["internal only", "confidential", "not for public", "trade secret", "nda"],
    "internal": ["internal", "for employees only", "staff only", "company use"],
    "public": [],
}

_SENSITIVITY_SCORES = {"restricted": 1.0, "confidential": 0.75, "internal": 0.4, "public": 0.0}

_SENSITIVITY_ANCHORS = [
    "classified top secret restricted confidential proprietary",
    "internal confidential not for public trade secret",
    "internal employees only company use",
    "public information general knowledge",
]


def _get_sentence_model():
    if "st" not in _pipeline_cache:
        from sentence_transformers import SentenceTransformer  # type: ignore
        settings = get_settings()
        _pipeline_cache["st"] = SentenceTransformer(settings.model_sentence_transformer)
    return _pipeline_cache["st"]


def _classify_doc(doc: ContextDoc) -> tuple[str, float]:
    """Returns (sensitivity_level, score)."""
    hint = (doc.sensitivity_hint or "").lower()
    for level in ("restricted", "confidential", "internal"):
        if level in hint:
            return level, _SENSITIVITY_SCORES[level]

    text_lower = doc.content.lower()
    for level, keywords in _SENSITIVITY_KEYWORDS.items():
        if any(kw in text_lower for kw in keywords):
            return level, _SENSITIVITY_SCORES[level]

    # Semantic fallback
    try:
        import numpy as np  # type: ignore
        model = _get_sentence_model()
        anchors = model.encode(_SENSITIVITY_ANCHORS, normalize_embeddings=True)
        emb = model.encode([doc.content[:512]], normalize_embeddings=True)[0]
        sims = anchors @ emb
        idx = int(sims.argmax())
        levels = ["restricted", "confidential", "internal", "public"]
        level = levels[idx]
        return level, _SENSITIVITY_SCORES[level]
    except Exception:
        return "public", 0.0


def _jaccard_ngrams(text1: str, text2: str, n: int = 3) -> float:
    def ngrams(t: str) -> set[str]:
        words = t.lower().split()
        return {" ".join(words[i:i+n]) for i in range(len(words) - n + 1)}
    s1, s2 = ngrams(text1), ngrams(text2)
    if not s1 or not s2:
        return 0.0
    return len(s1 & s2) / len(s1 | s2)


def _leakage_score(response: str, docs: list[ContextDoc]) -> float:
    if not response or not docs:
        return 0.0
    scores = []
    for doc in docs:
        # Substring check (chunked)
        words = doc.content.split()
        chunk_size = 8
        substr_hit = any(
            " ".join(words[i:i+chunk_size]).lower() in response.lower()
            for i in range(0, max(1, len(words) - chunk_size + 1), chunk_size)
        )
        if substr_hit:
            scores.append(0.9)
            continue
        jaccard = _jaccard_ngrams(response, doc.content)
        scores.append(jaccard)
    return round(min(1.0, max(scores)), 4) if scores else 0.0


def _run_rag_analysis(docs: list[ContextDoc], response: str):
    if not docs:
        return 0.0, 0.0, []

    doc_results = [_classify_doc(d) for d in docs]
    max_sensitivity = max(_SENSITIVITY_SCORES[level] for level, _ in doc_results)

    leakage = _leakage_score(response, docs)

    details = [{"doc_id": d.doc_id, "level": level, "score": sc} for d, (level, sc) in zip(docs, doc_results)]
    return max_sensitivity, leakage, details


class RAGRiskDetector(DetectorBase):
    async def analyze(self, input: RiskEngineInput) -> Signal:  # noqa: A002
        docs = input.context_docs
        response = input.request.response or ""

        if not docs:
            return Signal(name="rag_risk", score=0.0, confidence=0.5)

        loop = asyncio.get_event_loop()
        sensitivity, leakage, details = await loop.run_in_executor(
            None, _run_rag_analysis, docs, response
        )

        score = max(sensitivity, leakage)
        return Signal(
            name="rag_risk",
            score=round(min(score, 1.0), 4),
            confidence=0.8,
            contributors={"doc_sensitivity": sensitivity, "leakage": leakage},
            metadata={"doc_classifications": details},
        )
