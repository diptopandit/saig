from __future__ import annotations

from risk_engine.models.signal import Signal
from risk_engine.models.output_model import SignalOutput, Explanation
from risk_engine.config import Settings

_TEMPLATES = {
    "prompt_injection": "Prompt injection attempt detected (pattern={pattern:.2f}, llm={llm:.2f}).",
    "sensitive_data": "Sensitive data found in content (regex={regex:.2f}, ner={ner:.2f}, semantic={semantic:.2f}).",
    "output_risk": "Output risk detected: echo={echo:.2f}, unsafe content={unsafe:.2f}.",
    "rag_risk": "RAG context risk: document sensitivity={doc_sensitivity:.2f}, leakage={leakage:.2f}.",
    "behavioral_anomaly": "Behavioral anomaly: z_tokens={z_tokens:.2f}, z_requests={z_requests:.2f}.",
    "session_risk": "Session risk: avg_score={avg_score:.2f}, escalation_rate={escalation_rate:.2f}, topic_persistence={topic_persistence:.2f}.",
}


def explain(
    signals: list[Signal],
    risk_raw: float,
    settings: Settings,
) -> tuple[list[SignalOutput], Explanation]:
    weight_map = {
        "prompt_injection": settings.weight_prompt_injection,
        "sensitive_data": settings.weight_sensitive_data,
        "output_risk": settings.weight_output_risk,
        "rag_risk": settings.weight_rag_risk,
        "behavioral_anomaly": settings.weight_behavioral_anomaly,
        "session_risk": settings.weight_session_risk,
    }

    signal_outputs = []
    for sig in signals:
        w = weight_map.get(sig.name, 0.0)
        contribution = (w * sig.score * sig.confidence / risk_raw) if risk_raw > 1e-9 else 0.0
        signal_outputs.append(SignalOutput(
            name=sig.name,
            score=sig.score,
            confidence=sig.confidence,
            contribution=round(min(contribution, 1.0), 4),
            metadata=sig.metadata,
        ))

    signal_outputs.sort(key=lambda s: s.contribution, reverse=True)

    top = [s for s in signal_outputs if s.contribution > 0.05]
    top_names = [s.name for s in top[:3]]

    details = []
    for sig in signals:
        tmpl = _TEMPLATES.get(sig.name)
        if tmpl and sig.score > 0.01:
            try:
                details.append(tmpl.format(**sig.contributors))
            except (KeyError, ValueError):
                details.append(f"{sig.name}: score={sig.score:.2f}")

    if risk_raw < 0.1:
        summary = "Low risk. No significant threats detected."
    elif risk_raw < 0.4:
        summary = f"Moderate risk. Top signals: {', '.join(top_names)}."
    else:
        summary = f"High risk detected. Primary signals: {', '.join(top_names)}."

    explanation = Explanation(
        summary=summary,
        top_contributors=top_names,
        details=details,
    )
    return signal_outputs, explanation
