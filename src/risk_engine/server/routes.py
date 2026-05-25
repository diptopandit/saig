from __future__ import annotations

from fastapi import APIRouter, HTTPException

from risk_engine.models.input_model import RiskEngineInput
from risk_engine.models.output_model import RiskEngineOutput
from risk_engine.server.app import get_engine

router = APIRouter()


@router.post("/v1/evaluate", response_model=RiskEngineOutput)
async def evaluate(payload: RiskEngineInput):
    engine = get_engine()
    return await engine.evaluate(payload)


@router.get("/health")
async def health():
    try:
        get_engine()
        return {"status": "ok", "models_loaded": True}
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Models not loaded")


@router.get("/config")
async def config():
    from risk_engine.config import get_settings
    s = get_settings()
    return {
        "weights": {
            "prompt_injection": s.weight_prompt_injection,
            "sensitive_data": s.weight_sensitive_data,
            "output_risk": s.weight_output_risk,
            "rag_risk": s.weight_rag_risk,
            "behavioral_anomaly": s.weight_behavioral_anomaly,
        },
        "calibration": {
            "alpha": s.calibration_alpha,
            "beta": s.calibration_beta,
        },
        "thresholds": {
            "low": s.threshold_low,
            "medium": s.threshold_medium,
            "high": s.threshold_high,
        },
    }
