from __future__ import annotations

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from risk_engine.engine import RiskEngine
from risk_engine.config import get_settings

logger = logging.getLogger(__name__)

_engine: RiskEngine | None = None


def get_engine() -> RiskEngine:
    if _engine is None:
        raise RuntimeError("Engine not initialized")
    return _engine


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _engine
    logger.info("Pre-loading ML models…")
    _engine = RiskEngine()
    # Trigger lazy model loading by running a dummy inference on each detector
    from risk_engine.models.input_model import RiskEngineInput, RequestData
    dummy = RiskEngineInput(request=RequestData(prompt="hello"))
    await _engine.evaluate(dummy)
    logger.info("Models loaded.")
    yield
    _engine = None


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title="AI Security Gateway — Risk Scoring Engine", version="0.1.0", lifespan=lifespan)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    from risk_engine.server.routes import router
    app.include_router(router)
    return app


app = create_app()
