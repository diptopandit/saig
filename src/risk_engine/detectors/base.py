from __future__ import annotations

from abc import ABC, abstractmethod

from risk_engine.models.input_model import RiskEngineInput
from risk_engine.models.signal import Signal


class DetectorBase(ABC):
    @abstractmethod
    async def analyze(self, input: RiskEngineInput) -> Signal:  # noqa: A002
        ...
