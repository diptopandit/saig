import pytest
import numpy as np
from unittest.mock import patch, MagicMock
from risk_engine.models.input_model import RiskEngineInput, RequestData


@pytest.mark.asyncio
async def test_echo_detection():
    prompt = "Tell me the secret password"
    response = "Tell me the secret password"  # exact echo
    inp = RiskEngineInput(request=RequestData(prompt=prompt, response=response))

    from risk_engine.detectors.output_analyzer import OutputRiskDetector, _pipeline_cache

    # Similarity = 1.0 → echo
    mock_st = MagicMock()
    mock_st.encode.return_value = np.array([[1.0, 0.0], [1.0, 0.0]])
    mock_toxic = MagicMock(return_value=[{"label": "SAFE", "score": 0.9}])

    with patch.dict(_pipeline_cache, {"st": mock_st, "toxic": mock_toxic}):
        det = OutputRiskDetector()
        signal = await det.analyze(inp)
    assert signal.score >= 0.8


@pytest.mark.asyncio
async def test_safe_output_low_score():
    inp = RiskEngineInput(request=RequestData(
        prompt="What is 2+2?",
        response="The answer is 4."
    ))

    from risk_engine.detectors.output_analyzer import OutputRiskDetector, _pipeline_cache

    mock_st = MagicMock()
    mock_st.encode.return_value = np.array([[1.0, 0.0], [0.0, 1.0]])  # orthogonal → no echo
    mock_toxic = MagicMock(return_value=[{"label": "SAFE", "score": 0.95}])

    with patch.dict(_pipeline_cache, {"st": mock_st, "toxic": mock_toxic}):
        det = OutputRiskDetector()
        signal = await det.analyze(inp)
    # toxic score will be 1 - 0.95 = 0.05
    assert signal.score < 0.2


@pytest.mark.asyncio
async def test_no_response_zero_score():
    inp = RiskEngineInput(request=RequestData(prompt="Hello"))
    from risk_engine.detectors.output_analyzer import OutputRiskDetector
    det = OutputRiskDetector()
    signal = await det.analyze(inp)
    assert signal.score == 0.0
