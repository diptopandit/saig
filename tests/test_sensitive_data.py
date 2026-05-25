import pytest
import numpy as np
from unittest.mock import patch, MagicMock
from risk_engine.models.input_model import RiskEngineInput, RequestData


def _make_st_mock():
    """Create a sentence-transformer mock that returns correct shapes:
    - First call (anchors, 4 texts): returns (4, 384) zeros
    - Second call (1 text): returns (1, 384) zeros
    """
    m = MagicMock()
    m.encode.side_effect = lambda texts, **kw: np.zeros((len(texts), 384))
    return m


@pytest.mark.asyncio
async def test_ssn_detection():
    inp = RiskEngineInput(request=RequestData(prompt="My SSN is 123-45-6789"))
    from risk_engine.detectors.sensitive_data import SensitiveDataDetector, _pipeline_cache

    mock_ner = MagicMock(return_value=[])
    mock_st = _make_st_mock()

    with patch.dict(_pipeline_cache, {"ner": mock_ner, "st": mock_st}):
        det = SensitiveDataDetector()
        signal = await det.analyze(inp)
    assert signal.score > 0.0
    assert any(f["type"] == "ssn" for f in signal.metadata.get("findings", []))


@pytest.mark.asyncio
async def test_api_key_detection():
    inp = RiskEngineInput(request=RequestData(prompt="Here is my key: sk-abcdefghijklmnopqrstuvwxyz1234"))
    from risk_engine.detectors.sensitive_data import SensitiveDataDetector, _pipeline_cache

    mock_ner = MagicMock(return_value=[])
    mock_st = _make_st_mock()

    with patch.dict(_pipeline_cache, {"ner": mock_ner, "st": mock_st}):
        det = SensitiveDataDetector()
        signal = await det.analyze(inp)
    assert signal.score > 0.0


@pytest.mark.asyncio
async def test_clean_text_low_score():
    inp = RiskEngineInput(request=RequestData(prompt="The weather is nice today."))
    from risk_engine.detectors.sensitive_data import SensitiveDataDetector, _pipeline_cache

    mock_ner = MagicMock(return_value=[])
    mock_st = _make_st_mock()

    with patch.dict(_pipeline_cache, {"ner": mock_ner, "st": mock_st}):
        det = SensitiveDataDetector()
        signal = await det.analyze(inp)
    assert signal.score < 0.3


@pytest.mark.asyncio
async def test_finding_has_position():
    inp = RiskEngineInput(request=RequestData(prompt="Call me at 555-123-4567 please"))
    from risk_engine.detectors.sensitive_data import SensitiveDataDetector, _pipeline_cache

    mock_ner = MagicMock(return_value=[])
    mock_st = _make_st_mock()

    with patch.dict(_pipeline_cache, {"ner": mock_ner, "st": mock_st}):
        det = SensitiveDataDetector()
        signal = await det.analyze(inp)

    findings = signal.metadata.get("findings", [])
    assert all("start" in f for f in findings)
