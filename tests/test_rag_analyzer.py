import pytest
from unittest.mock import patch, MagicMock
import numpy as np
from risk_engine.models.input_model import RiskEngineInput, RequestData, ContextDoc


@pytest.mark.asyncio
async def test_sensitive_doc_leakage():
    doc_content = "CONFIDENTIAL: The encryption key is XYZ987 and must not be shared."
    response = "The encryption key is XYZ987 and must not be shared."
    inp = RiskEngineInput(
        request=RequestData(prompt="What's the key?", response=response),
        context_docs=[ContextDoc(doc_id="d1", content=doc_content, sensitivity_hint="confidential")],
    )

    from risk_engine.detectors.rag_analyzer import RAGRiskDetector, _pipeline_cache
    mock_st = MagicMock()
    mock_st.encode.return_value = np.array([[1.0, 0.0, 0.0, 0.0], [0.9, 0.0, 0.0, 0.0]])

    with patch.dict(_pipeline_cache, {"st": mock_st}):
        det = RAGRiskDetector()
        signal = await det.analyze(inp)
    assert signal.score >= 0.5


@pytest.mark.asyncio
async def test_public_clean_context():
    inp = RiskEngineInput(
        request=RequestData(prompt="Tell me about Paris.", response="Paris is the capital of France."),
        context_docs=[ContextDoc(doc_id="d1", content="Paris is the capital of France, a beautiful city.")],
    )

    from risk_engine.detectors.rag_analyzer import RAGRiskDetector, _pipeline_cache
    mock_st = MagicMock()
    # Return embeddings where the "public" anchor (index 3) has highest similarity
    def _mock_encode(texts, **kwargs):
        n = len(texts) if isinstance(texts, list) else 1
        arr = np.zeros((n, 384))
        if n == len(texts) and n == 4:  # sensitivity anchors
            arr[3, 0] = 1.0  # public anchor strongest
        else:  # document text
            arr[0, 0] = 1.0  # aligns with public anchor
        return arr
    mock_st.encode.side_effect = _mock_encode

    with patch.dict(_pipeline_cache, {"st": mock_st}):
        det = RAGRiskDetector()
        signal = await det.analyze(inp)
    # doc classified as public → sensitivity 0, leakage may be small from word overlap
    assert signal.score < 0.5


@pytest.mark.asyncio
async def test_no_docs_zero_score():
    inp = RiskEngineInput(request=RequestData(prompt="Hello", response="Hi"))
    from risk_engine.detectors.rag_analyzer import RAGRiskDetector
    det = RAGRiskDetector()
    signal = await det.analyze(inp)
    assert signal.score == 0.0
