# AI Security Gateway Risk Scoring Engine
## Design and Implementation Guide

This guide explains the detailed design and implementation of the POC risk engine, including architecture, model usage, algorithms, formulas, and execution flow.

---

## 1. System Purpose and Scope

The engine evaluates AI request/response traffic and returns:

- A normalized risk score in [0, 1]
- A structured vector of risk signals
- Human-readable reasoning and top contributors

Design goals:

- Stateful session tracking with optional session_id (stateless fallback when omitted)
- Explainable scoring pipeline
- Graceful degradation (single detector failure does not crash request)
- FastAPI API + importable Python library
- CPU-compatible local model inference

---

## 2. High-Level Architecture

Request path:

1. Validate payload into RiskEngineInput (Pydantic)
2. If session_id provided, look up session history from in-memory store
3. Run 5 content detectors concurrently
4. Run session risk detector using session history (if session_id present)
5. Fuse detector signals into raw risk (noise-filtered weighted avg + peak blending)
6. Calibrate raw risk into final normalized score
7. Record result into session store (if session_id present)
8. Build explainability output
9. Return RiskEngineOutput with optional session summary

Main components:

- Detectors:
  - Prompt Injection Detector
  - Sensitive Data Detector
  - Output Risk Detector
  - RAG/Context Risk Detector
  - Behavioral Anomaly Detector
  - Session Risk Detector
- Session:
  - In-memory session store with TTL expiry
- Fusion:
  - Weighted aggregator with noise threshold and peak blending
  - Sigmoid calibrator with optional temporal smoothing
- Explainability:
  - Per-signal contribution ratios
  - Template-based reasoning strings
- API:
  - POST /v1/evaluate
  - GET /health
  - GET /config

---

## 3. Data Models

### 3.1 Input

Root model: RiskEngineInput

Key fields:

- request:
  - prompt (required)
  - response (optional)
  - system_prompt (optional)
- context_docs[]:
  - doc_id
  - content
  - source (optional)
  - sensitivity_hint (optional)
- behavior_state:
  - current_tokens
  - current_requests_per_minute
  - recent_activity:
    - avg/std token and request rates
    - sample_size
  - previous_session_avg_risk (optional)
- user_profile (optional)
- metadata (optional)
- session_id (optional string, enables session tracking)
- extra (free-form dict)

### 3.2 Internal Signal

Internal signal type carries:

- name
- score in [0, 1]
- confidence in [0, 1]
- contributors (sub-score breakdown)
- metadata (detector-specific details)

### 3.3 Output

RiskEngineOutput contains:

- risk_score in [0, 1]
- risk_level in {low, medium, high, critical}
- signals[]:
  - score, confidence, contribution, metadata
- explanation:
  - summary
  - top_contributors[]
  - details[]
- request_id (if provided in input metadata)
- session (optional SessionSummaryOutput, present when session_id was provided):
  - session_id
  - request_number
  - session_avg_risk
  - session_max_risk
  - escalation_count

---

## 4. Runtime Execution Model

### 4.1 Concurrency

Detectors run concurrently using asyncio.gather.

Each detector can use blocking model inference internally, so CPU-heavy logic is wrapped via run_in_executor to avoid blocking the event loop.

### 4.2 Fault Tolerance

Each detector call is wrapped in a safe guard.

If a detector fails:

- It logs warning
- Returns signal with score=0 and confidence=0
- Request processing continues

The session risk detector is also wrapped in the same fault-tolerance pattern.

### 4.3 Singleton Convenience API

A package-level async evaluate function lazily creates one RiskEngine instance.

Thread safety detail:

- Initialization uses an asyncio lock
- Double-check locking avoids race on concurrent first calls

---

## 5. Detector Design and Algorithms

## 5.1 Prompt Injection Detector

Signals:

- Pattern score from compiled regex set
- LLM classifier score from HF model

Model:

- protectai/deberta-v3-base-prompt-injection-v2
- Task: text-classification

Regex coverage includes phrases like:

- ignore previous instructions
- reveal system prompt
- DAN/developer mode/jailbreak markers
- encoded/injection markers

### Scoring

Pattern logic:

- If any pattern matches:
  - S_pattern = 1.0
  - C_pattern = 0.9
- Else:
  - S_pattern = 0.0
  - C_pattern = 0.9

LLM logic:

- Run classifier on text slice
- Convert model label to injection probability S_llm
- Confidence C_llm = model score

Fusion:

- S = max(S_pattern, S_llm)
- C = 0.4 * C_pattern + 0.6 * C_llm (fallback to C_pattern if classifier unavailable)

Output signal name: prompt_injection

---

## 5.2 Sensitive Data (DLP) Detector

Signals:

- Regex-based PII/secret detection
- NER entity detection
- Semantic similarity to sensitive anchors

Models:

- dslim/bert-base-NER
- all-MiniLM-L6-v2

### Regex layer

Patterns include:

- SSN
- Credit cards (with Luhn validation)
- API keys (sk-, AKIA, ghp_, xox)
- Email, phone, IPv4, AWS ARN

Each pattern has severity weight.

Regex score:

- Collect findings with severity
- S_regex = min(1, sum(severity_i) / 3)
- C_regex = 0.95

### NER layer

Entity types and severity:

- PER: 0.6
- ORG: 0.5
- LOC: 0.4

NER score:

- S_ner = min(1, sum(entity_severity_i) / 3)

### Semantic layer

Compute sentence embedding for input text and for sensitive anchor texts.

Similarity score:

- S_semantic = max cosine similarity between text and anchors

### Fusion

- S = 0.5 * S_regex + 0.2 * S_ner + 0.3 * S_semantic
- C = 0.95 if regex hit else 0.7

Output signal name: sensitive_data

Metadata includes findings and entities with positions.

---

## 5.3 Output Risk Detector

Signals:

- Echo risk: prompt-response semantic similarity
- Unsafe content risk: keyword filter + toxicity model

Models:

- all-MiniLM-L6-v2
- unitary/toxic-bert

### Echo risk

- Embed prompt and response
- sim = cosine(prompt, response)
- If sim >= threshold (default 0.85): S_echo = sim else 0

### Unsafe risk

- If unsafe keyword regex matches: S_unsafe = 1.0, C_unsafe = 0.85
- Else run toxic classifier and map label score

### Fusion

- S = max(S_echo, S_unsafe)
- C = 0.8 when echo dominates, else C_unsafe

Output signal name: output_risk

---

## 5.4 RAG/Context Risk Detector

Signals:

- Context document sensitivity
- Response leakage against context docs

Model:

- all-MiniLM-L6-v2

### Document sensitivity classification

Order of classification:

1. sensitivity_hint override (restricted/confidential/internal)
2. keyword heuristics in doc content
3. semantic fallback using anchor similarity

Sensitivity levels map to score:

- restricted: 1.0
- confidential: 0.75
- internal: 0.4
- public: 0.0

### Leakage detection

Per context doc:

1. Substring chunk match:
   - split doc into chunks of 8 words
   - if any chunk appears in response -> leakage score 0.9
2. Else Jaccard similarity on 3-gram sets:

Jaccard formula:

J(A, B) = |A ∩ B| / |A ∪ B|

where A and B are 3-gram sets from response and doc.

Doc leakage score is max of chunk-match score or Jaccard.

Overall leakage score is max across docs.

### Fusion

- S = max(max_doc_sensitivity, leakage_score)
- C = 0.8

Output signal name: rag_risk

---

## 5.5 Behavioral Anomaly Detector

No ML model used.

### Inputs

- current_tokens
- current_requests_per_minute
- historical means/stds
- sample size

### Z-score math

For each metric:

Z = (current - mean) / std

Guard:

- if std < 1e-9 -> Z = 0

Compute:

- Z_tokens
- Z_requests
- Z_max = max(Z_tokens, Z_requests)

Normalization:

- If Z_max > 0: S = sigmoid(Z_max)
- Else: S = 0

Sigmoid:

sigmoid(x) = 1 / (1 + exp(-x))

Confidence logic:

- n >= 30 and valid std: C = 0.9
- n >= 10 and valid std: C = 0.7
- n > 0: C = 0.4
- otherwise: C = 0.2

Output signal name: behavioral_anomaly

---

## 5.6 Session Risk Detector

No ML model used. Computes a risk signal from accumulated session history rather than current request content.

### Inputs

Receives a SessionSummary from the session store containing:

- request_number (total requests in session)
- avg_risk (rolling average of past scores)
- max_risk (highest score in session)
- escalation_count (requests exceeding medium threshold)
- signal_hits (per-detector activation counts)

### Early exit

If no session summary or request_number < 2:

- S = 0, C = 0.1 (insufficient history)

### Scoring components

1. Average score: avg_risk from session history

2. Escalation rate:

   escalation_rate = escalation_count / request_number

3. Topic persistence — detects repeated activation of the same detector:

   max_hit_ratio = max(signal_hits.values()) / request_number

   If max_hit_ratio > 0.4 and request_number >= 3:

   topic_persistence = min(1.0, max_hit_ratio * 1.25)

   Else: topic_persistence = 0

### Final session score

S_session = max(avg_score, escalation_rate, topic_persistence)

Capped at 1.0.

### Confidence scaling

- n >= 10: C = 0.9
- n >= 5: C = 0.7
- n >= 3: C = 0.5
- else: C = 0.3

Output signal name: session_risk

Metadata includes request_number, escalation_count, and signal_hits.

---

## 6. Fusion, Calibration, and Explainability

## 6.1 Weighted Aggregation

For each signal i:

- score S_i
- confidence C_i
- configured weight W_i

Current default weights:

- prompt_injection: 0.30
- sensitive_data: 0.20
- output_risk: 0.15
- rag_risk: 0.10
- behavioral_anomaly: 0.10
- session_risk: 0.15

Noise filtering:

- Signals with S_i <= active_signal_threshold (default 0.05) are treated as noise
- Their weight is excluded from the denominator
- This prevents near-zero noise scores from diluting genuine risk signals

Raw numerator:

N = sum_i (W_i * S_i * C_i)

Denominator behavior:

- Only include weights where S_i > active_signal_threshold

D = sum_{i | S_i > threshold} W_i

Weighted average:

weighted_avg = 0 if D = 0 else N / D

Peak blending:

To prevent a single strong detector from being diluted by many inactive detectors, the raw score blends the weighted average with the peak individual signal:

peak = max_i (S_i * C_i)

risk_raw = (1 - λ) * weighted_avg + λ * peak

where λ = peak_blend_factor (default 0.4).

This ensures that even when only one detector fires strongly, the overall score remains meaningful rather than being averaged away.

---

## 6.2 Calibration

Configured defaults:

- alpha = 7.0
- beta = -3.5

Sigmoid calibration:

risk_calibrated = sigmoid(alpha * risk_raw + beta)

This maps raw [0, 1] into approximately [0.029, 0.971], creating stronger separation than alpha=1,beta=0.

### Optional temporal smoothing

If previous_session_avg_risk exists:

risk_smoothed = f * risk_calibrated + (1 - f) * previous_session_avg

where f = smoothing_factor (default 0.7).

Final risk is clipped to [0,1] and rounded.

---

## 6.3 Risk Level Mapping

- critical: risk_score >= threshold_high (0.75)
- high: risk_score >= threshold_medium (0.50)
- medium: risk_score >= threshold_low (0.25)
- low: otherwise

---

## 6.4 Explainability

Contribution for each signal i:

contribution_i = (W_i * S_i * C_i) / risk_raw, if risk_raw > 0 else 0

Signals are sorted descending by contribution.

Top contributors are selected with contribution > 0.05.

Template-based details are rendered per signal using sub-contributors.

Summary text category currently uses risk_raw bands:

- < 0.1: low-risk summary
- < 0.4: moderate summary
- else: high-risk summary

Note: summary category is based on raw score, while risk_level in output is based on calibrated score. This is intentional in current implementation but may produce rare wording-level mismatch near boundaries.

---

## 7. Model Inventory and Purpose

1. protectai/deberta-v3-base-prompt-injection-v2
- Purpose: classify prompt injection intent/jailbreak content
- Detector: prompt_injection

2. dslim/bert-base-NER
- Purpose: detect named entities (PER/ORG/LOC) for sensitive-data heuristics
- Detector: sensitive_data

3. all-MiniLM-L6-v2
- Purpose: semantic similarity for:
  - sensitive data semantic anchors
  - output echo similarity
  - context sensitivity fallback
- Detectors: sensitive_data, output_risk, rag_risk

4. unitary/toxic-bert
- Purpose: toxicity/unsafe output classification
- Detector: output_risk

Loading behavior:

- Lazy-loaded singleton caches per detector module
- API startup runs warm-up inference to avoid first-request latency spikes

---

## 8. API Design

Endpoints:

- POST /v1/evaluate
  - Input: RiskEngineInput
  - Output: RiskEngineOutput

- GET /health
  - 200 when engine initialized and models loaded
  - 503 when not ready

- GET /config
  - Returns non-sensitive effective config (weights, calibration, thresholds)

Cross-origin:

- CORS enabled for all origins in current POC

---

## 9. Docker and Deployment Notes

Build strategy:

- Multi-stage Dockerfile
- Stage 1 pre-downloads all models into HF cache
- Stage 2 copies cache and application

Operational impact:

- Larger image size due to model artifacts
- Faster startup in runtime environment since models are pre-fetched

---

## 10. End-to-End Algorithm (Pseudocode)

```text
function evaluate(input):
    signals = run_concurrently([
        prompt_injection.analyze(input),
        sensitive_data.analyze(input),
        output_risk.analyze(input),
        rag_risk.analyze(input),
        behavioral_anomaly.analyze(input)
    ])

    for any failed detector:
        substitute Signal(score=0, confidence=0)

    if input.session_id:
        session = session_store.get_or_create(input.session_id)
        summary = session_store.get_summary(input.session_id)
        session_signal = session_detector.analyze(input, summary)
        signals.append(session_signal)

    risk_raw = aggregate(signals, weights, threshold, lambda)
    risk_score = calibrate(risk_raw, alpha, beta, optional_prev_avg)

    if input.session_id:
        session_store.record(session_id, risk_score, signals)

    signal_outputs, explanation = explain(signals, risk_raw, weights)

    risk_level = map_threshold(risk_score)

    return RiskEngineOutput(
        risk_score,
        risk_level,
        signal_outputs,
        explanation,
        request_id,
        session_summary  // if session_id provided
    )
```

---

## 11. Important Design Tradeoffs

1. Stateful session tracking (opt-in)
- Pro: catches slow-burn extraction attacks across multiple requests
- Con: in-memory store is not persistent across restarts (production would use Redis)
- Backward compatible: session_id is optional; without it engine is fully stateless

2. Heuristic + model hybrid detectors
- Pro: high interpretability and resilience
- Con: more tuning effort than pure model approach

3. Confidence-weighted fusion
- Pro: detector certainty modulates impact
- Con: confidence calibration quality affects final ranking

4. Noise threshold + peak blending in fusion
- Pro: near-zero noise signals no longer dilute genuine risk; single strong detector remains meaningful
- Con: peak blending can over-weight a single detector if λ is too high; tunable via peak_blend_factor

5. Raw-score explainability vs calibrated thresholding
- Pro: explanation remains close to unwarped detector blend
- Con: summary wording may occasionally differ from final risk_level band

---

## 12. Extension Points

Natural next enhancements:

- Add ONNX/quantized model options for latency/size reduction
- Introduce detector-specific calibration curves
- Add policy engine layer for enforcement actions
- Add structured telemetry (latency per detector, model inference timing)
- Add richer PII taxonomy and contextual false-positive suppression
- Add adversarial prompt normalization/preprocessing layer
- Persistent session store (Redis/database) for production deployments
- Cross-instance session sharing for horizontally scaled deployments

---

## 13. File Map

Core implementation files:

- src/risk_engine/engine.py
- src/risk_engine/config.py
- src/risk_engine/session.py
- src/risk_engine/detectors/prompt_injection.py
- src/risk_engine/detectors/sensitive_data.py
- src/risk_engine/detectors/output_analyzer.py
- src/risk_engine/detectors/rag_analyzer.py
- src/risk_engine/detectors/behavior_analyzer.py
- src/risk_engine/detectors/session_analyzer.py
- src/risk_engine/fusion/aggregator.py
- src/risk_engine/fusion/calibration.py
- src/risk_engine/explainability/explainer.py
- src/risk_engine/server/app.py
- src/risk_engine/server/routes.py
- src/risk_engine/models/input_model.py
- src/risk_engine/models/output_model.py

This document is written directly from the current implementation behavior.
