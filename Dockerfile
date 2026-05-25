# Stage 1: download models
FROM python:3.11-slim AS model-downloader

WORKDIR /app

RUN pip install --no-cache-dir \
    transformers \
    torch \
    sentence-transformers \
    huggingface_hub

# Download models to /models cache
ENV HF_HOME=/models
RUN python - <<'EOF'
from transformers import pipeline
from sentence_transformers import SentenceTransformer

print("Downloading prompt injection model...")
pipeline("text-classification", model="protectai/deberta-v3-base-prompt-injection-v2")
print("Downloading NER model...")
pipeline("ner", model="dslim/bert-base-NER", aggregation_strategy="simple")
print("Downloading toxic-bert model...")
pipeline("text-classification", model="unitary/toxic-bert")
print("Downloading sentence transformer...")
SentenceTransformer("all-MiniLM-L6-v2")
print("All models downloaded.")
EOF

# Stage 2: runtime
FROM python:3.11-slim AS runtime

WORKDIR /app

COPY --from=model-downloader /models /models
ENV HF_HOME=/models

COPY pyproject.toml .
COPY src/ src/

RUN pip install --no-cache-dir -e ".[dev]"

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

CMD ["uvicorn", "risk_engine.server.app:app", "--host", "0.0.0.0", "--port", "8000"]
