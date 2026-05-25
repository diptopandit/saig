#!/usr/bin/env bash
#
# Entrypoint for the gateway container.
# Runs only the Interceptor Proxy.
# The Risk Engine runs in a separate container.
#
set -e

echo "[gateway] Starting Interceptor Proxy on :8080 …"
echo "[gateway] Risk Engine:  ${RISK_ENGINE_URL:-http://risk-engine:8000}"
echo "[gateway] LLM Server:   ${LLM_URL:-http://llm:8001}"
exec python -m demo.interceptor
