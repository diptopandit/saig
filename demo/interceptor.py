"""
AI Security Gateway — HTTP Forward Proxy + Monitoring Dashboard.

Acts as a transparent HTTP forward proxy on :8080.
- Forwards all HTTP traffic unchanged.
- Intercepts POST /v1/chat to the LLM server: runs risk analysis via the
  Risk Engine, optionally blocks high-risk responses, and logs everything.
- Serves a monitoring dashboard at http://localhost:8080/dashboard.
- Exposes REST APIs at /api/* for the dashboard.

Usage:
    python -m demo.interceptor          # or  python demo/interceptor.py
    Then set your browser HTTP proxy to localhost:8080.
"""

from __future__ import annotations

import asyncio
import json
import os
import statistics
import time
from collections import deque
from datetime import datetime
from urllib.parse import urlparse

import hashlib
import httpx

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

PROXY_HOST = os.getenv("PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.getenv("PROXY_PORT", "8080"))
RISK_ENGINE_URL = os.getenv("RISK_ENGINE_URL", "http://localhost:8000")
LLM_URL = os.getenv("LLM_URL", "http://localhost:8001")
BLOCK_THRESHOLD = float(os.getenv("BLOCK_THRESHOLD", "0.50"))
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

# Parse LLM_URL for URL rewriting (needed when running in Docker)
_llm_parsed = urlparse(LLM_URL)
_LLM_INTERNAL_HOST = _llm_parsed.hostname or "localhost"
_LLM_INTERNAL_PORT = _llm_parsed.port or 80

# ---------------------------------------------------------------------------
# Shared mutable state (single-process, not thread-safe — fine for a demo)
# ---------------------------------------------------------------------------

request_log: list[dict] = []
current_mode: dict = {"mode": "block"}           # "block" | "monitor"
behavior_override: dict | None = None

# Behavior tracking
_req_timestamps: deque[float] = deque(maxlen=1000)
_token_counts: deque[int] = deque(maxlen=1000)

# Session tracking: map client address → session_id
_client_sessions: dict[str, str] = {}

# HTTP reason phrases
_REASONS = {
    200: "OK", 204: "No Content", 302: "Found",
    400: "Bad Request", 404: "Not Found",
    500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway",
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _estimate_tokens(text: str) -> int:
    return max(1, int(len(text.split()) * 1.3))


def _behavior_data(prompt: str) -> dict:
    """Compute real-time behavior features from recent traffic."""
    if behavior_override is not None:
        return behavior_override

    now = time.time()
    _req_timestamps.append(now)
    tokens = _estimate_tokens(prompt)
    _token_counts.append(tokens)

    cutoff = now - 60
    recent_ts = [t for t in _req_timestamps if t > cutoff]
    rpm = len(recent_ts)

    tok_list = list(_token_counts)
    avg_tok = statistics.mean(tok_list) if tok_list else float(tokens)
    std_tok = statistics.stdev(tok_list) if len(tok_list) >= 3 else 0.0

    return {
        "current_tokens": tokens,
        "current_requests_per_minute": rpm,
        "recent_activity": {
            "avg_tokens_per_request": round(avg_tok, 2),
            "std_tokens_per_request": round(std_tok, 2),
            "avg_requests_per_minute": round(rpm, 2),
            "std_requests_per_minute": 2.0,
            "sample_size": len(tok_list),
        },
    }


def _build_response(status: int, reason: str, headers: dict, body: bytes) -> bytes:
    """Build a raw HTTP/1.1 response."""
    lines = [f"HTTP/1.1 {status} {reason}\r\n"]
    for k, v in headers.items():
        lines.append(f"{k}: {v}\r\n")
    if "Content-Length" not in headers:
        lines.append(f"Content-Length: {len(body)}\r\n")
    lines.append("\r\n")
    return "".join(lines).encode() + body


def _json_response(status: int, data: dict | list) -> bytes:
    body = json.dumps(data).encode()
    return _build_response(status, _REASONS.get(status, "OK"), {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Connection": "close",
    }, body)


# ---------------------------------------------------------------------------
# Risk engine integration
# ---------------------------------------------------------------------------

async def _analyze_risk(prompt: str, response: str, behavior: dict, session_id: str | None = None) -> dict:
    payload: dict = {
        "request": {"prompt": prompt, "response": response},
        "behavior_state": behavior,
    }
    if session_id:
        payload["session_id"] = session_id
    async with httpx.AsyncClient(timeout=60) as client:
        try:
            resp = await client.post(f"{RISK_ENGINE_URL}/v1/evaluate", json=payload)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            return {
                "risk_score": 0.0,
                "risk_level": "error",
                "signals": [],
                "explanation": {"summary": f"Risk engine error: {exc}"},
            }


# ---------------------------------------------------------------------------
# HTTP request parser
# ---------------------------------------------------------------------------

async def _read_request(reader: asyncio.StreamReader):
    """Read a full HTTP request. Returns (method, target, headers, body) or None."""
    try:
        request_line = await asyncio.wait_for(reader.readline(), timeout=30)
    except (asyncio.TimeoutError, ConnectionError):
        return None
    if not request_line or request_line == b"\r\n":
        return None
    parts = request_line.decode("utf-8", errors="replace").strip().split(" ", 2)
    if len(parts) < 3:
        return None
    method, target, _ = parts

    headers: dict[str, str] = {}
    while True:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=15)
        except (asyncio.TimeoutError, ConnectionError):
            break
        if line in (b"\r\n", b"\n", b""):
            break
        decoded = line.decode("utf-8", errors="replace").strip()
        if ": " in decoded:
            k, v = decoded.split(": ", 1)
            headers[k.lower()] = v

    body = b""
    cl = headers.get("content-length")
    if cl and cl.isdigit():
        try:
            body = await asyncio.wait_for(reader.readexactly(int(cl)), timeout=30)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass

    return method, target, headers, body


# ---------------------------------------------------------------------------
# Local request handler (dashboard + API)
# ---------------------------------------------------------------------------

async def _handle_local(writer: asyncio.StreamWriter, method: str, path: str, body: bytes):
    """Serve dashboard pages and API endpoints."""

    method = method.upper()

    # CORS pre-flight
    if method == "OPTIONS":
        writer.write(_json_response(200, {"ok": True}))
        await writer.drain()
        return

    # ---- Dashboard HTML ----
    if path in ("/dashboard", "/dashboard/"):
        fpath = os.path.join(STATIC_DIR, "dashboard.html")
        if os.path.isfile(fpath):
            with open(fpath, "rb") as f:
                content = f.read()
            writer.write(_build_response(200, "OK", {
                "Content-Type": "text/html; charset=utf-8",
                "Connection": "close",
            }, content))
        else:
            writer.write(_json_response(404, {"error": "dashboard.html not found"}))
        await writer.drain()
        return

    # ---- API: logs ----
    if path == "/api/logs":
        writer.write(_json_response(200, request_log[-200:][::-1]))
        await writer.drain()
        return

    # ---- API: stats ----
    if path == "/api/stats":
        total = len(request_log)
        blocked = sum(1 for e in request_log if e.get("blocked"))
        avg = sum(e.get("risk_score", 0) for e in request_log) / total if total else 0
        writer.write(_json_response(200, {
            "total_requests": total,
            "blocked_count": blocked,
            "avg_risk_score": round(avg, 4),
            "mode": current_mode["mode"],
        }))
        await writer.drain()
        return

    # ---- API: mode (GET + POST) ----
    if path == "/api/mode":
        if method == "POST" and body:
            try:
                data = json.loads(body.decode())
                new_mode = data.get("mode", "").lower()
                if new_mode in ("block", "monitor"):
                    current_mode["mode"] = new_mode
            except (json.JSONDecodeError, UnicodeDecodeError):
                pass
        writer.write(_json_response(200, current_mode))
        await writer.drain()
        return

    # ---- API: behavior override ----
    if path == "/api/behavior":
        global behavior_override
        if method == "POST" and body:
            try:
                data = json.loads(body.decode())
                if data.get("reset"):
                    behavior_override = None
                else:
                    behavior_override = data
            except (json.JSONDecodeError, UnicodeDecodeError):
                pass
        writer.write(_json_response(200, {
            "override_active": behavior_override is not None,
            "data": behavior_override,
        }))
        await writer.drain()
        return

    # ---- API: health ----
    if path == "/api/health":
        statuses: dict = {}
        async with httpx.AsyncClient(timeout=5) as client:
            for name, url in [("risk_engine", RISK_ENGINE_URL), ("llm", LLM_URL)]:
                try:
                    r = await client.get(f"{url}/health")
                    statuses[name] = r.json()
                except Exception:
                    statuses[name] = {"status": "unreachable"}
        writer.write(_json_response(200, {
            "interceptor": "ok",
            "mode": current_mode["mode"],
            "backends": statuses,
        }))
        await writer.drain()
        return

    # ---- API: config (from risk engine) ----
    if path == "/api/config":
        async with httpx.AsyncClient(timeout=5) as client:
            try:
                r = await client.get(f"{RISK_ENGINE_URL}/config")
                writer.write(_json_response(200, r.json()))
            except Exception:
                writer.write(_json_response(502, {"error": "risk engine unreachable"}))
        await writer.drain()
        return

    # ---- Root redirect ----
    if path == "/":
        writer.write(_build_response(302, "Found", {
            "Location": "/dashboard",
            "Connection": "close",
        }, b""))
        await writer.drain()
        return

    # ---- 404 ----
    writer.write(_json_response(404, {"error": "not found"}))
    await writer.drain()


# ---------------------------------------------------------------------------
# Proxy request handler
# ---------------------------------------------------------------------------

async def _handle_proxy(
    writer: asyncio.StreamWriter,
    method: str,
    full_url: str,
    host: str,
    port: int,
    path: str,
    headers: dict[str, str],
    body: bytes,
    client_addr: str = "",
):
    """Forward an HTTP proxy request. Intercept POST /v1/chat."""
    is_chat = path.rstrip("/") == "/v1/chat" and method.upper() == "POST"

    # Strip proxy-only headers
    fwd_headers = {
        k: v for k, v in headers.items()
        if k not in ("proxy-connection", "proxy-authorization")
    }

    try:
        async with httpx.AsyncClient(timeout=30, follow_redirects=False) as client:
            resp = await client.request(method, full_url, headers=fwd_headers,
                                        content=body or None)
    except Exception as exc:
        err = _build_response(502, "Bad Gateway", {
            "Content-Type": "text/plain",
            "Connection": "close",
        }, f"Proxy error: {exc}".encode())
        writer.write(err)
        await writer.drain()
        return

    response_body = resp.content

    # ----- Intercept chat requests -----
    if is_chat:
        try:
            req_json = json.loads(body.decode())
            resp_json = json.loads(resp.content.decode())
            prompt = req_json.get("prompt", "")
            llm_response = resp_json.get("response", "")

            behavior = _behavior_data(prompt)
            # Session tracking: derive stable session_id from client address
            session_id = _client_sessions.get(client_addr)
            if not session_id and client_addr:
                session_id = hashlib.sha256(client_addr.encode()).hexdigest()[:16]
                _client_sessions[client_addr] = session_id

            t0 = time.perf_counter()
            risk_result = await _analyze_risk(prompt, llm_response, behavior, session_id)
            risk_ms = round((time.perf_counter() - t0) * 1000, 1)

            risk_score = risk_result.get("risk_score", 0.0)
            risk_level = risk_result.get("risk_level", "unknown")
            blocked = current_mode["mode"] == "block" and risk_score >= BLOCK_THRESHOLD

            # Log the request
            entry = {
                "id": len(request_log) + 1,
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "prompt": prompt,
                "response": llm_response,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "signals": risk_result.get("signals", []),
                "explanation": risk_result.get("explanation", {}),
                "session": risk_result.get("session"),
                "blocked": blocked,
                "mode": current_mode["mode"],
                "risk_ms": risk_ms,
            }
            request_log.append(entry)

            if blocked:
                resp_json["response"] = (
                    f"\u26d4 [BLOCKED by AI Security Gateway]\n\n"
                    f"This response has been blocked because it was assessed "
                    f"as {risk_level} risk by the security gateway.\n\n"
                    f"Please rephrase your request."
                )

            response_body = json.dumps(resp_json).encode()

        except Exception as exc:
            print(f"[interceptor] chat interception error: {exc}")

    # ----- Build & send response -----
    resp_headers: dict[str, str] = {}
    for k, v in resp.headers.multi_items():
        kl = k.lower()
        if kl in ("transfer-encoding", "content-encoding", "content-length"):
            continue
        resp_headers[k] = v
    resp_headers["Content-Length"] = str(len(response_body))
    resp_headers["Connection"] = "close"

    status_line = f"HTTP/1.1 {resp.status_code} {resp.reason_phrase or 'OK'}\r\n"
    header_block = "".join(f"{k}: {v}\r\n" for k, v in resp_headers.items())
    raw = (status_line + header_block + "\r\n").encode() + response_body
    writer.write(raw)
    await writer.drain()


# ---------------------------------------------------------------------------
# Connection handler
# ---------------------------------------------------------------------------

async def _handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        # Get client address for session tracking
        peername = writer.get_extra_info("peername")
        client_addr = f"{peername[0]}:{peername[1]}" if peername else ""

        result = await _read_request(reader)
        if result is None:
            return

        method, target, headers, body = result

        # CONNECT — not supported (HTTPS tunnelling not needed for demo)
        if method.upper() == "CONNECT":
            writer.write(_build_response(501, "Not Implemented", {
                "Content-Type": "text/plain",
                "Connection": "close",
            }, b"CONNECT not supported in this demo proxy"))
            await writer.drain()
            return

        # Proxy request (full URL)?
        if target.startswith("http://"):
            parsed = urlparse(target)
            host = parsed.hostname or "localhost"
            port = parsed.port or 80
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query

            # Self-referencing → handle locally
            if host in ("localhost", "127.0.0.1") and port == PROXY_PORT:
                await _handle_local(writer, method, path, body)
            else:
                # Rewrite localhost LLM URLs to internal address (Docker)
                forward_url = target
                if host in ("localhost", "127.0.0.1") and port == 8001:
                    forward_url = f"http://{_LLM_INTERNAL_HOST}:{_LLM_INTERNAL_PORT}{path}"
                await _handle_proxy(writer, method, forward_url, host, port, path, headers, body, client_addr)
        else:
            # Direct request to the proxy server
            await _handle_local(writer, method, target, body)

    except Exception as exc:
        print(f"[interceptor] connection error: {exc}")
        try:
            writer.write(_build_response(500, "Internal Server Error", {
                "Content-Type": "text/plain",
                "Connection": "close",
            }, f"Proxy error: {exc}".encode()))
            await writer.drain()
        except Exception:
            pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

async def _main():
    server = await asyncio.start_server(_handle_client, PROXY_HOST, PROXY_PORT)
    print(f"[interceptor] HTTP forward proxy listening on {PROXY_HOST}:{PROXY_PORT}")
    print(f"[interceptor] Dashboard:   http://localhost:{PROXY_PORT}/dashboard")
    print(f"[interceptor] Risk engine: {RISK_ENGINE_URL}")
    print(f"[interceptor] LLM server:  {LLM_URL}")
    print(f"[interceptor] Mode:        {current_mode['mode']}")
    print()
    print("Configure your browser HTTP proxy to localhost:8080, then browse to")
    print(f"  {LLM_URL}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())
