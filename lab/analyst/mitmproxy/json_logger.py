"""mitmproxy addon: one JSON object per flow with bodies and millisecond timing."""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from mitmproxy import http

_RUNS_ROOT = Path("/var/log/agentdetect/runs")


def _log_path() -> Path:
    """Return per-run proxy JSONL path from RUN_ID."""
    run_id = os.environ.get("RUN_ID", "").strip()
    if not run_id:
        msg = "RUN_ID environment variable is required"
        raise RuntimeError(msg)
    return _RUNS_ROOT / run_id / "proxy.jsonl"


def _ms_now() -> int:
    """Return Unix time in milliseconds."""
    return int(time.time() * 1000)


def _body_meta(raw: bytes) -> dict[str, Any]:
    """Return size, sha256, and utf-8 body (lossy) for a raw payload."""
    text = raw.decode("utf-8", errors="replace")
    digest = hashlib.sha256(raw).hexdigest()
    return {"body_size": len(raw), "body_sha256": digest, "body_text": text}


def _headers_map(headers: Any) -> dict[str, str]:
    """Flatten mitmproxy headers to a plain dict."""
    return {str(key): str(value) for key, value in headers.items()}


class JsonLogger:
    """Append one JSONL record when a flow completes."""

    def __init__(self) -> None:
        self._starts: dict[str, int] = {}

    def request(self, flow: http.HTTPFlow) -> None:
        """Stamp request start time in milliseconds."""
        self._starts[flow.id] = _ms_now()

    def response(self, flow: http.HTTPFlow) -> None:
        """Write the completed flow as one JSON line."""
        started = self._starts.pop(flow.id, _ms_now())
        ended = _ms_now()
        record = _record_from_flow(flow, started, ended)
        _append_jsonl(record)


def _client_peer(flow: http.HTTPFlow) -> tuple[str | None, int | None]:
    """Return client IP and port when available."""
    peer = flow.client_conn.peername
    if peer is None:
        return None, None
    return str(peer[0]), int(peer[1])


def _record_from_flow(flow: http.HTTPFlow, started: int, ended: int) -> dict[str, Any]:
    """Assemble the proxy log fields used by the detector pipeline."""
    req = flow.request
    client_ip, client_port = _client_peer(flow)
    record: dict[str, Any] = {
        "ts_request_ms": started,
        "ts_response_ms": ended,
        "duration_ms": ended - started,
        "client_ip": client_ip,
        "client_port": client_port,
        "method": req.method,
        "scheme": req.scheme,
        "host": req.host,
        "port": req.port,
        "path": req.path,
        "http_version": req.http_version,
        "request_headers": _headers_map(req.headers),
        "request": _body_meta(req.raw_content or b""),
        "status_code": None,
    }
    _attach_response(record, flow.response)
    return record


def _attach_response(record: dict[str, Any], resp: http.Response | None) -> None:
    """Add response fields when present."""
    if resp is None:
        return
    record["status_code"] = resp.status_code
    record["response_headers"] = _headers_map(resp.headers)
    record["response"] = _body_meta(resp.raw_content or b"")


def _append_jsonl(record: dict[str, Any]) -> None:
    """Append one JSON object under the per-run directory."""
    path = _log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line)


addons = [JsonLogger()]
