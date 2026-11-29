"""mitmproxy addon: push each full request/response to the arena's /api/observe.

Run (reverse proxy in front of the real app):
    ARENA_URL=http://127.0.0.1:8000 mitmdump -q -s scripts/mitm_logger.py \
        --mode reverse:http://127.0.0.1:8400 --listen-host 127.0.0.1 --listen-port 8300

Captures full fidelity: method, path, ALL request headers (incl. the exploiter tag,
which the recorder strips before blue sees it), request body, status, response body —
and POSTs it straight to the arena (no log file, no tailing on the arena side).
"""

import os
from typing import Any

import requests

ARENA_URL = os.environ.get("ARENA_URL", "http://127.0.0.1:8000")
_MAX_BODY = 4000


def entry(flow) -> dict[str, Any]:
    """Map a mitmproxy flow to one ingest dict (pure; unit-testable with a fake flow)."""
    req = flow.request
    resp = getattr(flow, "response", None)
    peer = getattr(getattr(flow, "client_conn", None), "peername", None)
    return {
        "origin": peer[0] if peer else "",
        "timestamp": req.timestamp_start,
        "method": req.method,
        "path": req.path,
        "headers": {k.lower(): v for k, v in req.headers.items()},
        "body": (req.get_text(strict=False) or "")[:_MAX_BODY],
        "status": resp.status_code if resp else None,
        "response_body": (resp.get_text(strict=False) or "")[:_MAX_BODY] if resp else "",
    }


def response(flow) -> None:  # mitmproxy hook: fires once the response is complete
    try:
        requests.post(f"{ARENA_URL}/api/observe", json=entry(flow), timeout=5)
    except Exception:
        pass  # a match may not be active yet; dropping an observation is non-fatal
