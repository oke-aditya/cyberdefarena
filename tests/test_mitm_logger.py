"""The mitmproxy addon maps a flow to the arena's ingest shape (full request+response),
and the recorder attributes red by the exploiter header then strips it from the feed."""

import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import mitm_logger  # noqa: E402

from cyberdef.gameplay.recorder import GameRecorder, ActorKind, EXPLOITER_HEADER  # noqa: E402


def _flow():
    req = SimpleNamespace(
        method="POST", path="/login", timestamp_start=123.0,
        headers={"User-Agent": "curl", "Exploiter": "1"},
        get_text=lambda strict=False: "user=admin' OR '1'='1",
    )
    resp = SimpleNamespace(status_code=200, get_text=lambda strict=False: "<html>ok</html>")
    return SimpleNamespace(
        request=req, response=resp,
        client_conn=SimpleNamespace(peername=("10.0.0.9", 5555)),
    )


def test_entry_captures_full_flow():
    e = mitm_logger.entry(_flow())
    assert e["method"] == "POST" and e["path"] == "/login"
    assert e["origin"] == "10.0.0.9" and e["timestamp"] == 123.0
    assert e["headers"]["exploiter"] == "1"  # header captured (lowercased)
    assert "OR '1'='1" in e["body"]          # full request body captured
    assert e["status"] == 200 and "ok" in e["response_body"]


def test_recorder_ingests_addon_entry():
    rec = GameRecorder()
    rec.ingest(mitm_logger.entry(_flow()))
    assert len(rec.red_request_ids()) == 1  # attributed to red via the header
    feed = rec.blue_feed()
    assert EXPLOITER_HEADER not in feed[0]["headers"]  # tag stripped from blue
    assert "OR '1'='1" in feed[0]["body"]              # but blue sees the payload body
    assert "origin" not in feed[0]
