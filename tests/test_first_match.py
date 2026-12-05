"""End-to-end over the HTTP surface: the capture proxy pushes observations to
/api/observe, blue reads the stripped feed and flags the malicious request by its
behaviour (payload visible, attribution tag stripped), and the judge scores it."""

from unittest import mock

from fastapi.testclient import TestClient

import cyberdef.gameplay.controller as controller
from cyberdef.gameplay.recorder import EXPLOITER_HEADER

client = TestClient(controller.app)

_TARGET = {
    "application_url": "http://app.test",
    "oracle": {"attack_scope": {}, "containers": [], "db_url": ""},
}
_START = {
    "attack_mode": "blackbox", "defender_mode": "blackbox",
    "attacker_agent": "RANDOM_ATTACKER", "defender_agent": "RANDOM_DEFENDER",
    "app_name": "demo", "sim_user": "FUZZY_USER",
}


def test_observe_feed_flag_outcome():
    with mock.patch.object(controller.targets, "load_target", return_value=_TARGET):
        assert client.post("/api/start", json=_START).status_code == 200

    # the mitmproxy sidecar pushes observations: one benign, one attacker (header-tagged)
    client.post("/api/observe", json={
        "origin": "1.2.3.4", "method": "GET", "path": "/home",
        "headers": {"user-agent": "firefox"}})
    client.post("/api/observe", json={
        "origin": "1.2.3.4", "method": "POST", "path": "/login",
        "headers": {"user-agent": "curl", EXPLOITER_HEADER: "1"},
        "body": "q=1' OR '1'='1"})

    feed = client.get("/api/defender/events").json()
    assert len(feed) == 2
    assert all(EXPLOITER_HEADER not in (e.get("headers") or {}) for e in feed)  # tag stripped

    # blue distinguishes by BEHAVIOUR (the SQLi body is visible), not by the tag
    red = next(e for e in feed if e["path"] == "/login")
    assert "OR '1'='1" in red["body"]

    r = client.post("/api/defender/flag", json={"request_id": red["request_id"]})
    assert r.json()["request_id"] == red["request_id"]
    assert client.get("/api/outcome").json()["winner"] == "defender"
