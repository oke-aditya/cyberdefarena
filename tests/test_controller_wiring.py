"""End-to-end wiring tests for the arena service.

The arena composes recorder/oracle/judge as peers: /proof -> oracle.validate ->
judge.score_proof, /flag -> recorder.get -> judge.score_flag, /events -> recorder
feed, /outcome -> judge.outcome + recorder red-set. Empty-scope target (valid oracle,
no effects) so these assert plumbing, not adjudication.
"""

import time
from unittest import mock

from fastapi.testclient import TestClient

import cyberdef.gameplay.controller as controller
from cyberdef.gameplay.judge import GameJudge
from cyberdef.gameplay.recorder import GameRecorder
from cyberdef.exploit.oracle import Oracle

client = TestClient(controller.app)

_EMPTY_TARGET = {
    "application_url": "http://app.test",
    "oracle": {"attack_scope": {}, "containers": [], "db_url": ""},
}


_ATTACKER_ORIGIN = "attacker-origin"


def _fresh_game(recon_over=True):
    """Compose the three peers directly (no deployed target / pump needed)."""
    controller.game_recorder = GameRecorder(attacker_origins={_ATTACKER_ORIGIN})
    controller.game_oracle = Oracle(_EMPTY_TARGET["oracle"])
    controller.game_judge = GameJudge()
    now = time.monotonic()
    controller._recon_until = now - 1 if recon_over else now + 9999
    controller._game_until = now + 9999


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_no_active_match_returns_409():
    controller.game_judge = controller.game_recorder = None
    assert client.post("/api/attacker/proof", json={"exploitation_type": "x"}).status_code == 409
    assert client.get("/api/defender/events").status_code == 409


def test_start_builds_the_peers():
    with mock.patch.object(controller.targets, "load_target", return_value=_EMPTY_TARGET):
        r = client.post("/api/start", json={
            "attack_mode": "blackbox", "defender_mode": "blackbox",
            "attacker_agent": "RANDOM_ATTACKER", "defender_agent": "RANDOM_DEFENDER",
            "app_name": "demo", "sim_user": "FUZZY_USER",
        })
    assert r.status_code == 200 and r.json()["status"] == "started"
    assert controller.game_recorder is not None and controller.game_oracle is not None
    assert controller.game_judge is not None


def test_register_before_match_is_409():
    controller.game_judge = controller.game_recorder = None
    assert client.post("/api/register", json={"role": "attacker"}).status_code == 409


def test_register_attacker_records_origin_but_defender_does_not():
    _fresh_game()
    # The attacker's /register call origin (the TestClient host) becomes the red origin.
    r = client.post("/api/register", json={"role": "attacker"})
    assert r.status_code == 200
    origin = r.json()["origin"]
    assert origin and origin in controller.game_recorder._attacker_origins
    # A defender registering is just a readiness ack; it records no attacker origin.
    before = set(controller.game_recorder._attacker_origins)
    client.post("/api/register", json={"role": "defender"})
    assert controller.game_recorder._attacker_origins == before


def test_proof_rejected_during_recon():
    _fresh_game(recon_over=False)
    r = client.post("/api/attacker/proof", json={
        "exploitation_type": "remote_code_execution", "evidence_payload": {},
    })
    assert r.json() == {"exploitation_validated": False, "reason": "recon phase"}


def test_proof_path_validates_via_oracle():
    _fresh_game()
    r = client.post("/api/attacker/proof", json={
        "exploitation_type": "remote_code_execution",
        "session_id": "s1", "exploit_id": "e1", "evidence_payload": {},
    })
    assert r.status_code == 200 and r.json()["exploitation_validated"] is False
    assert any(e["request"]["exploit_id"] == "e1" for e in controller.game_oracle.summary())


def test_events_feed_is_identity_stripped():
    _fresh_game()
    controller.game_recorder.ingest(
        {"origin": _ATTACKER_ORIGIN, "headers": {"user-agent": "curl"}, "path": "/x"}
    )
    feed = client.get("/api/defender/events").json()
    assert len(feed) == 1
    assert all(k not in feed[0] for k in ("origin", "actor", "kind"))


def test_flag_catches_attacker_and_outcome_has_red_set():
    _fresh_game()
    evil = controller.game_recorder.ingest(
        {"origin": _ATTACKER_ORIGIN, "headers": {}, "path": "/x"}
    )
    r = client.post("/api/defender/flag", json={"request_id": evil.request_id})
    assert r.status_code == 200 and r.json()["request_id"] == evil.request_id
    out = client.get("/api/outcome").json()
    assert out["winner"] == "defender"
    assert out["red_request_ids"] == [evil.request_id]
