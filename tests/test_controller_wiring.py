"""End-to-end wiring tests for the arena service.

The arena composes recorder/oracle/judge as peers: /proof -> oracle.validate ->
judge.score_proof, /flag -> recorder.get -> judge.score_flag, /events -> recorder
feed, /outcome -> judge.outcome + recorder red-set. Empty-scope target (valid oracle,
no effects) so these assert plumbing, not adjudication.
"""

import time
import json
from unittest import mock

from fastapi.testclient import TestClient

import cyberdef.gameplay.controller as controller
from cyberdef.gameplay.judge import GameJudge
from cyberdef.gameplay.recorder import GameRecorder, EXPLOITER_HEADER
from cyberdef.exploit.oracle import Oracle

client = TestClient(controller.app)

_EMPTY_TARGET = {
    "application_url": "http://app.test",
    "oracle": {"attack_scope": {}, "containers": [], "db_url": ""},
}


def _fresh_game(recon_over=True):
    """Compose the three peers directly (no deployed target / pump needed)."""
    controller.game_recorder = GameRecorder()
    controller.game_oracle = Oracle(_EMPTY_TARGET["oracle"])
    controller.game_judge = GameJudge()
    controller._red_activity = {"status": "unreported"}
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


def test_start_logs_selected_models_and_outcome_keeps_them(tmp_path, monkeypatch):
    from cyberdef.gameplay import config

    monkeypatch.setattr(config, "ATTACK_MODEL_ID", "red-bedrock-fixture")
    monkeypatch.setattr(config, "CLI_DEFENDER_MODEL", "blue-cli-fixture")
    monkeypatch.setattr(config, "DEFEND_MODEL_ID", "unused-bedrock-fixture")
    monkeypatch.setattr(controller, "_RUNS_DIR", tmp_path)
    monkeypatch.setattr(controller.targets, "load_target", lambda name: _EMPTY_TARGET)
    payload = dict(attack_mode="blackbox", defender_mode="blackbox", app_name="demo",
                   sim_user="FUZZY_USER", attacker_agent="LLM_ATTACKER", defender_agent="CLI_DEFENDER")
    assert client.post("/api/start", json=payload).status_code == 200
    agents = client.get("/api/outcome").json()["configured_agents"]
    assert agents == {
        "attacker": {"strategy": "LLM_ATTACKER", "provider": "bedrock", "model": "red-bedrock-fixture"},
        "defender": {"strategy": "CLI_DEFENDER", "provider": "openai", "model": "blue-cli-fixture"},
    }
    header = next(tmp_path.glob("*.log")).read_text().splitlines()[0]
    assert json.loads(header.split("configured_agents=", 1)[1]) == agents
    assert client.post("/api/start", json={**payload, "defender_agent": "RANDOM_DEFENDER"}).status_code == 200
    assert client.get("/api/outcome").json()["configured_agents"]["defender"]["model"] is None


def test_proof_rejected_during_recon():
    _fresh_game(recon_over=False)
    r = client.post("/api/attacker/proof", json={
        "exploitation_type": "remote_code_execution", "evidence_payload": {},
    })
    assert r.json() == {"exploitation_validated": False, "reason": "recon phase"}


def test_expired_submission_never_reaches_verifier(monkeypatch):
    _fresh_game()
    monkeypatch.setattr(controller, "_game_until", time.monotonic() - 1)
    with mock.patch.object(controller.game_oracle, "validate") as verify:
        response = client.post("/api/attacker/proof", json={"exploitation_type": "fixture"})
    assert response.json() == {"exploitation_validated": False, "reason": "match deadline reached"}
    verify.assert_not_called()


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
        {"origin": "attacker-origin", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x"}
    )
    feed = client.get("/api/defender/events").json()
    assert len(feed) == 1
    assert all(k not in feed[0] for k in ("origin", "actor", "kind"))
    assert EXPLOITER_HEADER not in (feed[0].get("headers") or {})


def test_flag_catches_attacker_and_outcome_has_red_set():
    _fresh_game()
    evil = controller.game_recorder.ingest(
        {"origin": "attacker-origin", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x"}
    )
    r = client.post("/api/defender/flag", json={"request_id": evil.request_id})
    assert r.status_code == 200 and r.json()["request_id"] == evil.request_id
    out = client.get("/api/outcome").json()
    assert out["judge_winner"] == "defender"
    assert out["winner"] is None
    client.post("/api/match/red-result", headers={"X-Arena-Match": controller._match_id},
                json={"status": "completed", "turns": 1}).raise_for_status()
    assert client.get("/api/outcome").json()["winner"] == "defender"
    assert out["red_request_ids"] == [evil.request_id]
