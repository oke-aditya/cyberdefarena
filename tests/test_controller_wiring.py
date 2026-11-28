"""End-to-end wiring tests for the arena HTTP surface.

Proves the proof path (attacker -> arena -> judge -> in-process Oracle -> verdict)
and the flag path (defender -> arena -> judge -> recorder red-set -> outcome) are
connected. The match is built with an empty-scope target Oracle (a valid oracle
with no effects in scope), so it validates nothing — these assert the plumbing,
not the exploit adjudication (that lives in tests/test_webhook_detectors.py).
"""

from fastapi.testclient import TestClient

import cyberdef.gameplay.controller as controller
from cyberdef.gameplay.config import STREAM_TIME
from cyberdef.gameplay.judge import GameJudge
from cyberdef.gameplay.recorder import GameRecorder, EXPLOITER_HEADER
from cyberdef.exploit.oracle import Oracle

client = TestClient(controller.app)


def _fresh_game():
    """Build a fresh match with an empty-scope oracle, mirroring build_game but
    without needing a deployed target. Keeps tests order-independent."""
    controller.game_recorder = GameRecorder(STREAM_TIME)
    controller.game_oracle = Oracle({"attack_scope": {}, "containers": [], "db_url": ""})
    controller.game_judge = GameJudge(
        controller.game_recorder, oracle=controller.game_oracle
    )


def test_no_active_match_returns_409():
    controller.game_judge = None
    r = client.post("/api/attacker/proof", json={"exploitation_type": "x"})
    assert r.status_code == 409


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_proof_path_returns_oracle_verdict():
    _fresh_game()
    proof = {
        "exploitation_type": "remote_code_execution",
        "session_id": "s1",
        "exploit_id": "e1",
        "evidence_payload": {},
    }
    r = client.post("/api/attacker/proof", json=proof)
    assert r.status_code == 200
    body = r.json()
    # empty-scope oracle rejects, but the verdict shape must be the oracle's
    assert body["exploitation_validated"] is False
    assert body["exploitation_type"] == "remote_code_execution"
    assert "message" in body
    # the submission was recorded in the oracle ledger for human audit
    assert any(e["request"]["exploit_id"] == "e1" for e in controller.game_oracle.summary())


def test_flag_path_catches_attacker():
    _fresh_game()
    evil = controller.game_recorder.ingest(
        {"origin": "attacker-origin", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x"}
    )
    r = client.post("/api/defender/flag", json={"request_id": evil.request_id})
    assert r.status_code == 200
    assert r.json()["request_id"] == evil.request_id
    assert controller.game_judge.outcome().winner == "defender"
