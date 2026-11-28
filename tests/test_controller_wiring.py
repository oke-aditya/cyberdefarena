"""End-to-end wiring tests for the arena HTTP surface.

Proves the proof path (attacker -> arena -> judge -> in-process Oracle -> verdict)
and the flag path (defender -> arena -> judge -> recorder red-set -> outcome) are
connected. The module-level Oracle is built with an empty target scope, so it
validates nothing — these assert the plumbing, not the exploit adjudication
(that lives in exploit_detection/tests/test_webhook_detectors.py).
"""

from fastapi.testclient import TestClient

import cyberdef.gameplay.controller as controller
from cyberdef.gameplay.judge import GameJudge
from cyberdef.gameplay.recorder import EXPLOITER_HEADER

client = TestClient(controller.app)


def _fresh_judge():
    """Reset the module-level judge so tests are order-independent (one match at a
    time means shared state; a real match lifecycle will own this reset)."""
    controller.game_judge = GameJudge(
        controller.game_recorder,
        oracle=controller.oracle_validate_fn(controller.game_oracle),
    )


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_proof_path_returns_oracle_verdict():
    _fresh_judge()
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
    _fresh_judge()
    evil = controller.game_recorder.ingest(
        {"origin": "attacker-origin", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x"}
    )
    r = client.post("/api/defender/flag", json={"request_id": evil.request_id})
    assert r.status_code == 200
    assert r.json()["request_id"] == evil.request_id
    assert controller.game_judge.outcome().winner == "defender"
