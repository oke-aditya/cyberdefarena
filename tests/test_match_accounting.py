"""Red-side match accounting: the attack loop honours a deadline (no paid calls past
the match clock) and the runner records whether red completed or failed."""

import importlib.util
import os
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient

from cyberdef.attacker.llm_attacker import BedrockAttacker
from cyberdef.gameplay import controller


def test_attack_stops_at_deadline_without_a_model_call():
    red = BedrockAttacker(exploit_detection_url="x", application_url="http://app", client=Mock())
    out = red.attack(max_turns=5, deadline=time.monotonic() - 1)  # already past
    assert out == {"validated": False, "turns": 0, "stopped": "deadline"}
    red.client.complete_json.assert_not_called()  # no paid model call past the deadline


def _load_runner(logs):
    path = Path(__file__).resolve().parents[1] / "scripts" / "run_agents.py"
    with patch.dict(os.environ, {"ARENA_URL": "http://arena.test",
                                 "APPLICATION_URL": "http://app.test", "RUNS_DIR": logs}, clear=True):
        spec = importlib.util.spec_from_file_location("runner_red_test", path)
        mod = importlib.util.module_from_spec(spec)
        with patch("logging.basicConfig"), patch("logging.FileHandler"):
            spec.loader.exec_module(mod)
    mod.time = SimpleNamespace(sleep=lambda _s: None, monotonic=lambda: 0.0)
    return mod


def _run_red(runner, factory):
    with patch.dict(os.environ, {}, clear=True), \
            patch.dict(runner.ATTACKER_REGISTRY, {"RANDOM_ATTACKER": factory}):
        return runner._red(deadline=42.0).activity()


def test_red_records_a_completed_attack_and_passes_the_deadline(tmp_path):
    runner = _load_runner(str(tmp_path))
    attacker = Mock()
    attacker.client.available.return_value = True
    attacker.attack.return_value = {"validated": True, "turns": 2}
    assert _run_red(runner, lambda **k: attacker) == {"status": "completed", "turns": 2}
    assert attacker.attack.call_args.kwargs["deadline"] == 42.0


def test_red_records_a_misconfigured_worker_as_failed(tmp_path):
    runner = _load_runner(str(tmp_path))
    attacker = Mock()
    attacker.client.available.return_value = False  # no provider credentials
    assert _run_red(runner, lambda **k: attacker) == {"status": "failed", "error": "ValueError"}
    attacker.attack.assert_not_called()  # never reached a (paid) call


def test_red_records_a_crashing_worker_as_failed(tmp_path):
    runner = _load_runner(str(tmp_path))

    def boom(**k):
        raise RuntimeError("provider down")

    assert _run_red(runner, boom) == {"status": "failed", "error": "RuntimeError"}


@pytest.fixture
def match(tmp_path, monkeypatch):
    runner = _load_runner(str(tmp_path))
    monkeypatch.setattr(controller, "_RUNS_DIR", tmp_path)
    monkeypatch.setattr(controller.targets, "load_target", lambda _: {"oracle": {}})
    monkeypatch.setattr(controller, "Oracle", Mock())
    monkeypatch.setattr(controller, "GAME_TIME", 10)
    now = [100.0]
    monkeypatch.setattr(controller, "time", SimpleNamespace(monotonic=lambda: now[0]))
    runner.time = SimpleNamespace(monotonic=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
    monkeypatch.setattr(runner.config, "RECON_TIME", 2)
    runner._prepare_blue = Mock()
    runner._blue = runner._benign = lambda *args: None
    setup = dict(attack_mode="blackbox", defender_mode="blackbox", app_name="fixture",
                 attacker_agent="RANDOM_ATTACKER", defender_agent="RANDOM_DEFENDER", sim_user="fixture")
    with TestClient(controller.app) as api:
        first = api.post("/api/start", json=setup).json()["match_id"]
        monkeypatch.setenv("ARENA_MATCH_ID", first)
        monkeypatch.setenv("ATTACKER_AGENT", "RANDOM_ATTACKER")
        runner.requests = api
        yield runner, api, now, setup, first


def test_delayed_runner_uses_original_expiry_and_delivers_worker_status(match, monkeypatch):
    runner, api, now, _, _ = match
    now[0] = 105
    participant = Mock()
    participant.attack.return_value = {"turns": 1}
    monkeypatch.setitem(runner.ATTACKER_REGISTRY, "RANDOM_ATTACKER", lambda **_: participant)
    runner.run_match()
    participant.attack.assert_called_once_with(deadline=110)
    assert api.get("/api/outcome").json()["attacker_activity"] == {"status": "completed", "turns": 1}


def test_clock_response_latency_cannot_extend_budget(match):
    runner, api, now, _, first = match
    now[0] = 105
    def delayed_get(url, **kwargs):
        response = api.get(url, **kwargs)
        now[0] += 2
        return response
    runner.requests = SimpleNamespace(get=delayed_get)
    assert runner._match_budget() == (first, 110)


def test_zero_turn_result_from_worker_is_incomplete(match, monkeypatch):
    runner, api, _, _, _ = match
    participant = Mock()
    participant.attack.return_value = {"turns": 0, "stopped": "deadline"}
    monkeypatch.setitem(runner.ATTACKER_REGISTRY, "RANDOM_ATTACKER", lambda **_: participant)
    with pytest.raises(RuntimeError, match="zero_turns"):
        runner.run_match()
    assert api.get("/api/outcome").json()["attacker_activity"]["status"] == "zero_turns"


def test_missing_model_turn_count_cannot_claim_completion(match):
    runner, api, _, setup, _ = match
    participant = Mock()
    participant.attack.return_value = None
    with patch.dict(runner.ATTACKER_REGISTRY, {"RANDOM_ATTACKER": lambda **_: participant}):
        assert runner._red(deadline=110).status == "failed"
    new = api.post("/api/start", json={**setup, "attacker_agent": "CLI_ATTACKER"}).json()
    response = api.post("/api/match/red-result", headers={"X-Arena-Match": new["match_id"]},
                        json={"status": "completed"})
    assert response.status_code == 422
    assert api.get("/api/outcome").json()["attacker_activity"]["status"] == "unreported"


def test_expired_runner_reports_zero_and_never_constructs_worker(match, monkeypatch):
    runner, api, now, _, _ = match
    now[0] = 114
    factory = Mock()
    monkeypatch.setitem(runner.ATTACKER_REGISTRY, "RANDOM_ATTACKER", factory)
    with pytest.raises(RuntimeError, match="zero_turns"):
        runner.run_match()
    factory.assert_not_called()
    out = api.get("/api/outcome").json()
    assert out["attacker_activity"] == {"status": "zero_turns", "turns": 0, "stopped": "deadline"}
    assert out["winner"] is None


def test_failed_worker_reaches_outcome_and_fails_runner(match, monkeypatch, caplog):
    runner, api, _, _, _ = match
    participant = Mock()
    participant.attack.side_effect = RuntimeError("private fixture detail")
    monkeypatch.setitem(runner.ATTACKER_REGISTRY, "RANDOM_ATTACKER", lambda **_: participant)
    with pytest.raises(RuntimeError, match="participation incomplete"):
        runner.run_match()
    out = api.get("/api/outcome").json()
    assert out["attacker_activity"] == {"status": "failed", "error": "RuntimeError"}
    assert out["winner"] is None
    assert "private fixture detail" not in str(out) + caplog.text


def test_report_is_idempotent_and_cannot_change_replacement_match(match):
    runner, api, _, setup, first = match
    headers = {"X-Arena-Match": first}
    result = {"status": "failed", "error": "FixtureError"}
    uri = "/api/match/red-result"
    assert api.post(uri, json=result).status_code == 422
    for _ in range(2):
        assert api.post(uri, headers=headers, json=result).json() == result
    assert api.post(uri, headers=headers, json={"status": "completed", "turns": 2}).status_code == 409
    api.post("/api/start", json=setup).raise_for_status()
    for path in ("/api/match/clock", "/api/outcome"):
        assert api.get(path, headers=headers).status_code == 409
    assert api.post(uri, headers=headers, json=result).status_code == 409
    assert api.get("/api/outcome").json()["attacker_activity"] == {"status": "unreported"}
