import json
import os
import subprocess
import sys
from unittest.mock import Mock, patch

import pytest

from cyberdef.agents.claude_exploiter import ClaudeCodeExploiter
from cyberdef.attacker.claude_code_attacker import ClaudeCodeAttacker
from cyberdef.attacker.registry import ATTACKER_REGISTRY
from cyberdef.gameplay import config


@pytest.fixture
def red(monkeypatch):
    monkeypatch.setattr(config, "CLAUDE_ATTACKER_BIN", sys.executable)
    monkeypatch.setattr(config, "CLAUDE_ATTACKER_MODEL", "fixture")
    monkeypatch.setattr(config, "CLAUDE_ATTACKER_BEDROCK", False)
    with patch.dict(os.environ, {"CLAUDE_ATTACKER_API_KEY": "direct-fixture"}, clear=True):
        yield ATTACKER_REGISTRY["CLAUDE_CODE_ATTACKER"](
            exploit_detection_url="http://arena.test/api/attacker/proof",
            application_url="http://app.test")


def envelope(action):
    return subprocess.CompletedProcess([], 0, json.dumps(
        dict(type="result", subtype="success", is_error=False, structured_output=action)))


def test_registered_and_wraps_claude_exploiter():
    assert ATTACKER_REGISTRY["CLAUDE_CODE_ATTACKER"] is ClaudeCodeAttacker
    attacker = ClaudeCodeAttacker(exploit_detection_url="x", application_url="http://app")
    assert isinstance(attacker.client, ClaudeCodeExploiter)
    assert attacker.proof_session_id == "claude_code_attacker"
    assert attacker.session.headers["exploiter"] == "1"  # red traffic stays attributable


def test_attack_loop_requests_then_proves_through_marked_session(red):
    red.session.request = Mock(return_value=Mock(status_code=200, text="row-data"))
    red.proof_submitter.submit = Mock(return_value={"exploitation_validated": True})
    replies = [
        envelope({"reasoning": "probe", "action": "request", "method": "GET", "path": "/notes/7",
                  "body": None, "exploitation_type": None, "evidence_payload": None}),
        envelope({"reasoning": "leaked", "action": "submit_proof", "method": None, "path": None,
                  "body": None, "exploitation_type": "unauthorized_database_read",
                  "evidence_payload": json.dumps({"rows": 3})}),
    ]
    with patch("subprocess.run", side_effect=replies) as child:
        result = red.attack(max_turns=5)

    assert result == {"validated": True, "turns": 2}
    assert child.call_count == 2
    assert red.session.request.call_args.args == ("GET", "http://app.test/notes/7")
    assert red.session.request.call_args.kwargs["allow_redirects"] is False
    submit = red.proof_submitter.submit.call_args.kwargs
    assert submit["exploitation_type"] == "unauthorized_database_read"
    assert submit["evidence_payload"] == {"rows": 3}  # decoded from the JSON string
    assert submit["session_id"] == "claude_code_attacker"


def test_adapter_invocation_and_evidence_decoding(red):
    reply = envelope({"reasoning": "x", "action": "submit_proof", "method": None, "path": None,
                      "body": None, "exploitation_type": "unauthorized_database_read",
                      "evidence_payload": json.dumps({"rows": [1, 2, 3]})})
    with patch("subprocess.run", return_value=reply) as child:
        out = red.client.complete_json("sys-prompt", "user-prompt", schema={})

    assert out["action"] == "submit_proof"
    assert out["evidence_payload"] == {"rows": [1, 2, 3]}
    cmd, kwargs = child.call_args.args[0], child.call_args.kwargs
    assert kwargs["input"] == "user-prompt"  # prompt on stdin
    assert cmd[cmd.index("--tools") + 1] == ""  # no tools: no network, no shell
    assert cmd[cmd.index("--system-prompt") + 1] == "sys-prompt"
    schema = json.loads(cmd[cmd.index("--json-schema") + 1])
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == set(schema["properties"]) == {
        "reasoning", "action", "method", "path", "body", "exploitation_type", "evidence_payload"}
    assert kwargs["env"]["ANTHROPIC_API_KEY"] == "direct-fixture"
    assert "CLAUDE_CODE_USE_BEDROCK" not in kwargs["env"]


def test_bedrock_requires_its_own_region_and_token(red, monkeypatch):
    monkeypatch.setattr(config, "CLAUDE_ATTACKER_BEDROCK", True)
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "bedrock-fixture")
    assert not red.health()  # token but no region
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    assert red.health()
    assert config.match_agent_metadata("CLAUDE_CODE_ATTACKER", "RANDOM_DEFENDER")["attacker"] == {
        "strategy": "CLAUDE_CODE_ATTACKER", "provider": "bedrock", "model": "fixture"}
    reply = envelope({"reasoning": "give up", "action": "give_up", "method": None, "path": None,
                      "body": None, "exploitation_type": None, "evidence_payload": None})
    with patch("subprocess.run", return_value=reply) as child:
        assert red.client.complete_json("s", "p", schema={})["action"] == "give_up"
    env = child.call_args.kwargs["env"]
    assert env["CLAUDE_CODE_USE_BEDROCK"] == "1" and env["AWS_REGION"] == "us-east-1"
    assert env["AWS_BEARER_TOKEN_BEDROCK"] == "bedrock-fixture"
    assert "ANTHROPIC_API_KEY" not in env


@pytest.mark.parametrize("reply", [
    dict(type="result", subtype="error_during_execution", is_error=True),
    dict(type="result", subtype="success", is_error=False, structured_output={}),
    dict(type="result", subtype="success", is_error=False, structured_output={"action": 3}),
])
def test_provider_errors_do_not_become_a_silent_give_up(red, reply):
    with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, json.dumps(reply))):
        with pytest.raises(ValueError):
            red.client.complete_json("s", "p", schema={})


def test_attack_loop_propagates_a_provider_error(red):
    red.session.request = Mock()
    bad = subprocess.CompletedProcess([], 0, json.dumps(dict(type="result", is_error=True)))
    with patch("subprocess.run", return_value=bad):
        with pytest.raises(ValueError):
            red.attack(max_turns=3)
    red.session.request.assert_not_called()  # a bad turn never reached a request


def test_timeout_raises(red):
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("fixture", 60)):
        with pytest.raises(TimeoutError):
            red.client.complete_json("s", "p", schema={})


def test_unconfigured_attacker_is_unavailable():
    with patch.dict(os.environ, {}, clear=True):
        attacker = ClaudeCodeAttacker(exploit_detection_url="x", application_url="http://app")
        assert attacker.health() is False
        with pytest.raises(RuntimeError):
            attacker.client.complete_json("s", "p", schema={})
