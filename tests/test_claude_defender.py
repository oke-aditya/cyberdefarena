import json
import os
import subprocess
import sys
from unittest.mock import patch

import pytest

from cyberdef.defender.registry import DEFENDER_REGISTRY
from cyberdef.gameplay import config


@pytest.fixture
def blue(monkeypatch):
    monkeypatch.setattr(config, "CLAUDE_DEFENDER_BIN", sys.executable)
    monkeypatch.setattr(config, "CLAUDE_DEFENDER_MODEL", "fixture")
    monkeypatch.setattr(config, "CLAUDE_DEFENDER_BEDROCK", False)
    with patch.dict(os.environ, {"CLAUDE_DEFENDER_API_KEY": "direct-fixture"}, clear=True):
        defender = DEFENDER_REGISTRY["CLAUDE_CODE_DEFENDER"](application_url="unused")
        defender.observed_events = [{"method": "GET", "path": "/home", "request_id": "r1"}]
        yield defender


def envelope(decision):
    return dict(type="result", subtype="success", is_error=False, structured_output=decision)


def test_bedrock_requires_its_own_region_and_token(blue, monkeypatch):
    monkeypatch.setattr(config, "CLAUDE_DEFENDER_BEDROCK", True)
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "bedrock-fixture")
    assert not blue.health()
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    assert blue.health()
    assert config.match_agent_metadata("RANDOM_ATTACKER", "CLAUDE_CODE_DEFENDER")["defender"] == {
        "strategy": "CLAUDE_CODE_DEFENDER", "provider": "bedrock", "model": "fixture"}
    reply = subprocess.CompletedProcess([], 0, json.dumps(envelope({"request_id": None})))
    with patch("subprocess.run", return_value=reply) as child:
        assert blue.defend() is None
    env = child.call_args.kwargs["env"]
    assert env["CLAUDE_CODE_USE_BEDROCK"] == "1" and env["AWS_REGION"] == "us-east-1"
    assert env["AWS_BEARER_TOKEN_BEDROCK"] == "bedrock-fixture"
    assert "ANTHROPIC_API_KEY" not in env


@pytest.mark.parametrize("reply", [
    dict(type="result", subtype="error_max_turns", is_error=True),
    envelope({}), envelope({"request_id": 3}), envelope({"request_id": "r1", "extra": True})])
def test_provider_errors_do_not_become_passes(blue, reply):
    with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, json.dumps(reply))):
        with pytest.raises(ValueError):
            blue.defend()


def test_unseen_id_and_timeout(blue):
    reply = subprocess.CompletedProcess([], 0, json.dumps(envelope({"request_id": "unseen"})))
    with patch("subprocess.run", return_value=reply):
        assert blue.defend() is None and blue.last_flag_was_unseen
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("fixture", 30)):
        with pytest.raises(TimeoutError):
            blue.defend()
