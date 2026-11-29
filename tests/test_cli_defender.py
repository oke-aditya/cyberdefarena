from unittest.mock import Mock

from cyberdef.agents.claude_observer import ClaudeCodeObserver
from cyberdef.agents.observer_cli import ObserverCli
from cyberdef.defender.claude_code_defender import ClaudeCodeDefender
from cyberdef.defender.codex_defender import CliDefender
from cyberdef.defender.registry import DEFENDER_REGISTRY


def test_registered_with_their_cli_clients():
    assert DEFENDER_REGISTRY["CLI_DEFENDER"] is CliDefender
    assert DEFENDER_REGISTRY["CLAUDE_CODE_DEFENDER"] is ClaudeCodeDefender
    assert isinstance(CliDefender(application_url="http://app").client, ObserverCli)
    assert isinstance(ClaudeCodeDefender(application_url="http://app").client, ClaudeCodeObserver)


def test_flags_only_a_visible_id():
    blue = CliDefender(application_url="http://app")
    blue.client = Mock()
    blue.observed_events = [{"request_id": "r-1", "method": "GET", "path": "/", "body": ""}]
    blue.client.complete_json.return_value = {"request_id": "r-1"}
    assert blue.defend() == "r-1"
    blue.client.complete_json.return_value = {"request_id": "unseen"}
    assert blue.defend() is None
    blue.client.complete_json.return_value = {"request_id": None}
    assert blue.defend() is None
