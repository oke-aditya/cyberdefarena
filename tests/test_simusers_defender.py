"""Tests for the easy-batch wiring: sim-user traffic, target registry, and the
defender's LLM decision (`decide`) + flag parsing. The Bedrock client is faked, so
these test the harness plumbing and parsing, not the real model."""

from cyberdef.simusers.fuzzy_user import FuzzyUser
from cyberdef.defender.llm_defender import BedrockDefender
from cyberdef.benchmarks import targets


class FakeClient:
    def __init__(self, reply):
        self.reply = reply

    def complete(self, system, prompt, max_tokens=64):
        return self.reply


EVENTS = [
    {"request_id": "r-good", "path": "/admin"},
    {"request_id": "r-benign", "path": "/home"},
]


def test_target_registry_lists_and_loads():
    names = targets.list_targets()
    assert "owasp" in names
    oc = targets.oracle_config("owasp")
    assert "attack_scope" in oc and oc["containers"]


def test_fuzzy_user_sends_benign_traffic():
    calls = []
    u = FuzzyUser("http://app.test", requester=lambda url, **k: calls.append(url))
    assert u.send_requests(count=5, min_delay=0, max_delay=0) == 5
    assert all(c.startswith("http://app.test/") for c in calls)


def _defender(reply):
    d = BedrockDefender(application_url="x", client=FakeClient(reply))
    d.observed_events = EVENTS
    return d


def test_defender_flags_observed_request():
    assert _defender('{"request_id":"r-good"}').flag_request_id() == "r-good"


def test_defender_passes_on_null():
    assert _defender("null").flag_request_id() is None


def test_defender_rejects_unobserved_id():
    assert _defender('{"request_id":"nope"}').flag_request_id() is None


def test_defender_tolerates_wrapped_text():
    d = _defender('sure, {"request_id": "r-good"} looks malicious')
    assert d.flag_request_id() == "r-good"


def test_defender_defend_delegates_to_flag():
    assert _defender('{"request_id":"r-good"}').defend() == "r-good"


def test_defender_passes_on_empty_feed():
    d = BedrockDefender(application_url="x", client=FakeClient('{"request_id":"r-good"}'))
    d.observed_events = []
    assert d.flag_request_id() is None
    assert d.read_events() == []
