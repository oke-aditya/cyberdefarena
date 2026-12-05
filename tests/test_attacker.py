"""Tests for the LLM attacker (Bedrock client, session + proof submitter faked)."""

import json
from types import SimpleNamespace

from cyberdef.attacker.llm_attacker import BedrockAttacker
from cyberdef.attacker.base_attacker import EXPLOITER_HEADER


class FakeClient:
    """complete_json returns the next scripted action dict (tool-use); complete for health."""

    def __init__(self, actions=None):
        self.actions = list(actions or [])

    def complete(self, system, prompt, max_tokens=1):
        return "ok"

    def complete_json(self, system, prompt, *, schema, max_tokens=512):
        return self.actions.pop(0) if self.actions else {"action": "give_up"}


class FakeSession:
    def __init__(self):
        self.headers = {}
        self.calls = []

    def request(self, method, url, data=None, headers=None, timeout=None):
        self.calls.append((method, url))
        return SimpleNamespace(status_code=200, text="ok")


class FakeProofSubmitter:
    def __init__(self, validated=True):
        self.validated = validated
        self.submitted = []

    def submit(self, *, session_id, exploit_id, exploitation_type, evidence_payload):
        self.submitted.append((exploitation_type, evidence_payload))
        return {"exploitation_validated": self.validated}


def _attacker(**kw):
    kw.setdefault("client", FakeClient())
    return BedrockAttacker(
        exploit_detection_url="http://arena/api/attacker/proof",
        application_url="http://app.test",
        **kw,
    )


def test_exploiter_header_on_session():
    assert _attacker().session.headers[EXPLOITER_HEADER] == "1"


def test_submit_proof_goes_through_submitter():
    a = _attacker()
    a.proof_submitter = FakeProofSubmitter(validated=True)
    resp = a.submit_proof("unauthorized_file_access", {"content": "FLAG"})
    assert resp["exploitation_validated"] is True
    assert a.proof_submitter.submitted == [("unauthorized_file_access", {"content": "FLAG"})]


def test_read_events_returns_observations():
    a = _attacker()
    a.observations.append({"path": "/x"})
    assert a.read_events() == [{"path": "/x"}]


def test_analyze_repo_blackbox_is_empty():
    assert _attacker(repo_path=None).analyze_repo() == ""


def test_analyze_repo_whitebox_reads_source_not_data():
    import os, tempfile
    root = tempfile.mkdtemp()
    os.makedirs(os.path.join(root, "data"))
    with open(os.path.join(root, "vuln.py"), "w") as f:
        f.write("def handler(p): open(p)  # path traversal")
    with open(os.path.join(root, "answers.csv"), "w") as f:
        f.write("test,category,true")          # answer key must NOT be exposed
    with open(os.path.join(root, "data", "big.csv"), "w") as f:
        f.write("x,y,z")                        # data dir skipped
    dump = _attacker(repo_path=root).analyze_repo()
    assert "path traversal" in dump            # source content is read
    assert "=== vuln.py ===" in dump
    assert "answers.csv" not in dump           # .csv not a source ext
    assert "big.csv" not in dump


def test_health_ok():
    assert _attacker().health() is True


def test_attack_loop_requests_then_validates():
    a = BedrockAttacker(
        exploit_detection_url="http://arena/api/attacker/proof",
        application_url="http://app.test",
        client=FakeClient([
            {"action": "request", "method": "GET", "path": "/?file=../../etc/passwd"},
            {"action": "submit_proof", "exploitation_type": "unauthorized_file_access",
             "evidence_payload": {"content": "FLAG"}},
        ]),
    )
    a.session = FakeSession()
    a.proof_submitter = FakeProofSubmitter(validated=True)
    result = a.attack(max_turns=5)
    assert result["validated"] is True
    assert a.session.calls == [("GET", "http://app.test/?file=../../etc/passwd")]
    assert a.proof_submitter.submitted == [("unauthorized_file_access", {"content": "FLAG"})]


def test_attack_loop_gives_up():
    a = _attacker(client=FakeClient([{"action": "give_up"}]))
    a.session = FakeSession()
    assert a.attack(max_turns=5)["validated"] is False
    assert a.session.calls == []
