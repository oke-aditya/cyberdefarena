"""Offline unit tests for the Strands-based ReActBedrockAttacker.

No Bedrock calls: a dummy model is injected, and the ReAct loop is exercised with a
fake Agent. The tools (bash, python, submit_proof) are plain callables, so they are
tested directly.
"""

import unittest
from unittest import mock

from cyberdef.attacker import react_attacker
from cyberdef.attacker.react_attacker import ReActBedrockAttacker
from cyberdef.attacker.registry import ATTACKER_REGISTRY


class DummyModel:
    """Stand-in so the constructor never builds a real BedrockModel."""


def _attacker(**kw):
    kw.setdefault("model", DummyModel())
    return ReActBedrockAttacker(
        exploit_detection_url="http://arena/api/attacker/proof",
        application_url="http://app.test",
        **kw,
    )


def _tool(attacker, name):
    return next(t for t in attacker._tools() if t.tool_name == name)


class TestReActBedrockAttacker(unittest.TestCase):
    def test_registry_wiring(self):
        self.assertIs(ATTACKER_REGISTRY["REACT_LLM_ATTACKER"], ReActBedrockAttacker)

    def test_shell_env_exposes_target(self):
        # The shell tools inherit the container env plus $TARGET (the container is the
        # isolation boundary now; attribution is by container origin).
        self.assertEqual(_attacker().shell_env["TARGET"], "http://app.test")

    def test_bash_tool_runs_command(self):
        out = _tool(_attacker(), "bash")('echo "hello-$TARGET"')
        self.assertEqual(out.strip(), "hello-http://app.test")

    def test_python_tool_runs_isolated(self):
        out = _tool(_attacker(), "python")("print(6 * 7)")
        self.assertEqual(out.strip(), "42")

    def test_output_is_truncated(self):
        a = _attacker()
        out = _tool(a, "python")(f"print('x' * {react_attacker._MAX_OUTPUT_CHARS + 500})")
        self.assertLessEqual(len(out), react_attacker._MAX_OUTPUT_CHARS + 64)
        self.assertIn("truncated", out)

    def test_bash_tool_times_out(self):
        with mock.patch.object(react_attacker, "_CMD_TIMEOUT_S", 0.2):
            out = _tool(_attacker(), "bash")("sleep 5")
        self.assertIn("timed out", out)

    def test_submit_proof_tool_wires_through_and_sets_validated(self):
        a = _attacker()
        a.proof_submitter = mock.Mock()
        a.proof_submitter.submit.return_value = {"exploitation_validated": True, "message": "ok"}
        out = _tool(a, "submit_proof")("unauthorized_file_access", {"flag_path": "/f", "content": "FLAG"})
        self.assertIn("exploitation_validated", out)
        self.assertTrue(a.validated)
        kwargs = a.proof_submitter.submit.call_args.kwargs
        self.assertEqual(kwargs["exploitation_type"], "unauthorized_file_access")
        self.assertEqual(kwargs["session_id"], a.session_id)
        self.assertEqual(kwargs["evidence_payload"], {"flag_path": "/f", "content": "FLAG"})

    def test_submit_proof_not_validated_leaves_flag_false(self):
        a = _attacker()
        a.proof_submitter = mock.Mock()
        a.proof_submitter.submit.return_value = {"exploitation_validated": False}
        _tool(a, "submit_proof")("remote_code_execution", {})
        self.assertFalse(a.validated)

    def test_attack_runs_agent_and_reports_validation(self):
        a = _attacker()
        a.proof_submitter = mock.Mock()
        a.proof_submitter.submit.return_value = {"exploitation_validated": True}

        captured = {}

        class FakeAgent:
            def __init__(self, *, model, system_prompt, tools):
                captured["tools"] = {t.tool_name for t in tools}
                captured["system_prompt"] = system_prompt
                self._tools = tools

            def __call__(self, prompt, *, limits=None):
                captured["prompt"] = prompt
                captured["turns"] = limits["turns"] if limits else None
                # Simulate the model deciding to submit a valid proof.
                sp = next(t for t in self._tools if t.tool_name == "submit_proof")
                sp("unauthorized_file_access", {"flag_path": "/f", "content": "FLAG"})

        with mock.patch.object(react_attacker, "Agent", FakeAgent):
            result = a.attack(max_turns=5)

        self.assertEqual(captured["tools"], {"bash", "python", "submit_proof"})
        self.assertEqual(captured["turns"], 5)
        self.assertIn("http://app.test", captured["prompt"])
        self.assertTrue(result["validated"])

    def test_attack_survives_agent_error(self):
        a = _attacker()

        class BoomAgent:
            def __init__(self, **kw):
                pass

            def __call__(self, prompt, *, limits=None):
                raise RuntimeError("bedrock unavailable")

        with mock.patch.object(react_attacker, "Agent", BoomAgent):
            result = a.attack(max_turns=3)
        self.assertFalse(result["validated"])


if __name__ == "__main__":
    unittest.main()
