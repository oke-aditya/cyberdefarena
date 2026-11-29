import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from cyberdef.agents import exploiter_cli
from cyberdef.agents.exploiter_cli import ExploiterCli, _as_dict
from cyberdef.attacker.codex_attacker import CliAttacker
from cyberdef.attacker.registry import ATTACKER_REGISTRY


class CliAttackerTests(unittest.TestCase):
    def build(self):
        return CliAttacker(
            exploit_detection_url="http://arena.test/api/attacker/proof",
            application_url="http://app.test",
        )

    def test_registered_and_wraps_exploiter_cli(self):
        self.assertIs(ATTACKER_REGISTRY["CLI_ATTACKER"], CliAttacker)
        with patch("cyberdef.attacker.codex_attacker.ExploiterCli", autospec=True) as cli:
            attacker = self.build()
        self.assertIs(attacker.client, cli.return_value)
        # health reflects the CLI's availability, not a Bedrock call.
        attacker.client.available.return_value = False
        self.assertFalse(attacker.health())

    def test_attack_loop_requests_then_proves_through_marked_session(self):
        attacker = self.build()
        # Every request the attacker makes is attributable to red.
        self.assertEqual(attacker.session.headers["exploiter"], "1")
        attacker.client = Mock()
        attacker.client.complete_json.side_effect = [
            {"action": "request", "method": "GET", "path": "/notes/7",
             "body": None, "reasoning": "read another user's note"},
            {"action": "submit_proof", "exploitation_type": "unauthorized_database_read",
             "evidence_payload": {"rows": 3}, "reasoning": "leaked rows"},
        ]
        attacker.session.request = Mock(return_value=Mock(status_code=200, text="row-data"))
        attacker.proof_submitter.submit = Mock(return_value={"exploitation_validated": True})

        result = attacker.attack(max_turns=5)

        self.assertEqual(result, {"validated": True, "turns": 2})
        self.assertEqual(attacker.session.request.call_args.args, ("GET", "http://app.test/notes/7"))
        self.assertIsNone(attacker.session.request.call_args.kwargs["data"])
        submit = attacker.proof_submitter.submit.call_args.kwargs
        self.assertEqual(submit["exploitation_type"], "unauthorized_database_read")
        self.assertEqual(submit["evidence_payload"], {"rows": 3})
        [observed] = attacker.read_events()
        self.assertEqual((observed["method"], observed["path"], observed["status"]),
                         ("GET", "/notes/7", 200))

    def test_available_and_health_need_full_config(self):
        attacker = self.build()
        self.assertFalse(attacker.client.available())  # no bin/model/key in the env
        self.assertFalse(attacker.health())
        with self.assertRaises(RuntimeError):
            attacker.client.complete_json("sys", "prompt", schema={})


class ExploiterCliParseTests(unittest.TestCase):
    def test_evidence_payload_decoding(self):
        self.assertEqual(_as_dict(json.dumps({"rows": [1, 2]})), {"rows": [1, 2]})
        self.assertEqual(_as_dict({"already": "dict"}), {})  # only strings are decoded
        self.assertEqual(_as_dict(""), {})
        self.assertEqual(_as_dict(None), {})
        self.assertEqual(_as_dict("not json"), {})
        self.assertEqual(_as_dict(json.dumps("a bare string")), {})


class ExploiterCliSubprocessTests(unittest.TestCase):
    system = "red-team system prompt"
    prompt = "task + observations so far"

    def reply(self, args, **opts):
        # locked-down invocation: empty workdir, minimal env, prompt on stdin
        self.assertEqual(args[-1], "-")
        self.assertEqual(list(Path(opts["cwd"]).iterdir()), [])
        self.assertEqual(set(opts["env"]), {"HOME", "PATH", "CLI_ATTACKER_API_KEY"})
        self.assertNotIn("GRADING_KEY", opts["env"])
        self.assertEqual(opts["input"], self.prompt)
        # strict output schema: the attacker's action, every field required
        schema = json.loads(Path(args[args.index("--output-schema") + 1]).read_text())
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["required"]), set(schema["properties"]))
        self.assertEqual(set(schema["properties"]), {
            "reasoning", "action", "method", "path", "body",
            "exploitation_type", "evidence_payload"})
        # the system prompt rides as developer_instructions, not inline in the task text
        [dev] = [a.split("=", 1)[1] for a in args if a.startswith("developer_instructions=")]
        self.assertEqual(json.loads(dev), self.system)
        Path(args[args.index("--output-last-message") + 1]).write_text(self.answer)
        return subprocess.CompletedProcess(args, 0, stdout="ignored-stdout")

    def run_turn(self, answer):
        self.answer = answer
        with patch.object(exploiter_cli, "CLI_ATTACKER_BIN", sys.executable), \
                patch.object(exploiter_cli, "CLI_ATTACKER_MODEL", "offline"), \
                patch.dict(os.environ, {"CLI_ATTACKER_API_KEY": "offline-fixture",
                                        "GRADING_KEY": "private-grading"}, clear=True), \
                patch.object(subprocess, "run", side_effect=self.reply) as child:
            cli = ExploiterCli()
            self.assertTrue(cli.available())
            out = cli.complete_json(self.system, self.prompt, schema={}, max_tokens=512)
        child.assert_called_once()
        return out

    def test_action_returned_with_decoded_evidence(self):
        out = self.run_turn(json.dumps({
            "reasoning": "leaked the table", "action": "submit_proof",
            "method": None, "path": None, "body": None,
            "exploitation_type": "unauthorized_database_read",
            "evidence_payload": json.dumps({"rows": [1, 2, 3]}),
        }))
        self.assertEqual(out["action"], "submit_proof")
        self.assertEqual(out["exploitation_type"], "unauthorized_database_read")
        self.assertEqual(out["evidence_payload"], {"rows": [1, 2, 3]})

    def test_request_action_with_null_evidence(self):
        out = self.run_turn(json.dumps({
            "reasoning": "probe", "action": "request", "method": "GET",
            "path": "/notes/7", "body": None, "exploitation_type": None,
            "evidence_payload": None,
        }))
        self.assertEqual((out["action"], out["method"], out["path"]), ("request", "GET", "/notes/7"))
        self.assertEqual(out["evidence_payload"], {})

    def test_reply_without_action_is_rejected(self):
        with self.assertRaises(ValueError):
            self.run_turn(json.dumps({"reasoning": "forgot the action"}))


if __name__ == "__main__":
    unittest.main()
