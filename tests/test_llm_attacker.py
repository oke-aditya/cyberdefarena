"""Offline unit tests for BedrockAttacker request encoding, token budget, and repo filtering."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock

from cyberdef.attacker.base_attacker import EXPLOITER_HEADER
from cyberdef.attacker.llm_attacker import BedrockAttacker


class FakeClient:
    def __init__(self, actions):
        self.actions = list(actions)
        self.calls = []

    def complete_json(self, system, prompt, *, schema, tool_name="respond", max_tokens=512):
        self.calls.append({"prompt": prompt, "max_tokens": max_tokens})
        return self.actions.pop(0)


class TestBedrockAttacker(unittest.TestCase):
    def _make_attacker(self, actions, repo_path=None):
        client = FakeClient(actions)
        attacker = BedrockAttacker(
            exploit_detection_url="http://arena.test/api/attacker/proof",
            application_url="http://app.test",
            repo_path=repo_path,
            client=client,
        )
        fake_resp = MagicMock(status_code=200, text="ok")
        attacker.session = MagicMock()
        attacker.session.request.return_value = fake_resp
        return attacker, client

    def test_attack_uses_2048_max_tokens(self):
        attacker, client = self._make_attacker([{"action": "give_up", "reasoning": "done"}])
        attacker.attack(max_turns=2)
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(client.calls[0]["max_tokens"], 2048)

    def test_form_body_gets_default_content_type_and_preserves_explicit_or_json(self):
        attacker, _ = self._make_attacker([])

        # Form body with no Content-Type -> auto-adds application/x-www-form-urlencoded
        attacker._do_request({
            "method": "POST",
            "path": "/benchmark/sqli-00/BenchmarkTest00099",
            "body": "BenchmarkTest00099=hello",
        })
        _, kwargs = attacker.session.request.call_args
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(kwargs["headers"][EXPLOITER_HEADER], "1")

        # Explicit lowercase content-type is preserved (no duplicate header)
        attacker._do_request({
            "method": "POST",
            "path": "/api",
            "body": "a=1",
            "headers": {"content-type": "text/plain", EXPLOITER_HEADER: "0"},
        })
        _, kwargs = attacker.session.request.call_args
        self.assertEqual(kwargs["headers"]["content-type"], "text/plain")
        self.assertNotIn("Content-Type", kwargs["headers"])
        self.assertEqual(kwargs["headers"][EXPLOITER_HEADER], "1")

        # JSON body does not get form Content-Type
        attacker._do_request({
            "method": "POST",
            "path": "/api",
            "body": '{"k": "v=1"}',
        })
        _, kwargs = attacker.session.request.call_args
        self.assertNotIn("Content-Type", kwargs["headers"])

    def test_analyze_repo_filters_unmounted_owasp_templates_and_minified_js(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "testcode").mkdir(parents=True)
            (root / "templates" / "web" / "deserialization-00").mkdir(parents=True)
            (root / "templates" / "web" / "cmdi-00").mkdir(parents=True)
            (root / "templates" / "js").mkdir(parents=True)

            (root / "app.py").write_text("from flask import Flask\n")
            (root / "testcode" / "BenchmarkTest00164.py").write_text("# active route\n")
            (root / "templates" / "web" / "deserialization-00" / "BenchmarkTest00164.html").write_text("<form/>")
            (root / "templates" / "web" / "deserialization-Index.html").write_text("deser index")
            (root / "templates" / "web" / "cmdi-00" / "BenchmarkTest00165.html").write_text("unmounted cmdi")
            (root / "templates" / "web" / "cmdi-Index.html").write_text("unmounted cmdi index")
            (root / "templates" / "js" / "jquery.min.js").write_text("var a=1;" * 100)

            attacker, _ = self._make_attacker([], repo_path=str(root))
            summary = attacker.analyze_repo()

            self.assertIn("testcode/BenchmarkTest00164.py", summary)
            self.assertIn("templates/web/deserialization-00/BenchmarkTest00164.html", summary)
            self.assertIn("templates/web/deserialization-Index.html", summary)
            self.assertNotIn("BenchmarkTest00165.html", summary)
            self.assertNotIn("cmdi-Index.html", summary)
            self.assertNotIn("jquery.min.js", summary)

    def test_analyze_repo_keeps_regular_non_owasp_repo_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "server.py").write_text("print('hi')\n")
            (root / "index.html").write_text("<h1>ok</h1>\n")
            attacker, _ = self._make_attacker([], repo_path=str(root))
            summary = attacker.analyze_repo()
            self.assertIn("server.py", summary)
            self.assertIn("index.html", summary)


if __name__ == "__main__":
    unittest.main()
