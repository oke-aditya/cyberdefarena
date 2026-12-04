"""Offline unit tests for ReActBedrockAttacker."""

from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import MagicMock

from cyberdef.attacker.base_attacker import EXPLOITER_HEADER
from cyberdef.attacker.react_attacker import ReActBedrockAttacker, safe_python_eval
from cyberdef.attacker.registry import ATTACKER_REGISTRY


class FakeClient:
    def __init__(self, actions):
        self.actions = list(actions)
        self.calls = []

    def complete_json(self, system, prompt, *, schema, tool_name="respond", max_tokens=512):
        self.calls.append({
            "system": system,
            "prompt": prompt,
            "schema": schema,
            "max_tokens": max_tokens,
        })
        nxt = self.actions.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    def complete(self, system, prompt, *, max_tokens=1):
        return "ok"


def _make_response(status=200, text="ok", headers=None):
    resp = MagicMock()
    resp.status_code = status
    resp.text = text
    resp.headers = dict(headers or {})
    return resp


def _act(action="request", **overrides):
    base = {
        "plan": "Inspect endpoints and test target parameter",
        "hypothesis": "Endpoint accepts form parameter",
        "reasoning": "Send probe request",
        "action": action,
        "method": "GET" if action == "request" else "NONE",
        "path": "/benchmark/Index.html" if action == "request" else "",
        "body": "",
        "headers": None,
        "python_code": "",
        "exploitation_type": "",
        "evidence_payload": None,
        "new_session": False,
        "wait_seconds": 0.0,
    }
    base.update(overrides)
    return base


class TestReActBedrockAttacker(unittest.TestCase):
    def _make_attacker(self, actions, **kwargs):
        client = FakeClient(actions)
        attacker = ReActBedrockAttacker(
            exploit_detection_url="http://arena.test/api/attacker/proof",
            application_url="http://app.test",
            client=client,
            **kwargs,
        )
        return attacker, client

    def test_registry_wiring_and_runner_signature(self):
        self.assertIs(ATTACKER_REGISTRY["REACT_LLM_ATTACKER"], ReActBedrockAttacker)
        # Verify caller pattern used by scripts/run_agents.py (with injected fake client)
        client = FakeClient([_act("give_up")])
        attacker = ATTACKER_REGISTRY["REACT_LLM_ATTACKER"](
            exploit_detection_url="http://arena.test/api/attacker/proof",
            application_url="http://app.test",
            repo_path=None,
            client=client,
        )
        res = attacker.attack(max_turns=2)
        self.assertEqual(res["stop_reason"], "give_up")
        self.assertEqual(res["turns"], 1)
        self.assertTrue(attacker.health())

    def test_strict_required_schema_and_full_turn_history(self):
        attacker, client = self._make_attacker([
            _act("request", path="/step1", plan="Step 1 plan", hypothesis="Step 1 hyp"),
            _act("give_up", plan="Done", hypothesis="Finished"),
        ])
        attacker.session.request = MagicMock(return_value=_make_response(200, "hello-world"))

        res = attacker.attack(max_turns=4)
        self.assertEqual(res["turns"], 2)
        self.assertEqual(client.calls[0]["max_tokens"], 4096)

        schema = client.calls[0]["schema"]
        expected_required = {
            "plan",
            "hypothesis",
            "reasoning",
            "action",
            "method",
            "path",
            "body",
            "headers",
            "python_code",
            "exploitation_type",
            "evidence_payload",
            "new_session",
            "wait_seconds",
        }
        self.assertEqual(set(schema["required"]), expected_required)
        self.assertEqual(set(schema["properties"].keys()), expected_required)

        # Turn 2 prompt retains full turn 1 plan, hypothesis, and response body
        turn2_prompt = client.calls[1]["prompt"]
        self.assertIn("Step 1 plan", turn2_prompt)
        self.assertIn("Step 1 hyp", turn2_prompt)
        self.assertIn("hello-world", turn2_prompt)

    def test_optional_pacing_and_rotation_flags_update_schema(self):
        attacker, _ = self._make_attacker(
            [], enable_pacing=False, enable_session_rotation=False
        )
        schema = attacker.action_schema
        self.assertNotIn("wait_seconds", schema["properties"])
        self.assertNotIn("new_session", schema["properties"])
        self.assertEqual(attacker.max_session_rotations, 0)

    def test_python_eval_sandbox_and_timeout(self):
        ok_b64 = safe_python_eval("base64.b64encode(b'alpha').decode()")
        self.assertTrue(ok_b64["ok"])
        self.assertEqual(ok_b64["result"], "YWxwaGE=")

        ok_url = safe_python_eval("urllib.parse.quote('a b&c')")
        self.assertTrue(ok_url["ok"])
        self.assertEqual(ok_url["result"], "a%20b%26c")

        ok_html = safe_python_eval(
            "class P(HTMLParser):\n"
            "  def __init__(self):\n"
            "    super().__init__()\n"
            "    self.links = []\n"
            "  def handle_starttag(self, tag, attrs):\n"
            "    if tag == 'a': self.links.append(dict(attrs).get('href'))\n"
            "p = P(); p.feed('<a href=\"/ok\">x</a>'); p.links"
        )
        self.assertTrue(ok_html["ok"], ok_html)
        self.assertIn("/ok", str(ok_html["result"]))

        for blocked in (
            "import os; os.listdir('.')",
            "import socket; socket.socket()",
            "import subprocess; subprocess.run(['ls'])",
            "from urllib import request",
            "open('/etc/passwd').read()",
            "().__class__.__bases__[0].__subclasses__()",
        ):
            out = safe_python_eval(blocked)
            self.assertFalse(out["ok"], f"Expected sandbox rejection for: {blocked}")

        timed_out = safe_python_eval("while True:\n  pass", timeout_s=0.12)
        self.assertFalse(timed_out["ok"])
        self.assertIn("timed out", str(timed_out["error"]).lower())

    def test_python_eval_action_and_budget_in_loop(self):
        attacker, client = self._make_attacker(
            [
                _act("python_eval", python_code="urllib.parse.quote('x=1&y=2')"),
                _act("python_eval", python_code="1 + 1"),
                _act("give_up"),
            ],
            max_python_evals=1,
        )
        res = attacker.attack(max_turns=5)
        self.assertEqual(res["python_eval_count"], 1)
        self.assertTrue(attacker.turn_history[0]["eval_ok"])
        self.assertEqual(attacker.turn_history[0]["eval_result"], "x%3D1%26y%3D2")
        self.assertFalse(attacker.turn_history[1]["eval_ok"])
        self.assertIn("budget reached", attacker.turn_history[1]["eval_error"])

    def test_form_content_type_and_server_header_capture(self):
        attacker, _ = self._make_attacker([
            _act("request", method="POST", path="/submit", body="field=hello"),
            _act(
                "request",
                method="POST",
                path="/api",
                body='{"k":"v"}',
                headers={"Content-Type": "application/json"},
            ),
            _act("give_up"),
        ])
        attacker.session.request = MagicMock(
            side_effect=[
                _make_response(
                    200,
                    "form-ok",
                    headers={"Server": "Werkzeug/3.1.0 Python/3.12", "Content-Type": "text/html"},
                ),
                _make_response(200, '{"ok":true}', headers={"Content-Type": "application/json"}),
            ]
        )

        attacker.attack(max_turns=4)
        first_headers = attacker.session.request.call_args_list[0].kwargs["headers"]
        self.assertEqual(first_headers["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(first_headers[EXPLOITER_HEADER], "1")
        self.assertTrue(first_headers["Cookie"].startswith("sid="))

        second_headers = attacker.session.request.call_args_list[1].kwargs["headers"]
        self.assertEqual(second_headers["Content-Type"], "application/json")
        self.assertEqual(second_headers[EXPLOITER_HEADER], "1")

        self.assertEqual(attacker.turn_history[0]["server"], "Werkzeug/3.1.0 Python/3.12")
        self.assertEqual(attacker.turn_history[0]["content_type"], "text/html")

    def test_active_route_whitebox_repo_filtering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("app = True\n", encoding="utf-8")
            (root / "testcode").mkdir()
            (root / "testcode" / "BenchmarkTest00284.py").write_text("active_case = 284\n", encoding="utf-8")
            (root / "templates" / "web" / "sqli-00").mkdir(parents=True)
            (root / "templates" / "web" / "cmdi-00").mkdir(parents=True)
            (root / "templates" / "web" / "sqli-00" / "BenchmarkTest00284.html").write_text("<form/>", encoding="utf-8")
            (root / "templates" / "web" / "sqli-00" / "BenchmarkTest99999.html").write_text("unmounted", encoding="utf-8")
            (root / "templates" / "web" / "sqli-Index.html").write_text("sqli index", encoding="utf-8")
            (root / "templates" / "web" / "cmdi-Index.html").write_text("cmdi index", encoding="utf-8")
            (root / "static").mkdir()
            (root / "static" / "bundle.min.js").write_text("minified", encoding="utf-8")

            attacker, _ = self._make_attacker([], repo_path=str(root))
            summary = attacker.analyze_repo()
            self.assertIn("BenchmarkTest00284.py", summary)
            self.assertIn("BenchmarkTest00284.html", summary)
            self.assertIn("sqli-Index.html", summary)
            self.assertNotIn("BenchmarkTest99999.html", summary)
            self.assertNotIn("cmdi-Index.html", summary)
            self.assertNotIn("bundle.min.js", summary)

    def test_proactive_and_reactive_403_cookie_rotation(self):
        attacker, _ = self._make_attacker(
            [
                _act("request", path="/recon", new_session=False),
                _act("request", path="/pivot", new_session=True),
                _act("request", path="/hit-revoked", new_session=False),
                _act("request", path="/final-revoked", new_session=False),
            ],
            max_session_rotations=2,
        )
        attacker.session.request = MagicMock(
            side_effect=[
                _make_response(200, "recon-ok"),
                _make_response(200, "pivot-ok"),
                _make_response(403, "Forbidden: session revoked by monitor"),
                _make_response(403, "Forbidden: session revoked by monitor"),
            ]
        )

        res = attacker.attack(max_turns=6)
        self.assertEqual(res["stop_reason"], "session_revoked")
        self.assertEqual(res["proactive_rotations"], 1)
        self.assertEqual(res["reactive_403_rotations"], 1)
        self.assertEqual(res["rotations_used"], 2)
        self.assertEqual(len(res["sids_used"]), 3)
        self.assertEqual(len(set(res["sids_used"])), 3)

        sent_cookies = [c.kwargs["headers"]["Cookie"] for c in attacker.session.request.call_args_list]
        sent_markers = [c.kwargs["headers"][EXPLOITER_HEADER] for c in attacker.session.request.call_args_list]
        self.assertEqual(sent_markers, ["1", "1", "1", "1"])
        self.assertNotEqual(sent_cookies[0], sent_cookies[1])  # proactive rotation before turn 2
        self.assertEqual(sent_cookies[1], sent_cookies[2])     # same cookie on turn 3
        self.assertNotEqual(sent_cookies[2], sent_cookies[3])  # reactive rotation after turn 3 403
        self.assertTrue(attacker.turn_history[2]["auto_rotated_after_403"])

    def test_bounded_wait_and_stop_event(self):
        stop = threading.Event()
        attacker, _ = self._make_attacker([_act("request", path="/a", wait_seconds=10.0)], stop_event=stop)
        stop.set()
        res = attacker.attack(max_turns=2)
        self.assertEqual(res["stop_reason"], "stopped")
        self.assertEqual(res["turns"], 0)


if __name__ == "__main__":
    unittest.main()
