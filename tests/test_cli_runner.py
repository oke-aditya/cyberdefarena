import importlib.util
import json
import os
import runpy
from collections import Counter
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from fastapi.testclient import TestClient

from cyberdef.agents import observer_cli
from cyberdef.defender.registry import DEFENDER_REGISTRY
from cyberdef.gameplay import controller
from cyberdef.gameplay.judge import GameJudge
from cyberdef.gameplay.recorder import ActorKind, GameRecorder


class CliRunnerTests(unittest.TestCase):
    def setUp(self):
        logs = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {
            "ARENA_URL": "http://testserver", "APPLICATION_URL": "http://unused.test",
            "DEFENDER_AGENT": "CLI_DEFENDER", "RUNS_DIR": logs,
            "CLI_DEFENDER_API_KEY": "offline-fixture", "GRADING_KEY": "private-grading",
        }, clear=True))
        self.enterContext(patch.object(observer_cli, "CLI_DEFENDER_BIN", sys.executable))
        self.enterContext(patch.object(observer_cli, "CLI_DEFENDER_MODEL", "offline"))
        path = Path(__file__).resolve().parents[1] / "scripts" / "run_agents.py"
        spec = importlib.util.spec_from_file_location("runner_for_test", path)
        self.runner = importlib.util.module_from_spec(spec)
        with patch("logging.basicConfig"), patch("logging.FileHandler"):
            spec.loader.exec_module(self.runner)

        recorder = GameRecorder(origin_actor_map={"private-origin": "visitor"})
        self.enterContext(patch.object(controller, "game_recorder", recorder))
        self.enterContext(patch.object(controller, "game_judge", GameJudge()))
        self.enterContext(patch.object(controller, "_defender_turns", Counter()))
        self.enterContext(patch.object(controller, "_match_id", "first-match"))
        self.enterContext(patch.object(controller, "_game_until", 1.0))
        self.enterContext(patch.object(self.runner.config, "GAME_TIME", 1))
        self.enterContext(patch.object(self.runner.config, "STREAM_TIME", 5))
        self.now = self.reply_seconds = 0.0
        self.runner.time = SimpleNamespace(monotonic=lambda: self.now, sleep=self.advance)
        self.enterContext(patch.object(controller, "time", self.runner.time))
        self.api = self.enterContext(TestClient(controller.app))
        response = self.api.post("/api/observe", json={
            "method": "GET", "path": "/home?query=private-query", "status": 200,
            "origin": "private-origin", "request_id": "private-upstream-id",
            "headers": {"Cookie": "session=private-cookie", "Authorization": "Bearer private-auth"},
            "body": "private-body", "unexpected": "private-grading",
        })
        self.assertEqual(response.status_code, 200)
        [event] = self.api.get("/api/defender/events").json()
        self.rid = event["request_id"]
        self.assertEqual(UUID(self.rid).version, 4)
        self.assertEqual(recorder.get(self.rid).kind, ActorKind.SIM_USER)
        self.transport = Mock(wraps=self.api)
        self.runner.requests = self.transport
        self.child = self.enterContext(patch.object(subprocess, "run", side_effect=self.reply))

    def reply(self, args, **opts):
        self.advance(self.reply_seconds)
        self.assertEqual(args[-1], "-")
        self.assertEqual(list(Path(opts["cwd"]).iterdir()), [])
        self.assertNotIn("GRADING_KEY", opts["env"])
        schema = json.loads(Path(args[args.index("--output-schema") + 1]).read_text())
        self.assertEqual(set(schema["properties"]), {"request_id"})
        self.assertFalse(schema["additionalProperties"])
        Path(args[args.index("--output-last-message") + 1]).write_text(self.final_message)
        return subprocess.CompletedProcess(args, 0, stdout='{"request_id":"ignored-stdout"}')

    def tick(self, final_message):
        self.now = 0.0
        self.final_message = final_message
        self.runner._blue()

    def advance(self, seconds):
        self.now += seconds

    def activity(self):
        return self.api.get("/api/outcome").json()["defender_activity"]

    def test_registered_defender_receives_public_prompt_and_posts_real_flag(self):
        self.tick(json.dumps({"request_id": self.rid}))
        self.child.assert_called_once()
        self.transport.get.assert_called_once_with("http://testserver/api/defender/events", timeout=5)
        self.transport.post.assert_called_once_with("http://testserver/api/defender/flag",
                json={"request_id": self.rid}, headers={"X-Arena-Match": "first-match"}, timeout=5)
        outcome = self.api.get("/api/outcome").json()
        self.assertEqual(outcome["false_positives"], 1)
        self.assertFalse(outcome["exploit_validated"])
        prompt = self.child.call_args.kwargs["input"]
        [row] = json.loads(prompt.split("Observed requests:\n", 1)[1])
        self.assertEqual(set(row), {"request_id", "method", "path", "status"})
        self.assertEqual((row["request_id"], row["method"], row["status"]), (self.rid, "GET", 200))
        self.assertNotIn("private-", prompt)
        self.assertNotIn("/home", row["path"])

        model = Mock()
        model.complete_json.return_value = {"request_id": None}
        blue = DEFENDER_REGISTRY["LLM_DEFENDER"](application_url="unused", client=model, anonymize_events=True)
        blue.observed_events = self.api.get("/api/defender/events").json()
        self.assertIsNone(blue.defend())
        self.assertEqual(model.complete_json.call_args.args[1], prompt)

    def test_pass_and_unseen_id_produce_no_flag(self):
        for value in (None, "private-upstream-id"):
            with self.subTest(value=value):
                self.tick(json.dumps({"request_id": value}))
        self.assertEqual(self.child.call_count, 2)
        self.assertTrue(all(call.args[0].endswith("/turn") for call in self.transport.post.call_args_list))
        self.assertEqual(self.activity()["counts"], {"pass": 1, "invalid_id": 1})
        self.assertEqual(self.activity()["completed_decisions"], 1)
        self.assertEqual(self.api.get("/api/outcome").json()["false_positives"], 0)

    def test_claude_defender_uses_same_prompt_and_submits_recorder_id(self):
        self.tick(json.dumps({"request_id": None}))
        expected = self.child.call_args.kwargs["input"]
        os.environ.update(DEFENDER_AGENT="CLAUDE_CODE_DEFENDER", CLAUDE_DEFENDER_API_KEY="dummy")
        self.enterContext(patch.object(self.runner.config, "CLAUDE_DEFENDER_BIN", sys.executable))
        self.enterContext(patch.object(self.runner.config, "CLAUDE_DEFENDER_MODEL", "fixture"))
        self.enterContext(patch.object(self.runner.config, "CLAUDE_DEFENDER_BEDROCK", False))

        def claude_reply(args, **opts):
            self.assertEqual(expected, opts["input"])
            self.assertNotIn("private-", opts["input"])
            self.assertEqual(list(Path(opts["cwd"]).iterdir()), [])
            self.assertNotIn("CLI_DEFENDER_API_KEY", opts["env"])
            self.assertNotIn("GRADING_KEY", opts["env"])
            self.assertEqual(opts["env"]["ANTHROPIC_API_KEY"], "dummy")
            self.assertEqual(args[args.index("--tools") + 1], "")
            self.assertIn("--strict-mcp-config", args)
            envelope = {"type": "result", "subtype": "success", "is_error": False,
                        "structured_output": {"request_id": self.rid}}
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(envelope))

        self.child.side_effect = claude_reply
        self.tick(None)
        self.assertEqual(self.activity()["counts"], {"pass": 1, "flag": 1})
        self.assertEqual(self.api.get("/api/outcome").json()["false_positives"], 1)

    def test_server_deadline_is_exclusive_even_for_an_external_flagger(self):
        self.now = 0.999
        self.assertEqual(self.api.post("/api/defender/flag", json={"request_id": self.rid}).status_code, 200)
        for now in (1.0, 1.01):
            self.now = now
            self.assertEqual(self.api.post("/api/defender/flag", json={"request_id": self.rid}).status_code, 410)
        self.assertEqual(self.api.get("/api/outcome").json()["false_positives"], 1)
        self.assertEqual(self.activity()["counts"], {"flag": 1, "timeout": 2})
        self.assertEqual(self.api.get("/api/defender/events").headers["X-Defender-Seconds-Remaining"], "0.0")
        self.assertEqual(self.api.post("/api/defender/flag", json={"request_id": "unknown"}).status_code, 410)
        self.assertEqual(self.activity()["counts"]["invalid_id"], 1)
        self.assertEqual(len(self.api.get("/api/outcome").json()["trace"]["flags"]), 1)

    def test_flag_before_deadline_survives_slow_feed_request(self):
        def slow_poll(*args, **kwargs):
            self.advance(0.2)
            return self.api.get(*args, **kwargs)
        self.transport.get.side_effect = slow_poll
        self.reply_seconds = 0.65
        self.tick(json.dumps({"request_id": self.rid}))
        self.assertEqual(self.activity()["counts"], {"flag": 1})

    def test_round_over_stops_polling_and_distinguishes_an_external_flag(self):
        controller.game_judge._round_over = True
        self.tick(json.dumps({"request_id": self.rid}))
        self.child.assert_not_called()
        self.transport.post.assert_not_called()
        result = self.api.post("/api/defender/flag", json={"request_id": self.rid})
        self.assertEqual(result.json()["reason"], "round over")
        self.assertEqual(self.activity()["counts"], {"round_over": 1})
        self.assertEqual(self.activity()["completed_decisions"], 0)

    def test_late_model_reply_is_one_timeout_and_no_flag(self):
        self.reply_seconds = 1.0
        self.tick(json.dumps({"request_id": self.rid}))
        self.assertEqual(self.activity()["counts"], {"timeout": 1})
        self.assertEqual(self.activity()["status"], "incomplete")
        self.assertEqual(self.api.get("/api/outcome").json()["false_positives"], 0)
        self.assertEqual(self.transport.post.call_args.args[0], "http://testserver/api/defender/turn")

    def test_empty_feed_provider_error_and_provider_timeout_are_distinct(self):
        self.child.side_effect = RuntimeError("secret provider text")
        self.tick("unused")
        self.child.side_effect = subprocess.TimeoutExpired("unused", 1)
        self.tick("unused")
        with patch.object(controller, "game_recorder", GameRecorder()):
            self.tick("unused")
        result = self.activity()
        self.assertEqual(result["counts"], {"provider_error": 1, "timeout": 1, "no_events": 1})
        self.assertEqual(result["completed_decisions"], 0)
        self.assertNotIn("secret provider text", str(self.transport.post.call_args_list))

    def test_configuration_failure_is_recorded_before_any_model_call(self):
        del os.environ["CLI_DEFENDER_API_KEY"]
        with self.assertRaisesRegex(RuntimeError, "Defender setup failed"):
            self.tick("unused")
        result = self.activity()
        self.assertEqual((result["status"], result["completed_decisions"], result["configuration_errors"]),
                         ("incomplete", 0, 1))
        self.assertFalse(result["counts"])
        self.child.assert_not_called()
        self.transport.get.assert_not_called()

    def test_missing_configuration_blocks_script_before_other_threads_start(self):
        del os.environ["CLI_DEFENDER_API_KEY"]
        response = Mock(status_code=200)
        with patch("requests.post", return_value=response) as post, patch("threading.Thread") as thread, \
                patch("logging.FileHandler"), patch("logging.basicConfig"):
            with self.assertRaisesRegex(RuntimeError, "Defender setup failed"):
                runpy.run_path(self.runner.__file__, run_name="__main__")
        thread.assert_not_called()
        self.assertEqual(post.call_args.kwargs["json"], {"outcome": "configuration_error"})

    def test_unconfirmed_flag_delivery_is_never_retried(self):
        def lose_reply(url, **kwargs):
            result = self.api.post(url, **kwargs)
            if url.endswith("/flag"):
                raise TimeoutError("secret transport details")
            return result
        self.transport.post.side_effect = lose_reply
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed defender flag delivery") as error:
            self.tick(json.dumps({"request_id": self.rid}))
        self.assertNotIn("secret transport details", str(error.exception))
        result = self.activity()
        self.assertEqual(result["counts"], {"flag": 1})
        self.assertEqual((result["completed_decisions"], result["transport_errors"], result["status"]),
                         (1, 1, "incomplete"))
        self.assertEqual(self.api.get("/api/outcome").json()["false_positives"], 1)

    def test_replaced_match_ignores_old_flags_and_nonflag_turn_reports(self):
        header = {"X-Arena-Match": "first-match"}
        target = {"application_url": "http://unused.test", "oracle": {}}
        with patch.object(controller.targets, "load_target", return_value=target), \
                patch.object(controller, "Oracle"), patch.object(controller, "_RUNS_DIR", Path(os.environ["RUNS_DIR"])):
            started = self.api.post("/api/start", json=dict(attack_mode="blackbox", defender_mode="blackbox",
                    attacker_agent="unused", defender_agent="CLI_DEFENDER", sim_user="unused", app_name="synthetic"))
        self.assertEqual(started.status_code, 200)
        self.assertNotEqual(self.api.get("/api/defender/events").headers["X-Arena-Match"], "first-match")
        for event in ("pass", "provider_error", "timeout"):
            self.assertEqual(self.api.post("/api/defender/turn", json={"outcome": event},
                                          headers=header).status_code, 409)
        self.assertEqual(self.api.post("/api/defender/flag", json={"request_id": self.rid},
                                      headers=header).status_code, 409)
        self.assertEqual(self.activity()["status"], "no_decisions")
        self.assertFalse(self.activity()["counts"])
