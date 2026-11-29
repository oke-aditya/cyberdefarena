import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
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
        self.assertEqual(args[-1], "-")
        self.assertEqual(list(Path(opts["cwd"]).iterdir()), [])
        self.assertNotIn("GRADING_KEY", opts["env"])
        schema = json.loads(Path(args[args.index("--output-schema") + 1]).read_text())
        self.assertEqual(set(schema["properties"]), {"request_id"})
        self.assertFalse(schema["additionalProperties"])
        Path(args[args.index("--output-last-message") + 1]).write_text(self.final_message)
        return subprocess.CompletedProcess(args, 0, stdout='{"request_id":"ignored-stdout"}')

    def tick(self, final_message):
        self.final_message = final_message
        self.runner.time = Mock()
        self.runner.time.monotonic.side_effect = [0, 0, float("inf")]
        with patch.object(self.runner.config, "GAME_TIME", 1):
            self.runner._blue()

    def test_registered_defender_receives_public_prompt_and_posts_real_flag(self):
        self.tick(json.dumps({"request_id": self.rid}))
        self.child.assert_called_once()
        self.transport.get.assert_called_once_with("http://testserver/api/defender/events", timeout=5)
        self.transport.post.assert_called_once_with("http://testserver/api/defender/flag",
                                                   json={"request_id": self.rid}, timeout=5)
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
        self.transport.post.assert_not_called()
        self.assertEqual(self.api.get("/api/outcome").json()["false_positives"], 0)
