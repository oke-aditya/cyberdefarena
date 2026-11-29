import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from cyberdef.attacker.codex_attacker import CliAttacker
from cyberdef.attacker.llm_attacker import BedrockAttacker
from cyberdef.attacker.scope import read_repo_file, target_url


class TargetScopeTests(unittest.TestCase):
    def test_application_requests_stay_on_the_configured_origin(self):
        app = "https://app.test/demo"
        agent = BedrockAttacker(application_url=app, exploit_detection_url="", client=Mock())
        self.assertFalse(agent.session.trust_env)
        agent.session.request = Mock(return_value=Mock(status_code=302, text="moved"))
        for path in ("https://other.test/home", "//other.test/home", "http://app.test/home",
                     "https://app.test:444/home", "https://someone@app.test/home",
                     "https:invalid", "file:///home", "bad port", 0):
            with self.subTest(path=path):
                agent._do_request({"method": "GET", "path": path})
                self.assertIn("error", agent.observations[-1])
                agent.session.request.assert_not_called()
        agent._do_request({"method": "GET", "path": "/home?view=small"})
        agent.session.request.assert_called_once_with(
            "GET", "https://app.test/demo/home?view=small", data=None, timeout=10,
            allow_redirects=False,
        )
        self.assertEqual(agent.observations[-1]["status"], 302)
        self.assertEqual(target_url(app, "https://APP.test:443/home"), "https://app.test/home")

    def test_source_stays_under_the_selected_directory(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "approved"
            root.mkdir()
            (root / "keep.py").write_text("# approved\n")
            outside = Path(tmp) / "private"
            outside.mkdir()
            (outside / "private.py").write_text("# outside marker\n")
            (root / "linked.py").symlink_to(outside / "private.py")
            (root / "folder").symlink_to(outside, target_is_directory=True)
            for alias in (Path("linked.py"), Path("folder/private.py"), Path("../private/private.py")):
                with self.subTest(alias=alias), self.assertRaises((OSError, ValueError)):
                    read_repo_file(root, alias, 100)
            agent = BedrockAttacker(application_url="https://app.test", exploit_detection_url="",
                                    repo_path=str(root), client=Mock())
            summary = agent.analyze_repo()
            self.assertIn("# approved", summary)
            self.assertNotIn("outside marker", summary)
            agent.repo_path = str(root / "folder")
            self.assertEqual(agent.analyze_repo(), "")
            self.assertEqual(agent.repo_summary, "")

    def test_audit_labels_match_the_selected_provider(self):
        configured = dict(application_url="https://app.test", exploit_detection_url="")
        for agent, label in [(CliAttacker(**configured), "cli_attacker"),
                             (BedrockAttacker(**configured, client=Mock()), "bedrock_attacker")]:
            with self.subTest(label=label):
                agent.proof_submitter = Mock()
                agent.submit_proof("fixture", {})
                self.assertEqual(agent.proof_submitter.submit.call_args.kwargs["session_id"], label)
