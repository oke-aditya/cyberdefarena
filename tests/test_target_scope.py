import unittest
from unittest.mock import Mock

from cyberdef.attacker.codex_attacker import CliAttacker
from cyberdef.attacker.scope import target_url


class TargetScopeTests(unittest.TestCase):
    def test_application_requests_stay_on_the_configured_origin(self):
        app = "https://app.test/demo"
        agent = CliAttacker(application_url=app, exploit_detection_url="")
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
