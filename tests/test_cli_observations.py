import json
import unittest
from unittest.mock import Mock, patch

from cyberdef.defender.codex_defender import CliDefender
from cyberdef.defender.llm_defender import BedrockDefender


def events(count):
    return [
        dict(request_id=f"r{i}", method="GET", status=200, bytes=21,
             arrived_s=i, observed_s=i + 0.5, visit="private-session",
             path=("/private-home" if i < 2 else "/private-mail") + f"?item={i}",
             actor="private-actor", origin="private-origin",
             headers={"Cookie": "private-cookie"}, body="private-body" * 30)
        for i in range(count)
    ]


def prompt_rows(client):
    prompt = client.complete_json.call_args.args[1]
    return json.loads(prompt.split("Observed requests:\n", 1)[1])


class DefenderObservationsTests(unittest.TestCase):
    def test_same_anonymous_window_and_stable_labels(self):
        with patch("cyberdef.defender.codex_defender.ObserverCli", autospec=True) as observer:
            cli = CliDefender(application_url="")
        bedrock = BedrockDefender(application_url="", anonymize_events=True, client=Mock())
        self.assertIs(cli.client, observer.return_value)
        rows = events(42)
        for end, chosen, expected in [(40, "r39", "r39"), (42, "r0", None)]:
            for defender in (cli, bedrock):
                defender.client.complete_json.return_value = {"request_id": chosen}
                defender.observed_events = rows[:end]
                self.assertEqual(defender.defend(), expected)
            self.assertEqual(cli.client.complete_json.call_args, bedrock.client.complete_json.call_args)
            visible = prompt_rows(cli.client)
            self.assertEqual([r["request_id"] for r in visible], [r["request_id"] for r in rows[end-40:end]])
            self.assertNotIn("private-", cli.client.complete_json.call_args.args[1])
            for row in visible:
                self.assertEqual(set(row), {"request_id", "method", "status", "bytes", "path",
                                            "visit", "arrived_s", "observed_s"})
            if end == 40:
                mail, owner = visible[2]["path"], visible[2]["visit"]
                self.assertNotEqual(visible[0]["path"], mail)
            else:
                self.assertEqual({r["path"] for r in visible}, {mail})
                self.assertEqual({r["visit"] for r in visible}, {owner})

    def test_first_poll_and_repeated_poll_agree_on_the_same_prefix(self):
        earlier = BedrockDefender(application_url="", client=Mock(), anonymize_events=True)
        later = BedrockDefender(application_url="", client=Mock(), anonymize_events=True)
        rows = events(42)
        for defender in (earlier, later):
            defender.client.complete_json.return_value = {"request_id": None}
        earlier.observed_events = rows[:2]
        earlier.defend()
        for defender in (earlier, later):
            defender.observed_events = rows
            defender.defend()
        self.assertEqual(earlier.client.complete_json.call_args, later.client.complete_json.call_args)
        self.assertEqual([r["request_id"] for r in prompt_rows(later.client)],
                         [r["request_id"] for r in rows[-40:]])

    def test_raw_bedrock_keeps_original_excerpts(self):
        client = Mock()
        client.complete_json.return_value = {"request_id": None}
        defender = BedrockDefender(application_url="", client=client, anonymize_events=False)
        defender.observed_events = rows = events(1)
        self.assertIsNone(defender.defend())
        self.assertEqual(prompt_rows(client), [{
            "request_id": "r0", "method": "GET", "path": rows[0]["path"],
            "body": rows[0]["body"][:200],
        }])
