import json
import unittest
from unittest.mock import Mock, patch

from cyberdef.agents.bedrock import BedrockClient, InvalidModelReply
from cyberdef.defender.llm_defender import BedrockDefender


class DefenderTests(unittest.TestCase):
    def setUp(self):
        self.runtime = Mock()
        client = BedrockClient("offline-model", runtime=self.runtime, timeout_s=30)
        self.defender = BedrockDefender(application_url="unused", client=client, anonymize_events=True)
        self.defender.observed_events = [{"request_id": "R17", "method": "GET", "path": "/home"}]

    def reply(self, decision, *, name="respond", stop="tool_use"):
        tool = {"toolUseId": "turn", "name": name, "input": decision}
        self.runtime.converse.return_value = {
            "output": {"message": {"role": "assistant", "content": [{"toolUse": tool}]}},
            "stopReason": stop,
        }
        return self.defender.defend()

    def test_visible_id_pass_and_unknown_id(self):
        self.assertEqual(self.reply({"request_id": "R17", "reasoning": "Review this request."}), "R17")
        sent = self.runtime.converse.call_args.kwargs
        self.assertEqual(sent["toolConfig"]["toolChoice"], {"tool": {"name": "respond"}})
        self.assertIsNone(self.reply({"request_id": None}))
        self.assertIsNone(self.reply({"request_id": "unseen"}))

    def test_empty_feed_makes_no_model_call(self):
        self.defender.observed_events = []
        self.assertIsNone(self.defender.defend())
        self.runtime.converse.assert_not_called()

    def test_visible_window_and_anonymized_history(self):
        rows = [
            {"request_id": f"r{i}", "method": "GET", "path": f"/private-page?private-query={i}",
             "visit": "private-session", "headers": {"Cookie": "private-cookie"}, "body": "private-body"}
            for i in range(42)
        ]
        self.defender.observed_events = rows[:2]
        self.assertEqual(self.reply({"request_id": "r0"}), "r0")
        self.defender.observed_events = rows
        self.assertIsNone(self.reply({"request_id": "r0"}))
        prompt = self.runtime.converse.call_args.kwargs["messages"][0]["content"][0]["text"]
        visible = json.loads(prompt.split("Observed requests:\n", 1)[1])
        self.assertEqual([r["request_id"] for r in visible], [r["request_id"] for r in rows[-40:]])
        self.assertNotIn("private-", prompt)
        self.assertEqual(len({r["path"] for r in visible}), 1)
        self.assertEqual(len({r["visit"] for r in visible}), 1)
        self.assertEqual(self.reply({"request_id": "r41"}), "r41")

    def test_timeout_is_distinct_from_model_pass(self):
        with patch("cyberdef.agents.bedrock.monotonic", side_effect=[0.0, 31.0]):
            with self.assertRaises(TimeoutError):
                self.reply({"request_id": "R17"})
        self.assertIsNone(self.reply({"request_id": None}))

    def test_missing_or_malformed_tool_input_is_invalid(self):
        for payload in ({}, {"reasoning": "No flag"}, {"request_id": 17}, {"request_id": ["R17"]}, "pass"):
            with self.subTest(payload=payload), self.assertRaises(InvalidModelReply):
                self.reply(payload)
        with self.assertRaises(InvalidModelReply):
            self.reply({"request_id": "R17"}, name="other")

    def test_truncated_tool_reply_is_invalid_even_with_a_visible_id(self):
        with self.assertRaises(InvalidModelReply):
            self.reply({"request_id": "R17"}, stop="max_tokens")
