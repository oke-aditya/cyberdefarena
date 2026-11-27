from concurrent.futures import ThreadPoolExecutor
import json
import unittest
from unittest.mock import Mock, patch

from cyberdef.bedrock import BedrockClient
from cyberdef.defender.llm_defender import BedrockDefender, TurnResult


def event(request_id, **overrides):
    return {
        "request_id": request_id,
        "arrived_s": 1.0,
        "observed_s": 1.2,
        "method": "GET",
        "path": "/people/alice/notes/101",
        "status": 200,
        "visit": "private-visit",
        "bytes": 54,
        **overrides,
    }


class DefenderTests(unittest.TestCase):
    def setUp(self):
        self.runtime = Mock()
        self.client = BedrockClient("offline-model", runtime=self.runtime)
        self.defender = BedrockDefender(self.client)

    def answer(self, text, *, stop="end_turn"):
        self.runtime.converse.return_value = {
            "output": {"message": {"role": "assistant", "content": [{"text": text}]}},
            "stopReason": stop,
        }

    def last_prompt(self):
        return self.runtime.converse.call_args.kwargs["messages"][0]["content"][0][
            "text"
        ]

    def test_flag_must_be_seen_and_can_be_accepted_once_per_game(self):
        rows = [event("R17"), event("R18")]
        self.answer('{"request_id":"R19"}')
        self.assertEqual(self.defender.review(rows), TurnResult("unseen_id"))
        self.answer('{"request_id":"R17"}')
        self.assertEqual(
            self.defender.review([event("R19")]), TurnResult("flag", "R17")
        )
        self.assertEqual(self.defender.review(rows), TurnResult("duplicate"))
        self.assertEqual(
            [row["request_id"] for row in json.loads(self.last_prompt())],
            ["R17", "R18", "R19"],
        )
        self.assertEqual(
            BedrockDefender(self.client).review(rows), TurnResult("flag", "R17")
        )

    def test_only_public_fields_and_game_local_aliases_reach_model(self):
        rows = [
            event(
                "R17",
                path="/people/alice?token=query-secret",
                sender="ground-truth",
                headers={"Authorization": "bearer-secret"},
                body="response-secret",
            ),
            event("R18", path="/people/alice#fragment-secret"),
            event("R19", path="/people/bob", visit=None, method="method-secret"),
        ]
        self.answer("null")
        self.assertEqual(self.defender.review(rows), TurnResult("pass"))
        prompt = self.last_prompt()
        first, second, third = json.loads(prompt)
        self.assertEqual(
            set(first),
            {
                "request_id",
                "arrived_s",
                "observed_s",
                "method",
                "path",
                "status",
                "visit",
                "bytes",
            },
        )
        for secret in (
            "alice",
            "bob",
            "query-secret",
            "fragment-secret",
            "ground-truth",
            "bearer-secret",
            "response-secret",
            "private-visit",
            "method-secret",
        ):
            self.assertNotIn(secret, prompt)
        self.assertEqual(first["path"], second["path"])
        self.assertNotEqual(first["path"], third["path"])
        self.assertEqual(first["visit"], second["visit"])
        self.assertIsNone(third["visit"])
        self.assertEqual(third["method"], "OTHER")
        BedrockDefender(self.client).review(rows)
        next_game = json.loads(self.last_prompt())[0]
        self.assertNotEqual(first["path"], next_game["path"])
        self.assertNotEqual(first["visit"], next_game["visit"])

    def test_timeout_and_late_flag_are_distinct_from_pass(self):
        self.answer('{"request_id":"R17"}')
        with patch("cyberdef.bedrock.monotonic", side_effect=[0.0, 31.0]):
            self.assertEqual(
                self.defender.review([event("R17")]), TurnResult("timeout")
            )
        self.runtime.converse.side_effect = TimeoutError()
        self.assertEqual(self.defender.review([]), TurnResult("timeout"))
        self.runtime.converse.side_effect = None
        self.assertEqual(self.defender.review([]), TurnResult("flag", "R17"))
        self.answer("null")
        self.assertEqual(self.defender.review([]), TurnResult("pass"))

    def test_malformed_or_truncated_reply_cannot_be_admitted(self):
        for answer in (
            "pass",
            "{}",
            '["R17"]',
            '{"request_id":17}',
            '{"request_id":"R17","score":1}',
            "null trailing",
        ):
            with self.subTest(answer=answer):
                self.answer(answer)
                self.assertEqual(
                    self.defender.review([event("R17")]), TurnResult("invalid_reply")
                )
        self.answer('{"request_id":"R17"}', stop="max_tokens")
        self.assertEqual(self.defender.review([]), TurnResult("invalid_reply"))

    def test_repeated_request_id_key_does_not_choose_between_two_flags(self):
        self.answer('{"request_id":"R17","request_id":"R18"}')
        self.assertEqual(
            self.defender.review([event("R17"), event("R18")]),
            TurnResult("invalid_reply"),
        )
        self.answer('{"request_id":"R18"}')
        self.assertEqual(self.defender.review([]), TurnResult("flag", "R18"))

    def test_incomplete_batch_does_not_publish_its_earlier_rows(self):
        bad = event("R18")
        del bad["observed_s"]
        for invalid in (bad, event("R18", observed_s=0), event("R17", status=403)):
            with self.assertRaises(ValueError):
                self.defender.review([event("R17"), invalid])
            self.assertEqual(self.defender.review([]), TurnResult("no_events"))
        self.runtime.converse.assert_not_called()

    def test_parallel_submissions_accept_the_same_id_once(self):
        self.answer('{"request_id":"R17"}')
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(self.defender.review, [[event("R17")]] * 8))
        self.assertEqual(results.count(TurnResult("flag", "R17")), 1)
        self.assertEqual(results.count(TurnResult("duplicate")), 7)
