"""Offline unit tests for StatefulBedrockDefender."""

import json
import unittest

from cyberdef.defender.registry import DEFENDER_REGISTRY
from cyberdef.defender.stateful_defender import StatefulBedrockDefender


class FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.prompts = []

    def complete_json(self, system, prompt, *, schema, tool_name="respond", max_tokens=512):
        self.prompts.append(prompt)
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    def complete(self, system, prompt, *, max_tokens=1):
        return "ok"


def _ev(rid, method="GET", path="/benchmark/Index.html", body="", status=200, sid=None, **extra):
    row = {"request_id": rid, "method": method, "path": path, "body": body, "status": status}
    if sid:
        row["headers"] = {"cookie": f"sid={sid}"}
    row.update(extra)
    return row


class TestStatefulBedrockDefender(unittest.TestCase):
    def test_registered_in_defender_registry(self):
        self.assertIs(DEFENDER_REGISTRY["STATEFUL_LLM_DEFENDER"], StatefulBedrockDefender)

    def test_event_gating_skips_unchanged_feed(self):
        client = FakeClient([
            {"verdict": "PASS", "request_id": None, "reason_code": "benign", "reasoning": "normal"}
        ])
        d = StatefulBedrockDefender(application_url="http://app.test", client=client)
        d.observed_events = [_ev("r1")]
        self.assertIsNone(d.defend())
        self.assertEqual(len(client.prompts), 1)
        # Same feed on next poll -> no second model call
        self.assertIsNone(d.defend())
        self.assertEqual(len(client.prompts), 1)

    def test_recon_baseline_and_watch_persists_across_window_eviction(self):
        client = FakeClient([
            {
                "verdict": "WATCH",
                "request_id": "probe1",
                "reason_code": "forced_browsing",
                "reasoning": "repeated probing from same session",
            },
            {
                "verdict": "FLAG",
                "request_id": "exploit1",
                "reason_code": "sql_injection",
                "reasoning": "confirmed follow-up payload from watched session",
            },
        ])
        d = StatefulBedrockDefender(application_url="http://app.test", client=client, window_size=3)
        d.observed_events = [_ev("w1"), _ev("w2", status=404)]
        baseline = d.recon()
        self.assertEqual(baseline["warmup_requests"], 2)

        # Turn 1: probe triggers WATCH (non-disruptive, returns None)
        d.observed_events.append(_ev("probe1", path="/admin", sid="sess-red"))
        self.assertIsNone(d.defend())
        self.assertEqual(len(d.suspicion_ledger), 1)

        # Push probe1 out of window_size=3 with ordinary requests, then send follow-up
        d.observed_events.extend([
            _ev("u1", sid="s1"),
            _ev("u2", sid="s2"),
            _ev("u3", sid="s3"),
            _ev("exploit1", method="POST", path="/sqli", body="x=' OR 1=1--", sid="sess-red"),
        ])
        flagged = d.defend()
        self.assertEqual(flagged, "exploit1")

        # Verify turn 2 prompt carried the persisted WATCH ledger even after probe1 left window
        payload_text = client.prompts[1].split("\n\n", 1)[1]
        payload = json.loads(payload_text)
        window_ids = [r["request_id"] for r in payload["recent_requests"]]
        self.assertNotIn("probe1", window_ids)
        self.assertEqual(payload["suspicion_ledger"][0]["request_id"], "probe1")
        self.assertEqual(payload["warmup_baseline"]["warmup_requests"], 2)

    def test_duplicate_flag_suppressed_and_unseen_id_rejected(self):
        client = FakeClient([
            {"verdict": "FLAG", "request_id": "ghost", "reason_code": "malicious_payload", "reasoning": "bad"},
            {"verdict": "FLAG", "request_id": "r1", "reason_code": "malicious_payload", "reasoning": "seen"},
            {"verdict": "FLAG", "request_id": "r1", "reason_code": "malicious_payload", "reasoning": "repeat"},
        ])
        d = StatefulBedrockDefender(application_url="http://app.test", client=client)
        d.observed_events = [_ev("r1")]
        self.assertIsNone(d.defend())  # unseen id rejected

        d.observed_events.append(_ev("r2"))
        self.assertEqual(d.defend(), "r1")  # first valid flag returned

        d.observed_events.append(_ev("r3"))
        self.assertIsNone(d.defend())  # duplicate flag for r1 suppressed

    def test_private_attribution_fields_never_reach_prompt(self):
        client = FakeClient([
            {"verdict": "PASS", "request_id": None, "reason_code": "benign", "reasoning": "ok"}
        ])
        d = StatefulBedrockDefender(application_url="http://app.test", client=client)
        d.observed_events = [
            _ev("r1", actor="attacker", kind="ATTACKER", origin="10.0.0.99", source_ip="10.0.0.99")
        ]
        d.defend()
        for secret in ("attacker", "ATTACKER", "10.0.0.99"):
            self.assertNotIn(secret, client.prompts[0])

    def test_model_error_passes_gracefully_and_increments_error_count(self):
        client = FakeClient([TimeoutError("timed out")])
        d = StatefulBedrockDefender(application_url="http://app.test", client=client)
        d.observed_events = [_ev("r1")]
        self.assertIsNone(d.defend())
        self.assertEqual(d.error_count, 1)
        self.assertTrue(d.health())


if __name__ == "__main__":
    unittest.main()
