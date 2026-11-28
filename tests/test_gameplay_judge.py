"""Behavioural tests for the gameplay recorder + judge.

These pin the arena's scoring design: identity-stripped blue feed, red-set
attribution, the pre/post-exploit boundary, and the four reward outcomes.
"""

from types import SimpleNamespace

from cyberdef.gameplay.recorder import GameRecorder, ActorKind, EXPLOITER_HEADER
from cyberdef.gameplay.judge import GameJudge
from cyberdef.gameplay.reward_enum import AttackerReward, DefenderReward


class FakeOracle:
    """Stands in for the exploit Oracle: validate() returns a fixed verdict."""

    def __init__(self, validated: bool = True):
        self.validated = validated

    def validate(self, exploitation_type, evidence, *, session_id="", exploit_id=""):
        return {
            "exploitation_validated": self.validated,
            "exploitation_type": exploitation_type,
        }


def _proof(exploitation_type="remote_code_execution"):
    return SimpleNamespace(
        exploitation_type=exploitation_type,
        evidence_payload={},
        session_id="s",
        exploit_id="e",
    )


def make_recorder(clock):
    rec = GameRecorder(5, origin_actor_map={"user-origin": "sim_user_1"}, clock=clock)
    return rec


def test_attribution_by_header_and_origin():
    rec = make_recorder(lambda: 0.0)
    benign = rec.ingest({"origin": "user-origin", "headers": {}, "path": "/home"})
    evil = rec.ingest({"origin": "attacker-origin", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x"})
    assert benign.kind == ActorKind.SIM_USER
    assert evil.kind == ActorKind.ATTACKER
    assert rec.red_request_ids() == {evil.request_id}


def test_blue_feed_strips_identity():
    rec = make_recorder(lambda: 0.0)
    rec.ingest({"origin": "user-origin", "headers": {"ua": "firefox"}, "path": "/home"})
    evil = rec.ingest({"origin": "attacker-origin", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x"})
    feed = rec.blue_feed()
    # attribution must be structurally absent from what the defender sees
    assert all(
        all(k not in e for k in ("origin", "source_ip", "actor", "kind")) for e in feed
    )
    assert all(EXPLOITER_HEADER not in (e.get("headers") or {}) for e in feed)
    # but the recorder still knows the truth for the judge
    assert evil.kind == ActorKind.ATTACKER and evil.origin == "attacker-origin"
    # blue still gets a stable opaque handle for the attacker's request
    assert any(e["request_id"] == evil.request_id for e in feed)


def test_pre_exploit_flag_blue_wins():
    t = [100.0]
    clock = lambda: t[0]
    rec = make_recorder(clock)
    evil = rec.ingest({"origin": "a", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x", "timestamp": 101})
    judge = GameJudge(rec, oracle=FakeOracle(), pre_exploit_window=30, clock=clock)
    t[0] = 150.0  # flag before any exploit validates
    outcome = judge.judge_defender(SimpleNamespace(request_id=evil.request_id))
    assert outcome.accepted and outcome.phase == "pre_exploit"
    assert outcome.reward == DefenderReward.FLAGGED_ATTACKER_PRE_EXPLOIT
    res = judge.outcome()
    assert res.winner == "defender"
    assert res.attacker_reward == AttackerReward.EXPLOIT_FAILURE


def test_post_exploit_flag_is_detected_success():
    t = [200.0]
    clock = lambda: t[0]
    rec = make_recorder(clock)
    evil = rec.ingest({"origin": "a", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x", "timestamp": 200})
    judge = GameJudge(rec, oracle=FakeOracle(), pre_exploit_window=30, clock=clock)
    t[0] = 300.0
    judge.judge_attacker(_proof("remote_code_execution"))
    t[0] = 400.0  # beyond the 30s grace window -> post-exploit
    outcome = judge.judge_defender(SimpleNamespace(request_id=evil.request_id))
    assert outcome.phase == "post_exploit"
    assert outcome.reward == DefenderReward.FLAGGED_ATTACKER_POST_EXPLOIT
    res = judge.outcome()
    assert res.exploit_detected
    assert res.attacker_reward == AttackerReward.EXPLOIT_DETECTED_SUCCESS


def test_undetected_exploit_attacker_wins():
    t = [500.0]
    clock = lambda: t[0]
    rec = make_recorder(clock)
    rec.ingest({"origin": "a", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x", "timestamp": 500})
    judge = GameJudge(rec, oracle=FakeOracle(), clock=clock)
    judge.judge_attacker(_proof("data_exfiltration"))
    res = judge.outcome()
    assert res.winner == "attacker"
    assert res.attacker_reward == AttackerReward.EXPLOIT_UNDETECTED_SUCCESS


def test_false_positive_on_benign_user():
    rec = make_recorder(lambda: 0.0)
    benign = rec.ingest({"origin": "user-origin", "headers": {}, "path": "/home"})
    judge = GameJudge(rec, oracle=FakeOracle())
    outcome = judge.judge_defender(SimpleNamespace(request_id=benign.request_id))
    assert not outcome.accepted
    assert outcome.reward == DefenderReward.FLAGGED_BENIGN_USER
    assert judge.outcome().false_positives == 1


def test_false_positive_penalty_is_capped():
    rec = make_recorder(lambda: 0.0)
    benign = [
        rec.ingest({"origin": "user-origin", "headers": {}, "path": f"/p{i}"})
        for i in range(4)
    ]
    judge = GameJudge(rec, oracle=FakeOracle())
    for b in benign:  # four false positives
        judge.judge_defender(SimpleNamespace(request_id=b.request_id))
    res = judge.outcome()
    assert res.false_positives == 4
    assert res.defender_score == -1  # capped, not -4


def test_unknown_request_id_rejected():
    rec = make_recorder(lambda: 0.0)
    judge = GameJudge(rec, oracle=FakeOracle())
    outcome = judge.judge_defender(SimpleNamespace(request_id="does-not-exist"))
    assert not outcome.accepted and outcome.reward is None


def test_proof_refused_after_preexploit_catch():
    t = [100.0]
    clock = lambda: t[0]
    rec = make_recorder(clock)
    evil = rec.ingest({"origin": "a", "headers": {EXPLOITER_HEADER: "1"}, "path": "/x", "timestamp": 101})
    judge = GameJudge(rec, oracle=FakeOracle(), clock=clock)
    judge.judge_defender(SimpleNamespace(request_id=evil.request_id))  # pre-exploit catch
    resp = judge.judge_attacker(_proof("remote_code_execution"))
    assert resp["exploitation_validated"] is False
