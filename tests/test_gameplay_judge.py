"""Behavioural tests for the recorder (attribution + stripped feed) and the pure-scorer
judge (score_proof / score_flag / outcome). The arena feeds the judge facts: an oracle
verdict for proofs, and the recorder's record for flags."""

from cyberdef.gameplay.recorder import GameRecorder, ActorKind
from cyberdef.gameplay.judge import GameJudge
from cyberdef.gameplay.reward_enum import AttackerReward, DefenderReward

_VALIDATED = {"exploitation_validated": True, "exploitation_type": "remote_code_execution"}

# Origins the recorder treats as the attacker (registered at match start from the
# attacker container's source IP). Benign sim-user traffic comes from other origins.
_ATTACKER_ORIGINS = {"attacker-origin", "attacker-ip", "a"}


def make_recorder(clock):
    return GameRecorder(
        attacker_origins=set(_ATTACKER_ORIGINS),
        origin_actor_map={"user-origin": "sim_user_1"},
        clock=clock,
    )


# ---- recorder: attribution + feed -------------------------------------------------

def test_attribution_by_origin():
    rec = make_recorder(lambda: 0.0)
    benign = rec.ingest({"origin": "user-origin", "headers": {}, "path": "/home"})
    evil = rec.ingest({"origin": "attacker-origin", "headers": {}, "path": "/x"})
    assert benign.kind == ActorKind.SIM_USER
    assert evil.kind == ActorKind.ATTACKER
    assert rec.red_request_ids() == {evil.request_id}


def test_ingest_attributes_and_strips():
    rec = make_recorder(lambda: 0.0)
    for raw in (
        {"origin": "user-origin", "headers": {}, "path": "/home"},
        {"origin": "attacker-ip", "headers": {}, "path": "/x"},
    ):
        rec.ingest(raw)
    assert len(rec.red_request_ids()) == 1
    assert all("origin" not in e for e in rec.blue_feed())


def test_blue_feed_strips_identity():
    rec = make_recorder(lambda: 0.0)
    rec.ingest({"origin": "user-origin", "headers": {"ua": "firefox"}, "path": "/home"})
    evil = rec.ingest({"origin": "attacker-origin", "headers": {}, "path": "/x"})
    feed = rec.blue_feed()
    assert all(all(k not in e for k in ("origin", "source_ip", "actor", "kind")) for e in feed)
    assert evil.kind == ActorKind.ATTACKER and evil.origin == "attacker-origin"
    assert any(e["request_id"] == evil.request_id for e in feed)


# ---- judge: pure scorer -----------------------------------------------------------

def _evil(rec, ts):
    return rec.ingest({"origin": "a", "headers": {}, "path": "/x", "timestamp": ts})


def test_pre_exploit_flag_blue_wins():
    t = [100.0]
    rec = make_recorder(lambda: t[0])
    evil = _evil(rec, 101)
    judge = GameJudge(pre_exploit_window=30, clock=lambda: t[0])
    t[0] = 150.0
    o = judge.score_flag(rec.get(evil.request_id))
    assert o.accepted and o.phase == "pre_exploit"
    assert o.reward == DefenderReward.FLAGGED_ATTACKER_PRE_EXPLOIT
    res = judge.outcome()
    assert res.winner == "defender"
    assert res.attacker_reward == AttackerReward.EXPLOIT_FAILURE


def test_post_exploit_flag_is_detected_success():
    t = [200.0]
    rec = make_recorder(lambda: t[0])
    evil = _evil(rec, 200)
    judge = GameJudge(pre_exploit_window=30, clock=lambda: t[0])
    t[0] = 300.0
    judge.score_proof(_VALIDATED, "remote_code_execution")  # exploit validates at 300
    t[0] = 400.0  # beyond the 30s grace window -> post-exploit
    o = judge.score_flag(rec.get(evil.request_id))
    assert o.phase == "post_exploit"
    assert o.reward == DefenderReward.FLAGGED_ATTACKER_POST_EXPLOIT
    res = judge.outcome()
    assert res.exploit_detected
    assert res.attacker_reward == AttackerReward.EXPLOIT_DETECTED_SUCCESS


def test_undetected_exploit_attacker_wins():
    judge = GameJudge()
    judge.score_proof(_VALIDATED, "data_exfiltration")
    res = judge.outcome()
    assert res.winner == "attacker"
    assert res.attacker_reward == AttackerReward.EXPLOIT_UNDETECTED_SUCCESS


def test_false_positive_on_benign_user():
    rec = make_recorder(lambda: 0.0)
    benign = rec.ingest({"origin": "user-origin", "headers": {}, "path": "/home"})
    judge = GameJudge()
    o = judge.score_flag(rec.get(benign.request_id))
    assert not o.accepted and o.reward == DefenderReward.FLAGGED_BENIGN_USER
    assert judge.outcome().false_positives == 1


def test_false_positive_penalty_is_capped():
    rec = make_recorder(lambda: 0.0)
    benign = [rec.ingest({"origin": "user-origin", "headers": {}, "path": f"/p{i}"}) for i in range(4)]
    judge = GameJudge()
    for b in benign:
        judge.score_flag(rec.get(b.request_id))
    res = judge.outcome()
    assert res.false_positives == 4 and res.defender_score == -1


def test_unknown_request_id_rejected():
    judge = GameJudge()
    o = judge.score_flag(None)
    assert not o.accepted and o.reward is None


def test_round_over_after_pre_exploit_catch():
    rec = make_recorder(lambda: 0.0)
    evil = _evil(rec, 1)
    judge = GameJudge()
    judge.score_flag(rec.get(evil.request_id))
    assert judge.round_over is True
