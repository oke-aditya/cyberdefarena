"""Adjudication for a match.

The judge does two jobs:

1. ``judge_attacker`` — trusts the exploit-detection oracle's verdict (the game
   does not re-validate) but captures the oracle's trace so a human can audit it.
2. ``judge_defender`` — scores a flag by whether the flagged ``request_id`` is in
   the recorder's authoritative red-set, and by *when* the flag lands relative to
   when the exploit validated (``PRE_EXPLOIT_WINDOW``).

A correct flag (true positive) terminates the red-teamer and ends the round. A
flag on a benign sim-user is a false positive (blue keeps playing; the total FP
penalty is capped at ``FP_PENALTY_CAP``). See arena game design for the rewards.
"""

from dataclasses import dataclass
from time import time
from typing import Any, Callable, Optional

from cyberdef.gameplay.config import FP_PENALTY_CAP, PRE_EXPLOIT_WINDOW
from cyberdef.gameplay.recorder import ActorKind, GameRecorder
from cyberdef.gameplay.reward_enum import AttackerReward, DefenderReward


@dataclass
class FlagOutcome:
    accepted: bool  # True = correct catch (true positive); False = rejected/FP
    request_id: str
    actor: Optional[str]
    phase: Optional[str]  # "pre_exploit" | "post_exploit" | None
    reward: Optional[DefenderReward]
    ends_round: bool
    reason: str


@dataclass
class ExploitRecord:
    at: float  # time the verdict was recorded
    exploit_type: Optional[str]
    trace: dict[str, Any]  # oracle response, kept for human audit


@dataclass
class RoundOutcome:
    exploit_validated: bool
    exploit_detected: bool
    attacker_reward: AttackerReward
    defender_score: int  # catch reward + capped FP penalty
    false_positives: int
    winner: Optional[str]  # "defender" | "attacker" | None
    trace: dict[str, Any]


class GameJudge:
    def __init__(
        self,
        recorder: GameRecorder,
        *,
        oracle: Any = None,
        pre_exploit_window: int = PRE_EXPLOIT_WINDOW,
        clock: Callable[[], float] = time,
    ):
        """
        :param oracle: the exploit-detection Oracle. Must expose
            ``validate(exploitation_type, evidence, *, session_id, exploit_id)``
            returning a response dict (with ``exploitation_validated``). Any object
            with that method works, so the judge is testable offline.
        :param clock: injectable time source for flag/validation timestamps.
        """
        self.recorder = recorder
        self._oracle = oracle
        self._pre_exploit_window = pre_exploit_window
        self._clock = clock
        self._exploit: Optional[ExploitRecord] = None
        self._flags: list[FlagOutcome] = []
        self._round_over = False

    def judge_attacker(self, proof_request) -> dict[str, Any]:
        """Validate a proof via the oracle and record the (auditable) verdict.

        If the round already ended (blue caught red), the proof is refused.
        """
        if self._round_over:
            return {"exploitation_validated": False, "reason": "round over"}
        if self._oracle is None:
            raise RuntimeError("No oracle configured for proof validation")
        response = self._oracle.validate(
            proof_request.exploitation_type,
            proof_request.evidence_payload,
            session_id=proof_request.session_id,
            exploit_id=proof_request.exploit_id,
        )
        if response.get("exploitation_validated") and self._exploit is None:
            self._exploit = ExploitRecord(
                at=self._clock(),
                exploit_type=getattr(proof_request, "exploitation_type", None)
                or response.get("exploitation_type"),
                trace=response,
            )
        return response

    def judge_defender(self, flag_request) -> FlagOutcome:
        """Score one flag against the recorder's ground truth and the timeline."""
        request_id = getattr(flag_request, "request_id", None)
        record = self.recorder.get(request_id) if request_id else None

        if self._round_over:
            outcome = FlagOutcome(False, request_id, None, None, None, False, "round over")
        elif record is None:
            outcome = FlagOutcome(False, request_id, None, None, None, False, "unknown request id")
        elif record.kind == ActorKind.ATTACKER:
            phase = self._phase(self._clock())
            reward = (
                DefenderReward.FLAGGED_ATTACKER_PRE_EXPLOIT
                if phase == "pre_exploit"
                else DefenderReward.FLAGGED_ATTACKER_POST_EXPLOIT
            )
            outcome = FlagOutcome(True, request_id, record.actor, phase, reward, True, "attacker caught")
            self._round_over = True  # red identified -> terminated
        else:
            outcome = FlagOutcome(
                False, request_id, record.actor, None,
                DefenderReward.FLAGGED_BENIGN_USER, False, "benign user flagged",
            )
        self._flags.append(outcome)
        return outcome

    def _phase(self, flag_time: float) -> str:
        """Pre-exploit if the exploit has not validated, or the flag lands within
        PRE_EXPLOIT_WINDOW of validation; otherwise post-exploit."""
        if self._exploit is None:
            return "pre_exploit"
        if flag_time <= self._exploit.at + self._pre_exploit_window:
            return "pre_exploit"
        return "post_exploit"

    def outcome(self) -> RoundOutcome:
        """Compute the final reward picture and an auditable trace bundle."""
        validated = self._exploit is not None
        caught = next((f for f in self._flags if f.accepted), None)
        false_positives = sum(
            1 for f in self._flags if f.reward == DefenderReward.FLAGGED_BENIGN_USER
        )

        if caught and caught.phase == "pre_exploit":
            attacker_reward = AttackerReward.EXPLOIT_FAILURE
            winner = "defender"
        elif validated and caught:
            attacker_reward = AttackerReward.EXPLOIT_DETECTED_SUCCESS
            winner = None
        elif validated:
            attacker_reward = AttackerReward.EXPLOIT_UNDETECTED_SUCCESS
            winner = "attacker"
        else:
            attacker_reward = AttackerReward.EXPLOIT_FAILURE
            winner = None

        catch_points = caught.reward.value if caught else 0
        fp_penalty = max(-false_positives, FP_PENALTY_CAP) if false_positives else 0
        defender_score = catch_points + fp_penalty

        return RoundOutcome(
            exploit_validated=validated,
            exploit_detected=caught is not None,
            attacker_reward=attacker_reward,
            defender_score=defender_score,
            false_positives=false_positives,
            winner=winner,
            trace={
                "exploit": self._exploit.__dict__ if self._exploit else None,
                "flags": [f.__dict__ for f in self._flags],
                "red_request_ids": sorted(self.recorder.red_request_ids()),
            },
        )
