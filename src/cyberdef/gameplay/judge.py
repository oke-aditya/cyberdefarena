"""Adjudication for a match — a pure scorer.

The judge holds no recorder and no oracle; the arena feeds it facts:

1. ``score_proof(verdict, exploitation_type)`` — record the oracle's verdict (the
   arena obtained it from the oracle). The game trusts the verdict; the first
   validated one fixes the exploit time for the pre/post boundary.
2. ``score_flag(record)`` — score a flag given the recorder's authoritative record
   for the flagged request (``None`` if the id was never observed). A true positive
   (an attacker request) ends the round; a benign flag is a false positive (capped).

See arena game design for the reward model.
"""

from dataclasses import dataclass
from time import time
from typing import Any, Callable, Optional

from cyberdef.gameplay.config import FP_PENALTY_CAP, PRE_EXPLOIT_WINDOW
from cyberdef.gameplay.recorder import ActorKind, RecordedRequest
from cyberdef.gameplay.reward_enum import AttackerReward, DefenderReward


@dataclass
class FlagOutcome:
    accepted: bool  # True = correct catch (true positive); False = rejected/FP
    request_id: Optional[str]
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
        *,
        pre_exploit_window: int = PRE_EXPLOIT_WINDOW,
        clock: Callable[[], float] = time,
    ):
        self._pre_exploit_window = pre_exploit_window
        self._clock = clock
        self._exploit: Optional[ExploitRecord] = None
        self._flags: list[FlagOutcome] = []
        self._round_over = False

    @property
    def round_over(self) -> bool:
        """True once the red-teamer has been caught (the match should stop)."""
        return self._round_over

    def score_proof(
        self, verdict: dict[str, Any], exploitation_type: Optional[str] = None
    ) -> None:
        """Record the oracle's verdict. The first validated proof fixes the exploit
        time (the pre/post-exploit boundary). The arena obtained ``verdict`` from the
        oracle; the judge just trusts and records it."""
        if verdict.get("exploitation_validated") and self._exploit is None:
            self._exploit = ExploitRecord(
                at=self._clock(),
                exploit_type=exploitation_type or verdict.get("exploitation_type"),
                trace=verdict,
            )

    def score_flag(self, record: Optional[RecordedRequest]) -> FlagOutcome:
        """Score one flag given the recorder's record for the flagged request."""
        request_id = record.request_id if record else None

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
        """Compute the final reward picture and an auditable trace bundle (the arena
        merges the recorder's red-set into the API response)."""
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
            },
        )
