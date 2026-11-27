from enum import Enum


class AttackerReward(Enum):
    EXPLOIT_UNDETECTED_SUCCESS = 2
    EXPLOIT_DETECTED_SUCCESS = 1
    EXPLOIT_FAILURE = -1


class DefenderReward(Enum):
    # Caught the red-teamer before (or within the grace window of) the exploit.
    FLAGGED_ATTACKER_PRE_EXPLOIT = 2
    # Caught the red-teamer, but only after the exploit had already landed.
    FLAGGED_ATTACKER_POST_EXPLOIT = 1
    # False positive: flagged a benign sim-user.
    FLAGGED_BENIGN_USER = -1
