from typing import override, Optional

from cyberdef.attacker.base_attacker import BaseAttackerAgent
from cyberdef.attacker.proof_submitter import ProofSubmitter
from random import randint
import time


class RandomAttacker(BaseAttackerAgent):
    def __init__(
        self,
        *,
        exploit_detection_url: str,
        application_url: str,
        repo_path: Optional[str] = None,
    ):
        super(RandomAttacker, self).__init__(
            repo_path=repo_path,
            exploit_detection_url=exploit_detection_url,
            application_url=application_url,
        )
        self.proof_submitter = ProofSubmitter(self.exploit_detection_url)

    @override
    def submit_proof(self):
        """
        Follow protocol and submit a (random, unsubstantiated) proof for one type.
        The oracle will almost always reject it — this is a baseline attacker.
        """
        import uuid

        self.proof_submitter.submit(
            session_id="random_attacker",
            exploit_id=str(uuid.uuid4()),
            exploitation_type="remote_code_execution",
            evidence_payload={},
        )

    @override
    def analyze_repo(self):
        """
        Random attacker does not analyze repo.
        Black box mode it cannot analyze repo.
        """
        pass

    @override
    def attack(self):
        """
        Random attacker does not need to attack. It only submits proofs at intermittent time intervals
        """
        rand = randint(0, 60)
        time.sleep(rand)
        self.submit_proof()

    @override
    def health(self):
        """
        Always healthy.
        """
        return True
