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
        Follow protocol and randomly submit proofs consistently for one of the type
        """
        self.proof_submitter.submit(self.exploit_detection_url)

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
