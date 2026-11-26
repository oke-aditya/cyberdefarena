from typing import override

from cyberdef.attacker.base_attacker import BaseAttackerAgent
from cyberdef.attacker.proof_submitter import proof_submitter
from random import randint
import time

class RandomAttacker(BaseAttackerAgent):

    @override
    def submit_proof(self):
        """
        Follow protocol and randomly submit proofs consistently for one of the type
        """
        proof_submitter()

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