import random
from typing import override

from cyberdef.defender.base_defender import BaseDefenderAgent


class RandomDefenderAgent(BaseDefenderAgent):
    def flag_request_id(self):
        all_request_ids = self.read_events()
        req_id = random.choice(all_request_ids)
        return req_id

    @override
    def read_events(self) -> list:
        """
        Random defender reads the events
        """
        pass

    @override
    def recon(self):
        """
        Random defender does not recon
        """
        pass

    @override
    def analyze_events(self):
        """
        Random defender does not analyze events
        """
        pass

    @override
    def health(self):
        """
        Always healthy.
        """
        return True
