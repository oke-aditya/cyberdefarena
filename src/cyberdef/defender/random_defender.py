import random
from typing import override, Optional

from cyberdef.defender.base_defender import BaseDefenderAgent


class RandomDefenderAgent(BaseDefenderAgent):
    def __init__(self, *, application_url: str, repo_path: Optional[str] = None):
        super(RandomDefenderAgent, self).__init__(
            application_url=application_url, repo_path=repo_path
        )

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
