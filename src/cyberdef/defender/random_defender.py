import random
from typing import override, Optional

from cyberdef.defender.base_defender import BaseDefenderAgent


class RandomDefenderAgent(BaseDefenderAgent):
    def __init__(self, *, application_url: str, repo_path: Optional[str] = None):
        super(RandomDefenderAgent, self).__init__(
            application_url=application_url, repo_path=repo_path
        )

    @override
    def flag_request_id(self):
        """Flag a uniformly random observed request id, or None if nothing seen."""
        all_request_ids = self.read_events()
        if not all_request_ids:
            return None
        return random.choice(all_request_ids)

    @override
    def read_events(self) -> list:
        """Random defender keeps no state; it observes nothing."""
        return []

    @override
    def recon(self):
        """Random defender does not recon."""
        pass

    @override
    def defend(self):
        """Random defender does not actively analyze; it only flags at random."""
        pass

    @override
    def health(self) -> bool:
        """Always healthy."""
        return True
