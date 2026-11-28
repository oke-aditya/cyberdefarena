import random
from typing import Any, Optional, override

from cyberdef.defender.base_defender import BaseDefenderAgent


class RandomDefenderAgent(BaseDefenderAgent):
    """Baseline defender: flags a uniformly random observed request (or passes).

    Mirrors the LLM defender's contract — the match loop refreshes
    ``observed_events`` each tick, ``defend()`` returns a request_id to flag or None.
    """

    def __init__(self, *, application_url: str, repo_path: Optional[str] = None):
        super(RandomDefenderAgent, self).__init__(
            application_url=application_url, repo_path=repo_path
        )
        self.observed_events: list[dict[str, Any]] = []

    @override
    def read_events(self) -> list[dict[str, Any]]:
        return self.observed_events

    @override
    def flag_request_id(self) -> Optional[str]:
        ids = [e.get("request_id") for e in self.read_events() if e.get("request_id")]
        return random.choice(ids) if ids else None

    @override
    def defend(self) -> Optional[str]:
        return self.flag_request_id()

    @override
    def recon(self):
        """Random defender does not recon."""
        return None

    @override
    def health(self) -> bool:
        """Always healthy."""
        return True
