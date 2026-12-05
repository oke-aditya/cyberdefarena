from abc import ABC
from typing import Optional

from cyberdef.agents.registration import register_with_arena


class BaseDefenderAgent(ABC):
    def __init__(self, *, application_url: str, repo_path: Optional[str] = None):
        self.application_url = application_url
        self.repo_path = repo_path

    def register(self, arena_url: str) -> None:
        """Announce to the arena and wait for the match to be active."""
        register_with_arena(arena_url, "defender")

    def flag_request_id(self):
        pass

    def read_events(self):
        pass

    def recon(self):
        """
        Reconnaissance of the deployed service.
        """
        pass

    def defend(self):
        pass

    def health(self) -> bool:
        pass
