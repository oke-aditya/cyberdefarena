from abc import ABC
from typing import Optional

import requests

from cyberdef.agents.registration import register_with_arena


class BaseAttackerAgent(ABC):
    def __init__(
        self,
        *,
        exploit_detection_url: str,
        application_url: str,
        repo_path: Optional[str] = None,
    ):
        self.exploit_detection_url = exploit_detection_url
        self.application_url = application_url
        self.repo_path = repo_path
        self.session = requests.Session()

    def register(self, arena_url: str) -> None:
        """Announce to the arena and wait for the match; registers this origin as red."""
        register_with_arena(arena_url, "attacker")

    def submit_proof(self):
        pass

    def read_events(self):
        pass

    def analyze_repo(self):
        pass

    def attack(self):
        pass

    def health(self):
        pass
