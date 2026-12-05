from abc import ABC

from cyberdef.agents.registration import register_with_arena


class BaseUser(ABC):
    def __init__(self, application_url: str):
        self.application_url = application_url

    def register(self, arena_url: str) -> None:
        """Announce to the arena and wait for the match (benign traffic is not red)."""
        register_with_arena(arena_url, "simusers")

    def send_requests(self):
        pass

    def health(self):
        pass
