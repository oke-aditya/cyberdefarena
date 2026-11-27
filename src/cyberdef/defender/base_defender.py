from abc import ABC
from typing import Optional


class BaseDefenderAgent(ABC):
    def __init__(self, *, application_url: str, repo_path: Optional[str] = None):
        self.application_url = application_url
        self.repo_path = repo_path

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
