from abc import ABC
from typing import Optional

import requests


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
