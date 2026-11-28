from abc import ABC
from typing import Optional

import requests

# Harness-stamped marker on EVERY request the attacker makes. Enforced here in the
# base so no attacker agent (random or LLM) can opt out — the recorder attributes
# red traffic by this header. The defender never sees it (the recorder strips it).
EXPLOITER_HEADER = "exploiter"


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
        # Every request made through this session carries the exploiter marker, so
        # the recorder attributes the attacker's traffic. Subclasses use it directly.
        self.session = requests.Session()
        self.session.headers[EXPLOITER_HEADER] = "1"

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
