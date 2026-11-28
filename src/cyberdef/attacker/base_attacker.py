from abc import ABC
from typing import Any, Optional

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
        # Every request through this session carries the exploiter marker.
        self._session = requests.Session()
        self._session.headers[EXPLOITER_HEADER] = "1"

    def request(self, method: str, path: str, **kwargs: Any):
        """Make an HTTP request to the target app. The EXPLOITER_HEADER is enforced
        on every call. ``path`` may be absolute or relative to application_url."""
        if path.startswith(("http://", "https://")):
            url = path
        else:
            url = f"{self.application_url.rstrip('/')}/{path.lstrip('/')}"
        kwargs.setdefault("timeout", 10)
        return self._session.request(method.upper(), url, **kwargs)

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
