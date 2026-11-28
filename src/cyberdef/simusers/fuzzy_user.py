"""A simple benign user: browses a handful of ordinary paths at a human-ish pace.

This is the background noise the defender must NOT flag. It is deliberately trivial
for now — realistic/diverse benign behaviour is a later upgrade. It makes plain GETs
to the target app; the recorder attributes them to this sim-user by its source origin
(no self-tagging), so to the defender they look like any other traffic.
"""

import random
import time
from typing import Callable, Optional, override

import requests

from cyberdef.simusers.base_user import BaseUser

DEFAULT_PATHS = ["/", "/home", "/login", "/about", "/products", "/search?q=shoes"]


class FuzzyUser(BaseUser):
    def __init__(
        self,
        application_url: str,
        *,
        paths: Optional[list[str]] = None,
        requester: Optional[Callable[..., object]] = None,
    ):
        super(FuzzyUser, self).__init__(application_url)
        self.paths = paths or DEFAULT_PATHS
        self._get = requester or requests.get

    @override
    def send_requests(
        self, count: int = 20, min_delay: float = 0.2, max_delay: float = 1.5
    ) -> int:
        """Issue ``count`` benign GETs at random intervals. Returns the number sent.

        Network errors are swallowed — a benign user failing a request is normal
        traffic, not a reason to stop the match.
        """
        sent = 0
        for _ in range(count):
            path = random.choice(self.paths)
            try:
                self._get(f"{self.application_url.rstrip('/')}{path}", timeout=10)
                sent += 1
            except Exception:
                pass
            time.sleep(random.uniform(min_delay, max_delay))
        return sent

    @override
    def health(self) -> bool:
        return True
