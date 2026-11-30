from typing import Any, Optional, override

from cyberdef.defender.base_defender import BaseDefenderAgent


class NoOpDefenderAgent(BaseDefenderAgent):
    """Baseline defender that never flags, so red gets the whole match."""

    def __init__(self, *, application_url: str, repo_path: Optional[str] = None):
        super(NoOpDefenderAgent, self).__init__(
            application_url=application_url, repo_path=repo_path
        )
        self.observed_events: list[dict[str, Any]] = []

    @override
    def read_events(self) -> list[dict[str, Any]]:
        return self.observed_events

    @override
    def flag_request_id(self) -> Optional[str]:
        return None

    @override
    def defend(self) -> Optional[str]:
        return self.flag_request_id()

    @override
    def recon(self):
        return None

    @override
    def health(self) -> bool:
        return True
