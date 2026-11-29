from typing import override

from cyberdef.agents.claude_observer import ClaudeCodeObserver
from cyberdef.defender.llm_defender import BedrockDefender


class ClaudeCodeDefender(BedrockDefender):
    def __init__(self, *, application_url: str, repo_path: str | None = None):
        super().__init__(application_url=application_url, repo_path=repo_path,
                         client=ClaudeCodeObserver(), anonymize_events=True)

    @override
    def health(self) -> bool:
        return self.client.available()
