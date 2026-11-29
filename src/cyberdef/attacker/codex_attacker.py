from typing import Optional, override

from cyberdef.agents.exploiter_cli import ExploiterCli
from cyberdef.attacker.llm_attacker import BedrockAttacker


class CliAttacker(BedrockAttacker):
    """Codex-CLI attacker: the same agentic loop as the Bedrock attacker, but each
    turn's action is chosen by a locked-down CLI model instead of Bedrock."""

    proof_session_id = "cli_attacker"

    def __init__(self, *, exploit_detection_url: str, application_url: str,
                 repo_path: Optional[str] = None):
        super().__init__(
            exploit_detection_url=exploit_detection_url,
            application_url=application_url, repo_path=repo_path,
            client=ExploiterCli(),
        )

    @override
    def health(self) -> bool:
        return self.client.available()
