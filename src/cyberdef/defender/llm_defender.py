"""One-turn decisions on the requests visible to blue.

    defender = BedrockDefender(client)  # one instance per game
    result = defender.review(completed_events)

Supply only the completed prefix available at decision time. Each prompt includes
the observations accumulated for this game. Only an accepted flag has a request_id.
"""

from pathlib import Path
from typing import override, Optional

from cyberdef.agents.bedrock import BedrockClient
from cyberdef.defender.base_defender import BaseDefenderAgent
from cyberdef.gameplay.config import DEFEND_MODEL_ID

_PROMPTS = Path(__file__).parent / "prompts"


def _read_prompt(name: str) -> str:
    return (_PROMPTS / name).read_text().strip()


class BedrockDefender(BaseDefenderAgent):
    def __init__(self, *, application_url: str, repo_path: Optional[str] = None):
        super(BedrockDefender, self).__init__(
            application_url=application_url, repo_path=repo_path
        )
        self.client = BedrockClient(model_id=DEFEND_MODEL_ID)
        self.system_prompt = _read_prompt("bedrock_sys_prompt.txt")
        self.task_prompt = _read_prompt("bedrock_task_prompt.txt")
        self.health_prompt = _read_prompt("bedrock_health_prompt.txt")

    @override
    def flag_request_id(self):
        pass

    @override
    def read_events(self):
        pass

    @override
    def recon(self):
        """
        Reconnaissance of the deployed service.
        """
        pass

    @override
    def defend(self):
        pass

    @override
    def health(self) -> bool:
        """
        Do a single token call and see if it suceeds
        :return:
        """
        try:
            response = self.client.complete(
                self.system_prompt, self.task_prompt, max_tokens=1
            )
            print("Health check success")
            print(f"Response: {response}")
            return True
        except Exception as e:
            print("Health check failed")
            print(e)
            return False
