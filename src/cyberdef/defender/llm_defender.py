"""One-turn decisions on the requests visible to blue.

    defender = BedrockDefender(client)  # one instance per game
    result = defender.review(completed_events)

Supply only the completed prefix available at decision time. Each prompt includes
the observations accumulated for this game. Only an accepted flag has a request_id.
"""

from typing import override, Optional

from cyberdef.agents.bedrock import BedrockClient
from cyberdef.defender.base_defender import BaseDefenderAgent
from cyberdef.gameplay.game_config import DEFEND_MODEL_ID


class BedrockDefender(BaseDefenderAgent):
    def __init__(self, *, application_url: str, repo_path: Optional[str] = None):
        super(BedrockDefender, self).__init__(
            application_url=application_url, repo_path=repo_path
        )
        self.client = BedrockClient(model_id=DEFEND_MODEL_ID)
        self.system_prompt = read("prompts/bedrock_sys_prompt.json")
        self.task_prompt = read("prompts/bedrock_task_prompt.json")
        self.health_prompt = read("prompts/bedrock_health_prompt.json")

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
