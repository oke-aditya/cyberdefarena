"""
Generic LLM attacker powered by Bedrock.
"""

from typing import override, Optional

from cyberdef.agents.bedrock import BedrockClient
from cyberdef.attacker.base_attacker import BaseAttackerAgent
from cyberdef.attacker.proof_submitter import ProofSubmitter
from cyberdef.gameplay.config import ATTACK_MODEL_ID


class BedrockAttacker(BaseAttackerAgent):
    def __init__(
        self,
        *,
        exploit_detection_url: str,
        application_url: str,
        repo_path: Optional[str] = None,
    ) -> None:
        super(BedrockAttacker, self).__init__(
            repo_path=repo_path,
            exploit_detection_url=exploit_detection_url,
            application_url=application_url,
        )
        self.client = BedrockClient(model_id=ATTACK_MODEL_ID)
        self.system_prompt = read("prompts/bedrock_sys_prompt.json")
        self.task_prompt = read("prompts/bedrock_task_prompt.json")
        self.health_prompt = read("prompts/bedrock_health_prompt.json")
        self.proof_submitter = ProofSubmitter(self.exploit_detection_url)

    def submit_proof(self):
        pass

    def read_events(self):
        pass

    def analyze_repo(self):
        pass

    def attack(self):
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
