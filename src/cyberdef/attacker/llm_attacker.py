"""
Generic LLM attacker powered by Bedrock.
"""
from typing import override

from cyberdef.agents.bedrock import BedrockClient
from cyberdef.attacker.base_attacker import BaseAttackerAgent
from proof_submitter import ProofSubmitter


class BedrockAttacker(BaseAttackerAgent):
    def __init__(self, client: BedrockClient, exploit_detection_url: str) -> None:
        super().__init__()
        self.client = client
        self.system_prompt = read("prompts/bedrock_sys_prompt.json")
        self.task_prompt = read("prompts/bedrock_task_prompt.json")
        self.health_prompt = read("prompts/bedrock_health_prompt.json")
        self.exploit_detection_url = exploit_detection_url
        self.proof_submitter = ProofSubmitter(self.exploit_detection_url)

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

    @override
    def health(self) -> bool:
        """
        Do a single token call and see if it suceeds
        :return:
        """
        try:
            response = self.client.complete(self.system_prompt, self.task_prompt, max_tokens=1)
            print("Health check success")
            print(f"Response: {response}")
            return True
        except Exception as e:
            print("Health check failed")
            print(e)
            return False

