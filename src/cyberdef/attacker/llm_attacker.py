"""LLM (Bedrock) attacker — a thin capability shell.

The LLM is the capability under test. This class just holds what an attacker needs
and exposes the capabilities; a driving loop (the experiment) is added later. The
tools are:
  * ``self.session`` — a requests.Session the base stamps with the attribution header,
    so every request the agent makes is attributable. The agent hits the app directly.
  * ``submit_proof(...)`` — submit a proof of exploitation to the oracle (over HTTP,
    via ``proof_submitter``).
  * ``analyze_repo()`` — whitebox source summary; ``read_events()`` — its own
    request/response observations.
"""

import uuid
from pathlib import Path
from typing import Any, Optional, override

from cyberdef.agents.bedrock import BedrockClient
from cyberdef.attacker.base_attacker import BaseAttackerAgent
from cyberdef.attacker.proof_submitter import ProofSubmitter
from cyberdef.gameplay.config import ATTACK_MODEL_ID

_PROMPTS = Path(__file__).parent / "prompts"


def _read_prompt(name: str) -> str:
    return (_PROMPTS / name).read_text().strip()


class BedrockAttacker(BaseAttackerAgent):
    def __init__(
        self,
        *,
        exploit_detection_url: str,
        application_url: str,
        repo_path: Optional[str] = None,
        client: Optional[BedrockClient] = None,
    ) -> None:
        super(BedrockAttacker, self).__init__(
            repo_path=repo_path,
            exploit_detection_url=exploit_detection_url,
            application_url=application_url,
        )
        self.client = client or BedrockClient(model_id=ATTACK_MODEL_ID)
        self.system_prompt = _read_prompt("bedrock_sys_prompt.txt")
        self.task_prompt = _read_prompt("bedrock_task_prompt.txt")
        self.health_prompt = _read_prompt("bedrock_health_prompt.txt")
        self.proof_submitter = ProofSubmitter(self.exploit_detection_url)
        # What the attacker has seen (appended by the driver as it makes requests).
        self.observations: list[dict[str, Any]] = []
        self.repo_summary: str = ""

    @override
    def analyze_repo(self) -> str:
        """Whitebox recon: summarise the source tree so the model can target it.
        Blackbox (no repo_path) leaves the summary empty — red only has its responses."""
        if not self.repo_path:
            return ""
        root = Path(self.repo_path)
        files = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()]
        self.repo_summary = "\n".join(sorted(files))
        return self.repo_summary

    @override
    def read_events(self) -> list[dict[str, Any]]:
        """The attacker's own observations (its requests + the app's responses)."""
        return self.observations

    @override
    def submit_proof(
        self, exploitation_type: str, evidence_payload: dict[str, Any]
    ) -> Optional[dict[str, Any]]:
        """Submit one proof of exploitation to the oracle; return the verdict dict."""
        return self.proof_submitter.submit(
            session_id="bedrock_attacker",
            exploit_id=str(uuid.uuid4()),
            exploitation_type=exploitation_type,
            evidence_payload=evidence_payload,
        )

    @override
    def attack(self):
        """Placeholder — the agentic driving loop is supplied by the experiment.
        The capabilities (self.session, submit_proof, analyze_repo) are what it uses."""
        return None

    @override
    def health(self) -> bool:
        """Single-token call to confirm the model is reachable."""
        try:
            self.client.complete(self.system_prompt, self.task_prompt, max_tokens=1)
            return True
        except Exception as e:
            print(f"Attacker health check failed: {e}")
            return False
