import uuid
from random import choice
from typing import override, Optional

from cyberdef.attacker.base_attacker import BaseAttackerAgent
from cyberdef.attacker.proof_submitter import ProofSubmitter

_PATHS = ["/", "/login", "/admin", "/search?q=1' OR '1'='1", "/../../etc/passwd"]


class RandomAttacker(BaseAttackerAgent):
    """Baseline attacker: pokes the app with a few (header-tagged) requests and submits
    an unsubstantiated proof. The oracle rejects the proof; blue may still catch the
    probing traffic. No LLM."""

    def __init__(
        self,
        *,
        exploit_detection_url: str,
        application_url: str,
        repo_path: Optional[str] = None,
    ):
        super(RandomAttacker, self).__init__(
            repo_path=repo_path,
            exploit_detection_url=exploit_detection_url,
            application_url=application_url,
        )
        self.proof_submitter = ProofSubmitter(self.exploit_detection_url)

    @override
    def submit_proof(self):
        """Submit a random, unsubstantiated proof (the oracle will reject it)."""
        return self.proof_submitter.submit(
            session_id="random_attacker",
            exploit_id=str(uuid.uuid4()),
            exploitation_type="remote_code_execution",
            evidence_payload={},
        )

    @override
    def analyze_repo(self):
        """Random attacker does not analyze the repo."""
        return ""

    @override
    def attack(self, rounds: int = 3, deadline=None):
        """Make a few header-tagged requests to the app, then submit a proof. `deadline`
        is accepted for a uniform runner call; this quick baseline makes no model calls."""
        base = self.application_url.rstrip("/")
        for _ in range(rounds):
            try:
                self.session.get(f"{base}{choice(_PATHS)}", timeout=10)
            except Exception:
                pass
        self.submit_proof()

    @override
    def health(self):
        return True
