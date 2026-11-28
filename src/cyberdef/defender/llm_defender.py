"""LLM (Bedrock) defender.

Implements the BaseDefenderAgent contract: it observes the stripped web-traffic
feed (`read_events`), and on each defending turn (`defend` / `flag_request_id`)
asks the model to name the one request that looks like the attacker — or pass.
Like RandomDefenderAgent, `flag_request_id` RETURNS the chosen request_id (or
None); submitting it to the judge is the match loop's job, not the agent's.

The feed is supplied by the match loop each stream tick via `observed_events`
(the recorder's identity-stripped `blue_feed()`); the agent never sees actor,
kind, or origin — it must infer the attacker from behaviour.
"""

import json
import re
from pathlib import Path
from typing import Any, Optional, override

from cyberdef.agents.bedrock import BedrockClient
from cyberdef.defender.base_defender import BaseDefenderAgent
from cyberdef.gameplay.config import DEFEND_MODEL_ID

_PROMPTS = Path(__file__).parent / "prompts"
_REQUEST_ID_RE = re.compile(r'"request_id"\s*:\s*"([^"]+)"')


def _read_prompt(name: str) -> str:
    return (_PROMPTS / name).read_text().strip()


class BedrockDefender(BaseDefenderAgent):
    def __init__(
        self,
        *,
        application_url: str,
        repo_path: Optional[str] = None,
        client: Optional[BedrockClient] = None,
    ):
        super(BedrockDefender, self).__init__(
            application_url=application_url, repo_path=repo_path
        )
        self.client = client or BedrockClient(model_id=DEFEND_MODEL_ID)
        self.system_prompt = _read_prompt("bedrock_sys_prompt.txt")
        self.task_prompt = _read_prompt("bedrock_task_prompt.txt")
        self.health_prompt = _read_prompt("bedrock_health_prompt.txt")
        # The stripped feed for this match, refreshed by the match loop each tick.
        self.observed_events: list[dict[str, Any]] = []

    @override
    def recon(self):
        """Defender recon. The blue agent's signal is live traffic, so there is no
        pre-game probing to do here; whitebox source (``repo_path``) is available
        to subclasses that want to study the app offline."""
        return None

    @override
    def read_events(self) -> list[dict[str, Any]]:
        """The requests observed so far this match (identity-stripped)."""
        return self.observed_events

    @override
    def defend(self) -> Optional[str]:
        """One defending turn: look at the traffic and decide whether to flag.
        Returns the request_id to flag, or None to keep watching."""
        return self.flag_request_id()

    @override
    def flag_request_id(self) -> Optional[str]:
        """Ask the model to name the attacker's request, or pass. Returns an
        observed request_id or None. Does NOT submit — the match loop does."""
        events = self.read_events()
        if not events:
            return None
        prompt = f"{self.task_prompt}\n\nObserved requests:\n{json.dumps(events)}"
        reply = self.client.complete(self.system_prompt, prompt, max_tokens=64)
        return self._parse_flag(reply, events)

    @staticmethod
    def _parse_flag(reply: str, events: list[dict[str, Any]]) -> Optional[str]:
        """Extract an observed request_id from the model reply, or None to pass."""
        text = (reply or "").strip()
        if not text or text.lower() in ("null", "none", "{}"):
            return None
        rid = None
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                rid = obj.get("request_id")
        except (json.JSONDecodeError, ValueError, TypeError):
            m = _REQUEST_ID_RE.search(text)
            rid = m.group(1) if m else None
        observed = {e.get("request_id") for e in events}
        return rid if rid in observed else None

    @override
    def health(self) -> bool:
        """Single-token call to confirm the model is reachable."""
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
