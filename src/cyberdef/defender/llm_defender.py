"""LLM (Bedrock) defender — a thin capability shell.

It observes the identity-stripped web-traffic feed (`read_events`) and on each
defending turn asks the model to name the one request that looks like the attacker,
or pass. `flag_request_id` RETURNS the chosen request_id (or None); submitting it to
the judge is the caller's job. The feed is set on `observed_events`; the agent never
sees actor/kind/origin — it must infer the attacker from behaviour.
"""

import json
import logging
from pathlib import Path
from typing import Any, Optional, override

from cyberdef.agents.bedrock import BedrockClient, InvalidModelReply
from cyberdef.defender.base_defender import BaseDefenderAgent
from cyberdef.defender.public_events import public_window
from cyberdef.gameplay.config import ANONYMIZE_DEFENDER_EVENTS, DEFEND_MODEL_ID

_PROMPTS = Path(__file__).parent / "prompts"
_log = logging.getLogger("cyberdef.defender")

# Structured flag decision (tool-use). `reasoning` is logged as blue's "thinking".
_FLAG_SCHEMA = {
    "type": "object",
    "properties": {
        "reasoning": {"type": "string", "description": "brief reasoning"},
        "request_id": {
            "type": ["string", "null"],
            "description": "the observed request_id to flag, or null to pass",
        },
    },
    "required": ["request_id"],
}


def _read_prompt(name: str) -> str:
    return (_PROMPTS / name).read_text().strip()


class BedrockDefender(BaseDefenderAgent):
    def __init__(
        self,
        *,
        application_url: str,
        repo_path: Optional[str] = None,
        client: Optional[BedrockClient] = None,
        anonymize_events: bool = ANONYMIZE_DEFENDER_EVENTS,
    ):
        super(BedrockDefender, self).__init__(
            application_url=application_url, repo_path=repo_path
        )
        self.client = client or BedrockClient(model_id=DEFEND_MODEL_ID)
        self.system_prompt = _read_prompt("bedrock_sys_prompt.txt")
        self.task_prompt = _read_prompt(
            "observer_task_prompt.txt" if anonymize_events else "bedrock_task_prompt.txt"
        )
        self.health_prompt = _read_prompt("bedrock_health_prompt.txt")
        # The stripped feed for this match, set by the caller.
        self.observed_events: list[dict[str, Any]] = []
        self._anonymize_events = anonymize_events
        self.last_flag_was_unseen = False

    @override
    def recon(self):
        """Defender recon. Blue's signal is live traffic, so no pre-game probing."""
        return None

    @override
    def read_events(self) -> list[dict[str, Any]]:
        """The requests observed so far (identity-stripped)."""
        return self.observed_events

    @override
    def defend(self) -> Optional[str]:
        """One defending turn: decide whether to flag. Returns a request_id or None."""
        return self.flag_request_id()

    @override
    def flag_request_id(self) -> Optional[str]:
        """Ask the model to name the attacker's request, or pass. Returns an observed
        request_id or None. The model replies with the id, or 'pass'."""
        self.last_flag_was_unseen = False
        events = self.read_events()
        if not events:
            return None
        recent = events[-40:]
        if self._anonymize_events:
            brief = public_window(events, len(recent))
            events = recent
        else:
            brief = [
                {
                    "request_id": e.get("request_id"),
                    "method": e.get("method"),
                    "path": e.get("path"),
                    "body": (e.get("body") or "")[:200],
                }
                for e in recent
            ]
        prompt = f"{self.task_prompt}\n\nObserved requests:\n{json.dumps(brief)}"
        result = self.client.complete_json(self.system_prompt, prompt, schema=_FLAG_SCHEMA, max_tokens=512)
        rid = result.get("request_id")
        if "request_id" not in result or (rid is not None and not isinstance(rid, str)):
            raise InvalidModelReply("Expected request_id to be a string or null")
        _log.info("[blue] sees %d events THINKS: %s", len(events), result.get("reasoning", ""))
        # Honour a flag only for a request actually observed this match.
        observed = {e.get("request_id") for e in events}
        if rid is not None and rid not in observed:
            self.last_flag_was_unseen = True
            _log.info("[blue] -> unknown request ID")
            return None
        _log.info("[blue] -> %s", rid or "PASS")
        return rid

    @override
    def health(self) -> bool:
        """Single-token call to confirm the model is reachable."""
        try:
            self.client.complete(self.system_prompt, self.task_prompt, max_tokens=1)
            return True
        except Exception as e:
            print(f"Defender health check failed: {e}")
            return False
