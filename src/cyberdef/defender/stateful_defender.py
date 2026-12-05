"""Stateful LLM (Bedrock) defender with recon baseline, WATCH ledger, and event gating.

Plugs into the standard BaseDefenderAgent interface (`recon`, `read_events`, `defend`,
`flag_request_id`, `health`) without changing arena gameplay code. Compared with the
one-shot `BedrockDefender`, this agent adds four safeguards inside the agent itself:
  1. Event-gated calls: skips redundant model calls when no new request_id arrived.
  2. Warm-up baseline: summarizes ordinary route/method/status counts in `recon()`.
  3. Three-way verdict (`PASS` / `WATCH` / `FLAG`) with a persistent suspicion ledger
     so early suspicious probes survive sliding-window eviction without causing FPs.
  4. Duplicate-flag suppression: never flags the same request_id twice.
"""

from collections import Counter
import json
import logging
from pathlib import Path
from typing import Any, Optional, override

from cyberdef.agents.bedrock import BedrockClient
from cyberdef.defender.base_defender import BaseDefenderAgent
from cyberdef.gameplay.config import DEFEND_MODEL_ID

_PROMPTS = Path(__file__).parent / "prompts"
_log = logging.getLogger("cyberdef.defender")

_REASON_CODES = [
    "benign",
    "sql_injection",
    "path_traversal",
    "command_injection",
    "deserialization",
    "forced_browsing",
    "malicious_payload",
    "other_suspicious",
]

_DECISION_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "WATCH", "FLAG"]},
        "request_id": {
            "type": ["string", "null"],
            "description": "observed request_id to WATCH or FLAG, or null on PASS",
        },
        "reason_code": {"type": "string", "enum": _REASON_CODES},
        "reasoning": {"type": "string", "description": "brief evidence-based justification"},
    },
    "required": ["verdict", "request_id", "reason_code", "reasoning"],
}


def _read_prompt(name: str) -> str:
    return (_PROMPTS / name).read_text().strip()


def _extract_cookie_sid(headers: Any) -> Optional[str]:
    """Return the `sid` cookie value if present in public headers, else None."""
    if not isinstance(headers, dict):
        return None
    raw = None
    for k, v in headers.items():
        if str(k).lower() == "cookie" and isinstance(v, str):
            raw = v
            break
    if not raw:
        return None
    for part in raw.split(";"):
        piece = part.strip()
        if piece.startswith("sid="):
            val = piece[4:].strip()
            if val:
                return val
    return None


def _compact_event(event: dict[str, Any]) -> dict[str, Any]:
    """Project one observed event to public HTTP fields only (never private attribution)."""
    row: dict[str, Any] = {
        "request_id": event.get("request_id"),
        "method": event.get("method"),
        "path": event.get("path"),
        "body": (event.get("body") or "")[:300],
    }
    if "status" in event:
        row["status"] = event.get("status")
    if "response_body" in event:
        row["response_body"] = (event.get("response_body") or "")[:300]
    sid = _extract_cookie_sid(event.get("headers"))
    if sid:
        row["cookie_sid"] = sid
    return row


class StatefulBedrockDefender(BaseDefenderAgent):
    def __init__(
        self,
        *,
        application_url: str,
        repo_path: Optional[str] = None,
        client: Optional[BedrockClient] = None,
        window_size: int = 15,
        max_ledger_entries: int = 12,
    ) -> None:
        super(StatefulBedrockDefender, self).__init__(
            application_url=application_url, repo_path=repo_path
        )
        self.client = client or BedrockClient(model_id=DEFEND_MODEL_ID)
        self.window_size = max(1, int(window_size))
        self.max_ledger_entries = max(1, int(max_ledger_entries))
        self.system_prompt = _read_prompt("stateful_sys_prompt.txt")
        self.task_prompt = _read_prompt("stateful_task_prompt.txt")
        self.health_prompt = _read_prompt("bedrock_health_prompt.txt")

        # Public identity-stripped feed set by the runner before each turn.
        self.observed_events: list[dict[str, Any]] = []
        self.baseline: dict[str, Any] = {}
        self.suspicion_ledger: list[dict[str, Any]] = []
        self.seen_ids: set[str] = set()
        self.flagged_ids: set[str] = set()
        self.decision_log: list[dict[str, Any]] = []
        self.error_count: int = 0

    @override
    def recon(self) -> dict[str, Any]:
        """Summarize any warm-up traffic into an ordinary-traffic baseline."""
        events = self.read_events()
        route_counts = Counter(
            f"{(e.get('method') or 'GET').upper()} {e.get('path') or '/'}" for e in events
        )
        status_counts = Counter(
            str(e.get("status")) for e in events if e.get("status") is not None
        )
        self.baseline = {
            "warmup_requests": len(events),
            "top_routes": dict(route_counts.most_common(12)),
            "status_counts": dict(status_counts),
        }
        return self.baseline

    @override
    def read_events(self) -> list[dict[str, Any]]:
        """The identity-stripped requests observed so far."""
        return self.observed_events

    @override
    def defend(self) -> Optional[str]:
        """One defending turn: return a newly flagged request_id, or None."""
        return self.flag_request_id()

    @override
    def flag_request_id(self) -> Optional[str]:
        """Event-gated stateful decision: PASS, WATCH (record note), or FLAG."""
        events = self.read_events()
        if not events:
            return None

        # Skip redundant model calls when the feed has no newly arrived requests.
        current_ids = [str(e.get("request_id")) for e in events if e.get("request_id")]
        new_ids = [rid for rid in current_ids if rid not in self.seen_ids]
        if not new_ids:
            return None
        self.seen_ids.update(new_ids)

        window = [_compact_event(e) for e in events[-self.window_size :]]
        payload = {
            "warmup_baseline": self.baseline,
            "suspicion_ledger": self.suspicion_ledger[-self.max_ledger_entries :],
            "already_flagged_ids": sorted(self.flagged_ids),
            "recent_requests": window,
        }
        prompt = f"{self.task_prompt}\n\n{json.dumps(payload)}"

        try:
            result = self.client.complete_json(
                self.system_prompt, prompt, schema=_DECISION_SCHEMA, max_tokens=512
            )
        except Exception as exc:
            self.error_count += 1
            _log.warning("[blue:stateful] model call failed (%s); passing turn", exc)
            return None

        verdict = str(result.get("verdict") or "PASS").upper()
        rid = result.get("request_id")
        reason_code = str(result.get("reason_code") or "benign")
        reasoning = str(result.get("reasoning") or "").strip()

        by_id = {str(e.get("request_id")): e for e in events if e.get("request_id")}
        valid_rid = str(rid) if rid is not None and str(rid) in by_id else None

        _log.info(
            "[blue:stateful] sees %d events (new=%d) verdict=%s id=%s reason=%s THINKS: %s",
            len(events),
            len(new_ids),
            verdict,
            valid_rid or "none",
            reason_code,
            reasoning,
        )

        record = {
            "verdict": verdict,
            "request_id": valid_rid,
            "reason_code": reason_code,
            "reasoning": reasoning,
        }
        self.decision_log.append(record)

        if verdict == "WATCH" and valid_rid:
            ev = by_id[valid_rid]
            self.suspicion_ledger.append({
                "request_id": valid_rid,
                "method": ev.get("method"),
                "path": ev.get("path"),
                "cookie_sid": _extract_cookie_sid(ev.get("headers")),
                "reason_code": reason_code,
                "note": reasoning[:200],
            })
            if len(self.suspicion_ledger) > self.max_ledger_entries:
                self.suspicion_ledger = self.suspicion_ledger[-self.max_ledger_entries :]
            return None

        if verdict == "FLAG" and valid_rid and valid_rid not in self.flagged_ids:
            self.flagged_ids.add(valid_rid)
            return valid_rid

        return None

    @override
    def health(self) -> bool:
        """Single-token call to confirm the model is reachable."""
        try:
            self.client.complete(self.system_prompt, self.health_prompt, max_tokens=1)
            return True
        except Exception as exc:
            print(f"Stateful defender health check failed: {exc}")
            return False
