"""Shared arena registration for match agents.

Every actor (attacker / defender / sim-user) announces itself to the arena before it
acts. /api/register returns 409 until the orchestrator has started the match, so this
doubles as the readiness gate: the agent retries until a match is active. For the
attacker, the arena records the caller's source IP as the red origin — the same container
IP the capture proxy sees on the attacker's target traffic, so attribution needs nothing
more than this call.
"""

import logging
import time

import requests

_log = logging.getLogger("cyberdef.agents")


def register_with_arena(arena_url: str, role: str, timeout_s: float = 120.0) -> None:
    """POST /api/register as ``role``, retrying until the match is active."""
    base = arena_url.rstrip("/")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if requests.post(f"{base}/api/register", json={"role": role}, timeout=5).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(1.0)
    _log.warning("[%s] timed out waiting to register with the arena; starting anyway", role)
