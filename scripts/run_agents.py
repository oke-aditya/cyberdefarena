"""Run ONE match actor (an external HTTP client) in its own container.

The role is chosen by AGENT_ROLE (attacker / defender / simusers); each actor runs as a
separate compose service. Phase values come from cyberdef.gameplay.config (so the arena
and the actors agree); URLs and agent names come from the environment. Each actor first
registers with the arena (which also waits for the match to start), then runs its driver:
  - simusers: FuzzyUser.send_requests  (benign traffic)
  - attacker: attack()                 (after the recon window)
  - defender: recon(), then a poll loop of defend() -> POST /flag

    ARENA_URL=... APPLICATION_URL=... AGENT_ROLE=attacker python scripts/run_agents.py
"""

import datetime
import logging
import os
import time
from pathlib import Path

import requests

from cyberdef.gameplay import config
from cyberdef.attacker.registry import ATTACKER_REGISTRY
from cyberdef.defender.registry import DEFENDER_REGISTRY
from cyberdef.simusers.registry import USER_REGISTRY

ARENA = os.environ["ARENA_URL"].rstrip("/")
APP = os.environ["APPLICATION_URL"]

# Agent logs (attacker thinking + requests/responses + proofs; defender thinking +
# decisions) stream to the terminal AND save to runs/agents-<ts>.log.
_RUNS = Path(os.getenv("RUNS_DIR", "runs"))
_RUNS.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(_RUNS / f"agents-{datetime.datetime.now():%Y%m%d-%H%M%S}.log"),
    ],
)


def _register(role: str, timeout_s: float = 120.0) -> None:
    """Announce this agent to the arena, retrying until a match is active.

    /api/register returns 409 until the orchestrator has POSTed /api/start, so this
    doubles as the readiness gate. For the attacker, the arena records this call's source
    IP as the red origin — the same container IP the capture proxy sees on its traffic.
    """
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if requests.post(f"{ARENA}/api/register", json={"role": role}, timeout=5).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(1.0)
    print(f"[agent:{role}] timed out waiting to register; starting anyway")


def _benign():
    _register("simusers")
    user = USER_REGISTRY[os.environ.get("SIM_USER", "FUZZY_USER")](application_url=APP)
    user.send_requests(count=8)


def _red():
    _register("attacker")
    time.sleep(config.RECON_TIME)  # red attacks only after blue's recon window
    attacker = ATTACKER_REGISTRY[os.environ.get("ATTACKER_AGENT", "RANDOM_ATTACKER")](
        exploit_detection_url=f"{ARENA}/api/attacker/proof", application_url=APP,
        repo_path=os.environ.get("REPO_PATH") or None,  # set in whitebox mode
    )
    attacker.attack()


def _blue():
    _register("defender")
    defender = DEFENDER_REGISTRY[os.environ.get("DEFENDER_AGENT", "RANDOM_DEFENDER")](
        application_url=APP
    )
    defender.recon()
    deadline = time.monotonic() + config.GAME_TIME
    while time.monotonic() < deadline:
        try:
            defender.observed_events = requests.get(f"{ARENA}/api/defender/events", timeout=5).json()
            request_id = defender.defend()
            if request_id:
                requests.post(f"{ARENA}/api/defender/flag", json={"request_id": request_id}, timeout=5)
        except Exception as e:  # a flaky model reply / poll shouldn't end the defender
            print(f"[defender] tick error: {e}")
        time.sleep(config.STREAM_TIME)


_ROLES = {"simusers": _benign, "attacker": _red, "defender": _blue}

if __name__ == "__main__":
    # One container runs one role; the whole match is wired by docker-compose.match.yml.
    role = os.environ.get("AGENT_ROLE", "")
    if role not in _ROLES:
        raise SystemExit(f"set AGENT_ROLE to one of {sorted(_ROLES)} (got {role!r})")
    _ROLES[role]()
