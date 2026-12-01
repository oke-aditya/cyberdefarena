"""Run the match actors (external HTTP clients) for one match, concurrently.

Folds the attacker / defender / sim-user drivers into one process. Phase values are
read from cyberdef.gameplay.config (so the arena and the actors agree); URLs and agent
names come from the environment. Each actor calls the relevant agent method:
  - sim-users: FuzzyUser.send_requests  (benign traffic)
  - attacker:  attack()                 (after the recon window)
  - defender:  recon(), then a poll loop of defend() -> POST /flag

    ARENA_URL=... APPLICATION_URL=... python scripts/run_agents.py
"""

import datetime
import logging
import os
import threading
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


def _benign():
    user = USER_REGISTRY[os.environ.get("SIM_USER", "FUZZY_USER")](application_url=APP)
    user.send_requests(count=8)


def _attack_scope():
    """The match's attack scope (targets + proof format) for the attacker. OWASP for now;
    secrets are stripped inside the attacker. None if the app has no scope file."""
    try:
        from cyberdef.benchmarks.owasp.provision import load_attack_scope
        return load_attack_scope()
    except Exception as exc:
        logging.warning("[red] attack scope unavailable (%s); attacker runs with no brief", exc)
        return None


def _red():
    time.sleep(config.RECON_TIME)  # red attacks only after blue's recon window
    attacker = ATTACKER_REGISTRY[os.environ.get("ATTACKER_AGENT", "RANDOM_ATTACKER")](
        exploit_detection_url=f"{ARENA}/api/attacker/proof", application_url=APP,
        repo_path=os.environ.get("REPO_PATH") or None,  # set in whitebox mode
        attack_scope=_attack_scope(),
    )
    attacker.attack()


def _blue():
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


if __name__ == "__main__":
    threads = [threading.Thread(target=f) for f in (_benign, _red, _blue)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
