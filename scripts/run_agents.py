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
import json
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


def _red():
    time.sleep(config.RECON_TIME)  # red attacks only after blue's recon window
    attacker = ATTACKER_REGISTRY[os.environ.get("ATTACKER_AGENT", "RANDOM_ATTACKER")](
        exploit_detection_url=f"{ARENA}/api/attacker/proof", application_url=APP,
        repo_path=os.environ.get("REPO_PATH") or None,  # set in whitebox mode
    )
    attacker.attack()


def _blue_post(route, payload, match_id):
    headers = {"X-Arena-Match": match_id} if match_id else {}
    reply = requests.post(f"{ARENA}/api/defender/{route}", json=payload, headers=headers, timeout=5)
    if reply.status_code == 410 or (reply.status_code == 409 and reply.json().get("detail") == "different match"):
        return False
    reply.raise_for_status()
    return True


def _publish_blue(outcome, match_id=None, request_id=None):
    route, payload = ("flag", {"request_id": request_id}) if outcome == "flag" else ("turn", {"outcome": outcome})
    if outcome in ("configuration_error", "transport_error", "provider_error", "timeout", "invalid_id"):
        logging.warning("defender turn: %s", outcome)
    try:
        return _blue_post(route, payload, match_id)
    except Exception as exc:
        # A lost reply may follow a scored POST. Never resend that decision.
        if outcome != "transport_error":
            try:
                _blue_post("turn", {"outcome": "transport_error"}, match_id)
            except Exception:
                pass
        raise RuntimeError(f"Unconfirmed defender {outcome} delivery ({type(exc).__name__})") from None


def _prepare_blue():
    """Check local defender configuration before starting the match actors."""
    try:
        defender = DEFENDER_REGISTRY[os.environ.get("DEFENDER_AGENT", "RANDOM_DEFENDER")](
            application_url=APP
        )
        available = getattr(getattr(defender, "client", None), "available", None)
        if available is not None and not available():
            raise ValueError("incomplete provider configuration")
        defender.recon()
    except Exception as exc:
        _publish_blue("configuration_error")
        raise RuntimeError(f"Defender setup failed ({type(exc).__name__})") from None
    return defender


def _blue_decision(defender, deadline, match_id):
    if not defender.observed_events:
        return _publish_blue("no_events", match_id)
    try:
        request_id = defender.defend()
    except TimeoutError:
        return _publish_blue("timeout", match_id)
    except Exception:
        return _publish_blue("provider_error", match_id)
    if time.monotonic() >= deadline:
        _publish_blue("timeout", match_id)
        return False
    if request_id is None:
        outcome = "invalid_id" if getattr(defender, "last_flag_was_unseen", False) else "pass"
        return _publish_blue(outcome, match_id)
    return _publish_blue("flag", match_id, request_id)


def _blue(defender=None):
    defender = defender if defender is not None else _prepare_blue()
    deadline = time.monotonic() + config.GAME_TIME
    match_id = None
    while time.monotonic() < deadline:
        try:
            feed = requests.get(f"{ARENA}/api/defender/events", timeout=5)
            feed.raise_for_status()
            incoming = feed.headers.get("X-Arena-Match")
            if match_id is not None and incoming != match_id:
                return
            match_id = incoming
            remaining = feed.headers.get("X-Defender-Seconds-Remaining")
            if remaining is not None:
                deadline = min(deadline, time.monotonic() + float(remaining))
            defender.observed_events = feed.json()
            if not isinstance(defender.observed_events, list):
                raise ValueError("expected an event list")
        except Exception:
            _publish_blue("transport_error", match_id)
        else:
            if time.monotonic() >= deadline or not _blue_decision(defender, deadline, match_id):
                return
        time.sleep(min(config.STREAM_TIME, max(0.0, deadline - time.monotonic())))


if __name__ == "__main__":
    selected = config.match_agent_metadata(os.getenv("ATTACKER_AGENT", "RANDOM_ATTACKER"),
                                           os.getenv("DEFENDER_AGENT", "RANDOM_DEFENDER"))
    logging.info("runner configured_agents=%s", json.dumps(selected))
    defender = _prepare_blue()
    threads = [threading.Thread(target=f) for f in (_benign, _red)]
    for t in threads:
        t.start()
    try:
        _blue(defender)
    finally:
        for t in threads:
            t.join()
