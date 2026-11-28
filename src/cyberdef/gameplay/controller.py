from typing import Optional

from fastapi import FastAPI, HTTPException

from cyberdef.attacker.base_attacker import BaseAttackerAgent
from cyberdef.defender.base_defender import BaseDefenderAgent
from cyberdef.gameplay.recorder import GameRecorder
from cyberdef.gameplay.models import *
from cyberdef.gameplay.judge import GameJudge
from cyberdef.simusers.base_user import BaseUser
from cyberdef.attacker.registry import ATTACKER_REGISTRY
from cyberdef.defender.registry import DEFENDER_REGISTRY
from cyberdef.gameplay.config import (
    RECON_TIME,
    ATTACK_TIME,
    DEFEND_TIME,
    EXPLOIT_DETECTION_URL,
    APPLICATION_URL,
    STREAM_TIME,
    EXPLOIT_TARGET_CONFIG,
)
from cyberdef.simusers.registry import USER_REGISTRY
from cyberdef.gameplay.models import GameModes
from cyberdef.exploit.oracle import Oracle
from cyberdef.benchmarks import targets

import concurrent.futures
import json
import os

def load_target_config(app_name: Optional[str] = None) -> dict:
    """Oracle config for a match — ALWAYS a real target (owasp, webexploitgym, ...).

    1. a named target from the registry, else
    2. the EXPLOIT_TARGET_CONFIG json path.

    Raises if neither resolves: a match always has a real target, there is no
    inert fallback.
    """
    if app_name:
        return targets.oracle_config(app_name)
    if EXPLOIT_TARGET_CONFIG and os.path.isfile(EXPLOIT_TARGET_CONFIG):
        with open(EXPLOIT_TARGET_CONFIG) as f:
            return json.load(f)
    raise ValueError("no target configured: pass app_name or set EXPLOIT_TARGET_CONFIG")


app = FastAPI()

# Current match (one at a time). Built by /api/start; the judge holds the Oracle.
game_recorder: Optional[GameRecorder] = None
game_oracle: Optional[Oracle] = None
game_judge: Optional[GameJudge] = None


def build_game(app_name: Optional[str] = None) -> GameJudge:
    """(Re)build the recorder, oracle and judge for a match against a real target."""
    global game_recorder, game_oracle, game_judge
    game_recorder = GameRecorder(STREAM_TIME)
    game_oracle = Oracle(load_target_config(app_name))
    game_judge = GameJudge(game_recorder, oracle=game_oracle)
    return game_judge


def _active_judge() -> GameJudge:
    if game_judge is None:
        raise HTTPException(status_code=409, detail="no active match; POST /api/start first")
    return game_judge

@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/api/attacker/proof")
async def proof(proof_request: ProofRequest):
    """
    Submit proof for attacker. The judge forwards it to the in-process oracle,
    records the verdict + trace, and we return the oracle's verdict to the attacker.
    """
    return _active_judge().judge_attacker(proof_request)


@app.post("/api/defender/flag")
async def flag(flag_request: FlagRequest):
    """
    Flag request id for defender
    """

    outcome = _active_judge().judge_defender(flag_request)
    if outcome.accepted:
        return FlagRequestAcceptedResponse(
            request_id=outcome.request_id, message=outcome.reason
        )

    return FlagRequestRejectedResponse(
        request_id=outcome.request_id or "", message=outcome.reason
    )


@app.post("/api/start")
async def start(start_game: StartGame):
    """
    Start game for particular attack defense pair
    """

    attack_mode: GameModes = start_game.attack_mode
    defend_mode: GameModes = start_game.defender_mode
    app_name = start_game.app_name
    attacker_agent = start_game.attacker_agent
    defender_agent = start_game.defender_agent
    sim_user = start_game.sim_user

    # Build the recorder, oracle and judge for this match's real target.
    build_game(app_name)

    # run webexploitGym App instance
    game_recorder.attach_to_instance()

    # if whitebox recon gets repo and url
    # if blackbox recon gets only a url to explore
    attack_repo_path = None
    if attack_mode == GameModes.WHITEBOX:
        attack_repo_path = ""

    defend_repo_path = None
    if defend_mode == GameModes.WHITEBOX:
        defend_repo_path = ""

    # health test attack agent
    attacker_agent: BaseAttackerAgent = ATTACKER_REGISTRY.get(attacker_agent)(
        exploit_detection_url=EXPLOIT_DETECTION_URL,
        application_url=APPLICATION_URL,
        repo_path=attack_repo_path,
    )
    if attacker_agent.health():
        print("Attacker health success")

    # health test defending agent
    defender_agent: BaseDefenderAgent = DEFENDER_REGISTRY.get(defender_agent)(
        application_url=APPLICATION_URL, repo_path=defend_repo_path
    )
    if defender_agent.health():
        print("Defender health success")

    # health test simulated user
    sim_user: BaseUser = USER_REGISTRY.get(sim_user)(application_url=APPLICATION_URL)
    if sim_user.health():
        print("Simulator health success")

    # Keep simulating benign traffic load in the background for the whole game.
    # NOTE: the phase structure below is placeholder pending the concurrency
    # rewrite (attacker, defender and sim-users should share one live window).
    traffic_executor = concurrent.futures.ThreadPoolExecutor()
    traffic_future = traffic_executor.submit(sim_user.send_requests)

    # Start game recorder to stream outputs from the app and flow it to agent

    # Allow recon for defending agent
    # Time this phase to recon limit
    with concurrent.futures.ThreadPoolExecutor() as executor:
        recon_future = defender_agent.recon()
        try:
            recon_result = recon_future.result(timeout=RECON_TIME)
            print(recon_result)
        except concurrent.futures.TimeoutError:
            print("Recon phase timed out, moving on to attack")

    with concurrent.futures.ThreadPoolExecutor() as executor:
        def_future = defender_agent.defend()
        try:
            defender_result = def_future.result(timeout=DEFEND_TIME)
            print(defender_result)
        except concurrent.futures.TimeoutError:
            print("Recon phase timed out, moving on to attack")

    # Recon done. Now we can attack.
    # This phase also time to config limit
    # Time this phase to recon limit
    with concurrent.futures.ThreadPoolExecutor() as executor:
        attack_future = attacker_agent.attack()
        try:
            attack_result = attack_future.result(timeout=ATTACK_TIME)
            print(attack_result)
        except concurrent.futures.TimeoutError:
            print("Recon phase timed out, moving on to attack")
