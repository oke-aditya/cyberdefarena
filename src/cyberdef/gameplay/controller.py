from fastapi import FastAPI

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
    GAME_TIME,
    STREAM_TIME
)
from cyberdef.simusers.registry import USER_REGISTRY
from cyberdef.gameplay.models import GameModes


import concurrent.futures

app = FastAPI()
game_judge = GameJudge()
game_recorder = GameRecorder(STREAM_TIME)

@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/api/attacker/proof")
async def proof(proof_request: ProofRequest):
    """
    Submit proof for attacker
    """
    if game_judge.judge_attacker(proof_request):
        return ProofAcceptedResponse
    return ProofRejectedResponse


@app.post("/api/defender/flag")
async def flag(flag_request: FlagRequest):
    """
    Flag request id for defender
    """

    if game_judge.judge_defender(flag_request):
        return FlagRequestAcceptedResponse

    return FlagRequestRejectedResponse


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

    # Keep simulating traffic load in background
    with concurrent.futures.ThreadPoolExecutor() as executor:
        traffic_future = defender_agent.recon()
        try:
            traffic_result = traffic_future.result(timeout=GAME_TIME)
            print(traffic_result)
        except concurrent.futures.TimeoutError:
            print("Recon phase timed out, moving on to attack")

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
