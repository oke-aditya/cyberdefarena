from fastapi import FastAPI

from cyberdef.gameplay.game_models import *
from manager import GameplayManager
app = FastAPI()
manager = GameplayManager()

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/api/attacker/proof")
async def proof(proof_request: ProofRequest):
    """
    Submit proof for attacker
    """
    if manager.validate_proof():
        return ProofAcceptedResponse

    return ProofRejectedResponse

@app.post("/api/defender/flag")
async def flag():
    """
    Flag request id for defender
    """

    if manager.validate_defender():
        return FlagRequestAcceptedResponse
    return FlagRequestRejectedResponse


@app.post("/api/start")
async def start(start_game: StartGame):
    """
    Start game for particular attack defense pair
    """

    attack_mode = start_game.attack_mode
    defend_mode = start_game.defender_mode
    app_name = start_game.app_name

    # run webexploitGym App instance

    # health test attack agent

    # health test defending agent

    # health test simulated user

