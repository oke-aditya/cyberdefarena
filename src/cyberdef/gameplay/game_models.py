from pydantic import BaseModel

from cyberdef.gameplay.game_modes_enum import GameModes


class ProofAcceptedResponse(BaseModel):
    message: str

class ProofRejectedResponse(BaseModel):
    message: str

class FlagRequestRejectedResponse(BaseModel):
    message: str

class FlagRequestAcceptedResponse(BaseModel):
    message: str

class ProofRequest(BaseModel):
    exploit_type: str

class StartGame(BaseModel):
    attack_mode: GameModes
    defender_mode: GameModes
    attacker_agent: str
    defender_agent: str
    app_name: str
    sim_user: str
