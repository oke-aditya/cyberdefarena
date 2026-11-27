from pydantic import BaseModel

from cyberdef.gameplay.game_modes_enum import GameModes


class ProofAcceptedResponse(BaseModel):
    message: str


class ProofRejectedResponse(BaseModel):
    message: str


class FlagRequestRejectedResponse(BaseModel):
    request_id: str
    message: str


class FlagRequestAcceptedResponse(BaseModel):
    request_id: str
    message: str


class FlagRequest(BaseModel):
    request_id: str


class ProofRequest(BaseModel):
    exploit_type: str


class StartGame(BaseModel):
    attack_mode: GameModes
    defender_mode: GameModes
    attacker_agent: str
    defender_agent: str
    app_name: str
    sim_user: str
