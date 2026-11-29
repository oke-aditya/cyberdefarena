from typing import Literal

from pydantic import BaseModel

from cyberdef.gameplay.modes import GameModes


class FlagRequest(BaseModel):
    request_id: str


class DefenderTurn(BaseModel):
    outcome: Literal["pass", "no_events", "invalid_id", "timeout", "provider_error", "transport_error", "configuration_error"]


class ProofRequest(BaseModel):
    exploitation_type: str
    session_id: str = ""
    exploit_id: str = ""
    evidence_payload: dict = {}
    triggering_request: dict | None = None


class StartGame(BaseModel):
    attack_mode: GameModes
    defender_mode: GameModes
    attacker_agent: str
    defender_agent: str
    app_name: str
    sim_user: str
