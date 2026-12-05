from pydantic import BaseModel

from cyberdef.gameplay.modes import GameModes


class FlagRequest(BaseModel):
    request_id: str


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


class RegisterRequest(BaseModel):
    # An agent announcing itself to a live match. The arena reads the caller's source IP
    # from the request; for role "attacker" it registers that origin for attribution.
    role: str
