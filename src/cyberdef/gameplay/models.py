from typing import Literal

from pydantic import BaseModel, Field

from cyberdef.gameplay.modes import GameModes


class FlagRequest(BaseModel):
    request_id: str


class DefenderTurn(BaseModel):
    outcome: Literal["pass", "no_events", "invalid_id", "timeout", "provider_error", "transport_error", "configuration_error"]


class WorkerReport(BaseModel):
    status: Literal["completed", "failed"]
    turns: int | None = Field(default=None, strict=True, ge=0)
    stopped: Literal["deadline"] | None = None
    error: str | None = Field(default=None, max_length=128)

    def activity(self) -> dict:
        result = self.model_dump(exclude_none=True)
        if self.status == "completed" and self.turns == 0:
            result["status"] = "zero_turns"
        return result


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
