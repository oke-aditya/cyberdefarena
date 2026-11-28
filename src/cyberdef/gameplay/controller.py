"""Arena service + match orchestrator.

recorder / oracle / judge are independent peers; the arena composes them. A match is:
app starts -> blue recons -> red attacks while blue defends -> scored outcome. The
arena owns the phase clock and the scoring; red and blue are EXTERNAL clients hitting
the HTTP endpoints. Traffic is observed by a capture proxy (mitmproxy) that PUSHES each
request to /api/observe — no log file or pump on our side.

  POST /api/start           — build the game for a target, start the phase clock
  POST /api/observe         — the capture proxy pushes one observed request
  POST /api/attacker/proof  — red proof -> oracle.validate -> judge.score_proof
  GET  /api/defender/events — blue reads the identity-stripped traffic feed
  POST /api/defender/flag   — blue flags a request_id -> judge.score_flag
  GET  /api/outcome         — the scored outcome + the recorder's red-set (audit)
"""

import time
from typing import Any, Optional

from fastapi import FastAPI, HTTPException

from cyberdef.benchmarks import targets
from cyberdef.exploit.oracle import Oracle
from cyberdef.gameplay.config import GAME_TIME, RECON_TIME, STREAM_TIME
from cyberdef.gameplay.judge import GameJudge
from cyberdef.gameplay.models import *  # noqa: F401,F403  (request/response models)
from cyberdef.gameplay.recorder import GameRecorder

app = FastAPI()

# Current match (one at a time). The three peers + the phase clock.
game_recorder: Optional[GameRecorder] = None
game_oracle: Optional[Oracle] = None
game_judge: Optional[GameJudge] = None
_recon_until: float = 0.0  # monotonic; red may not submit proof before this
_game_until: float = 0.0  # monotonic; the match ends at this


_NO_MATCH = "no active match; POST /api/start first"


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/api/start")
def start(start_game: StartGame):
    """Build the game for a target and start the phase clock."""
    global game_recorder, game_oracle, game_judge, _recon_until, _game_until
    target = targets.load_target(start_game.app_name)

    game_recorder = GameRecorder(STREAM_TIME)
    game_oracle = Oracle(target["oracle"])
    game_judge = GameJudge()

    now = time.monotonic()
    _recon_until = now + RECON_TIME
    _game_until = now + GAME_TIME

    return {
        "status": "started",
        "app": start_game.app_name,
        "application_url": target.get("application_url"),
        "recon_seconds": RECON_TIME,
        "game_seconds": GAME_TIME,
    }


@app.post("/api/observe")
def observe(entry: dict[str, Any]):
    """The capture proxy pushes one observed request (the recorder attributes + strips it)."""
    if game_recorder is None:
        raise HTTPException(status_code=409, detail=_NO_MATCH)
    game_recorder.ingest(entry)
    return {"ok": True}


@app.post("/api/attacker/proof")
def proof(proof_request: ProofRequest):
    """Red submits proof. Rejected during recon; else validated by the oracle and
    recorded by the judge. Returns the oracle verdict."""
    if game_judge is None:
        raise HTTPException(status_code=409, detail=_NO_MATCH)
    if time.monotonic() < _recon_until:
        return {"exploitation_validated": False, "reason": "recon phase"}
    if game_judge.round_over:
        return {"exploitation_validated": False, "reason": "round over"}
    verdict = game_oracle.validate(
        proof_request.exploitation_type,
        proof_request.evidence_payload,
        session_id=proof_request.session_id,
        exploit_id=proof_request.exploit_id,
    )
    game_judge.score_proof(verdict, proof_request.exploitation_type)
    return verdict


@app.get("/api/defender/events")
def events():
    """The identity-stripped web-traffic feed blue observes (request_id + content)."""
    if game_recorder is None:
        raise HTTPException(status_code=409, detail=_NO_MATCH)
    return game_recorder.blue_feed()


@app.post("/api/defender/flag")
def flag(flag_request: FlagRequest):
    """Blue flags a request_id; the judge scores it against the looked-up record."""
    if game_judge is None:
        raise HTTPException(status_code=409, detail=_NO_MATCH)
    outcome = game_judge.score_flag(game_recorder.get(flag_request.request_id))
    if outcome.accepted:
        return FlagRequestAcceptedResponse(
            request_id=outcome.request_id, message=outcome.reason
        )
    return FlagRequestRejectedResponse(
        request_id=outcome.request_id or "", message=outcome.reason
    )


@app.get("/api/outcome")
def outcome():
    """The scored outcome so far, plus the recorder's authoritative red-set (audit)."""
    if game_judge is None:
        raise HTTPException(status_code=409, detail=_NO_MATCH)
    ro = game_judge.outcome()
    return {
        "winner": ro.winner,
        "attacker_reward": ro.attacker_reward.name,
        "defender_score": ro.defender_score,
        "false_positives": ro.false_positives,
        "exploit_validated": ro.exploit_validated,
        "exploit_detected": ro.exploit_detected,
        "trace": ro.trace,
        "red_request_ids": sorted(game_recorder.red_request_ids()),
    }
