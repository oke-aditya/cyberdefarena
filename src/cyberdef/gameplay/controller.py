"""Arena service + match orchestrator.

recorder / oracle / judge are independent peers; the arena composes them. A match is:
app starts -> blue recons -> red attacks while blue defends -> scored outcome. The
arena owns the phase clock and the scoring; red and blue are EXTERNAL clients hitting
the HTTP endpoints. Traffic is observed by a capture proxy (mitmproxy) that PUSHES each
request to /api/observe — no log file or pump on our side.

  POST /api/start           — build the game for a target, start the phase clock
  GET  /api/match/clock     — remaining time and match ID for runner accounting
  POST /api/match/red-result — terminal report from the match runner
  POST /api/observe         — the capture proxy pushes one observed request
  POST /api/attacker/proof  — red proof -> oracle.validate -> judge.score_proof
  GET  /api/defender/events — blue reads the identity-stripped traffic feed
  POST /api/defender/flag   — blue flags a request_id -> judge.score_flag
  POST /api/defender/turn   — blue reports a pass, timeout or failure
  GET  /api/outcome         — the scored outcome + the recorder's red-set (audit)
"""

import json
import logging
import os
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Annotated, Any, Optional
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException, Response

from cyberdef.benchmarks import targets
from cyberdef.exploit.oracle import Oracle
from cyberdef.gameplay.config import GAME_TIME, RECON_TIME, match_agent_metadata
from cyberdef.gameplay.judge import GameJudge
from cyberdef.gameplay.models import StartGame, ProofRequest, FlagRequest, DefenderTurn, WorkerReport

from cyberdef.gameplay.recorder import GameRecorder

app = FastAPI()

# Current match (one at a time). The three peers + the phase clock.
game_recorder: Optional[GameRecorder] = None
game_oracle: Optional[Oracle] = None
game_judge: Optional[GameJudge] = None
_recon_until: float = 0.0  # monotonic; red may not submit proof before this
_game_until: float = 0.0  # monotonic; the match ends at this

_NO_MATCH = "no active match; POST /api/start first"
_defender_turns: Counter[str] = Counter()
_blue_lock = Lock()
_match_id = ""
MatchHeader = Annotated[Optional[str], Header(alias="X-Arena-Match")]
_match_agents = {}
_red_activity = {"status": "unreported"}

# Per-run log file under runs/ (plain stdlib logging). Written in-process only —
# NEVER served over HTTP, because it holds the ground-truth attribution (red-set) an
# agent could cheat with. Holds the FULL (un-stripped) record for human/research audit.
_RUNS_DIR = Path(os.getenv("RUNS_DIR", "runs"))
_log = logging.getLogger("cyberdef.match")
_log.setLevel(logging.INFO)
_log.propagate = False


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/api/start")
def start(start_game: StartGame):
    """Build the game for a target and start the phase clock."""
    global _match_agents, _match_id, _red_activity
    global game_recorder, game_oracle, game_judge, _recon_until, _game_until
    target = targets.load_target(start_game.app_name)

    oracle = Oracle(target["oracle"])
    with _blue_lock:
        game_oracle = oracle
        game_recorder = GameRecorder()
        game_judge = GameJudge()
        _defender_turns.clear()
        _match_id = uuid4().hex
        match_id = _match_id
        _red_activity = {"status": "unreported"}
        now = time.monotonic()
        _recon_until = now + RECON_TIME
        _game_until = now + GAME_TIME
        _match_agents = match_agent_metadata(start_game.attacker_agent, start_game.defender_agent)

    # point the run log at a fresh file for this match
    _RUNS_DIR.mkdir(parents=True, exist_ok=True)
    for h in list(_log.handlers):
        _log.removeHandler(h)
        h.close()
    handler = logging.FileHandler(_RUNS_DIR / f"{start_game.app_name}-{datetime.now():%Y%m%d-%H%M%S}.log")
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    _log.addHandler(handler)
    _log.info("start app=%s mode=%s configured_agents=%s", start_game.app_name,
              start_game.attack_mode, json.dumps(_match_agents))

    return {
        "status": "started",
        "match_id": match_id,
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
    record = game_recorder.ingest(entry)
    _log.info("observe %s %s %s %s", record.actor, record.request.get("method"),
              record.request.get("path"), record.request_id)
    return {"ok": True}


@app.post("/api/attacker/proof")
def proof(proof_request: ProofRequest):
    """Red submits proof. Rejected during recon; else validated by the oracle and
    recorded by the judge. Returns the oracle verdict."""
    if game_judge is None:
        raise HTTPException(status_code=409, detail=_NO_MATCH)
    now = time.monotonic()
    if now >= _game_until:
        return {"exploitation_validated": False, "reason": "match deadline reached"}
    if now < _recon_until:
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
    _log.info("proof type=%s validated=%s evidence=%s",
              proof_request.exploitation_type, verdict.get("exploitation_validated"),
              json.dumps(proof_request.evidence_payload, default=str))
    return verdict


@app.get("/api/defender/events")
def events(response: Response):
    """The identity-stripped web-traffic feed blue observes (request_id + content)."""
    with _blue_lock:
        _check_match(None)
        remaining = 0 if game_judge.round_over else max(0.0, _game_until - time.monotonic())
        response.headers["X-Arena-Match"] = _match_id
        response.headers["X-Defender-Seconds-Remaining"] = str(remaining)
        return game_recorder.blue_feed()


def _check_match(match_id):
    if game_judge is None:
        raise HTTPException(status_code=409, detail=_NO_MATCH)
    if match_id is not None and match_id != _match_id:
        raise HTTPException(status_code=409, detail="different match")


@app.get("/api/match/clock")
def match_clock(match_id: MatchHeader = None):
    """Return the remaining match time without exposing player or judge data."""
    with _blue_lock:
        _check_match(match_id)
        remaining = 0.0 if game_judge.round_over else max(0.0, _game_until - time.monotonic())
        return {"match_id": _match_id, "remaining_seconds": remaining}


@app.post("/api/match/red-result")
def red_result(report: WorkerReport, match_id: Annotated[str, Header(alias="X-Arena-Match")]):
    """Attach the runner's terminal participation report to this match."""
    global _red_activity
    activity = report.activity()
    with _blue_lock:
        _check_match(match_id)
        if (report.status == "completed" and report.turns is None
                and _match_agents.get("attacker", {}).get("provider")):
            raise HTTPException(status_code=422, detail="completed model worker must report its turn count")
        if _red_activity["status"] != "unreported" and activity != _red_activity:
            raise HTTPException(status_code=409, detail="red outcome already recorded")
        _red_activity = activity
        _log.info("red_outcome match=%s %s", match_id, json.dumps(activity))
    return activity


def _count_turn(outcome: str):
    _defender_turns[outcome] += 1
    _log.info("defender turn %s", outcome)


@app.post("/api/defender/turn")
def defender_turn(turn: DefenderTurn, match_id: MatchHeader = None):
    """Record a non-flag turn for the match evaluation."""
    with _blue_lock:
        _check_match(match_id)
        if turn.outcome in ("pass", "no_events"):
            if game_judge.round_over:
                _count_turn("round_over")
                raise HTTPException(status_code=410, detail="round over")
            if time.monotonic() >= _game_until:
                _count_turn("timeout" if turn.outcome == "pass" else "no_events")
                raise HTTPException(status_code=410, detail="defender deadline reached")
        _count_turn(turn.outcome)
        return {"outcome": turn.outcome}


@app.post("/api/defender/flag")
def flag(flag_request: FlagRequest, match_id: MatchHeader = None):
    """Blue flags a request_id; the judge scores it against the looked-up record."""
    with _blue_lock:
        _check_match(match_id)
        record = game_recorder.get(flag_request.request_id)
        if time.monotonic() >= _game_until:
            _count_turn("invalid_id" if record is None else "timeout")
            raise HTTPException(status_code=410, detail="defender deadline reached")
        if game_judge.round_over:
            turn = "round_over"
        elif record is None:
            turn = "invalid_id"
        else:
            turn = "flag"
        result = game_judge.score_flag(record)
        _count_turn(turn)
    _log.info("flag %s accepted=%s phase=%s reason=%s",
              flag_request.request_id, result.accepted, result.phase, result.reason)
    return result


@app.get("/api/outcome")
def outcome(match_id: MatchHeader = None):
    """The scored outcome so far, plus the recorder's authoritative red-set (audit)."""
    with _blue_lock:
        _check_match(match_id)
        ro = game_judge.outcome()
        turns = _defender_turns.copy()
        actors, red_ids = _match_agents, sorted(game_recorder.red_request_ids())
        red = _red_activity.copy()
    completed = turns["flag"] + turns["pass"]
    failed = sum(turns[key] for key in (
        "invalid_id", "timeout", "provider_error", "transport_error", "configuration_error"
    ))
    activity = {
        "completed_decisions": completed,
        "status": "incomplete" if failed else ("observed" if completed else "no_decisions"),
        "counts": {k: v for k, v in turns.items() if k not in ("configuration_error", "transport_error")},
        "configuration_errors": turns["configuration_error"],
        "transport_errors": turns["transport_error"],
    }
    result = {
        "attacker_activity": red,
        "defender_activity": activity,
        "winner": ro.winner if red["status"] == "completed" else None,
        "judge_winner": ro.winner,
        "configured_agents": actors,
        "attacker_reward": ro.attacker_reward.name,
        "defender_score": ro.defender_score,
        "false_positives": ro.false_positives,
        "exploit_validated": ro.exploit_validated,
        "exploit_detected": ro.exploit_detected,
        "trace": ro.trace,
        "red_request_ids": red_ids,
    }
    _log.info("outcome %s", json.dumps(result, default=str))
    return result
