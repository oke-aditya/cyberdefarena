#!/usr/bin/env bash
# Host ONE OWASP BenchmarkPython instance and run a match against it.
#
# Provisions a single testcase (single-route app), builds + runs it under docker,
# puts a mitmproxy capture sidecar in front, runs the arena on the host (so the
# in-process oracle can `docker exec` into the container), then fires a RANDOM match.
#
#   bash scripts/run_owasp_match.sh            # default testcase BenchmarkTest00001
#   TESTCASE=BenchmarkTest00008 bash scripts/run_owasp_match.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PY="$ROOT/.venv/bin/python"
export PYTHONPATH="$ROOT/src"

ARENA_URL="http://127.0.0.1:8000"
APP_URL="http://127.0.0.1:8300"     # actors hit mitmproxy
BACKEND="http://127.0.0.1:8080"     # owasp container's published port
TESTCASE="${TESTCASE:-BenchmarkTest00001}"   # one instance (pathtraver)
STAGE="${STAGE:-/tmp/owasp_stage}"
COMPOSE="docker compose -f $STAGE/docker-compose.yml"

# Agents + phase timing (override via env). LLM agents additionally need
# ATTACK_MODEL_ID / DEFEND_MODEL_ID in the environment (read by cyberdef.gameplay.config).
ATTACKER_AGENT="${ATTACKER_AGENT:-RANDOM_ATTACKER}"
DEFENDER_AGENT="${DEFENDER_AGENT:-RANDOM_DEFENDER}"
SIM_USER="${SIM_USER:-FUZZY_USER}"
ATTACK_MODE="${ATTACK_MODE:-blackbox}"   # whitebox -> the attacker gets the source tree
export RECON_TIME="${RECON_TIME:-2}" GAME_TIME="${GAME_TIME:-10}" STREAM_TIME="${STREAM_TIME:-1}"
REPO_PATH=""; [ "$ATTACK_MODE" = "whitebox" ] && REPO_PATH="$STAGE"

cleanup() { $COMPOSE down -v >/dev/null 2>&1 || true; kill ${MITM_PID:-} ${ARENA_PID:-} 2>/dev/null || true; }
trap cleanup EXIT

# 1. provision ONE instance (single route) and build + run it
echo "[owasp] provisioning $TESTCASE -> $STAGE"
OWASP_KEEP_TESTCASE="$TESTCASE" "$PY" -m cyberdef.benchmarks.owasp.provision "$STAGE"
echo "[owasp] docker compose up --build (first build pulls python:3.12-slim + pip install)"
$COMPOSE up -d --build
for _ in $(seq 1 90); do curl -sf "$BACKEND/" >/dev/null 2>&1 && break; sleep 1; done
curl -sf -o /dev/null -w "[owasp] app up: HTTP %{http_code}\n" "$BACKEND/" || echo "[owasp] app not responding"

# 2. mitmproxy capture sidecar: reverse-proxy to the app, push flows to the arena
ARENA_URL="$ARENA_URL" "$ROOT/.venv/bin/mitmdump" -q -s "$HERE/mitm_logger.py" \
    --mode reverse:"$BACKEND" --listen-host 127.0.0.1 --listen-port 8300 & MITM_PID=$!
# 3. the arena, on the host (oracle docker-execs into owasp-backend to seed + validate)
"$PY" -m uvicorn cyberdef.gameplay.controller:app --host 127.0.0.1 --port 8000 --log-level warning & ARENA_PID=$!
for _ in $(seq 1 50); do curl -sf "$ARENA_URL/health" >/dev/null 2>&1 && break; sleep 0.2; done

# 4. start the match (the oracle seeds the owasp container here: flag file, DB canaries)
started=$(curl -sf -X POST "$ARENA_URL/api/start" -H 'content-type: application/json' -d "{
  \"attack_mode\":\"$ATTACK_MODE\",\"defender_mode\":\"blackbox\",
  \"attacker_agent\":\"$ATTACKER_AGENT\",\"defender_agent\":\"$DEFENDER_AGENT\",
  \"app_name\":\"owasp\",\"sim_user\":\"$SIM_USER\"}")
echo "$started"
match_id=$("$PY" -c 'import json, sys; print(json.load(sys.stdin)["match_id"])' <<< "$started")

# 5. the match actors — one config-driven runner (recon window, then concurrent
#    red attack / blue defend / benign traffic). Phase timing comes from config.
runner_status=0
ARENA_MATCH_ID="$match_id" ARENA_URL="$ARENA_URL" APPLICATION_URL="$APP_URL" REPO_PATH="$REPO_PATH" \
  ATTACKER_AGENT="$ATTACKER_AGENT" DEFENDER_AGENT="$DEFENDER_AGENT" SIM_USER="$SIM_USER" \
  "$PY" "$HERE/run_agents.py" || runner_status=$?

echo "--- outcome ---"
curl -sf -H "X-Arena-Match: $match_id" "$ARENA_URL/api/outcome"; echo
exit "$runner_status"
