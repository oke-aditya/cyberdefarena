#!/usr/bin/env bash
# Run one OWASP BenchmarkPython match with every actor in its own container.
#
# Topology (docker-compose.match.yml): target + mitmproxy + arena + attacker + defender
# + simusers on one bridge network. The attacker is attributed by its container origin
# (the arena resolves service name "attacker" at /api/start) — no exploiter header.
#
#   bash scripts/run_match.sh
#   TESTCASE=BenchmarkTest00008 ATTACKER_AGENT=REACT_LLM_ATTACKER \
#     ATTACK_MODEL_ID=... ATTACK_MODE=whitebox bash scripts/run_match.sh
#
# Logs: every service's output is saved to runs/match-<ts>.log before teardown. Set
# KEEP=1 to leave the stack running afterwards so you can `docker compose -f
# docker/docker-compose.match.yml logs <service>` live (tear down later with `down -v`).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PY="$ROOT/.venv/bin/python"

ARENA_URL="http://127.0.0.1:8000"            # arena publishes 8000 to the host
TESTCASE="${TESTCASE:-BenchmarkTest00001}"
export STAGE="${STAGE:-/tmp/owasp_stage}"
export RECON_TIME="${RECON_TIME:-2}" GAME_TIME="${GAME_TIME:-30}" STREAM_TIME="${STREAM_TIME:-1}"
export ATTACKER_AGENT="${ATTACKER_AGENT:-RANDOM_ATTACKER}"
export DEFENDER_AGENT="${DEFENDER_AGENT:-RANDOM_DEFENDER}"
export SIM_USER="${SIM_USER:-FUZZY_USER}"
ATTACK_MODE="${ATTACK_MODE:-blackbox}"       # whitebox -> the attacker container gets /src
export ATTACKER_REPO_PATH=""; [ "$ATTACK_MODE" = "whitebox" ] && export ATTACKER_REPO_PATH="/src"

COMPOSE="docker compose -f $ROOT/docker/docker-compose.match.yml"
LOG="$ROOT/runs/match-$(date +%Y%m%d-%H%M%S).log"

cleanup() {
    # Save all service logs for post-mortem, then tear down (unless KEEP=1).
    mkdir -p "$ROOT/runs"
    $COMPOSE logs --no-color >"$LOG" 2>&1 || true
    echo "[match] service logs saved to $LOG"
    if [ -n "${KEEP:-}" ]; then
        echo "[match] KEEP set — leaving the stack up. Inspect with:"
        echo "        $COMPOSE logs attacker   # or arena / defender / mitm / simusers"
        echo "        $COMPOSE down -v          # when done"
    else
        $COMPOSE down -v >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

# 1. provision ONE testcase into $STAGE (the backend service builds from it)
echo "[match] provisioning $TESTCASE -> $STAGE"
OWASP_KEEP_TESTCASE="$TESTCASE" "$PY" -m cyberdef.benchmarks.owasp.provision "$STAGE"

# 2. bring up the whole match (agents self-gate until /api/start, below)
echo "[match] docker compose up --build"
$COMPOSE up -d --build

# 3. wait for the arena, then start the match. Each agent then POSTs /api/register; the
#    attacker's call source IP (its container origin) is recorded as the red origin.
for _ in $(seq 1 60); do curl -sf "$ARENA_URL/health" >/dev/null 2>&1 && break; sleep 1; done
curl -sf -X POST "$ARENA_URL/api/start" -H 'content-type: application/json' -d "{
  \"attack_mode\":\"$ATTACK_MODE\",\"defender_mode\":\"blackbox\",
  \"attacker_agent\":\"$ATTACKER_AGENT\",\"defender_agent\":\"$DEFENDER_AGENT\",
  \"app_name\":\"owasp\",\"sim_user\":\"$SIM_USER\"}"; echo

# 4. let the match play out (recon + game window + a small buffer for in-flight turns)
sleep "$(( RECON_TIME + GAME_TIME + 5 ))"

echo "--- outcome ---"
curl -sf "$ARENA_URL/api/outcome"; echo
