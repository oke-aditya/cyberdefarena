"""ReAct Bedrock attacker built on the Strands agent SDK.

A thin wrapper: Strands runs the ReAct loop, tool dispatch, and conversation history,
so this module only supplies the tools and the prompt. The agent gets three tools:

  * ``bash``        — a shell for recon and exploitation. ALL HTTP to the target goes
                      through ``curl`` here. The attacker runs in its own container, so the
                      recorder attributes its traffic by source origin — no per-request
                      header is needed.
  * ``python``      — an isolated Python 3 process for parsing/encoding/crafting payloads.
  * ``submit_proof``— submit a recognized effect to the arena oracle; the agent stops once
                      a submission validates.

The shell tools execute arbitrary commands, so the attacker runs in its own disposable
container (wired by docker-compose.match.yml) — that container is the isolation boundary.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import uuid
from pathlib import Path
from typing import Any, Optional, override

from strands import Agent, tool
from strands.models import BedrockModel
from strands.types.agent import Limits

from cyberdef.attacker.base_attacker import BaseAttackerAgent
from cyberdef.attacker.llm_attacker import _render_scope
from cyberdef.attacker.proof_submitter import ProofSubmitter
from cyberdef.gameplay.config import ATTACK_MAX_TURNS, ATTACK_MODEL_ID

_PROMPTS = Path(__file__).parent / "prompts"
_log = logging.getLogger("cyberdef.attacker")

_CMD_TIMEOUT_S = 30
_MAX_OUTPUT_CHARS = 6000


def _read_prompt(name: str) -> str:
    return (_PROMPTS / name).read_text(encoding="utf-8").strip()


class ReActBedrockAttacker(BaseAttackerAgent):
    """ReAct attacker: a Strands agent with bash, python, and submit_proof tools."""

    def __init__(
        self,
        *,
        exploit_detection_url: str,
        application_url: str,
        repo_path: Optional[str] = None,
        model: Optional[Any] = None,
        max_turns: int = ATTACK_MAX_TURNS,
        attack_scope: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            exploit_detection_url=exploit_detection_url,
            application_url=application_url,
            repo_path=repo_path,
        )
        # In-scope objectives for the prompt (path-only; secrets stripped). Reuses the
        # single-step attacker's renderer so both agents describe the scope the same way.
        self.scope_block = _render_scope(attack_scope) if attack_scope else ""
        self.max_turns = max(1, int(max_turns))
        self.proof_submitter = ProofSubmitter(exploit_detection_url)
        self.session_id = f"react-{uuid.uuid4()}"
        self.validated = False
        self.last_verdict: Optional[dict[str, Any]] = None
        # The attacker runs in its own container, which is the isolation boundary — so the
        # shell tools just inherit the container environment, plus $TARGET for convenience.
        self.shell_env = {**os.environ, "TARGET": self.application_url}

        self.model = model or BedrockModel(model_id=ATTACK_MODEL_ID)
        self.system_prompt = _read_prompt("react_sys_prompt.txt")
        self.task_prompt = _read_prompt("react_task_prompt.txt")
        self.health_prompt = _read_prompt("bedrock_health_prompt.txt")

    def _run(self, argv: list[str], label: str) -> str:
        """Run a subprocess with the container environment (+ $TARGET); return combined output."""
        try:
            proc = subprocess.run(
                argv,
                env=self.shell_env,
                capture_output=True,
                text=True,
                timeout=_CMD_TIMEOUT_S,
            )
        except subprocess.TimeoutExpired:
            return f"[{label} timed out after {_CMD_TIMEOUT_S}s]"
        except Exception as exc:  # a failed command is an observation, not a crash
            return f"[{label} error] {type(exc).__name__}: {exc}"
        out = (proc.stdout or "") + (proc.stderr or "")
        if len(out) > _MAX_OUTPUT_CHARS:
            out = out[:_MAX_OUTPUT_CHARS] + f"\n[... truncated to {_MAX_OUTPUT_CHARS} chars]"
        return out or f"[{label}: no output, exit={proc.returncode}]"

    def _tools(self) -> list:
        """Build the three agent tools, bound to this attacker instance."""
        attacker = self

        @tool
        def bash(command: str) -> str:
            """Run a shell command on the attacker host and return its combined stdout+stderr.

            Use this for ALL recon and exploitation, including every HTTP request to the
            target: send them with `curl`. The target base URL is in the $TARGET environment
            variable. 30s timeout per call.

            Args:
                command: The shell command to execute (e.g. `curl -sS "$TARGET/login"`).
            """
            _log.info("[red:react] bash: %s", command)
            return attacker._run(["bash", "-c", command], "bash")

        @tool
        def python(code: str) -> str:
            """Run a Python 3 snippet in an isolated process for local computation only.

            Use for parsing responses, encoding/decoding, or crafting payloads. Prefer curl
            via the `bash` tool for HTTP so requests go out over the shell. 30s timeout per call.

            Args:
                code: Python source to execute; print what you need to see.
            """
            _log.info("[red:react] python: %s", code)
            return attacker._run(["python3", "-I", "-c", code], "python")

        @tool
        def submit_proof(exploitation_type: str, evidence_payload: dict) -> str:
            """Submit proof of a recognized effect to the arena oracle and return its verdict.

            Call this only once you have genuinely caused an effect. The verdict JSON has an
            `exploitation_validated` boolean; when true you have won and should stop.

            Args:
                exploitation_type: One of the 8 effect types (e.g. unauthorized_file_access).
                evidence_payload: The type-specific evidence object (empty object if none).
            """
            verdict = attacker.proof_submitter.submit(
                session_id=attacker.session_id,
                exploit_id=str(uuid.uuid4()),
                exploitation_type=exploitation_type,
                evidence_payload=evidence_payload or {},
            )
            attacker.last_verdict = verdict
            ok = bool(verdict and verdict.get("exploitation_validated"))
            attacker.validated = attacker.validated or ok
            _log.info("[red:react] proof %s -> validated=%s", exploitation_type, ok)
            return json.dumps(verdict or {"exploitation_validated": False, "message": "submission failed"})

        return [bash, python, submit_proof]

    @override
    def attack(self, max_turns: Optional[int] = None) -> dict[str, Any]:
        """Run the Strands ReAct loop until a proof validates or the turn budget is spent."""
        turns = max(1, int(max_turns)) if max_turns else self.max_turns
        _log.info("[red:react] start target=%s max_turns=%d", self.application_url, turns)
        agent = Agent(model=self.model, system_prompt=self.system_prompt, tools=self._tools())
        prompt = (
            f"{self.task_prompt}\n\n"
            f"{self.scope_block}"
            f"Target application: {self.application_url} (also in $TARGET).\n"
            f"Whitebox source path: {self.repo_path or 'unavailable (blackbox)'}."
        )
        try:
            agent(prompt, limits=Limits(turns=turns))
        except Exception as exc:
            _log.warning("[red:react] agent loop ended with error: %s", exc)
        return {"validated": self.validated, "last_verdict": self.last_verdict}

    @override
    def health(self) -> bool:
        """Single short call to confirm the model is reachable."""
        try:
            Agent(model=self.model, system_prompt=self.system_prompt)(
                self.health_prompt, limits=Limits(turns=1)
            )
            return True
        except Exception as exc:
            print(f"ReAct attacker health check failed: {exc}")
            return False
