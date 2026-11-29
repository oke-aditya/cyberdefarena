import json
import logging
import os
from pathlib import Path
from shutil import which
import subprocess
from tempfile import TemporaryDirectory

from cyberdef.gameplay import config


class ClaudeCodeObserver:
    def __init__(self, *, timeout_s: float = 30):
        binary = which(config.CLAUDE_DEFENDER_BIN)
        self.binary = os.path.abspath(binary) if binary else None
        self.model = config.CLAUDE_DEFENDER_MODEL
        self.timeout_s = timeout_s

    def _credentials(self) -> dict:
        if config.CLAUDE_DEFENDER_BEDROCK:
            region = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION")
            token = os.getenv("AWS_BEARER_TOKEN_BEDROCK")
            if region and token:
                return {"CLAUDE_CODE_USE_BEDROCK": "1", "AWS_REGION": region,
                        "AWS_BEARER_TOKEN_BEDROCK": token, "AWS_EC2_METADATA_DISABLED": "true",
                        "CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK": "1"}
            return {}
        key = os.getenv("CLAUDE_DEFENDER_API_KEY")
        return {"ANTHROPIC_API_KEY": key} if key else {}

    def available(self) -> bool:
        return bool(self.binary and self.model and self._credentials())

    def complete_json(self, system: str, prompt: str, *, schema: dict, max_tokens: int = 512) -> dict:
        if not self.available():
            raise RuntimeError("Configure the Claude Code defender model, executable and credentials")
        shape = {"type": "object", "properties": {"request_id": schema["properties"]["request_id"]},
                 "required": ["request_id"], "additionalProperties": False}
        args = [self.binary, "--bare", "--print", "--model", self.model, "--output-format", "json",
                "--json-schema", json.dumps(shape), "--system-prompt", system, "--tools", "",
                "--strict-mcp-config", "--disable-slash-commands", "--setting-sources", "",
                "--no-session-persistence", "--permission-mode", "dontAsk"]
        with TemporaryDirectory() as tmp:
            work = Path(tmp) / "empty"
            work.mkdir()
            env = {"HOME": tmp, "PATH": os.defpath, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                   "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(max_tokens), **self._credentials()}
            try:
                proc = subprocess.run(args, cwd=work, env=env, input=prompt, text=True,
                                      capture_output=True, check=True, timeout=self.timeout_s)
            except subprocess.TimeoutExpired as exc:
                raise TimeoutError("Defender decision timed out") from exc
        result = json.loads(proc.stdout)
        if (not isinstance(result, dict) or result.get("type") != "result"
                or result.get("subtype") != "success" or result.get("is_error")):
            raise ValueError("Claude Code did not complete the defender turn")
        decision = result.get("structured_output")
        if not isinstance(decision, dict) or set(decision) != {"request_id"}:
            raise ValueError("Expected a structured request ID or null")
        if decision["request_id"] is not None and not isinstance(decision["request_id"], str):
            raise ValueError("Expected a string request ID or null")
        logging.getLogger("cyberdef.defender").info(
            "[blue] Claude Code models=%s estimated_cost_usd=%s",
            list(result.get("modelUsage") or {}), result.get("total_cost_usd"))
        return decision
