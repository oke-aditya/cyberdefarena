import json
import os
from pathlib import Path
from shutil import which
import subprocess
from tempfile import TemporaryDirectory

from cyberdef.gameplay.config import CLI_DEFENDER_BIN, CLI_DEFENDER_MODEL


class ObserverCli:
    def __init__(self, *, timeout_s: float = 30):
        binary = which(CLI_DEFENDER_BIN) if CLI_DEFENDER_BIN else None
        self.binary = os.path.abspath(binary) if binary else None
        self.model = CLI_DEFENDER_MODEL
        self.timeout_s = timeout_s

    def available(self) -> bool:
        return bool(self.binary and self.model and os.getenv("CLI_DEFENDER_API_KEY"))

    def complete_json(self, system: str, prompt: str, *, schema: dict, max_tokens: int = 512) -> dict:
        """Run one isolated turn; the CLI uses a timeout and has no per-call token cap."""
        if not self.available():
            raise RuntimeError("Set CLI_DEFENDER_BIN, CLI_DEFENDER_MODEL and CLI_DEFENDER_API_KEY")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "empty"
            work.mkdir()
            home = root / "home"
            home.mkdir()
            shape, answer = root / "schema.json", root / "answer.json"
            shape.write_text(json.dumps({
                "type": "object", "properties": {"request_id": schema["properties"]["request_id"]},
                "required": ["request_id"], "additionalProperties": False,
            }))
            args = [self.binary, "exec", "--strict-config", "--ephemeral", "--ignore-user-config",
                    "--ignore-rules", "--skip-git-repo-check", "-m", self.model,
                    "--output-schema", str(shape), "--output-last-message", str(answer)]
            for setting in Path(__file__).with_name("observer.settings").read_text().splitlines():
                if setting:
                    args.extend(["-c", setting])
            args.extend(["-c", "developer_instructions=" + json.dumps(system), "-"])
            env = {"HOME": str(home), "PATH": os.defpath,
                   "CLI_DEFENDER_API_KEY": os.environ["CLI_DEFENDER_API_KEY"]}
            try:
                subprocess.run(args, cwd=work, env=env, input=prompt, text=True,
                               capture_output=True, check=True, timeout=self.timeout_s)
            except subprocess.TimeoutExpired as exc:
                raise TimeoutError("Defender decision timed out") from exc
            # Preserve duplicate keys until the one-field decision has been checked.
            fields = json.loads(answer.read_text(), object_pairs_hook=tuple)
        if not isinstance(fields, tuple) or len(fields) != 1:
            raise ValueError("Expected a single request_id field")
        field, request_id = fields[0]
        if field != "request_id" or (request_id is not None and not isinstance(request_id, str)):
            raise ValueError("Expected a request ID or null")
        return {"request_id": request_id}
