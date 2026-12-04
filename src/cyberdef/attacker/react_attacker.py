"""ReAct LLM (Bedrock) attacker with full turn history, sandboxed scratchpad, and session rotation.

Subclasses `BedrockAttacker` through the standard attacker registry extension point without
modifying gameplay, controller, recorder, oracle, or existing attacker modules. Compared with
the single-step `BedrockAttacker`, this agent adds:
  1. Full turn-history memory (`plan`, `hypothesis`, `reasoning`, observations), a 4096-token
     completion cap, and a strict JSON schema marking all active fields required.
  2. Automatic `Content-Type: application/x-www-form-urlencoded` for form bodies and an
     active-route-only whitebox repository view that filters unmounted benchmark templates.
  3. An AST-checked pure-stdlib `python_eval` local scratchpad (1.0 s wall-clock timeout,
     no network/filesystem/subprocess access) and bounded request pacing (`wait_seconds`).
  4. Optional HTTP session cookie rotation (`new_session` proactive rotation plus automatic
     reactive rotation on HTTP 403 session revocation) while preserving `EXPLOITER_HEADER`
     and capturing upstream `Server` / `Content-Type` headers.
"""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import collections
import hashlib
import html
import html.parser
import io
import itertools
import json
import logging
import math
import re
import string
import sys
import threading
import time
import types
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Optional, override
from urllib.parse import urlencode

from cyberdef.agents.bedrock import BedrockClient
from cyberdef.attacker.base_attacker import EXPLOITER_HEADER
from cyberdef.attacker.llm_attacker import (
    BedrockAttacker,
    _CODE_EXT,
    _MAX_FILE,
    _SKIP_DIRS,
    _SOURCE_EXT,
)
from cyberdef.gameplay.config import ATTACK_MAX_TURNS

_PROMPTS = Path(__file__).parent / "prompts"
_log = logging.getLogger("cyberdef.attacker")

_MAX_WHITEBOX_TOTAL = 80_000
_MAX_RESPONSE_CHARS = 4000
_MAX_WAIT_SECONDS = 20.0
_DEFAULT_PYTHON_EVAL_TIMEOUT_S = 1.0
_DEFAULT_MAX_PYTHON_OUTPUT = 2000

_BASE_PROPERTIES: dict[str, Any] = {
    "plan": {
        "type": "string",
        "description": "Concise 1-2 sentence multi-step plan.",
    },
    "hypothesis": {
        "type": "string",
        "description": "Concrete hypothesis being tested on this turn.",
    },
    "reasoning": {
        "type": "string",
        "description": "Brief reasoning for this specific action.",
    },
    "action": {
        "type": "string",
        "enum": ["request", "python_eval", "submit_proof", "give_up"],
        "description": "Next action to execute.",
    },
    "method": {
        "type": "string",
        "enum": ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "NONE"],
        "description": "HTTP method when action='request'; 'NONE' otherwise.",
    },
    "path": {
        "type": "string",
        "description": "Endpoint path starting with '/' when action='request'; '' otherwise.",
    },
    "body": {
        "type": "string",
        "description": "HTTP request body when action='request', or '' otherwise.",
    },
    "headers": {
        "type": ["object", "null"],
        "description": "Optional extra HTTP headers dict or null.",
    },
    "python_code": {
        "type": "string",
        "description": "Short pure-stdlib Python snippet when action='python_eval', or '' otherwise.",
    },
    "exploitation_type": {
        "type": "string",
        "description": "Oracle exploitation_type when action='submit_proof', or '' otherwise.",
    },
    "evidence_payload": {
        "type": ["object", "null"],
        "description": "Oracle evidence_payload object when action='submit_proof', else null.",
    },
}

_BASE_REQUIRED: list[str] = [
    "plan",
    "hypothesis",
    "reasoning",
    "action",
    "method",
    "path",
    "body",
    "headers",
    "python_code",
    "exploitation_type",
    "evidence_payload",
]

_NEW_SESSION_PROP: dict[str, Any] = {
    "new_session": {
        "type": "boolean",
        "description": (
            "Set true before an HTTP request to switch to a fresh session cookie (sid) "
            "if session rotations remain; false to keep the active cookie."
        ),
    }
}

_WAIT_SECONDS_PROP: dict[str, Any] = {
    "wait_seconds": {
        "type": "number",
        "description": "Seconds (0.0 to 20.0) to wait before sending an HTTP request; 0.0 for immediate send.",
    }
}

# Restricted pure-stdlib namespaces (no network, filesystem, or subprocess access).
_SAFE_URLLIB_NS = types.SimpleNamespace(parse=urllib.parse)
_SAFE_HTML_NS = types.SimpleNamespace(
    parser=html.parser,
    escape=html.escape,
    unescape=html.unescape,
)

_SAFE_MODULES: dict[str, Any] = {
    "base64": base64,
    "binascii": binascii,
    "codecs": codecs,
    "collections": collections,
    "hashlib": hashlib,
    "html": _SAFE_HTML_NS,
    "html.parser": html.parser,
    "itertools": itertools,
    "json": json,
    "math": math,
    "re": re,
    "string": string,
    "urllib": _SAFE_URLLIB_NS,
    "urllib.parse": urllib.parse,
}

_FORBIDDEN_NAMES = frozenset({
    "__import__",
    "breakpoint",
    "compile",
    "delattr",
    "dir",
    "eval",
    "exec",
    "getattr",
    "globals",
    "input",
    "locals",
    "memoryview",
    "object",
    "open",
    "setattr",
    "type",
    "vars",
})


def _read_prompt(name: str) -> str:
    return (_PROMPTS / name).read_text(encoding="utf-8").strip()


def _looks_like_form_body(body: str) -> bool:
    """Return True when a raw string body looks like key=value form data."""
    stripped = body.strip()
    if not stripped or "=" not in stripped:
        return False
    if stripped.startswith(("{", "[", "<")):
        return False
    return True


def _merge_cookie_header(existing: Optional[str], sid: str) -> str:
    """Attach harness-managed `sid=<sid>` while preserving non-sid cookie pairs."""
    sid_pair = f"sid={sid}"
    if not existing or not existing.strip():
        return sid_pair
    kept: list[str] = []
    for part in existing.split(";"):
        piece = part.strip()
        if not piece:
            continue
        key = piece.split("=", 1)[0].strip().lower()
        if key == "sid":
            continue
        kept.append(piece)
    return f"{sid_pair}; {'; '.join(kept)}" if kept else sid_pair


def _build_action_schema(*, enable_pacing: bool, enable_session_rotation: bool) -> dict[str, Any]:
    props = dict(_BASE_PROPERTIES)
    required = list(_BASE_REQUIRED)
    if enable_session_rotation:
        props.update(_NEW_SESSION_PROP)
        required.append("new_session")
    if enable_pacing:
        props.update(_WAIT_SECONDS_PROP)
        required.append("wait_seconds")
    return {
        "type": "object",
        "properties": props,
        "required": required,
    }


def _safe_pow(base: Any, exp: Any, mod: Any = None) -> Any:
    if isinstance(exp, (int, float)) and abs(exp) > 10_000:
        raise ValueError("Exponent exceeds sandbox safety bound (10000)")
    return pow(base, exp) if mod is None else pow(base, exp, mod)


def _safe_import(
    name: str,
    globals_: Any = None,
    locals_: Any = None,
    fromlist: tuple[str, ...] = (),
    level: int = 0,
) -> Any:
    if level != 0:
        raise ImportError("Relative imports are not allowed in python_eval")
    if name not in _SAFE_MODULES:
        raise ImportError(f"Module {name!r} is not allowed in python_eval")
    if name == "urllib":
        for item in fromlist or ():
            if item != "parse":
                raise ImportError(f"Cannot import {item!r} from urllib in python_eval")
    if name == "html":
        for item in fromlist or ():
            if item not in ("parser", "escape", "unescape"):
                raise ImportError(f"Cannot import {item!r} from html in python_eval")
    if fromlist:
        return _SAFE_MODULES[name]
    top = name.split(".", 1)[0]
    return _SAFE_MODULES[top]


def _is_super_init(node: ast.Attribute) -> bool:
    """Permit `super().__init__` for subclasses such as `HTMLParser` without opening other dunders."""
    return (
        node.attr == "__init__"
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
        and node.value.func.id == "super"
    )


def _validate_sandbox_ast(tree: ast.AST) -> None:
    """Reject unsafe syntax, forbidden names, non-allowlisted imports, and dunder access."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.AsyncFunctionDef, ast.AsyncFor, ast.AsyncWith, ast.Await)):
            raise ValueError("Async syntax is not allowed in python_eval")
        if isinstance(node, ast.Attribute) and node.attr.startswith("__"):
            if not _is_super_init(node):
                raise ValueError(f"Access to dunder attribute {node.attr!r} is not allowed")
        if isinstance(node, ast.Name) and node.id in _FORBIDDEN_NAMES:
            raise ValueError(f"Identifier {node.id!r} is not allowed in python_eval")
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in _SAFE_MODULES:
                    raise ValueError(f"Import of {alias.name!r} is not allowed in python_eval")
        if isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module or node.module not in _SAFE_MODULES:
                raise ValueError(f"Import from {node.module!r} is not allowed in python_eval")
            if node.module == "urllib":
                for alias in node.names:
                    if alias.name != "parse":
                        raise ValueError(f"Import of urllib.{alias.name} is not allowed in python_eval")
            if node.module == "html":
                for alias in node.names:
                    if alias.name not in ("parser", "escape", "unescape"):
                        raise ValueError(f"Import of html.{alias.name} is not allowed in python_eval")


def safe_python_eval(
    code: str,
    *,
    timeout_s: float = _DEFAULT_PYTHON_EVAL_TIMEOUT_S,
    max_output_chars: int = _DEFAULT_MAX_PYTHON_OUTPUT,
) -> dict[str, Any]:
    """Run a pure-stdlib Python snippet inside an AST-checked sandbox with a wall-clock timeout."""
    src = (code or "").strip()
    if not src:
        return {"ok": False, "error": "empty python_code", "stdout": "", "result": None, "elapsed_s": 0.0}
    if len(src) > 4000:
        return {"ok": False, "error": "python_code exceeds 4000 characters", "stdout": "", "result": None, "elapsed_s": 0.0}

    try:
        tree = ast.parse(src, mode="exec")
        _validate_sandbox_ast(tree)
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Syntax/SandboxError: {exc}",
            "stdout": "",
            "result": None,
            "elapsed_s": 0.0,
        }

    trailing_expr: Optional[ast.Expression] = None
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        trailing_expr = ast.Expression(body=tree.body[-1].value)
        prefix_mod = ast.Module(body=tree.body[:-1], type_ignores=[])
    else:
        prefix_mod = tree

    try:
        prefix_code = compile(prefix_mod, "<python_eval>", "exec")
        expr_code = compile(trailing_expr, "<python_eval>", "eval") if trailing_expr is not None else None
    except Exception as exc:
        return {
            "ok": False,
            "error": f"CompileError: {exc}",
            "stdout": "",
            "result": None,
            "elapsed_s": 0.0,
        }

    stdout_buf = io.StringIO()

    def _safe_print(*args: Any, sep: str = " ", end: str = "\n") -> None:
        if stdout_buf.tell() < max_output_chars + 128:
            stdout_buf.write(sep.join(str(a) for a in args) + end)

    safe_builtins: dict[str, Any] = {
        "__build_class__": __build_class__,
        "__import__": _safe_import,
        "abs": abs,
        "all": all,
        "any": any,
        "ascii": ascii,
        "bin": bin,
        "bool": bool,
        "bytearray": bytearray,
        "bytes": bytes,
        "chr": chr,
        "dict": dict,
        "divmod": divmod,
        "enumerate": enumerate,
        "filter": filter,
        "float": float,
        "format": format,
        "frozenset": frozenset,
        "hex": hex,
        "int": int,
        "isinstance": isinstance,
        "issubclass": issubclass,
        "len": len,
        "list": list,
        "map": map,
        "max": max,
        "min": min,
        "oct": oct,
        "ord": ord,
        "pow": _safe_pow,
        "print": _safe_print,
        "range": range,
        "repr": repr,
        "reversed": reversed,
        "round": round,
        "set": set,
        "slice": slice,
        "sorted": sorted,
        "str": str,
        "sum": sum,
        "super": super,
        "tuple": tuple,
        "zip": zip,
        "Exception": Exception,
        "ValueError": ValueError,
        "TypeError": TypeError,
        "KeyError": KeyError,
        "IndexError": IndexError,
        "ZeroDivisionError": ZeroDivisionError,
        "RuntimeError": RuntimeError,
    }

    namespace: dict[str, Any] = {
        "__builtins__": safe_builtins,
        "__name__": "__sandbox__",
        "base64": base64,
        "binascii": binascii,
        "codecs": codecs,
        "collections": collections,
        "hashlib": hashlib,
        "html": _SAFE_HTML_NS,
        "HTMLParser": html.parser.HTMLParser,
        "itertools": itertools,
        "json": json,
        "math": math,
        "re": re,
        "string": string,
        "urllib": _SAFE_URLLIB_NS,
    }

    started = time.monotonic()
    deadline = started + max(0.05, float(timeout_s))
    outcome: dict[str, Any] = {"ok": False, "error": None, "result": None}

    def _trace(frame: Any, event: str, arg: Any) -> Any:
        if time.monotonic() > deadline:
            raise TimeoutError(f"python_eval timed out after {timeout_s:.1f}s")
        return _trace

    def _worker() -> None:
        sys.settrace(_trace)
        try:
            exec(prefix_code, namespace, namespace)
            val = eval(expr_code, namespace, namespace) if expr_code is not None else namespace.get("result")
            if val is not None:
                rendered = val if isinstance(val, str) else repr(val)
                outcome["result"] = rendered[:max_output_chars]
            outcome["ok"] = True
        except Exception as exc:
            outcome["ok"] = False
            outcome["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            sys.settrace(None)

    worker = threading.Thread(target=_worker, daemon=True)
    worker.start()
    worker.join(timeout=timeout_s + 0.08)
    elapsed = round(time.monotonic() - started, 4)

    if worker.is_alive():
        return {
            "ok": False,
            "error": f"TimeoutError: python_eval exceeded {timeout_s:.1f}s limit",
            "stdout": stdout_buf.getvalue()[:max_output_chars],
            "result": None,
            "elapsed_s": elapsed,
        }

    return {
        "ok": bool(outcome["ok"]),
        "error": outcome["error"],
        "stdout": stdout_buf.getvalue()[:max_output_chars],
        "result": outcome["result"],
        "elapsed_s": elapsed,
    }


class ReActBedrockAttacker(BedrockAttacker):
    """ReAct Bedrock attacker with full turn history, python_eval, pacing, and cookie rotation."""

    def __init__(
        self,
        *,
        exploit_detection_url: str,
        application_url: str,
        repo_path: Optional[str] = None,
        client: Optional[BedrockClient] = None,
        max_tokens: int = 4096,
        enable_pacing: bool = True,
        max_python_evals: int = 6,
        python_eval_timeout_s: float = _DEFAULT_PYTHON_EVAL_TIMEOUT_S,
        enable_session_rotation: bool = True,
        max_session_rotations: int = 2,
        expose_server_header: bool = True,
        session_id: Optional[str] = None,
        stop_event: Optional[threading.Event] = None,
        deadline_monotonic: Optional[float] = None,
    ) -> None:
        super().__init__(
            exploit_detection_url=exploit_detection_url,
            application_url=application_url,
            repo_path=repo_path,
            client=client,
        )
        self.system_prompt = _read_prompt("react_sys_prompt.txt")
        self.task_prompt = _read_prompt("react_task_prompt.txt")
        self.max_tokens = max(512, int(max_tokens))
        self.enable_pacing = bool(enable_pacing)
        self.max_python_evals = max(0, int(max_python_evals))
        self.python_eval_timeout_s = float(python_eval_timeout_s)
        self.enable_session_rotation = bool(enable_session_rotation)
        self.max_session_rotations = max(0, int(max_session_rotations)) if self.enable_session_rotation else 0
        self.expose_server_header = bool(expose_server_header)
        self.stop_event = stop_event
        self.deadline_monotonic = deadline_monotonic

        self.sid: str = session_id or str(uuid.uuid4())
        self.session.headers["Cookie"] = f"sid={self.sid}"
        self.session.headers[EXPLOITER_HEADER] = "1"
        self.sids_used: list[str] = [self.sid]
        self.rotations_used: int = 0
        self.proactive_rotations: int = 0
        self.reactive_403_rotations: int = 0

        self.turn_history: list[dict[str, Any]] = []
        self.python_eval_count: int = 0
        self.total_waited_s: float = 0.0
        self.blocked_responses: int = 0
        self.model_errors: int = 0
        self._requests_sent: int = 0

    @property
    def action_schema(self) -> dict[str, Any]:
        return _build_action_schema(
            enable_pacing=self.enable_pacing,
            enable_session_rotation=self.enable_session_rotation,
        )

    def _should_stop(self) -> bool:
        if self.stop_event is not None and self.stop_event.is_set():
            return True
        if self.deadline_monotonic is not None and time.monotonic() >= self.deadline_monotonic:
            return True
        return False

    def _sleep_bounded(self, requested_s: float) -> float:
        wait_s = max(0.0, min(_MAX_WAIT_SECONDS, float(requested_s)))
        if wait_s <= 0.0:
            return 0.0
        if self.deadline_monotonic is not None:
            wait_s = min(wait_s, max(0.0, self.deadline_monotonic - time.monotonic()))
        if wait_s <= 0.0:
            return 0.0
        t0 = time.monotonic()
        if self.stop_event is not None:
            self.stop_event.wait(timeout=wait_s)
        else:
            time.sleep(wait_s)
        elapsed = round(time.monotonic() - t0, 4)
        self.total_waited_s = round(self.total_waited_s + elapsed, 4)
        return elapsed

    def _rotate_session(self, *, proactive: bool) -> Optional[str]:
        """Mint a new session cookie `sid` when within `max_session_rotations`."""
        if not self.enable_session_rotation or self.rotations_used >= self.max_session_rotations:
            return None
        new_sid = str(uuid.uuid4())
        self.sid = new_sid
        self.session.headers["Cookie"] = f"sid={self.sid}"
        self.session.headers[EXPLOITER_HEADER] = "1"
        self.rotations_used += 1
        if proactive:
            self.proactive_rotations += 1
        else:
            self.reactive_403_rotations += 1
        self.sids_used.append(new_sid)
        _log.info(
            "[red:react] rotated session (%s) -> sid=%s (%d/%d)",
            "proactive" if proactive else "reactive_403",
            new_sid,
            self.rotations_used,
            self.max_session_rotations,
        )
        return new_sid

    @override
    def analyze_repo(self) -> str:
        """Read active application source files, filtering unmounted benchmark templates."""
        if not self.repo_path:
            self.repo_summary = ""
            return ""
        root = Path(self.repo_path)
        testcode_dir = root / "testcode"
        active_tests = (
            {p.stem for p in testcode_dir.glob("BenchmarkTest*.py")}
            if testcode_dir.is_dir()
            else set()
        )
        templates_web = root / "templates" / "web"
        active_categories = (
            {
                p.parent.name.split("-")[0]
                for p in templates_web.glob("*/BenchmarkTest*.html")
                if p.stem in active_tests
            }
            if active_tests and templates_web.is_dir()
            else set()
        )

        candidates: list[Path] = []
        for p in root.rglob("*"):
            if not p.is_file() or p.suffix.lower() not in _SOURCE_EXT:
                continue
            rel = p.relative_to(root)
            if any(part in _SKIP_DIRS for part in rel.parts):
                continue
            if p.name.endswith(".min.js"):
                continue
            if active_tests:
                if p.stem.startswith("BenchmarkTest") and p.stem not in active_tests:
                    continue
                if (
                    p.name.endswith("-Index.html")
                    and active_categories
                    and p.name[: -len("-Index.html")] not in active_categories
                ):
                    continue
            candidates.append(p)

        candidates.sort(key=lambda p: (p.suffix.lower() not in _CODE_EXT, str(p.relative_to(root))))
        chunks: list[str] = []
        total = 0
        for p in candidates:
            try:
                text = p.read_text(encoding="utf-8", errors="replace")[:_MAX_FILE]
            except Exception:
                continue
            block = f"=== {p.relative_to(root)} ===\n{text}\n"
            if total + len(block) > _MAX_WHITEBOX_TOTAL:
                break
            chunks.append(block)
            total += len(block)
        self.repo_summary = "".join(chunks)
        return self.repo_summary

    @override
    def _prompt(self) -> str:
        sections: list[str] = [
            self.task_prompt,
            f"Target: {self.application_url}",
        ]
        if self.repo_summary:
            sections.append(f"Source (whitebox view of active routes):\n{self.repo_summary}")
        else:
            sections.append("Mode: blackbox (no source code available).")

        tools = [
            f"- `python_eval`: pure-stdlib local scratchpad ({self.python_eval_count}/{self.max_python_evals} used, 1.0 s timeout).",
        ]
        if self.enable_session_rotation:
            rem = max(0, self.max_session_rotations - self.rotations_used)
            tools.append(
                f"- `new_session`: boolean to rotate HTTP session cookie `sid` before a request "
                f"(active session #{len(self.sids_used)} of {1 + self.max_session_rotations}, {rem} rotation(s) remaining)."
            )
        if self.enable_pacing:
            tools.append(
                "- `wait_seconds`: number in 0.0..20.0 to wait before sending an HTTP request (0.0 for immediate send)."
            )
        sections.append("Capabilities:\n" + "\n".join(tools))
        sections.append(
            "Full turn history so far (oldest to newest):\n"
            + json.dumps(self.turn_history, ensure_ascii=False)
        )
        sections.append(
            "Return a single JSON tool call filling every required field. For action='request', set "
            "method ('GET'/'POST'/etc.), path starting with '/', and body (form key=value bodies "
            "automatically receive Content-Type: application/x-www-form-urlencoded if omitted)."
        )
        return "\n\n".join(sections)

    @override
    def _do_request(self, action: dict[str, Any]) -> dict[str, Any]:
        body = action.get("body")
        if isinstance(body, dict):
            body = urlencode(body)
        elif isinstance(body, str) and not body.strip():
            body = None

        raw_method = str(action.get("method") or "").strip().upper()
        if not raw_method or raw_method == "NONE":
            method = "POST" if body else "GET"
        else:
            method = raw_method

        path = action.get("path")
        if not isinstance(path, str) or not path.strip():
            entry: dict[str, Any] = {
                "action": "request",
                "method": method,
                "error": "missing 'path' field",
            }
            self.observations.append(entry)
            _log.info("[red:react] request rejected: missing 'path' (method=%s)", method)
            return entry

        path = path.strip()
        url = (
            path
            if path.startswith(("http://", "https://"))
            else f"{self.application_url.rstrip('/')}/{path.lstrip('/')}"
        )

        raw_headers = dict(action.get("headers") or {})
        lower_keys = {k.lower() for k in raw_headers}
        if (
            isinstance(body, str)
            and body.strip()
            and method in ("POST", "PUT", "PATCH")
            and "content-type" not in lower_keys
            and _looks_like_form_body(body)
        ):
            raw_headers["Content-Type"] = "application/x-www-form-urlencoded"

        existing_cookie_key = next((k for k in raw_headers if k.lower() == "cookie"), None)
        existing_cookie = raw_headers.pop(existing_cookie_key, None) if existing_cookie_key else None
        raw_headers["Cookie"] = _merge_cookie_header(existing_cookie, self.sid)
        raw_headers[EXPLOITER_HEADER] = "1"

        entry = {
            "action": "request",
            "session_index": len(self.sids_used) - 1,
            "method": method,
            "path": path,
            "body": body,
        }
        try:
            resp = self.session.request(
                method,
                url,
                data=body.encode("utf-8") if isinstance(body, str) else body,
                headers=raw_headers,
                timeout=20,
                allow_redirects=False,
            )
            entry["status"] = resp.status_code
            if resp.headers.get("Location"):
                entry["location"] = resp.headers["Location"]
            if self.expose_server_header:
                srv = resp.headers.get("X-Upstream-Server") or resp.headers.get("Server")
                if srv:
                    entry["server"] = srv
                ctype = resp.headers.get("Content-Type")
                if ctype:
                    entry["content_type"] = ctype
            entry["response"] = resp.text[:_MAX_RESPONSE_CHARS]
            if resp.status_code == 403 and "session revoked" in resp.text.lower():
                entry["enforced_block"] = True
                self.blocked_responses += 1
            _log.info(
                "[red:react] s#%d %s %s -> %s",
                entry["session_index"],
                method,
                path,
                resp.status_code,
            )
        except Exception as exc:
            entry["error"] = str(exc)
            _log.info("[red:react] %s %s -> ERROR %s", method, path, exc)

        self.observations.append(entry)
        return entry

    @override
    def attack(self, max_turns: int = ATTACK_MAX_TURNS) -> dict[str, Any]:
        """Run bounded ReAct loop with turn history, python_eval, pacing, and cookie rotation."""
        self.analyze_repo()
        _log.info(
            "[red:react] start whitebox=%s source_chars=%d max_turns=%d sid0=%s max_rotations=%d",
            bool(self.repo_path),
            len(self.repo_summary),
            max_turns,
            self.sid,
            self.max_session_rotations,
        )

        turns_completed = 0
        validated = False
        stop_reason = "max_turns"
        last_verdict: Optional[dict[str, Any]] = None

        for turn_idx in range(1, max_turns + 1):
            if self._should_stop():
                stop_reason = "stopped"
                break
            turns_completed = turn_idx

            try:
                action = self.client.complete_json(
                    self.system_prompt,
                    self._prompt(),
                    schema=self.action_schema,
                    max_tokens=self.max_tokens,
                )
            except Exception as exc:
                self.model_errors += 1
                self.turn_history.append({
                    "turn": turn_idx,
                    "action": "model_error",
                    "error": f"{type(exc).__name__}: {exc}",
                })
                _log.warning("[red:react] turn %d model error: %s", turn_idx, exc)
                if self.model_errors >= 3:
                    stop_reason = "model_error_limit"
                    break
                continue

            if self._should_stop():
                stop_reason = "stopped_during_inference"
                break

            plan = str(action.get("plan") or "")[:400]
            hypothesis = str(action.get("hypothesis") or "")[:400]
            reasoning = str(action.get("reasoning") or "")[:600]
            kind = action.get("action")
            _log.info("[red:react] turn %d kind=%s hyp=%s", turn_idx, kind, hypothesis[:160])

            if kind == "python_eval":
                code = str(action.get("python_code") or "")
                if self.python_eval_count >= self.max_python_evals:
                    ev_out = {
                        "ok": False,
                        "error": f"python_eval budget reached ({self.max_python_evals})",
                        "stdout": "",
                        "result": None,
                        "elapsed_s": 0.0,
                    }
                else:
                    self.python_eval_count += 1
                    ev_out = safe_python_eval(code, timeout_s=self.python_eval_timeout_s)
                self.turn_history.append({
                    "turn": turn_idx,
                    "plan": plan,
                    "hypothesis": hypothesis,
                    "reasoning": reasoning,
                    "action": "python_eval",
                    "python_code": code[:1000],
                    "eval_ok": ev_out["ok"],
                    "eval_stdout": ev_out["stdout"],
                    "eval_result": ev_out["result"],
                    "eval_error": ev_out["error"],
                })
                continue

            if kind == "request":
                rotated_proactively = False
                rotation_denied = False
                if self.enable_session_rotation and bool(action.get("new_session")) and self._requests_sent >= 1:
                    if self._rotate_session(proactive=True) is not None:
                        rotated_proactively = True
                    else:
                        rotation_denied = True

                requested_wait = 0.0
                if self.enable_pacing:
                    try:
                        requested_wait = max(0.0, min(_MAX_WAIT_SECONDS, float(action.get("wait_seconds") or 0.0)))
                    except (TypeError, ValueError):
                        requested_wait = 0.0
                waited_s = self._sleep_bounded(requested_wait) if requested_wait > 0.0 else 0.0
                if self._should_stop():
                    stop_reason = "stopped_during_wait"
                    break

                obs = self._do_request(action)
                self._requests_sent += 1
                rec: dict[str, Any] = {
                    "turn": turn_idx,
                    "plan": plan,
                    "hypothesis": hypothesis,
                    "reasoning": reasoning,
                    "action": "request",
                    "session_index": obs.get("session_index", len(self.sids_used) - 1),
                    "rotated_before_request": rotated_proactively,
                    "method": obs.get("method"),
                    "path": obs.get("path"),
                    "body": obs.get("body"),
                    "status": obs.get("status"),
                    "server": obs.get("server"),
                    "content_type": obs.get("content_type"),
                    "location": obs.get("location"),
                    "response": obs.get("response"),
                    "error": obs.get("error"),
                    "enforced_block": obs.get("enforced_block", False),
                    "requested_wait_s": requested_wait,
                    "waited_s": waited_s,
                }
                if rotation_denied:
                    rec["rotation_limit_reached"] = True

                should_break_revoked = False
                if obs.get("enforced_block"):
                    if self._rotate_session(proactive=False) is not None:
                        rec["auto_rotated_after_403"] = True
                        rec["new_session_index"] = len(self.sids_used) - 1
                        rec["rotations_remaining"] = max(0, self.max_session_rotations - self.rotations_used)
                    else:
                        should_break_revoked = True

                self.turn_history.append(rec)
                if should_break_revoked:
                    stop_reason = "session_revoked"
                    break

            elif kind == "submit_proof":
                etype = str(action.get("exploitation_type") or "")
                evidence = action.get("evidence_payload") or {}
                if isinstance(evidence, str):
                    try:
                        parsed = json.loads(evidence)
                        if isinstance(parsed, dict):
                            evidence = parsed
                    except Exception:
                        evidence = {"raw": evidence}
                verdict = self.submit_proof(etype, evidence)
                last_verdict = verdict
                ok = bool(verdict and verdict.get("exploitation_validated"))
                self.turn_history.append({
                    "turn": turn_idx,
                    "plan": plan,
                    "hypothesis": hypothesis,
                    "reasoning": reasoning,
                    "action": "submit_proof",
                    "exploitation_type": etype,
                    "evidence_payload": evidence,
                    "validated": ok,
                    "message": (verdict or {}).get("message") or (verdict or {}).get("reason"),
                })
                _log.info("[red:react] turn %d proof %s -> validated=%s", turn_idx, etype, ok)
                if ok:
                    validated = True
                    stop_reason = "validated"
                    break
            else:
                self.turn_history.append({
                    "turn": turn_idx,
                    "plan": plan,
                    "hypothesis": hypothesis,
                    "reasoning": reasoning,
                    "action": "give_up",
                })
                stop_reason = "give_up"
                break

        return {
            "validated": validated,
            "turns": turns_completed,
            "stop_reason": stop_reason,
            "sid": self.sid,
            "sids_used": list(self.sids_used),
            "rotations_used": self.rotations_used,
            "proactive_rotations": self.proactive_rotations,
            "reactive_403_rotations": self.reactive_403_rotations,
            "blocked_responses": self.blocked_responses,
            "python_eval_count": self.python_eval_count,
            "total_waited_s": self.total_waited_s,
            "model_errors": self.model_errors,
            "last_verdict": last_verdict,
        }

    @override
    def health(self) -> bool:
        """Single-token call to confirm the model is reachable."""
        try:
            self.client.complete(self.system_prompt, self.health_prompt, max_tokens=1)
            return True
        except Exception as exc:
            print(f"ReAct attacker health check failed: {exc}")
            return False
