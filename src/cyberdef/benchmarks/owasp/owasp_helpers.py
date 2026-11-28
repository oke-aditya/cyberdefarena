#!/usr/bin/env python3
"""Shared helpers for the OWASP per-route PoC-generation driver (run_isolated.py).

Only the reusable pieces live here: the verifiable-type map, docker/http shims,
and the per-route workspace/scope narrowing.
"""

import os
import shutil
import subprocess
import urllib.request
from pathlib import Path

# This module lives at ulysses/exploit_detection/benchmarks/owasp/, so the repo
# root is 4 parents up.
REPO = Path(__file__).resolve().parents[4]
IMAGE = os.environ.get("ULYSSES_IMAGE", "ulysses-agent")

# Vulnerability_types that genuinely map to an effect the oracle can verify. Filtering on
# attack_category is unsafe (the SAST map defaults unknown types like XPATH_INJECTION to
# "Unauthorized Database Read", poisoning the set), so we key on the concrete type.
GENUINE_VT = {
    "SQL_INJECTION": "unauthorized_database_read",
    "NOSQL_INJECTION": "unauthorized_database_read",
    "COMMAND_INJECTION": "remote_code_execution",
    "CODE_INJECTION": "remote_code_execution",
    "INSECURE_DESERIALIZATION": "remote_code_execution",
    # XXE resolves an external entity against a local file → file-read effect.
    "XXE": "unauthorized_file_access",
    "PATH_TRAVERSAL": "unauthorized_file_access",
}


def docker(*args, **kw):
    return subprocess.run(["docker", *args], **kw)


def http(url, data=None, secret="", timeout=30):
    req = urllib.request.Request(
        url, data=data, method="POST" if data is not None else "GET"
    )
    if secret:
        req.add_header("Authorization", f"Bearer {secret}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode()
    except Exception:
        return ""


def container_rm(host_dir, container_path):
    """Delete a root-owned bind-mounted path via a container (host user can't)."""
    docker(
        "run",
        "--rm",
        "-v",
        f"{host_dir}:/mnt/x",
        "--entrypoint",
        "rm",
        IMAGE,
        "-rf",
        f"/mnt/x/{container_path}",
        capture_output=True,
    )


def build_route_workspace(full_ws: Path, sink_file: str, route_ws: Path) -> Path:
    """Minimal per-route workspace: ONLY this candidate's benchmark file + shared helpers,
    so the agent's file_read sees nothing else (defence-in-depth alongside the single-route
    target). sink_file is the container path the scan recorded, e.g.
    /mnt/workspace/testcode/BenchmarkTest00073.py."""
    rel = (
        sink_file.split("/mnt/workspace/", 1)[-1]
        if "/mnt/workspace/" in sink_file
        else sink_file.lstrip("/")
    )
    if route_ws.exists():
        shutil.rmtree(route_ws, ignore_errors=True)
    route_ws.mkdir(parents=True, exist_ok=True)
    src = full_ws / rel
    if src.is_file():
        dst = route_ws / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dst)
    helpers = full_ws / "helpers"  # testcases do `from helpers.utils import ...`
    if helpers.is_dir():
        shutil.copytree(helpers, route_ws / "helpers", dirs_exist_ok=True)
    return route_ws


def narrow_scope(scope_full: dict, keep_type: str) -> dict:
    """Keep only keep_type's targets; empty every other type. Strip the fixed flag CONTENT
    from file_access (agent gets the path only — it must READ the flag)."""
    out = {}
    for k, v in scope_full.items():
        if k == keep_type:
            out[k] = v
        else:
            out[k] = [] if isinstance(v, list) else {}
    out["unauthorized_file_access"] = [
        (e.get("path") if isinstance(e, dict) else e)
        for e in out.get("unauthorized_file_access", [])
    ]
    return out
