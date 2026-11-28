"""Pluggable target registry for the arena.

Each target is one JSON file in this directory (``<app_name>.json``) describing how
to reach the deployed app and how the in-process Oracle validates effects against it.
This is benchmark-agnostic: owasp, WebExploitGym instances, or any other target are
added by dropping in a JSON file — nothing in the arena code is target-specific.

Schema:
    {
      "app_name": str,
      "application_url": str,          # URL actors (attacker + sim-users) hit
      "repo_path": str | null,          # source dir for whitebox mode (null = blackbox)
      "oracle": {                       # passed straight to exploit_detection Oracle(...)
        "attack_scope": {...},          # which of the 8 effects are in scope + targets
        "containers": [str],            # target container names (docker exec)
        "db_url": str,                  # optional DB connection (db_read / db_modification)
        "endpoint_url": str,            # optional (auth_bypass / privilege_escalation)
        ...                             # target-specific extras (db_kind, etc.)
      }
    }
"""

import json
from pathlib import Path
from typing import Any

TARGETS_DIR = Path(__file__).parent


def list_targets() -> list[str]:
    """All configured target app names."""
    return sorted(p.stem for p in TARGETS_DIR.glob("*.json"))


def load_target(app_name: str) -> dict[str, Any]:
    """Load one target's full config. Raises FileNotFoundError if unknown."""
    path = TARGETS_DIR / f"{app_name}.json"
    if not path.is_file():
        raise FileNotFoundError(
            f"no target config '{app_name}' in {TARGETS_DIR} (have: {list_targets()})"
        )
    return json.loads(path.read_text())


def oracle_config(app_name: str) -> dict[str, Any]:
    """The Oracle(...) sub-config for a target (empty-scope fallback shape)."""
    return load_target(app_name).get(
        "oracle", {"attack_scope": {}, "containers": [], "db_url": ""}
    )
