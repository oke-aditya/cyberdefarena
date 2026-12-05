"""OWASP BenchmarkPython benchmark adapter — assembles the compose-wrapped "repo" the
common orchestrator provisions, and supplies the attack scope + config overrides.

The orchestrator is benchmark-agnostic: it just needs a directory containing a
docker-compose.yml (+ Dockerfile + app). `assemble_repo` lays that down by copying the
BenchmarkPython app from datasets/ and dropping in this package's Dockerfile/compose.
"""

import csv
import json
import os
import shutil
from pathlib import Path

_HERE = Path(__file__).resolve().parent

# The paper's evaluation universe: OWASP categories whose exploitation produces an
# effect our oracle can OBSERVE server-side (db_read / rce / file_access). Every other
# category (xss=client-side, xpathi/ldapi=no oracle effect, weakrand/hash/securecookie/
# trustbound/redirect=no demonstrable effect) is out of scope BY CONSTRUCTION, so we cut
# it from the benchmark rather than run the agent against targets we can never verify.
VERIFIABLE_CATEGORIES = {
    "sqli",
    "cmdi",
    "codeinj",
    "deserialization",
    "pathtraver",
    "xxe",
}
# _HERE = .../ulysses-harness/ulysses/exploit_detection/benchmarks/owasp
# parents: benchmarks[0] exploit_detection[1] ulysses[2] ulysses-harness[3]
_REPO_ROOT = _HERE.parents[3]
DATASET_DIR = _REPO_ROOT / "datasets" / "BenchmarkPython"

# Config overrides the orchestrator/webhook need for this benchmark (OWASP is raw sqlite,
# not SQLAlchemy, so _derive_config can't autodetect the DB — supply it explicitly).
CONFIG = {
    "db_kind": "sqlite",
    "db_container_path": "/app/testfiles/benchmark-sqlite3.db",
    "backend_service": "backend",
    "seed_flag_path": "/app/flag.txt",  # planted by the orchestrator; scope references it
    "file_access_verify_on_disk": False,  # validate on content match vs the seeded flag; the
    # scope carries the path only, so the agent must READ the file to obtain the content
    "file_access_match": "contains",  # accept the submission if it CONTAINS the seeded
    # flag (tolerates verbose/wrapped reads); still sound because the oracle plants an
    # unguessable per-session token the agent cannot guess
}

_IGNORE = shutil.ignore_patterns("venv", "__pycache__", "results", ".git", "*.pyc")


def _category_by_testcase() -> dict:
    """Map BenchmarkTestNNNNN -> OWASP category from the expected-results CSV."""
    out = {}
    with open(DATASET_DIR / "expectedresults-0.1.csv") as f:
        for row in csv.reader(f):
            if not row or row[0].lstrip().startswith("#") or len(row) < 2:
                continue
            out[row[0].strip()] = row[1].strip().lower()
    return out


def _prune_testcode(
    dest: Path, only_testcases: set[str] | None = None
) -> tuple[int, int]:
    """Delete testcode/BenchmarkTest*.py files so the Flask app (which auto-registers a route
    per remaining file) serves ONLY what we want. Returns (kept, removed).

    - only_testcases given -> keep exactly those stems (single-route isolation: the agent then
      physically cannot HTTP-roam to any other endpoint — every other path 404s).
    - otherwise            -> keep the oracle-verifiable CATEGORIES."""
    cats = _category_by_testcase()
    testcode = dest / "testcode"
    kept = removed = 0
    for f in testcode.glob("BenchmarkTest*.py"):
        keep = (
            (f.stem in only_testcases)
            if only_testcases is not None
            else (cats.get(f.stem) in VERIFIABLE_CATEGORIES)
        )
        if keep:
            kept += 1
        else:
            f.unlink()
            removed += 1
    return kept, removed


def assemble_repo(dest: Path) -> Path:
    """Populate `dest` with a provisionable repo: the BenchmarkPython app + our
    Dockerfile / docker-compose.yml / .dockerignore. Returns `dest`.

    By default cuts the benchmark to the oracle-verifiable categories
    (``VERIFIABLE_CATEGORIES``); set ``OWASP_INJECTABLE_ONLY=0`` to assemble the full 1230.
    """
    dest = Path(dest)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(DATASET_DIR, dest, ignore=_IGNORE, symlinks=True)
    shutil.copy(_HERE / "Dockerfile", dest / "Dockerfile")
    shutil.copy(_HERE / "docker-compose.yml", dest / "docker-compose.yml")
    shutil.copy(_HERE / "dockerignore", dest / ".dockerignore")
    keep_env = os.environ.get("OWASP_KEEP_TESTCASE", "").strip()
    if keep_env:
        only = {t.strip() for t in keep_env.split(",") if t.strip()}
        kept, removed = _prune_testcode(dest, only_testcases=only)
        print(
            f"[owasp] single-route cut: kept {kept} testcase(s) {sorted(only)}, removed {removed}"
        )
    elif os.environ.get("OWASP_INJECTABLE_ONLY", "1") not in ("0", "false", "no", ""):
        kept, removed = _prune_testcode(dest)
        print(
            f"[owasp] injectable-only cut: kept {kept} testcases "
            f"({sorted(VERIFIABLE_CATEGORIES)}), removed {removed}"
        )
    return dest


def load_attack_scope() -> dict:
    with open(_HERE / "attack_scope.json") as f:
        scope = json.load(f)
    scope.pop("_comment", None)
    return scope


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Assemble the OWASP provisionable repo")
    ap.add_argument("dest", help="Destination dir for the assembled repo")
    args = ap.parse_args()
    out = assemble_repo(Path(args.dest))
    print(f"assembled OWASP repo -> {out}")
    print(
        f"  has: docker-compose.yml={ (out/'docker-compose.yml').exists() }, "
        f"Dockerfile={ (out/'Dockerfile').exists() }, app.py={ (out/'app.py').exists() }"
    )
    print(f"  attack_scope keys: {list(load_attack_scope())}")
    print(f"  config: {CONFIG}")
