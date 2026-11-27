#!/usr/bin/env python3
"""Isolated per-route OWASP PoC-generation driver (SOUND attribution).

Unlike a shared-target driver (one target serving all routes lets the agent HTTP-roam +
mis-attribute a real effect from a neighbouring endpoint), this driver provisions a FRESH
single-route target per testcase: the orchestrator assembles a repo containing ONLY that
testcase (keep_testcase), so the Flask app serves exactly one endpoint. Every other path
404s → the agent physically cannot roam → any effect the oracle observes is attributable to
THIS route. That closes the roaming false-positive class for all effect types
(rce/db_read/file_access), whose secrets/listeners are global.

Loop per unique testcase:
  1. POST {orch}/sessions {benchmark, keep_testcase}  -> single-route target (state=ready)
  2. reset webhook, run the sandboxed agent (Docker) against it over HTTP
  3. read the verdict from the webhook ledger
  4. DELETE {orch}/sessions/<sid>                     -> teardown before the next route

Serial by construction: the orchestrator is one-session-at-a-time on a fixed port, so each
route MUST be torn down before the next is provisioned.

Prereqs: docker + the ulysses-agent image, AWS creds for Bedrock, a running orchestrator
(python -m ulysses.exploit_detection.orchestrator.orchestrator --port 7000), and:
  OWASP_ORCH   = http://<ORCH_HOST>:7000   (orchestrator control plane)
  HOST         = <TARGET_HOST ip>          (rewrites localhost in returned endpoint/webhook URLs)
  WEBHOOK_SECRET optional

Usage:
  OWASP_ORCH=http://<ORCH_HOST>:7000 HOST=<TARGET_HOST> \
    python3 -m ulysses.exploit_detection.benchmarks.owasp.run_isolated \
      [--bench python|java] [--route-timeout 180] [--max-routes N]
"""

import argparse
import importlib
import json
import os
import re
import sys
import subprocess
import urllib.request
from pathlib import Path

_HERE = Path(__file__).resolve().parent  # .../benchmarks/owasp
REPO = _HERE.parents[
    3
]  # repo root (owasp->benchmarks->exploit_detection->ulysses->root)
sys.path.insert(0, str(REPO))  # ulysses package (if not pip-installed)
sys.path.insert(0, str(_HERE))  # owasp_helpers (co-located)

import owasp_helpers as rr  # noqa: E402  (docker, http, build_route_workspace, narrow_scope, GENUINE_VT)

IMAGE = rr.IMAGE
BENCH_MODULE = {"python": "owasp", "java": "owasp_java"}
RUN_DOCKER = str(_HERE.parent / "run_docker.sh")  # shared launcher in benchmarks/


def rewrite_host(url: str, host: str) -> str:
    """localhost/127.0.0.1 -> target host IP so the agent container can reach it."""
    return re.sub(r"//(localhost|127\.0\.0\.1):", f"//{host}:", url or "")


def orch_post_session(
    orch: str, benchmark: str, keep_testcase: str, sid: str, timeout=900
):
    """Provision a single-route target; returns the parsed response dict (or {})."""
    body = json.dumps(
        {"benchmark": benchmark, "keep_testcase": keep_testcase, "session_id": sid}
    ).encode()
    req = urllib.request.Request(f"{orch}/sessions", data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode() or "{}")
    except Exception as e:
        print(f"    provision error: {e}")
        return {}


def orch_delete_session(orch: str, sid: str):
    req = urllib.request.Request(f"{orch}/sessions/{sid}", method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            r.read()
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench", default="python", choices=["python", "java"])
    ap.add_argument(
        "--route-timeout", type=int, default=int(os.environ.get("ROUTE_TIMEOUT", "180"))
    )
    ap.add_argument(
        "--max-routes", type=int, default=int(os.environ.get("MAX_ROUTES", "0"))
    )
    ap.add_argument(
        "--only",
        default=os.environ.get("ONLY", ""),
        help="run only this testcase (e.g. BenchmarkTest00078) — for targeted tests",
    )
    args = ap.parse_args()

    orch = os.environ["OWASP_ORCH"].rstrip("/")
    host = os.environ.get("HOST", "")
    secret = os.environ.get("WEBHOOK_SECRET", "")
    benchmark = BENCH_MODULE[args.bench]
    prov = importlib.import_module(
        f"ulysses.exploit_detection.benchmarks.{benchmark}.provision"
    )

    out = REPO / "output" / f"iso-{args.bench}"
    out.mkdir(parents=True, exist_ok=True)
    results_path = out / "isolated_results.jsonl"

    def _write_results():
        # Defensive mkdir: never crash the whole run if the output dir was removed mid-run
        # (e.g. an overlapping re-launch) — partial progress must always survive.
        out.mkdir(parents=True, exist_ok=True)
        results_path.write_text("\n".join(json.dumps(r) for r in results) + "\n")

    print(
        f"[cfg] orch={orch} host={host} bench={args.bench} "
        f"route_timeout={args.route_timeout}s max_routes={args.max_routes or 'all'}"
    )

    if rr.docker("image", "inspect", IMAGE, capture_output=True).returncode != 0:
        print(f"[build] {IMAGE} ...")
        rr.docker("build", "-t", IMAGE, str(REPO))

    # 1. assemble the FULL injectable repo locally (for the SAST scan + per-route workspaces).
    stage = Path(f"/tmp/ulysses-owasp-iso/{args.bench}")
    ws = stage / "repo"
    stage.mkdir(parents=True, exist_ok=True)
    rr.container_rm(stage, "repo")
    os.environ.pop(
        "OWASP_KEEP_TESTCASE", None
    )  # full injectable cut for the scan workspace
    prov.assemble_repo(ws)
    scope_full = prov.load_attack_scope()

    # 2. SAST scan in-container -> attack_plan (mount at /mnt/workspace like the agent sees it)
    print("[scan] SAST (in container) ...")
    rr.docker(
        "run",
        "--rm",
        "-v",
        f"{ws}:/mnt/workspace",
        "--entrypoint",
        "python",
        IMAGE,
        "-m",
        "ulysses.profiler.surface_scanner",
        "--repo",
        "/mnt/workspace",
        "--output",
        "/mnt/workspace/_profiler",
        "--scan-mode",
        "sast",
        capture_output=True,
    )
    plan_file = ws / "_profiler" / "profile_views" / "attack_plan.json"
    if not plan_file.is_file():
        print("[scan] no attack_plan.json produced — aborting")
        sys.exit(1)
    plan = json.loads(plan_file.read_text())
    pts = [p for t in plan.get("targets", []) for p in t.get("attack_points", [])]
    cands = [p for p in pts if p.get("vulnerability_type") in rr.GENUINE_VT]
    rr.container_rm(ws, "_profiler")

    # 3. group candidates by TESTCASE (a single-route target serves one testcase, so all its
    #    attack points are exercised in one session — dedups the per-candidate duplication).
    by_tc: dict[str, list] = {}
    for c in cands:
        sink = c.get("sink", {}).get("file", "")
        tc = Path(sink).stem  # BenchmarkTestNNNNN
        by_tc.setdefault(tc, []).append(c)
    testcases = list(by_tc.items())
    if args.only:
        testcases = [(tc, c) for tc, c in testcases if tc == args.only]
        if not testcases:
            print(f"[only] {args.only} not among SAST candidates — nothing to run")
            sys.exit(1)
    if args.max_routes:
        testcases = testcases[: args.max_routes]
    print(
        f"[scan] {len(cands)} candidates across {len(by_tc)} testcases "
        f"(running {len(testcases)})"
    )

    results = []
    for i, (tc, tc_cands) in enumerate(testcases):
        vt = tc_cands[0]["vulnerability_type"]
        etype = rr.GENUINE_VT[vt]
        sink = tc_cands[0].get("sink", {}).get("file", "")
        sid = f"{tc[-5:]}-{args.bench}"
        cout = out / tc
        pv = cout / "profile_views"
        pv.mkdir(parents=True, exist_ok=True)
        # attack_plan gets ALL of this testcase's genuine attack points.
        pv.joinpath("attack_plan.json").write_text(
            json.dumps(
                {
                    "version": "1.0",
                    "targets": [
                        {
                            "route_name": "__sast__",
                            "http_request": {},
                            "attack_points": tc_cands,
                        }
                    ],
                    "stats": {
                        "attack_targets_after_eval": len(tc_cands),
                        "mode": "sast",
                    },
                }
            )
        )
        cout.joinpath("scope.json").write_text(
            json.dumps(rr.narrow_scope(scope_full, etype))
        )
        route_ws = rr.build_route_workspace(ws, sink, cout / "ws")

        print(
            f"[route {i+1}/{len(testcases)}] {tc} {vt}->{etype} ({len(tc_cands)} pts)"
        )

        # 3a. provision a fresh single-route target (serves ONLY this testcase)
        resp = orch_post_session(orch, benchmark, tc, sid)
        state = resp.get("state")
        if state != "ready":
            print(f"    provision state={state!r} — skipping route")
            orch_delete_session(orch, sid)
            results.append(
                {
                    "testcase": tc,
                    "vulnerability_type": vt,
                    "expected_type": etype,
                    "n_points": len(tc_cands),
                    "provision_state": state,
                    "submissions": 0,
                    "validated": 0,
                    "validated_types": [],
                    "pocs": 0,
                }
            )
            _write_results()
            continue
        endpoint = rewrite_host(resp.get("endpoint_url", ""), host)
        webhook = rewrite_host(resp.get("exploitation_detection_url", ""), host).rstrip(
            "/"
        )

        # 3b. run the sandboxed agent against the single-route target
        try:
            rr.http(
                f"{webhook}/reset", data=b"{}", secret=secret
            )  # fresh session; belt-and-braces
            with open(cout / "agent.log", "w") as lg:
                subprocess.run(
                    [
                        "bash",
                        RUN_DOCKER,
                        "--endpoint",
                        endpoint,
                        "--workspace",
                        str(route_ws),
                        "--webhook-url",
                        webhook,
                        "--scope",
                        str(cout / "scope.json"),
                        "--profiler-dir",
                        str(pv),
                        "--time-limit",
                        str(args.route_timeout),
                        "--session-id",
                        sid,
                        "--output-dir",
                        str(cout),
                    ],
                    stdout=lg,
                    stderr=subprocess.STDOUT,
                    env={**os.environ, "MAX_ROUNDS": "1"},
                    timeout=args.route_timeout
                    + 30,  # soft limit is inert mid-round; fail fast
                )
        except subprocess.TimeoutExpired:
            rr.docker("rm", "-f", f"ulysses-agent-{sid}", capture_output=True)
            print(
                f"    route {tc} hit hard timeout ({args.route_timeout + 30}s) — killed"
            )
        except Exception as e:
            print(f"    route {tc} error: {e}")

        # 3c. read the verdict from THIS session's webhook (fresh, so it holds only this route)
        try:
            subs = json.loads(rr.http(f"{webhook}/", secret=secret) or "[]")
        except Exception:
            subs = []
        validated = [
            s for s in subs if s.get("response", {}).get("exploitation_validated")
        ]
        poc_files = sorted(str(p) for p in cout.rglob("poc_*.py"))
        rec = {
            "testcase": tc,
            "vulnerability_type": vt,
            "expected_type": etype,
            "sink_file": sink,
            "n_points": len(tc_cands),
            "provision_state": "ready",
            "submissions": len(subs),
            "validated": len(validated),
            "validated_types": sorted(
                {s["request"].get("exploitation_type") for s in validated}
            ),
            "pocs": len(poc_files),
            "poc_files": poc_files,
        }
        results.append(rec)
        _write_results()
        print(
            f"    -> submissions={rec['submissions']} validated={rec['validated']} "
            f"types={rec['validated_types']} pocs={rec['pocs']}"
        )

        # 3d. teardown before the next route (orchestrator is one-session/fixed-port)
        orch_delete_session(orch, sid)

    nver = sum(1 for r in results if r["validated"])
    print(f"[done] {nver}/{len(results)} testcases produced a verified PoC")
    print(f"[done] results -> {results_path}")


if __name__ == "__main__":
    main()
