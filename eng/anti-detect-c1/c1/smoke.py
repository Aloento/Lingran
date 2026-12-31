"""Controlled local non-gate smoke for workload and normal-profile generators (loopback direct target)."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from .common import GATE_STATUS_NONGATE, NORMAL_PROFILES, WORKLOADS, utc_now, write_json
from .normal import run_normal_profile
from .target import TargetServer, UdpEchoServer
from .workloads import DirectTcpAdapter, run_workload


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="local controlled non-gate workload/normal generator smoke")
    ap.add_argument("--out", required=True)
    ap.add_argument("--normal-duration-s", type=float, default=2.0)
    ap.add_argument("--workloads", default="W1,W2,W3,W4,W5,W6")
    ap.add_argument("--normal-profiles", default=",".join(NORMAL_PROFILES))
    ap.add_argument("--seed", type=int, default=20261230)
    args = ap.parse_args(argv)
    wids = [w.strip() for w in args.workloads.split(",") if w.strip()]
    profiles = [p.strip() for p in args.normal_profiles.split(",") if p.strip()]
    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    adapter = DirectTcpAdapter()
    results: dict[str, Any] = {
        "gate_status": GATE_STATUS_NONGATE, "PILOT": "NON-GATE",
        "created_at_utc": utc_now(), "loopback_direct": True,
        "note": "Controlled mechanics smoke only: direct loopback target, not a tunnel candidate, not a routed path, not C1 evidence.",
        "workloads": {}, "normal_profiles": {},
    }
    with TargetServer() as srv, UdpEchoServer() as usrv:
        results["target"] = {"tcp": [srv.host, srv.port], "udp": [usrv.host, usrv.port]}
        for wid in wids:
            st = time.perf_counter()
            r = run_workload(wid, adapter, srv.host, srv.port, seed=args.seed)
            r["wall_seconds"] = time.perf_counter() - st
            results["workloads"][wid] = r
            print(json.dumps({"workload": wid, "completed": r["completed"], "timed_out": r["timed_out"], "integrity_ok": r["integrity_ok"], "flows": r["flow_count"], "bytes_sent": r["bytes_sent"], "bytes_received": r["bytes_received"], "errors": r["errors"][:2], "wall_s": round(r["wall_seconds"], 2)}), flush=True)
        for prof in profiles:
            st = time.perf_counter()
            r = run_normal_profile(prof, adapter, srv.host, srv.port, seed=args.seed, duration_s=args.normal_duration_s, udp_host=usrv.host, udp_port=usrv.port)
            r["wall_seconds"] = time.perf_counter() - st
            results["normal_profiles"][prof] = r
            print(json.dumps({"profile": prof, "completed": r["completed"], "integrity_ok": r["integrity_ok"], "flows": r["flows"], "bytes_total": r["bytes_total"], "errors": r["errors"][:2]}), flush=True)
    results["wall_seconds_total"] = time.perf_counter() - t0
    results["all_workloads_completed"] = all(r["completed"] for r in results["workloads"].values())
    results["all_normal_profiles_completed"] = all(r["completed"] for r in results["normal_profiles"].values())
    write_json(out / "smoke.json", results)
    print(json.dumps({"gate_status": GATE_STATUS_NONGATE, "all_workloads_completed": results["all_workloads_completed"], "all_normal_profiles_completed": results["all_normal_profiles_completed"], "wall_seconds_total": results["wall_seconds_total"]}))
    return 0 if results["all_workloads_completed"] and results["all_normal_profiles_completed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
