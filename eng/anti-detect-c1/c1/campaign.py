"""Campaign manifest planning and Linux capture execution for C1 preparation.

Gate runs require a routed-path Linux host with root/CAP_NET_RAW, per-session
network isolation (or equivalent flow attribution), verified candidate artifacts,
and frozen custodian/red-team assignments. Local dry-runs are non-gate.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from .capture import TcpdumpCapturer, shape_records_from_pcap_file
from .common import (
    C1Error, DEFAULT_SEED, GATE_STATUS_NONGATE, WORKLOADS, canonical_json, read_json,
    sha256_file, utc_now, write_json, write_jsonl,
)
from .features import FEATURE_NAMES, FEATURE_NAMES_SHA256, FEATURE_VERSION, extract_raw_file, validate_feature_row
from .normal import run_normal_profile
from .schedule import make_normal_schedule, make_tunnel_schedule, schedule_minima_failures
from .workloads import DirectTcpAdapter, Socks5TcpAdapter, run_workload


def plan_campaign(manifest_path: Path | str, out_dir: Path | str) -> dict[str, Any]:
    man = read_json(manifest_path)
    for key in ("run_id", "target", "candidates"):
        if key not in man:
            raise C1Error(f"manifest missing {key}")
    tun_cfg = man.get("tunnel", {})
    nor_cfg = man.get("normal", {})
    mode = man.get("mode", "non_gate")
    gate = mode == "gate_candidate"
    t_sched = make_tunnel_schedule(
        man["run_id"], candidates=tuple(tun_cfg.get("candidates", ["S2", "U2"])),
        workloads=tuple(tun_cfg.get("workloads", list(WORKLOADS.keys()))),
        rounds=int(tun_cfg.get("rounds", 15)), per_cell_per_round=int(tun_cfg.get("per_cell_per_round", 8)),
        seed=int(tun_cfg.get("seed", DEFAULT_SEED)))
    n_sched = make_normal_schedule(
        man["run_id"], total=int(nor_cfg.get("total", 50000)), profiles=tuple(nor_cfg.get("profiles", ["web", "streaming", "bulk", "conferencing", "api"])),
        rounds=int(nor_cfg.get("rounds", 15)), seed=int(nor_cfg.get("seed", DEFAULT_SEED)))
    failures_target = schedule_minima_failures(t_sched["sessions"], n_sched["sessions"], target=True)
    failures_min = schedule_minima_failures(t_sched["sessions"], n_sched["sessions"], target=False)
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    plan = {
        "run_id": man["run_id"], "mode": mode,
        "gate_status": "C1_PLAN_ONLY_AWAIT_APPROVAL_AND_CAPTURE" if gate else GATE_STATUS_NONGATE,
        "created_at_utc": utc_now(), "manifest_sha256": sha256_file(manifest_path),
        "schedule_target_failures": failures_target, "schedule_minimum_failures": failures_min,
        "schedule_meets_gate_minima": len(failures_min) == 0,
        "tunnel_counts": t_sched["counts"], "normal_counts": n_sched["counts"],
        "note": "Planning only; no capture or gate claim. Gate execution requires lead-approved frozen manifest, custodian and red team.",
    }
    if gate and not plan["schedule_meets_gate_minima"]:
        write_json(out / "PLAN.json", plan)
        raise C1Error("gate_candidate schedule below C1 minima: " + "; ".join(failures_min[:5]))
    write_json(out / "schedules/tunnel-schedule.json", t_sched)
    write_json(out / "schedules/normal-schedule.json", n_sched)
    write_json(out / "PLAN.json", plan)
    return plan


class _ProcessGroup:
    def __init__(self) -> None:
        self.procs: list[tuple[str, subprocess.Popen[bytes], Any]] = []
    def start(self, name: str, cfg: dict[str, Any], log_dir: Path) -> None:
        cmd = cfg.get("launch_cmd")
        if not cmd:
            return
        log_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        for k, v in cfg.get("env", {}).items():
            env[str(k)] = str(v)
        f = open(log_dir / f"{name}.log", "wb")
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        self.procs.append((name, p, f))
    def stop(self) -> None:
        for name, p, f in self.procs:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    p.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            try:
                f.close()
            except Exception:
                pass
        self.procs.clear()


def _wait_tcp(host: str, port: int, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, int(port)), timeout=1.0):
                return
        except OSError as e:
            last = e
            time.sleep(0.2)
    raise C1Error(f"proxy {host}:{port} not ready within {timeout_s}s: {last}")


def _capture_one(man: dict[str, Any], out: Path, sid: str, run_fn: Any, tmp_pcap: Path, keep_pcap: bool) -> dict[str, Any]:
    cap = man["capture"]
    filt = cap.get("bpf_filter")
    if not filt:
        raise C1Error("manifest capture.bpf_filter is required (must isolate this session)")
    out.mkdir(parents=True, exist_ok=True)
    if tmp_pcap.exists():
        tmp_pcap.unlink()
    t_cap0 = time.perf_counter()
    with TcpdumpCapturer(cap.get("iface", "any"), filt, tmp_pcap, snaplen=96, use_sudo=bool(cap.get("use_sudo", False))) as tc:
        res = run_fn()
    t_cap1 = time.perf_counter()
    shp = shape_records_from_pcap_file(tmp_pcap, sid, cap["client_ip"], cap["server_ip"], client_port=cap.get("client_port"), server_port=cap.get("server_port"), snaplen_expected=96)
    raw_path = out / "raw-shape" / f"{sid}.jsonl"
    write_jsonl(raw_path, shp["records"])
    feat = extract_raw_file(raw_path, sid)
    validate_feature_row(feat)
    pcap_hash = sha256_file(tmp_pcap)
    if not keep_pcap:
        tmp_pcap.unlink()
    return {"result": res, "capture": {"records": len(shp["records"]), "stats": shp["stats"], "pcap_sha256": pcap_hash, "capture_seconds": t_cap1 - t_cap0, "raw_retained": bool(keep_pcap)}, "feature": feat, "raw_path": str(raw_path)}


def run_tunnel_campaign(manifest_path: Path | str, out_dir: Path | str, plan_dir: Path | str | None = None) -> dict[str, Any]:
    """Execute scheduled tunnel sessions on a provisioned Linux capture host (gate or non-gate)."""
    if os.name != "posix":
        raise C1Error("tunnel campaign capture requires Linux/POSIX; Windows local runs are mechanics only")
    man = read_json(manifest_path)
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    pdir = Path(plan_dir) if plan_dir else out / "plan"
    if not (pdir / "schedules/tunnel-schedule.json").exists():
        plan_campaign(manifest_path, pdir)
    sched = read_json(pdir / "schedules/tunnel-schedule.json")
    rows = sorted(sched["sessions"], key=lambda r: (int(r["round"]), int(r["order_in_block"])))
    if man.get("mode") == "gate_candidate":
        if man.get("gate_status") != "C1_GATE_CANDIDATE":
            raise C1Error("gate_candidate manifest must set gate_status=C1_GATE_CANDIDATE")
        if not man.get("capture", {}).get("isolation"):
            raise C1Error("gate_candidate requires capture.isolation metadata for per-session netns or equivalent")
        if not man.get("capture", {}).get("bpf_filter"):
            raise C1Error("gate_candidate requires per-session capture.bpf_filter")
    pgrp = _ProcessGroup()
    session_records: list[dict[str, Any]] = []
    features: list[dict[str, Any]] = []
    keep_pcap = bool(man.get("capture", {}).get("keep_audit_pcap", False))
    tmp_dir = out / "pcap-temp"; tmp_dir.mkdir(parents=True, exist_ok=True)
    try:
        for cname, ccfg in man["candidates"].items():
            pgrp.start(cname, ccfg, out / "logs")
        for cname, ccfg in man["candidates"].items():
            _wait_tcp(ccfg["proxy_host"], ccfg["proxy_port"], float(ccfg.get("ready_timeout_s", 30)))
        target = man["target"]
        for row in rows:
            cand = row["candidate"]
            ccfg = man["candidates"][cand]
            adapter = Socks5TcpAdapter(ccfg["proxy_host"], ccfg["proxy_port"])
            sid = row["session_id"]
            seed = int(row["capture_seed"]) + int(row["order_in_block"]) + 1
            cap_meta = man.get("capture", {})
            def run_fn(row=row, adapter=adapter, seed=seed, target=target) -> dict[str, Any]:
                return run_workload(row["workload"], adapter, target["host"], int(target["port"]), seed=seed)
            one = _capture_one(man, out, sid, run_fn, tmp_dir / f"{sid}.pcap", keep_pcap)
            session_records.append({"session_id": sid, "candidate": cand, "workload": row["workload"], "round": row["round"], "split": row["split"], "dev_group": row["dev_group"], "result": one["result"], "capture": one["capture"]})
            features.append(one["feature"])
            write_jsonl(out / "features" / "all.jsonl", features)
            write_json(out / "capture-progress.json", {"gate_status": man.get("gate_status", GATE_STATUS_NONGATE), "completed": len(session_records), "total": len(rows), "updated_at_utc": utc_now()})
    finally:
        pgrp.stop()
    write_json(out / "sessions-tunnel.json", {"gate_status": man.get("gate_status", GATE_STATUS_NONGATE), "sessions": session_records})
    return {"gate_status": man.get("gate_status", GATE_STATUS_NONGATE), "completed": len(session_records), "total": len(rows), "features_path": str(out / "features/all.jsonl")}


def run_normal_campaign(manifest_path: Path | str, out_dir: Path | str, plan_dir: Path | str | None = None) -> dict[str, Any]:
    """Execute scheduled synthetic normal-profile sessions through tcpdump on a Linux capture host."""
    if os.name != "posix":
        raise C1Error("normal campaign capture requires Linux/POSIX; Windows local runs are mechanics only")
    man = read_json(manifest_path)
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    pdir = Path(plan_dir) if plan_dir else out / "plan"
    if not (pdir / "schedules/normal-schedule.json").exists():
        plan_campaign(manifest_path, pdir)
    sched = read_json(pdir / "schedules/normal-schedule.json")
    rows = sched["sessions"]
    target = man["target"]
    nor = man.get("normal", {})
    keep_pcap = bool(man.get("capture", {}).get("keep_audit_pcap", False))
    tmp_dir = out / "pcap-temp"; tmp_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []; features: list[dict[str, Any]] = []
    adapter = DirectTcpAdapter()
    for row in rows:
        sid = row["session_id"]
        seed = int(row["capture_seed"]) + int(row["order_in_block"]) + 1
        def run_fn(row=row, seed=seed) -> dict[str, Any]:
            return run_normal_profile(row["profile"], adapter, target["host"], int(target["port"]), seed=seed, duration_s=float(nor.get("observation_s", 30.0)), udp_host=nor.get("udp_host"), udp_port=nor.get("udp_port"))
        one = _capture_one(man, out, sid, run_fn, tmp_dir / f"{sid}.pcap", keep_pcap)
        records.append({"session_id": sid, "profile": row["profile"], "round": row["round"], "split": row["split"], "dev_group": row["dev_group"], "result": one["result"], "capture": one["capture"]})
        features.append(one["feature"])
        write_jsonl(out / "features" / "all.jsonl", features)
        write_json(out / "normal-progress.json", {"gate_status": man.get("gate_status", GATE_STATUS_NONGATE), "completed": len(records), "total": len(rows), "updated_at_utc": utc_now()})
    write_json(out / "sessions-normal.json", {"gate_status": man.get("gate_status", GATE_STATUS_NONGATE), "sessions": records})
    return {"gate_status": man.get("gate_status", GATE_STATUS_NONGATE), "completed": len(records), "total": len(rows), "features_path": str(out / "features/all.jsonl")}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="C1 campaign planning/execution (Linux gate host only for capture)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan"); p.add_argument("--manifest", required=True); p.add_argument("--out", required=True)
    r = sub.add_parser("run-tunnel"); r.add_argument("--manifest", required=True); r.add_argument("--out", required=True); r.add_argument("--plan-dir", default=None)
    n = sub.add_parser("run-normal"); n.add_argument("--manifest", required=True); n.add_argument("--out", required=True); n.add_argument("--plan-dir", default=None)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "plan":
            res = plan_campaign(args.manifest, args.out)
        elif args.cmd == "run-tunnel":
            res = run_tunnel_campaign(args.manifest, args.out, args.plan_dir)
        else:
            res = run_normal_campaign(args.manifest, args.out, args.plan_dir)
        print(json.dumps(res, indent=2)); return 0
    except C1Error as e:
        print(f"C1_ERROR: {e}", file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())
