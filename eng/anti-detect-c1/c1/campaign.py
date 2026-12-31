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
    C1Error, DEFAULT_SEED, GATE_STATUS_NONGATE, JsonlStreamWriter, NORMAL_PROFILES,
    NORMAL_RATE_CAP_VERSION, NORMAL_RATE_CAPS_MBPS, WORKLOADS,
    canonical_json, feature_window_us_for_workload, read_json, sha256_file, utc_now, write_json,
)
from .features import FEATURE_NAMES, FEATURE_NAMES_SHA256, FEATURE_VERSION, extract_raw_file, validate_feature_row
from .normal import run_normal_profile
from .schedule import make_normal_schedule, make_tunnel_schedule, schedule_minima_failures
from .workloads import DirectTcpAdapter, Socks5TcpAdapter, run_workload


def execution_order(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Canonical capture order: whole rounds ascending, then order within round.

    Used by both runners so an on-disk schedule (including one written with a
    different list order) is always executed in round-block order.
    """
    return sorted(rows, key=lambda r: (int(r["round"]), int(r["order_in_block"])))


def _validated_rate_caps(nor_cfg: dict[str, Any]) -> dict[str, float]:
    """Generator v2 caps are fixed. A manifest may state them for freezing, but only
    values exactly equal to the frozen per-profile caps are accepted."""
    caps = nor_cfg.get("rate_caps_mbps")
    if caps is None:
        return dict(NORMAL_RATE_CAPS_MBPS)
    if not isinstance(caps, dict) or set(caps) != set(NORMAL_PROFILES):
        raise C1Error("normal.rate_caps_mbps must define exactly: " + ", ".join(NORMAL_PROFILES))
    out: dict[str, float] = {}
    for profile in NORMAL_PROFILES:
        try:
            value = float(caps[profile])
        except (TypeError, ValueError) as exc:
            raise C1Error(f"normal.rate_caps_mbps[{profile}] is not numeric") from exc
        if abs(value - NORMAL_RATE_CAPS_MBPS[profile]) > 1e-12:
            raise C1Error(f"normal.rate_caps_mbps[{profile}]={value} does not match frozen generator v2 cap {NORMAL_RATE_CAPS_MBPS[profile]}")
        out[profile] = value
    return out


def plan_campaign(manifest_path: Path | str, out_dir: Path | str) -> dict[str, Any]:
    man = read_json(manifest_path)
    for key in ("run_id", "target", "candidates"):
        if key not in man:
            raise C1Error(f"manifest missing {key}")
    tun_cfg = man.get("tunnel", {})
    nor_cfg = man.get("normal", {})
    rate_caps = _validated_rate_caps(nor_cfg)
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
        "normal_rate_cap_version": NORMAL_RATE_CAP_VERSION, "normal_rate_caps_mbps": rate_caps,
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


def _require_nongate_capture(man: dict[str, Any]) -> str:
    """Fail closed for gate-like manifests; capture runners produce NOT_A_GATE only.

    Gate capture requires concurrent isolated normal namespaces/background load and
    verified per-session attribution, which is not implemented/validated yet. Any
    gate_candidate mode, non-NOT_A_GATE label, or declared isolation mechanism is
    refused before output directories are created. Output labels are never copied
    from caller-supplied manifest fields.
    """
    mode = str(man.get("mode", "non_gate"))
    supplied_status = man.get("gate_status", GATE_STATUS_NONGATE)
    cap = man.get("capture") if isinstance(man.get("capture"), dict) else {}
    isolation = cap.get("isolation")
    isolation_set = isolation not in (None, "", "none", "None", False)
    if mode != "non_gate" or supplied_status != GATE_STATUS_NONGATE or isolation_set:
        raise C1Error(
            "capture runners are NON-GATE sequential mechanics only; gate_candidate/normal "
            "isolation/background orchestration is not implemented, so mode/gate_status/isolation "
            "must be non_gate/NOT_A_GATE/absent (refusing before creating output)"
        )
    return GATE_STATUS_NONGATE


def _capture_one(man: dict[str, Any], out: Path, sid: str, run_fn: Any, tmp_pcap: Path, keep_pcap: bool, window_us: int) -> dict[str, Any]:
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
    feat = extract_raw_file(raw_path, sid, window_us=window_us)
    validate_feature_row(feat)
    pcap_hash = sha256_file(tmp_pcap)
    if not keep_pcap:
        tmp_pcap.unlink()
    return {"result": res, "capture": {"records": len(shp["records"]), "stats": shp["stats"], "pcap_sha256": pcap_hash, "capture_seconds": t_cap1 - t_cap0, "raw_retained": bool(keep_pcap), "feature_window_us": int(window_us)}, "feature": feat, "raw_path": str(raw_path)}


def run_tunnel_campaign(manifest_path: Path | str, out_dir: Path | str, plan_dir: Path | str | None = None) -> dict[str, Any]:
    """Execute scheduled non-gate tunnel mechanics on a Linux capture host.

    Gate-mode capture is refused fail-closed until the approved gate orchestration is
    implemented and validated; outputs are always labelled NOT_A_GATE.
    """
    man = read_json(manifest_path)
    _require_nongate_capture(man)
    if os.name != "posix":
        raise C1Error("tunnel campaign capture requires Linux/POSIX; Windows local runs are mechanics only")
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    pdir = Path(plan_dir) if plan_dir else out / "plan"
    if not (pdir / "schedules/tunnel-schedule.json").exists():
        plan_campaign(manifest_path, pdir)
    sched = read_json(pdir / "schedules/tunnel-schedule.json")
    rows = execution_order(sched["sessions"])
    pgrp = _ProcessGroup()
    session_records: list[dict[str, Any]] = []
    keep_pcap = bool(man.get("capture", {}).get("keep_audit_pcap", False))
    tmp_dir = out / "pcap-temp"; tmp_dir.mkdir(parents=True, exist_ok=True)
    features_path = out / "features" / "all.jsonl"
    try:
        with JsonlStreamWriter(features_path) as feature_writer:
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
                window_us = feature_window_us_for_workload(row["workload"])
                def run_fn(row=row, adapter=adapter, seed=seed, target=target) -> dict[str, Any]:
                    return run_workload(row["workload"], adapter, target["host"], int(target["port"]), seed=seed)
                one = _capture_one(man, out, sid, run_fn, tmp_dir / f"{sid}.pcap", keep_pcap, window_us)
                session_records.append({"session_id": sid, "candidate": cand, "workload": row["workload"], "round": row["round"], "split": row["split"], "dev_group": row["dev_group"], "feature_window_us": window_us, "result": one["result"], "capture": one["capture"]})
                feature_writer.write(one["feature"])
                write_json(out / "capture-progress.json", {"gate_status": GATE_STATUS_NONGATE, "completed": len(session_records), "total": len(rows), "updated_at_utc": utc_now(), "feature_rows_written": feature_writer.rows, "feature_bytes_written": feature_writer.bytes_written})
    finally:
        pgrp.stop()
    write_json(out / "sessions-tunnel.json", {"gate_status": GATE_STATUS_NONGATE, "sessions": session_records})
    return {"gate_status": GATE_STATUS_NONGATE, "completed": len(session_records), "total": len(rows), "features_path": str(features_path)}


def run_normal_campaign(manifest_path: Path | str, out_dir: Path | str, plan_dir: Path | str | None = None) -> dict[str, Any]:
    """Execute scheduled synthetic normal-profile sessions through tcpdump (non-gate only).

    This sequential runner is NOT gate-eligible: it has no concurrent isolated
    namespaces/background load. Gate-like manifests are refused before output; all
    outputs are labelled NOT_A_GATE. Features stream once to disk (linear writes).
    """
    man = read_json(manifest_path)
    _require_nongate_capture(man)
    if os.name != "posix":
        raise C1Error("normal campaign capture requires Linux/POSIX; Windows local runs are mechanics only")
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    pdir = Path(plan_dir) if plan_dir else out / "plan"
    if not (pdir / "schedules/normal-schedule.json").exists():
        plan_campaign(manifest_path, pdir)
    sched = read_json(pdir / "schedules/normal-schedule.json")
    rows = execution_order(sched["sessions"])
    target = man["target"]
    nor = man.get("normal", {})
    _validated_rate_caps(nor)
    keep_pcap = bool(man.get("capture", {}).get("keep_audit_pcap", False))
    tmp_dir = out / "pcap-temp"; tmp_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    adapter = DirectTcpAdapter()
    features_path = out / "features" / "all.jsonl"
    normal_window_us = int(round(float(nor.get("observation_s", 30.0)) * 1_000_000))
    with JsonlStreamWriter(features_path) as feature_writer:
        for row in rows:
            sid = row["session_id"]
            seed = int(row["capture_seed"]) + int(row["order_in_block"]) + 1
            def run_fn(row=row, seed=seed) -> dict[str, Any]:
                return run_normal_profile(row["profile"], adapter, target["host"], int(target["port"]), seed=seed, duration_s=float(nor.get("observation_s", 30.0)), udp_host=nor.get("udp_host"), udp_port=nor.get("udp_port"))
            one = _capture_one(man, out, sid, run_fn, tmp_dir / f"{sid}.pcap", keep_pcap, normal_window_us)
            records.append({"session_id": sid, "profile": row["profile"], "round": row["round"], "split": row["split"], "dev_group": row["dev_group"], "feature_window_us": normal_window_us, "result": one["result"], "capture": one["capture"]})
            feature_writer.write(one["feature"])
            write_json(out / "normal-progress.json", {"gate_status": GATE_STATUS_NONGATE, "completed": len(records), "total": len(rows), "updated_at_utc": utc_now(), "feature_rows_written": feature_writer.rows, "feature_bytes_written": feature_writer.bytes_written})
    write_json(out / "sessions-normal.json", {"gate_status": GATE_STATUS_NONGATE, "sessions": records})
    return {"gate_status": GATE_STATUS_NONGATE, "completed": len(records), "total": len(rows), "features_path": str(features_path)}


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
