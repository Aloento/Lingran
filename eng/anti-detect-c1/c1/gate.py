"""Release-grade C1 gate manifest, approval, planning, preflight and Linux capture.

This module implements the gate-candidate wrapper documented in
anti-detect-eval-c1-execution-plan-r2.md.  It never writes an approval file and
never emits a final C1 verdict.  All gate capture runs require an already-granted
approval whose SHA-256 matches the frozen manifest, a fresh routed Linux host,
per-session network namespaces, verified artifacts/code and frozen schedules.
"""
from __future__ import annotations

import argparse
import copy
import datetime as _dt
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from .campaign import _validated_rate_caps, execution_order
from .capture import shape_records_from_pcap_file
from .common import (
    C1Error, CANDIDATES_PRIMARY, DESIGN_SHA256, FEATURE_VERSION, NORMAL_PROFILES,
    NORMAL_RATE_CAP_VERSION, PLAN_V12_SHA256, WORKLOADS,
    canonical_json, feature_window_us_for_workload, read_json, read_jsonl, sha256_file,
    sha256_text, utc_now, write_json, write_jsonl,
)
from .features import FEATURE_NAMES_SHA256, extract_raw_file, validate_feature_row
from .pilot import (
    _finish_load, _load_monitor, evaluate_host_load_baseline, host_load_limits,
    parse_tcpdump_summary, preflight_ncpu_matches,
)
from .schedule import make_normal_schedule, make_tunnel_schedule, schedule_minima_failures

GATE_MANIFEST_SCHEMA = "c1-release-gate-manifest-v1"
GATE_APPROVAL_SCHEMA = "c1-release-gate-approval-v1"
GATE_APPROVAL_DECISION = "APPROVE_C1_GATE_CAPTURE"
GATE_CANDIDATE_STATUS = "C1_GATE_CANDIDATE"
GATE_CAPTURE_SCHEMA = "c1-release-gate-capture-v1"
GATE_SESSION_SCHEMA = "c1-release-gate-session-v1"
GATE_PLAN_SCHEMA = "c1-release-gate-plan-v1"
GATE_CAPTURE_STATUS = "C1_GATE_CAPTURE_CANDIDATE_NOT_A_VERDICT"
GATE_PACKAGE_STATUS = "C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM"
GATE_BLOCK_RETRY_LIMIT_MAX = 5
GATE_MIN_CPU_COUNT = 4
GATE_REQUIRED_WORKLOADS = ("W1", "W2", "W3", "W4", "W5", "W6")
GATE_REQUIRED_CANDIDATES = ("S2", "U2")
GATE_POLICY_MAX_TRANSFER_CAP_BYTES = 128 * 1024 * 1024 * 1024  # 128 GiB
GATE_POLICY_MAX_DISK_CAP_BYTES = 128 * 1024 * 1024 * 1024      # 128 GiB
GATE_BPF_TEMPLATE = "ip and host {client_ip} and host {peer_host}"
GATE_DRAIN_S = 0.5
GATE_DEFAULT_TCPDUMP = "/usr/bin/tcpdump"
GATE_EVALUATOR_CRITICAL_FILES = (
    "c1/__init__.py", "c1/campaign.py", "c1/capture.py", "c1/cli.py", "c1/common.py",
    "c1/custody.py", "c1/features.py", "c1/gate.py", "c1/model.py", "c1/normal.py",
    "c1/package.py", "c1/pilot.py", "c1/schedule.py", "c1/target.py", "c1/workloads.py",
)
_PLACEHOLDER_VALUES = {"", "tbd", "todo", "placeholder", "replace-me", "replace_me", "replaceme", "pending", "awaiting", "none", "null", "not set", "not_set"}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_GIT_SHA = re.compile(r"^[0-9a-f]{7,64}$")
_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$")
_UPLINK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$")
_NETNS = re.compile(r"^[a-z0-9-]{2,15}$")
_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _is_int(v: Any) -> bool:
    return type(v) is int


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))


def _require(cond: Any, msg: str) -> None:
    if not cond:
        raise C1Error(msg)


def _nonempty_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or value.strip().lower() in _PLACEHOLDER_VALUES or "<" in value or ">" in value:
        raise C1Error(f"{where} must be a non-placeholder string")
    return value.strip()


def _hash64(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise C1Error(f"{where} must be a lowercase 64-hex SHA-256")
    return value


def _safe_rel_path(value: Any, where: str) -> str:
    s = _nonempty_str(value, where).replace("\\", "/")
    p = Path(s)
    if p.is_absolute() or ".." in p.parts or s.startswith("/") or not s:
        raise C1Error(f"{where} must be a relative path without traversal")
    return s


def _parse_utc(value: Any, where: str) -> _dt.datetime:
    if not isinstance(value, str):
        raise C1Error(f"{where} must be an ISO-8601 UTC timestamp ending in Z")
    try:
        return _dt.datetime.strptime(value, _UTC_FORMAT).replace(tzinfo=_dt.timezone.utc)
    except ValueError as exc:
        raise C1Error(f"{where} must match {_UTC_FORMAT}") from exc


def _iso(dt: _dt.datetime) -> str:
    return dt.astimezone(_dt.timezone.utc).strftime(_UTC_FORMAT)


def _now_dt() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def _reject_placeholders(obj: Any, path: str = "$") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _reject_placeholders(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _reject_placeholders(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        if obj.strip().lower() in _PLACEHOLDER_VALUES or (obj.startswith("<") and obj.endswith(">")):
            raise C1Error(f"{path} contains placeholder value {obj!r}")


def _normalize_arch(arch: str) -> str:
    a = str(arch).lower()
    if a in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if a in ("aarch64", "arm64"):
        return "aarch64"
    return a


def _is_loopback_host(value: str) -> bool:
    low = value.strip().lower()
    if low in ("localhost", "localhost.localdomain", "0.0.0.0", "::", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(low)
        return ip.is_loopback or ip.is_unspecified or ip.is_multicast
    except ValueError:
        return False


def _validate_platform(man: dict[str, Any]) -> None:
    plat = man.get("platform")
    _require(isinstance(plat, dict), "platform must be an object")
    _require(plat.get("os") == "linux", "platform.os must be linux")
    _require(_normalize_arch(plat.get("arch", "")) in ("x86_64", "aarch64"), "platform.arch must be x86_64/amd64 or aarch64/arm64")
    _nonempty_str(plat.get("hostname"), "platform.hostname")
    ncpu = plat.get("cpu_count")
    _require(_is_int(ncpu) and ncpu >= GATE_MIN_CPU_COUNT, f"platform.cpu_count must be an integer >= {GATE_MIN_CPU_COUNT}")
    uplink = plat.get("ns_uplink")
    _require(isinstance(uplink, str) and bool(_UPLINK.fullmatch(uplink)), "platform.ns_uplink must be a valid Linux interface name")
    prefix_len = plat.get("prefix_len")
    _require(_is_int(prefix_len) and 1 <= prefix_len <= 30, "platform.prefix_len must be an integer in 1..30")
    gw = plat.get("gateway_ip")
    try:
        gw_ip = ipaddress.ip_address(str(gw))
    except ValueError as exc:
        raise C1Error("platform.gateway_ip must be an IPv4 address") from exc
    _require(gw_ip.version == 4 and not _is_loopback_host(str(gw)), "platform.gateway_ip must be a non-loopback IPv4 address")
    pool = plat.get("ipv4_pool")
    _require(isinstance(pool, list) and len(pool) > 0, "platform.ipv4_pool must be a non-empty list of IPv4 addresses")
    net = ipaddress.ip_network(f"{gw_ip}/{prefix_len}", strict=False)
    seen: set[str] = set()
    for i, raw in enumerate(pool):
        try:
            ip = ipaddress.ip_address(str(raw))
        except ValueError as exc:
            raise C1Error(f"platform.ipv4_pool[{i}] must be an IPv4 address") from exc
        _require(ip.version == 4 and not _is_loopback_host(str(ip)), f"platform.ipv4_pool[{i}] must be non-loopback IPv4")
        _require(not ip.is_multicast, f"platform.ipv4_pool[{i}] must not be multicast")
        _require(ip in net, f"platform.ipv4_pool[{i}] is outside gateway subnet {net}")
        _require(str(ip) != str(gw_ip), f"platform.ipv4_pool[{i}] equals gateway_ip")
        _require(str(ip) not in seen, f"platform.ipv4_pool contains duplicate {ip}")
        seen.add(str(ip))


def _validate_runtime(man: dict[str, Any]) -> None:
    rt = man.get("runtime")
    _require(isinstance(rt, dict), "runtime must be an object")
    deploy = _nonempty_str(rt.get("deploy_root"), "runtime.deploy_root")
    out = _nonempty_str(rt.get("output_root"), "runtime.output_root")
    _require(deploy.startswith("/") and out.startswith("/"), "runtime.deploy_root and runtime.output_root must be absolute Linux paths")
    _require(not deploy.startswith("/tmp") and not out.startswith("/tmp"), "runtime paths must not be on /tmp (tmpfs)")
    _require(out.rstrip("/") == deploy.rstrip("/") + "/results", "runtime.output_root must equal runtime.deploy_root + '/results'")
    expected_policy = host_load_limits(int(man["platform"]["cpu_count"]))
    _require(rt.get("host_load_policy") == expected_policy, "runtime.host_load_policy must equal the frozen host-load limits for platform.cpu_count")


def _validate_path(man: dict[str, Any]) -> None:
    p = man.get("path")
    _require(isinstance(p, dict), "path must be an object")
    _require(p.get("kind") == "routed_external_peer", "path.kind must be routed_external_peer (loopback/on-host capture is forbidden)")
    peer = _nonempty_str(p.get("peer_host"), "path.peer_host")
    target = _nonempty_str(p.get("target_host"), "path.target_host")
    _require(not _is_loopback_host(peer), "path.peer_host must not be loopback/localhost")
    _require(not _is_loopback_host(target), "path.target_host must not be loopback/localhost")
    _require(peer == target, "path.target_host must equal path.peer_host for the frozen single-peer routed topology")
    for key in ("target_tcp_port", "target_udp_port"):
        port = p.get(key)
        _require(_is_int(port) and 1 <= port <= 65535, f"path.{key} must be an integer in 1..65535")


def _validate_candidates(man: dict[str, Any]) -> None:
    cands = man.get("candidates")
    _require(isinstance(cands, dict) and set(cands) == set(GATE_REQUIRED_CANDIDATES), "candidates must define exactly S2 and U2")
    for name in GATE_REQUIRED_CANDIDATES:
        cfg = cands[name]
        _require(isinstance(cfg, dict), f"candidates.{name} must be an object")
        cmd = cfg.get("launch_cmd")
        _require(isinstance(cmd, list) and len(cmd) >= 1 and all(isinstance(x, str) and x.strip() for x in cmd), f"candidates.{name}.launch_cmd must be a non-empty argv list")
        _require(cmd[0].startswith("/"), f"candidates.{name}.launch_cmd[0] must be an absolute path under runtime.deploy_root")
        _require(cfg.get("proxy_host") == "127.0.0.1", f"candidates.{name}.proxy_host must be 127.0.0.1 inside the per-session namespace")
        port = cfg.get("proxy_port")
        _require(_is_int(port) and 1 <= port <= 65535, f"candidates.{name}.proxy_port must be 1..65535")
        ready = cfg.get("ready_timeout_s", 30)
        _require(_is_num(ready) and 5 <= float(ready) <= 120, f"candidates.{name}.ready_timeout_s must be 5..120 seconds")
        env = cfg.get("env", {})
        _require(isinstance(env, dict), f"candidates.{name}.env must be an object")
        for k, v in env.items():
            _require(isinstance(k, str) and k and isinstance(v, str), f"candidates.{name}.env entries must be strings")
            if str(v).startswith("ENV:"):
                _require(bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(v)[4:])), f"candidates.{name}.env.{k} has invalid ENV: reference")
            else:
                _nonempty_str(v, f"candidates.{name}.env.{k}")


def _validate_capture_cfg(man: dict[str, Any]) -> None:
    c = man.get("capture")
    _require(isinstance(c, dict), "capture must be an object")
    _require(c.get("isolation") == "per_session_netns", "capture.isolation must be per_session_netns")
    _require(c.get("vantage") == "client_edge_macvlan", "capture.vantage must be client_edge_macvlan")
    _require(c.get("snaplen") == 96, "capture.snaplen must be 96")
    _require(c.get("orig_len_preserved") is True, "capture.orig_len_preserved must be true")
    _require(c.get("keep_audit_pcap") is False, "release gate capture must set keep_audit_pcap=false")
    buf = c.get("buffer_kib")
    _require(_is_int(buf) and buf >= 4096, "capture.buffer_kib must be an integer >= 4096")
    drain = c.get("post_worker_drain_s")
    _require(_is_num(drain) and float(drain) == GATE_DRAIN_S, f"capture.post_worker_drain_s must equal frozen {GATE_DRAIN_S}")
    _require(c.get("bpf_template") == GATE_BPF_TEMPLATE, "capture.bpf_template must equal the frozen IPv4 filter template")
    _require(c.get("fresh_candidate_process_per_session") is True, "capture.fresh_candidate_process_per_session must be true")
    _require(c.get("require_kernel_drops_zero") is True, "capture.require_kernel_drops_zero must be true")
    _require(c.get("tail_gap_gate_condition") is False, "capture.tail_gap_gate_condition must be false (tail gap is descriptive, matching attempt3)")
    attempts = c.get("max_block_attempts")
    _require(_is_int(attempts) and 2 <= attempts <= GATE_BLOCK_RETRY_LIMIT_MAX, f"capture.max_block_attempts must be 2..{GATE_BLOCK_RETRY_LIMIT_MAX}")
    tcpdump_bin = c.get("tcpdump_bin", GATE_DEFAULT_TCPDUMP)
    _require(isinstance(tcpdump_bin, str) and tcpdump_bin.startswith("/"), "capture.tcpdump_bin must be an absolute path")
    if "bpf_template" in c:
        _require("{client_ip}" in c["bpf_template"] and "{peer_host}" in c["bpf_template"], "capture.bpf_template must contain {client_ip} and {peer_host}")


def _validate_schedules_cfg(man: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    tcfg = man.get("tunnel")
    ncfg = man.get("normal")
    _require(isinstance(tcfg, dict), "tunnel schedule config required")
    _require(isinstance(ncfg, dict), "normal schedule config required")
    _require(tcfg.get("candidates") == list(GATE_REQUIRED_CANDIDATES), "tunnel.candidates must be exactly [S2, U2]")
    _require(tcfg.get("workloads") == list(GATE_REQUIRED_WORKLOADS), "tunnel.workloads must be exactly W1..W6 in frozen order")
    _require(tcfg.get("rounds") == 15, "tunnel.rounds must be 15")
    per = tcfg.get("per_cell_per_round")
    _require(_is_int(per) and per in (4, 8), "tunnel.per_cell_per_round must be 4 (minimum) or 8 (target)")
    _require(_is_int(tcfg.get("seed")), "tunnel.seed must be an integer")
    total = ncfg.get("total")
    _require(_is_int(total) and total in (30000, 50000), "normal.total must be 30000 (minimum) or 50000 (target)")
    _require(ncfg.get("rounds") == 15, "normal.rounds must be 15")
    obs = ncfg.get("observation_s")
    _require(_is_num(obs) and float(obs) == 30.0, "normal.observation_s must equal frozen 30.0")
    _require(ncfg.get("profiles") == list(NORMAL_PROFILES), "normal.profiles must equal the frozen five profiles in order")
    slots = ncfg.get("slots")
    _require(_is_int(slots) and 1 <= slots <= 64, "normal.slots must be an integer in 1..64")
    _require(_is_int(ncfg.get("seed")), "normal.seed must be an integer")
    _require(f"{NORMAL_RATE_CAP_VERSION}" == ncfg.get("rate_cap_version", NORMAL_RATE_CAP_VERSION), "normal.rate_cap_version mismatch")
    _validated_rate_caps(ncfg)
    pool_len = len(man["platform"]["ipv4_pool"])
    _require(pool_len >= slots, f"platform.ipv4_pool must have at least normal.slots={slots} addresses, got {pool_len}")
    t_sched = make_tunnel_schedule(
        man["run_id"], candidates=tuple(tcfg["candidates"]), workloads=tuple(tcfg["workloads"]),
        rounds=int(tcfg["rounds"]), per_cell_per_round=int(per), seed=int(tcfg["seed"]))
    n_sched = make_normal_schedule(
        man["run_id"], total=int(total), profiles=tuple(ncfg["profiles"]), rounds=int(ncfg["rounds"]),
        seed=int(ncfg["seed"]))
    min_t = make_tunnel_schedule(man["run_id"], candidates=tuple(tcfg["candidates"]), workloads=tuple(tcfg["workloads"]),
                                 rounds=int(tcfg["rounds"]), per_cell_per_round=4, seed=int(tcfg["seed"]))
    min_n = make_normal_schedule(man["run_id"], total=30000, profiles=tuple(ncfg["profiles"]), rounds=int(ncfg["rounds"]),
                                 seed=int(ncfg["seed"]))
    for label, ts, ns in (("requested", t_sched, n_sched), ("minimum", min_t, min_n)):
        fails = schedule_minima_failures(ts["sessions"], ns["sessions"], target=False)
        _require(not fails, f"{label} schedule violates frozen C1 minima: {'; '.join(fails[:5])}")
    return tcfg, ncfg, t_sched, n_sched


def _validate_budget(man: dict[str, Any], t_sched: dict[str, Any], n_sched: dict[str, Any]) -> dict[str, Any]:
    b = man.get("budget")
    _require(isinstance(b, dict), "budget must be an object")
    measured_profiles = b.get("measured_profile_bytes")
    measured_tunnel = b.get("measured_tunnel_bytes")
    _require(isinstance(measured_profiles, dict) and set(measured_profiles) == set(NORMAL_PROFILES), "budget.measured_profile_bytes must define exactly the five normal profiles")
    _require(isinstance(measured_tunnel, dict) and set(measured_tunnel) == set(GATE_REQUIRED_WORKLOADS), "budget.measured_tunnel_bytes must define exactly W1..W6")
    for p, v in measured_profiles.items():
        _require(_is_num(v) and float(v) > 0, f"budget.measured_profile_bytes[{p}] must be > 0")
    for w, v in measured_tunnel.items():
        _require(_is_num(v) and float(v) >= 0, f"budget.measured_tunnel_bytes[{w}] must be >= 0")
    smoke = b.get("smoke_sessions_per_profile")
    _require(_is_int(smoke) and smoke >= 3, "budget.smoke_sessions_per_profile must be >= 3 (measured, not guessed)")
    factor = b.get("wire_overhead_factor")
    _require(_is_num(factor) and 1.0 <= float(factor) <= 1.25, "budget.wire_overhead_factor must be in 1.0..1.25")
    headroom = b.get("safety_headroom_fraction")
    _require(_is_num(headroom) and 0.10 <= float(headroom) <= 0.50, "budget.safety_headroom_fraction must be in 0.10..0.50")
    cap = b.get("hard_transfer_cap_bytes")
    disk_cap = b.get("hard_disk_cap_bytes")
    disk_reserve = b.get("disk_reserve_bytes")
    disk_proj = b.get("projected_disk_bytes_target")
    for name, val in (("hard_transfer_cap_bytes", cap), ("hard_disk_cap_bytes", disk_cap), ("disk_reserve_bytes", disk_reserve), ("projected_disk_bytes_target", disk_proj)):
        _require(_is_int(val) and val >= 0, f"budget.{name} must be a non-negative integer")
    _require(0 < cap <= GATE_POLICY_MAX_TRANSFER_CAP_BYTES, f"budget.hard_transfer_cap_bytes must be in (0, {GATE_POLICY_MAX_TRANSFER_CAP_BYTES}]")
    _require(0 < disk_cap <= GATE_POLICY_MAX_DISK_CAP_BYTES, f"budget.hard_disk_cap_bytes must be in (0, {GATE_POLICY_MAX_DISK_CAP_BYTES}]")
    min_t = make_tunnel_schedule(man["run_id"], candidates=tuple(man["tunnel"]["candidates"]), workloads=tuple(man["tunnel"]["workloads"]),
                                 rounds=int(man["tunnel"]["rounds"]), per_cell_per_round=4, seed=int(man["tunnel"]["seed"]))
    min_n = make_normal_schedule(man["run_id"], total=30000, profiles=tuple(man["normal"]["profiles"]),
                                 rounds=int(man["normal"]["rounds"]), seed=int(man["normal"]["seed"]))

    def project(ts: dict[str, Any], ns: dict[str, Any]) -> dict[str, Any]:
        normal_bytes = sum(int(float(measured_profiles[p]) * sum(1 for r in ns["sessions"] if r["profile"] == p)) for p in NORMAL_PROFILES)
        tunnel_bytes = sum(int(float(measured_tunnel[w]) * sum(1 for r in ts["sessions"] if r["workload"] == w)) for w in GATE_REQUIRED_WORKLOADS)
        wire_bytes = int(math.ceil((normal_bytes + tunnel_bytes) * float(factor)))
        return {"normal_app_bytes": normal_bytes, "tunnel_app_bytes": tunnel_bytes,
                "wire_bytes": wire_bytes, "required_transfer_cap_bytes": int(math.ceil(wire_bytes / (1.0 - float(headroom)))),
                "normal_sessions": len(ns["sessions"]), "tunnel_sessions": len(ts["sessions"])}
    target = project(t_sched, n_sched)
    minimum = project(min_t, min_n)
    _require(target["wire_bytes"] <= int(cap), f"budgeted target wire bytes {target['wire_bytes']} exceed hard_transfer_cap_bytes {cap}")
    _require(target["required_transfer_cap_bytes"] <= int(cap), f"requested transfer cap {cap} lacks required headroom: need >= {target['required_transfer_cap_bytes']} bytes")
    _require(minimum["wire_bytes"] <= int(cap), "minimum-corpus wire projection exceeds transfer cap")
    _require(disk_proj <= int(disk_cap), f"projected_disk_bytes_target {disk_proj} exceeds hard_disk_cap_bytes {disk_cap}")
    _require(int(disk_cap) * (1.0 - float(headroom)) >= disk_proj, "hard_disk_cap_bytes lacks required headroom over projected_disk_bytes_target")
    # Wall-clock projection with round-barrier concurrency; tunnel is serialized.
    slots = int(man["normal"]["slots"])
    normal_by_round: dict[int, int] = defaultdict(int)
    for row in n_sched["sessions"]:
        normal_by_round[int(row["round"])] += 1
    normal_wall_s = sum(math.ceil(c / slots) * float(man["normal"]["observation_s"]) for _, c in sorted(normal_by_round.items()))
    tunnel_counts: dict[str, int] = defaultdict(int)
    for row in t_sched["sessions"]:
        tunnel_counts[row["workload"]] += 1
    tunnel_wall_s = sum(tunnel_counts[w] * float(WORKLOADS[w]["max_observation_s"]) for w in GATE_REQUIRED_WORKLOADS)
    return {
        "normal_training_corpus_sessions": target["normal_sessions"], "tunnel_sessions": target["tunnel_sessions"],
        "minimum_normal_sessions": minimum["normal_sessions"], "minimum_tunnel_sessions": minimum["tunnel_sessions"],
        "measured_profile_bytes": {k: int(v) for k, v in measured_profiles.items()},
        "measured_tunnel_bytes": {k: int(v) for k, v in measured_tunnel.items()},
        "wire_overhead_factor": float(factor), "safety_headroom_fraction": float(headroom),
        "hard_transfer_cap_bytes": int(cap), "hard_disk_cap_bytes": int(disk_cap),
        "disk_reserve_bytes": int(disk_reserve), "projected_disk_bytes_target": int(disk_proj),
        "projection_target": target, "projection_minimum": minimum,
        "estimated_normal_wall_seconds": normal_wall_s, "estimated_normal_wall_hours": normal_wall_s / 3600.0,
        "estimated_tunnel_wall_seconds": tunnel_wall_s, "estimated_tunnel_wall_hours": tunnel_wall_s / 3600.0,
        "estimated_total_pure_capture_hours": (normal_wall_s + tunnel_wall_s) / 3600.0,
    }


def _validate_artifact_block(label: str, block: Any) -> dict[str, Any]:
    _require(isinstance(block, dict), f"artifacts.{label} must be an object")
    if label in GATE_REQUIRED_CANDIDATES:
        sha = block.get("commit")
        _require(isinstance(sha, str) and bool(_GIT_SHA.fullmatch(sha)), f"artifacts.{label}.commit must be a git SHA")
    else:
        _nonempty_str(block.get("version"), f"artifacts.{label}.version")
    _hash64(block.get("archive_sha256"), f"artifacts.{label}.archive_sha256")
    bins = block.get("binaries")
    _require(isinstance(bins, dict) and len(bins) > 0, f"artifacts.{label}.binaries must be a non-empty object")
    out: dict[str, Any] = {}
    for rel, ent in bins.items():
        safe = _safe_rel_path(rel, f"artifacts.{label}.binaries key")
        _require(isinstance(ent, dict), f"artifacts.{label}.binaries.{safe} must be an object")
        _require(_is_int(ent.get("bytes")) and ent["bytes"] >= 0, f"artifacts.{label}.binaries.{safe}.bytes must be non-negative int")
        out[safe] = {"sha256": _hash64(ent.get("sha256"), f"artifacts.{label}.binaries.{safe}.sha256"), "bytes": int(ent["bytes"])}
    return out


def _validate_artifacts(man: dict[str, Any]) -> None:
    a = man.get("artifacts")
    _require(isinstance(a, dict), "artifacts must be an object")
    cands = a.get("candidates")
    _require(isinstance(cands, dict) and set(cands) == set(GATE_REQUIRED_CANDIDATES), "artifacts.candidates must define exactly S2 and U2")
    for name in GATE_REQUIRED_CANDIDATES:
        _validate_artifact_block(name, cands[name])
    upstream = a.get("upstream")
    _require(isinstance(upstream, dict), "artifacts.upstream must be an object")
    _validate_artifact_block("upstream", upstream)
    deploy = str(man["runtime"]["deploy_root"]).rstrip("/")
    for name in GATE_REQUIRED_CANDIDATES:
        cmd0 = str(man["candidates"][name]["launch_cmd"][0])
        _require(cmd0.startswith(deploy + "/") and "/../" not in cmd0, f"candidates.{name}.launch_cmd[0] must be under runtime.deploy_root")
        rel = cmd0[len(deploy) + 1:]
        _require(rel in cands[name]["binaries"], f"candidates.{name}.launch_cmd[0] must be listed in artifacts.candidates.{name}.binaries")


def _validate_evaluator_and_roles(man: dict[str, Any]) -> None:
    ev = man.get("evaluator")
    _require(isinstance(ev, dict), "evaluator must be an object")
    commit = ev.get("commit")
    _require(isinstance(commit, str) and bool(_GIT_SHA.fullmatch(commit)), "evaluator.commit must be a git SHA")
    files = ev.get("files")
    _require(isinstance(files, dict) and len(files) > 0, "evaluator.files must freeze the evaluator source files")
    normalized: set[str] = set()
    for rel, ent in files.items():
        safe = _safe_rel_path(rel, "evaluator.files key")
        _require(safe in GATE_EVALUATOR_CRITICAL_FILES or safe.startswith("c1/"), f"evaluator.files may only freeze c1/** source files, got {safe}")
        _require(isinstance(ent, dict), f"evaluator.files.{safe} must be an object")
        _hash64(ent.get("sha256"), f"evaluator.files.{safe}.sha256")
        _require(_is_int(ent.get("bytes")) and ent["bytes"] >= 0, f"evaluator.files.{safe}.bytes must be int")
        normalized.add(safe)
    for crit in GATE_EVALUATOR_CRITICAL_FILES:
        _require(crit in normalized, f"evaluator.files missing critical file {crit}")
    cust = man.get("custodian")
    _require(isinstance(cust, dict), "custodian assignment required")
    _nonempty_str(cust.get("name"), "custodian.name")
    _nonempty_str(cust.get("key_delivery"), "custodian.key_delivery")
    _require(cust.get("holds_labels_until_adjudication") is True, "custodian.holds_labels_until_adjudication must be true")
    rt = man.get("red_team")
    _require(isinstance(rt, dict), "red_team assignment required")
    for k in ("r1_name", "r2_name", "protocol_document_sha256"):
        if k == "protocol_document_sha256":
            _hash64(rt.get(k), "red_team.protocol_document_sha256")
        else:
            _nonempty_str(rt.get(k), f"red_team.{k}")
    _require(rt.get("independent_of_candidate_authors") is True, "red_team.independent_of_candidate_authors must be true")
    _require(rt.get("blind_before_unblinding_attested") is True, "red_team.blind_before_unblinding_attested must be true")
    _require(rt.get("r1_name") != rt.get("r2_name"), "red_team.r1_name and r2_name must differ")


def validate_gate_manifest(man: Any) -> dict[str, Any]:
    """Validate and freeze-check a release-grade gate manifest (offline, pure)."""
    _require(isinstance(man, dict), "gate manifest must be an object")
    allowed_top = {"schema", "mode", "gate_status", "run_id", "governing", "platform", "runtime", "path",
                   "candidates", "capture", "tunnel", "normal", "budget", "evaluator", "custodian", "red_team",
                   "artifacts", "window_request", "approval_request"}
    extra_keys = sorted(set(man) - allowed_top)
    _require(not extra_keys, f"manifest has unrecognized top-level keys: {extra_keys}")
    _require(man.get("schema") == GATE_MANIFEST_SCHEMA, f"manifest.schema must be {GATE_MANIFEST_SCHEMA}")
    _require(man.get("mode") == "gate_candidate", "manifest.mode must be gate_candidate")
    _require(man.get("gate_status") == GATE_CANDIDATE_STATUS, f"manifest.gate_status must be {GATE_CANDIDATE_STATUS}")
    run_id = man.get("run_id")
    _require(isinstance(run_id, str) and bool(_RUN_ID.fullmatch(run_id)), "manifest.run_id must be 3..80 safe characters")
    _reject_placeholders(man)
    gov = man.get("governing")
    _require(isinstance(gov, dict), "governing must be an object")
    _require(gov.get("plan_v1_2_sha256") == PLAN_V12_SHA256, "governing.plan_v1_2_sha256 does not match the governing plan v1.2")
    _require(gov.get("c1_design_sha256") == DESIGN_SHA256, "governing.c1_design_sha256 does not match the C1 design")
    _nonempty_str(gov.get("preregistration_path"), "governing.preregistration_path")
    _hash64(gov.get("preregistration_sha256"), "governing.preregistration_sha256")
    _validate_platform(man)
    _validate_runtime(man)
    _validate_path(man)
    _validate_candidates(man)
    _validate_capture_cfg(man)
    tcfg, ncfg, t_sched, n_sched = _validate_schedules_cfg(man)
    _validate_artifacts(man)
    _validate_evaluator_and_roles(man)
    projection = _validate_budget(man, t_sched, n_sched)
    req = man.get("window_request")
    _require(isinstance(req, dict), "window_request must be an object")
    earliest = _parse_utc(req.get("earliest_start_utc"), "window_request.earliest_start_utc")
    latest = _parse_utc(req.get("latest_end_utc"), "window_request.latest_end_utc")
    _require(latest > earliest, "window_request.latest_end_utc must be after earliest_start_utc")
    max_hours = req.get("max_duration_hours")
    _require(_is_num(max_hours) and 0 < float(max_hours) <= 168, "window_request.max_duration_hours must be >0 and <=168")
    ar = man.get("approval_request")
    _require(isinstance(ar, dict), "approval_request must be an object")
    _require(ar.get("schema") == GATE_APPROVAL_SCHEMA and ar.get("decision") == GATE_APPROVAL_DECISION and ar.get("gate_status") == GATE_CANDIDATE_STATUS,
             "approval_request must freeze the release gate schema/decision/gate_status")
    _nonempty_str(ar.get("scope"), "approval_request.scope")
    result = dict(man)
    result["_validated_projection"] = projection
    return result


def compute_gate_projection(man: dict[str, Any]) -> dict[str, Any]:
    """Return the deterministic budget/schedule projection for a validated manifest."""
    _validate_schedules_cfg(man)
    _, _, t_sched, n_sched = _validate_schedules_cfg(man)
    return _validate_budget(man, t_sched, n_sched)


def validate_gate_approval(man: dict[str, Any], manifest_sha256: str, approval: Any,
                           now: _dt.datetime | None = None, check_now: bool = True) -> dict[str, Any]:
    """Validate an explicit exact-hash approval; never creates or writes an approval."""
    _require(isinstance(approval, dict), "approval must be an object")
    _require(approval.get("schema") == GATE_APPROVAL_SCHEMA, f"approval.schema must be {GATE_APPROVAL_SCHEMA}")
    _require(approval.get("decision") == GATE_APPROVAL_DECISION, f"approval.decision must be {GATE_APPROVAL_DECISION}")
    _require(approval.get("gate_status") == GATE_CANDIDATE_STATUS, f"approval.gate_status must be {GATE_CANDIDATE_STATUS}")
    _hash64(approval.get("approved_manifest_sha256"), "approval.approved_manifest_sha256")
    _require(approval["approved_manifest_sha256"] == manifest_sha256, "approval does not match the frozen manifest SHA-256")
    for k in ("granted_by", "granted_at_utc", "scope"):
        _nonempty_str(approval.get(k), f"approval.{k}")
    _require(approval["scope"].strip() == man["approval_request"]["scope"].strip(), "approval.scope must equal manifest.approval_request.scope exactly")
    for flag in ("host_exclusive_confirmed", "no_gate_verdict_claim_acknowledged", "frozen_artifacts_accepted",
                 "custodian_and_redteam_assignments_accepted", "exact_manifest_only"):
        _require(approval.get(flag) is True, f"approval.{flag} must be true")
    now = now or _now_dt()
    granted_at = _parse_utc(approval.get("granted_at_utc"), "approval.granted_at_utc")
    if check_now:
        _require(granted_at <= now, "approval.granted_at_utc is in the future")
    win = approval.get("granted_window_utc")
    _require(isinstance(win, dict), "approval.granted_window_utc required")
    start = _parse_utc(win.get("start"), "granted_window_utc.start")
    end = _parse_utc(win.get("end"), "granted_window_utc.end")
    _require(end > start, "granted window end must be after start")
    req = man["window_request"]
    earliest = _parse_utc(req["earliest_start_utc"], "window_request.earliest_start_utc")
    latest = _parse_utc(req["latest_end_utc"], "window_request.latest_end_utc")
    _require(start >= earliest and end <= latest, "granted window is outside manifest window_request bounds")
    _require((end - start).total_seconds() <= float(req["max_duration_hours"]) * 3600.0, "granted window exceeds max_duration_hours")
    if check_now:
        _require(start <= now < end, f"current time {_iso(now)} is outside the lead-granted exclusive window {_iso(start)}..{_iso(end)}")
    return {"window_start": start, "window_end": end, "now": now, "manifest_sha256": manifest_sha256}


def evaluator_file_entries(code_root: Path | str) -> dict[str, dict[str, Any]]:
    """Compute the frozen evaluator source file table (all c1/**/*.py files)."""
    root = Path(code_root)
    c1dir = root / "c1"
    _require(c1dir.is_dir(), f"evaluator code root {root} has no c1/ directory")
    out: dict[str, dict[str, Any]] = {}
    for p in sorted(c1dir.rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        rel = p.relative_to(root).as_posix()
        out[rel] = {"sha256": sha256_file(p), "bytes": p.stat().st_size}
    return out


def verify_gate_code_freeze(man: dict[str, Any], code_root: Path | str) -> dict[str, Any]:
    """Require the frozen evaluator table to match the exact c1/**/*.py source tree."""
    frozen = man["evaluator"]["files"]
    actual = evaluator_file_entries(code_root)
    listed = { _safe_rel_path(k, "evaluator.files key"): v for k, v in frozen.items() }
    missing = sorted(set(listed) - set(actual))
    extra = sorted(set(actual) - set(listed))
    mismatched: list[str] = []
    for rel, ent in listed.items():
        if rel in actual and (actual[rel]["sha256"] != ent.get("sha256") or actual[rel]["bytes"] != ent.get("bytes")):
            mismatched.append(rel)
    failures = []
    if missing: failures.append(f"frozen files missing from code_root: {missing[:5]}")
    if extra: failures.append(f"unfrozen c1 source files present: {extra[:5]}")
    if mismatched: failures.append(f"hash/size mismatch: {mismatched[:5]}")
    if failures:
        raise C1Error("gate evaluator code freeze mismatch: " + "; ".join(failures))
    return {"ok": True, "files": len(actual), "tree_sha256": sha256_text(canonical_json(actual))}


def verify_gate_artifacts(man: dict[str, Any], deploy_root: Path | str) -> dict[str, Any]:
    """Verify every candidate and upstream binary against the frozen manifest."""
    root = Path(deploy_root).resolve()
    checked: dict[str, Any] = {}

    def visit(label: str, block: dict[str, Any]) -> None:
        for rel, ent in block["binaries"].items():
            p = (root / rel).resolve()
            try:
                p.relative_to(root)
            except ValueError as exc:
                raise C1Error(f"artifact path escapes deploy_root: {rel}") from exc
            _require(p.is_file(), f"missing frozen artifact {label}/{rel}")
            size = p.stat().st_size
            digest = sha256_file(p)
            _require(size == int(ent["bytes"]), f"artifact size mismatch {label}/{rel}: {size} != {ent['bytes']}")
            _require(digest == ent["sha256"], f"artifact hash mismatch {label}/{rel}")
            checked[f"{label}/{rel}"] = {"sha256": digest, "bytes": size}
    for name in GATE_REQUIRED_CANDIDATES:
        visit(name, man["artifacts"]["candidates"][name])
    visit("upstream", man["artifacts"]["upstream"])
    for name in GATE_REQUIRED_CANDIDATES:
        cmd0_str = str(man["candidates"][name]["launch_cmd"][0])
        deploy_str = str(man["runtime"]["deploy_root"]).rstrip("/")
        _require(cmd0_str.startswith(deploy_str + "/"), f"candidates.{name}.launch_cmd[0] must be under runtime.deploy_root")
        rel = cmd0_str[len(deploy_str) + 1:]
        key = f"{name}/{rel}"
        _require(key in checked, f"candidates.{name}.launch_cmd[0] was not verified in artifacts")
        if os.name == "posix":
            _require(os.access(root / rel, os.X_OK), f"candidate entrypoint not executable: {root / rel}")
    return {"ok": True, "checked": checked}


def plan_gate_capture(manifest_path: Path | str, out_dir: Path | str) -> dict[str, Any]:
    """Write frozen schedules + plan to a new directory (offline; never approves anything)."""
    mp = Path(manifest_path)
    man = validate_gate_manifest(read_json(mp))
    projection = man.pop("_validated_projection")
    out = Path(out_dir)
    try:
        out.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise C1Error(f"refusing to overwrite existing plan directory {out}") from exc
    tcfg, ncfg, t_sched, n_sched = _validate_schedules_cfg(man)
    write_json(out / "schedules" / "tunnel-schedule.json", t_sched)
    write_json(out / "schedules" / "normal-schedule.json", n_sched)
    manifest_sha = sha256_file(mp)
    plan = {
        "schema": GATE_PLAN_SCHEMA, "gate_status": "C1_GATE_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT",
        "status": "PLAN_ONLY", "run_id": man["run_id"], "manifest_sha256": manifest_sha,
        "created_at_utc": utc_now(), "projection": projection,
        "tunnel_counts": t_sched["counts"], "normal_counts": n_sched["counts"],
        "normal_schedule_sha256": sha256_file(out / "schedules" / "normal-schedule.json"),
        "tunnel_schedule_sha256": sha256_file(out / "schedules" / "tunnel-schedule.json"),
        "governing": man["governing"], "custodian": man["custodian"], "red_team": man["red_team"],
        "approval_request": man["approval_request"], "window_request": man["window_request"],
        "note": "Plan only; no capture or gate verdict. Running requires a lead-issued exact-hash approval matching manifest_sha256 and an exclusive window.",
    }
    write_json(out / "GATE-PLAN.json", plan)
    return plan


def _run(argv: list[str], timeout: float = 30.0, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout, env=env, check=False)


def _must(argv: list[str], timeout: float = 30.0, env: dict[str, str] | None = None, what: str = "") -> subprocess.CompletedProcess[str]:
    cp = _run(argv, timeout=timeout, env=env)
    if cp.returncode != 0:
        raise C1Error(f"command failed ({what or ' '.join(argv[:4])}): rc={cp.returncode}: {(cp.stderr or cp.stdout).strip()[:400]}")
    return cp


def _ns_exec(ns: str, argv: list[str]) -> list[str]:
    return ["ip", "netns", "exec", ns] + argv


def _ns_tcp_check(ns: str, host: str, port: int, timeout_s: float = 2.0) -> bool:
    code = "import socket,sys; s=socket.create_connection((%r,%d),1.0); s.close()" % (host, int(port))
    cp = _run(_ns_exec(ns, [sys.executable, "-c", code]), timeout=max(3.0, timeout_s + 2.0))
    return cp.returncode == 0


class MacvlanClient:
    """One ephemeral client-only namespace attached to the routed uplink by macvlan."""
    def __init__(self, tag: str, client_ip: str, prefix_len: int, gateway_ip: str, uplink: str) -> None:
        if not re.fullmatch(r"[a-z0-9]{2,10}", tag):
            raise C1Error("invalid macvlan session tag")
        self.ns = f"c1g-{tag}"
        if len(self.ns) > 15 or not _NETNS.fullmatch(self.ns):
            raise C1Error("netns name too long/invalid")
        self.client_ip = client_ip; self.prefix_len = int(prefix_len)
        self.gateway_ip = gateway_ip; self.uplink = uplink
        # Unique host-side temporary name before the link moves into the namespace;
        # every session is created concurrently by normal-round workers.
        self.iface = f"c1m{tag[:8]}"
        if len(self.iface) > 15:
            raise C1Error("macvlan interface name too long")
        self.created = False

    def setup(self) -> "MacvlanClient":
        _require(platform.system() == "Linux", "macvlan gate topology requires Linux")
        _require(os.geteuid() == 0, "macvlan gate topology requires root/CAP_NET_ADMIN")
        _require(not (Path("/var/run/netns") / self.ns).exists(), f"refusing to reuse existing netns {self.ns}")
        try:
            _must(["ip", "netns", "add", self.ns], what="ip netns add")
            self.created = True
            _must(_ns_exec(self.ns, ["ip", "link", "set", "lo", "up"]))
            _must(["ip", "link", "add", self.iface, "link", self.uplink, "type", "macvlan", "mode", "bridge"], what="ip link add macvlan")
            _must(["ip", "link", "set", self.iface, "netns", self.ns])
            _must(_ns_exec(self.ns, ["ip", "addr", "add", f"{self.client_ip}/{self.prefix_len}", "dev", self.iface]))
            _must(_ns_exec(self.ns, ["ip", "link", "set", self.iface, "up"]))
            _must(_ns_exec(self.ns, ["ip", "route", "add", "default", "via", self.gateway_ip, "dev", self.iface]), what="default route")
            return self
        except Exception:
            self.teardown()
            raise

    def teardown(self) -> dict[str, Any]:
        errors: list[dict[str, Any]] = []
        if self.created:
            cp = _run(["ip", "netns", "del", self.ns], timeout=15.0)
            if cp.returncode != 0 and (Path("/var/run/netns") / self.ns).exists():
                errors.append({"ns": self.ns, "rc": cp.returncode, "stderr": (cp.stderr or cp.stdout).strip()[:300]})
            self.created = False
        remaining = bool((Path("/var/run/netns") / self.ns).exists())
        return {"ns": self.ns, "errors": errors, "remaining": remaining}


class _ManagedProc:
    def __init__(self, argv: list[str], log_path: Path, env: dict[str, str] | None = None, cwd: Path | str | None = None) -> None:
        self.argv = argv; self.log_path = log_path; self.env = env; self.cwd = cwd
        self.proc: subprocess.Popen[bytes] | None = None; self._f: Any = None

    def start(self) -> "_ManagedProc":
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._f = open(self.log_path, "xb")
        env = dict(os.environ)
        if self.env:
            env.update(self.env)
        self.proc = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL, stdout=self._f, stderr=subprocess.STDOUT,
                                     env=env, cwd=self.cwd, start_new_session=True)
        return self

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def wait(self, timeout: float) -> int | None:
        return self.proc.wait(timeout=timeout) if self.proc is not None else None

    def stop(self, timeout: float = 5.0) -> int | None:
        rc = None
        if self.proc is not None:
            if self.proc.poll() is None:
                try:
                    os.killpg(self.proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    self.proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(self.proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        self.proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        pass
            rc = self.proc.poll()
        if self._f is not None:
            try:
                self._f.close()
            except OSError:
                pass
            self._f = None
        return rc


def _resolved_candidate_env(cfg: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in cfg.get("env", {}).items():
        s = str(v)
        if s.startswith("ENV:"):
            name = s[4:]
            val = os.environ.get(name)
            _require(val is not None and val != "", f"candidate env reference ENV:{name} is missing at runtime")
            out[str(k)] = val
        else:
            out[str(k)] = s
    return out


def _pcap_header_ready(pcap_path: Path) -> bool:
    return pcap_path.exists() and pcap_path.stat().st_size >= 24


def _start_tcpdump(ns: str, iface: str, bpf: str, pcap_path: Path, tcpdump_bin: str, snaplen: int, buffer_kib: int) -> subprocess.Popen[bytes]:
    if pcap_path.exists():
        raise C1Error(f"refusing to overwrite pcap {pcap_path}")
    pcap_path.parent.mkdir(parents=True, exist_ok=True)
    argv = _ns_exec(ns, [tcpdump_bin, "-i", iface, "-s", str(snaplen), "-U", "-B", str(buffer_kib), "-w", str(pcap_path), bpf])
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise C1Error(f"tcpdump exited early rc={proc.returncode}: {err.decode('utf-8', 'replace')[-400:]}")
        if _pcap_header_ready(pcap_path):
            return proc
        time.sleep(0.05)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.communicate()
    raise C1Error("tcpdump did not create pcap header within 8 s")


def _stop_tcpdump(proc: subprocess.Popen[bytes] | None, timeout_s: float = 8.0) -> dict[str, Any]:
    if proc is None:
        return {"exit_code": None, "stdout": "", "stderr": ""}
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate(timeout=5.0)
    return {"exit_code": proc.returncode, "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}


def worker_main(argv: list[str] | None = None) -> int:
    """Worker executed inside the client namespace; outputs a JSON result only."""
    from .normal import run_normal_profile
    from .workloads import DirectTcpAdapter, Socks5TcpAdapter, run_workload
    ap = argparse.ArgumentParser(description="C1 gate session worker")
    ap.add_argument("--kind", choices=["normal", "tunnel"], required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--target-host", required=True)
    ap.add_argument("--target-port", type=int, required=True)
    ap.add_argument("--profile", default=None)
    ap.add_argument("--workload", default=None)
    ap.add_argument("--duration-s", type=float, default=30.0)
    ap.add_argument("--udp-port", type=int, default=None)
    ap.add_argument("--proxy-host", default="127.0.0.1")
    ap.add_argument("--proxy-port", type=int, default=None)
    args = ap.parse_args(argv)
    out = Path(args.out)
    result: dict[str, Any]
    try:
        if args.kind == "normal":
            res = run_normal_profile(args.profile, DirectTcpAdapter(), args.target_host, int(args.target_port),
                                     seed=int(args.seed), duration_s=float(args.duration_s),
                                     udp_host=args.target_host, udp_port=args.udp_port)
        else:
            res = run_workload(args.workload, Socks5TcpAdapter(args.proxy_host, int(args.proxy_port)),
                               args.target_host, int(args.target_port), seed=int(args.seed))
        result = dict(res)
    except Exception as exc:
        result = {"completed": False, "integrity_ok": False, "timed_out": False, "errors": [f"{type(exc).__name__}: {exc}"],
                  "bytes_sent": 0, "bytes_received": 0}
    result.setdefault("completed", False)
    result.setdefault("integrity_ok", False)
    result.setdefault("timed_out", False)
    result.setdefault("errors", [])
    write_json(out, result)
    return 0 if (result.get("completed") and result.get("integrity_ok") and not result.get("errors") and not result.get("timed_out")) else 3


def _managed_harness_env() -> dict[str, str]:
    root = str(Path(__file__).resolve().parents[1])
    return {"PYTHONPATH": root, "PYTHONDONTWRITEBYTECODE": "1"}


def _start_candidate(man: dict[str, Any], name: str, topology: MacvlanClient, out_dir: Path, log_name: str) -> tuple[_ManagedProc | None, str | None]:
    """Start one fresh candidate process inside the session namespace and wait for its proxy."""
    cfg = man["candidates"][name]
    try:
        env = _resolved_candidate_env(cfg)
    except C1Error as exc:
        return None, str(exc)
    log_path = out_dir / "logs" / f"candidate-{log_name}.log"
    proc = _ManagedProc(_ns_exec(topology.ns, list(cfg["launch_cmd"])), log_path, env=env, cwd=Path(man["runtime"]["deploy_root"])).start()
    deadline = time.monotonic() + float(cfg.get("ready_timeout_s", 30))
    try:
        while time.monotonic() < deadline:
            if not proc.alive():
                return None, f"candidate {name} exited before ready rc={proc.proc.poll() if proc.proc else None}"
            if _ns_tcp_check(topology.ns, cfg["proxy_host"], int(cfg["proxy_port"])):
                return proc, None
            time.sleep(0.2)
        proc.stop()
        return None, f"candidate {name} proxy not ready within {cfg.get('ready_timeout_s', 30)}s"
    except Exception:
        proc.stop()
        raise


def _run_one_gate_session(man: dict[str, Any], row: dict[str, Any], client_ip: str, out_dir: Path,
                          schedule_context: dict[str, Any]) -> dict[str, Any]:
    """Run one session in a fresh client namespace with its own tcpdump and (tunnel) fresh candidate process."""
    cap = man["capture"]; plat = man["platform"]; path_cfg = man["path"]; rt = man["runtime"]
    sid = row["session_id"]; kind = row["kind"]
    attempt_tag = f"{kind}-r{int(row['round']):02d}-{row['order_in_block']:06d}-{secrets.token_hex(3)}"
    topology = MacvlanClient(attempt_tag, client_ip, int(plat["prefix_len"]), str(plat["gateway_ip"]), str(plat["ns_uplink"]))
    pcap_path = out_dir / "pcap-temp" / f"{sid}.pcap"
    result_path = out_dir / "worker-results" / f"{sid}.json"
    worker_log = out_dir / "logs" / f"worker-{sid}.log"
    started_at = utc_now(); errors: list[str] = []; infra_errors: list[str] = []
    bpf = GATE_BPF_TEMPLATE.format(client_ip=client_ip, peer_host=path_cfg["peer_host"])
    window_us = feature_window_us_for_workload(row["workload"]) if kind == "tunnel" else int(round(float(man["normal"]["observation_s"]) * 1_000_000))
    proc_tcpdump: subprocess.Popen[bytes] | None = None
    worker: _ManagedProc | None = None
    candidate_proc_seen = False
    worker_rc: int | None = None
    worker_timed_out = False
    capture_info: dict[str, Any] = {}
    shape_stats: dict[str, Any] = {}
    raw_path = out_dir / "raw-shape" / f"{sid}.jsonl"
    feat: dict[str, Any] | None = None
    raw_sha: str | None = None; raw_records = 0; pcap_sha: str | None = None; pcap_bytes = 0
    try:
        topology.setup()
        proc_tcpdump = _start_tcpdump(topology.ns, topology.iface, bpf, pcap_path, str(cap.get("tcpdump_bin", GATE_DEFAULT_TCPDUMP)),
                                      int(cap["snaplen"]), int(cap["buffer_kib"]))
        if kind == "tunnel":
            cname = row["candidate"]; ccfg = man["candidates"][cname]
            cand_proc, cand_err = _start_candidate(man, cname, topology, out_dir, f"{sid}-{cname}")
            if cand_err:
                infra_errors.append(cand_err)
            else:
                candidate_proc_seen = True
                try:
                    wargs = [sys.executable, "-m", "c1.gate", "worker", "--kind", "tunnel", "--out", str(result_path),
                             "--seed", str(int(row["capture_seed"]) + int(row["order_in_block"]) + 1),
                             "--workload", row["workload"], "--target-host", path_cfg["target_host"],
                             "--target-port", str(int(path_cfg["target_tcp_port"])),
                             "--proxy-host", ccfg["proxy_host"], "--proxy-port", str(int(ccfg["proxy_port"]))]
                    worker = _ManagedProc(_ns_exec(topology.ns, wargs), worker_log, env=_managed_harness_env(),
                                          cwd=Path(__file__).resolve().parents[1]).start()
                    try:
                        worker_rc = worker.wait(float(WORKLOADS[row["workload"]]["max_observation_s"]) + 60.0)
                    except subprocess.TimeoutExpired:
                        worker_timed_out = True; worker.stop()
                finally:
                    if cand_proc is not None:
                        cand_proc.stop()
        else:
            wargs = [sys.executable, "-m", "c1.gate", "worker", "--kind", "normal", "--out", str(result_path),
                     "--seed", str(int(row["capture_seed"]) + int(row["order_in_block"]) + 1),
                     "--profile", row["profile"], "--target-host", path_cfg["target_host"],
                     "--target-port", str(int(path_cfg["target_tcp_port"])), "--duration-s", str(float(man["normal"]["observation_s"])),
                     "--udp-port", str(int(path_cfg["target_udp_port"]))]
            worker = _ManagedProc(_ns_exec(topology.ns, wargs), worker_log, env=_managed_harness_env(),
                                  cwd=Path(__file__).resolve().parents[1]).start()
            try:
                worker_rc = worker.wait(float(man["normal"]["observation_s"]) + 60.0)
            except subprocess.TimeoutExpired:
                worker_timed_out = True; worker.stop()
        if worker is not None:
            worker.stop()
        time.sleep(float(cap["post_worker_drain_s"]))
    except Exception as exc:
        infra_errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        capture_info = _stop_tcpdump(proc_tcpdump) if proc_tcpdump is not None else {"exit_code": None, "stdout": "", "stderr": ""}
        if worker is not None:
            worker.stop()
        teardown = topology.teardown()
        if teardown["errors"] or teardown["remaining"]:
            infra_errors.append(f"netns teardown failed: {teardown}")
    ended_at = utc_now()
    result: dict[str, Any] = {}
    if result_path.exists():
        try:
            result = read_json(result_path)
        except Exception as exc:
            infra_errors.append(f"worker result parse failed: {exc}")
    else:
        if worker_rc is not None and not worker_timed_out:
            infra_errors.append(f"worker result missing rc={worker_rc}")
    td = parse_tcpdump_summary(capture_info.get("stderr", ""))
    attribution_ok = False
    try:
        _require(pcap_path.exists(), "pcap file missing after capture")
        pcap_sha = sha256_file(pcap_path); pcap_bytes = pcap_path.stat().st_size
        shp = shape_records_from_pcap_file(pcap_path, sid, client_ip, str(path_cfg["peer_host"]), snaplen_expected=96)
        write_jsonl(raw_path, shp["records"])
        raw_sha = sha256_file(raw_path); raw_records = len(shp["records"])
        shape_stats = shp["stats"]
        feat = extract_raw_file(raw_path, sid, window_us=window_us)
        validate_feature_row(feat)
        attribution_ok = bool(int(shape_stats.get("packets_matched", 0)) > 0 and int(shape_stats.get("packets_skipped", 0)) == 0
                              and int(shape_stats.get("non_ip_packets", 0)) == 0 and int(shape_stats.get("ip_mismatched_packets", 0)) == 0)
        if not attribution_ok:
            infra_errors.append("pcap attribution not clean (matched=0 or skipped/non-ip/mismatch packets)")
    except Exception as exc:
        infra_errors.append(f"pcap/extract failed: {type(exc).__name__}: {exc}")
    finally:
        try:
            if pcap_path.exists():
                pcap_path.unlink()
        except OSError:
            pass
    kernel_drops = td.get("packets_dropped_by_kernel")
    if kernel_drops != 0:
        infra_errors.append(f"tcpdump kernel drops={kernel_drops}, expected 0")
    captured_eq = (td.get("packets_captured") is not None and td.get("packets_received_by_filter") is not None
                   and td.get("packets_dropped_by_kernel") is not None
                   and td["packets_captured"] == max(0, td["packets_received_by_filter"] - td["packets_dropped_by_kernel"]))
    integrity_ok = bool(result.get("completed")) and bool(result.get("integrity_ok")) and not result.get("errors") and not result.get("timed_out") and worker_rc == 0
    if not integrity_ok:
        errors.append(f"workload integrity failed: completed={result.get('completed')} integrity_ok={result.get('integrity_ok')} rc={worker_rc} timed_out={worker_timed_out} errors={result.get('errors')}")
    if worker_timed_out:
        errors.append("worker exceeded frozen observation window + 60s grace (not retried as infra; slow valid sessions are never dropped)")
    # Infra failures dominate and trigger whole-block retry. Workload-integrity failures never retry.
    failure_class: str | None = None
    if infra_errors:
        failure_class = "infra"; errors = infra_errors + errors
    elif errors:
        failure_class = "workload_integrity"
    ok = failure_class is None and feat is not None and attribution_ok
    feature_sha = sha256_text(canonical_json(feat) + "\n") if feat is not None else None
    ledger = {
        "schema": GATE_SESSION_SCHEMA, "gate_status": GATE_CAPTURE_STATUS, "run_id": man["run_id"],
        "session_id": sid, "kind": kind, "label": row.get("label", "tunnel" if kind == "tunnel" else "normal"),
        "candidate": row.get("candidate"), "workload": row.get("workload"),
        "profile": row.get("profile"), "round": int(row["round"]), "split": row["split"],
        "dev_group": row["dev_group"], "order_in_block": int(row["order_in_block"]), "capture_seed": int(row["capture_seed"]),
        "ok": ok, "failure_class": failure_class, "errors": errors,
        "topology": {"ns": topology.ns, "iface": topology.iface, "isolation": "per_session_netns",
                     "vantage": "client_edge_macvlan", "client_ip": client_ip, "peer_host": path_cfg["peer_host"],
                     "uplink": plat["ns_uplink"], "prefix_len": int(plat["prefix_len"])},
        "bpf_filter": bpf, "candidate_fresh_process": candidate_proc_seen if kind == "tunnel" else None,
        "capture": {
            "snaplen": int(cap["snaplen"]), "buffer_kib": int(cap["buffer_kib"]), "post_worker_drain_s": float(cap["post_worker_drain_s"]),
            "packets_captured": td.get("packets_captured"), "packets_received_by_filter": td.get("packets_received_by_filter"),
            "packets_dropped_by_kernel": kernel_drops, "captured_equals_received_minus_dropped": bool(captured_eq),
            "packets_matched": int(shape_stats.get("packets_matched", 0)), "packets_skipped": int(shape_stats.get("packets_skipped", 0)),
            "non_ip_packets": int(shape_stats.get("non_ip_packets", 0)), "ip_mismatched_packets": int(shape_stats.get("ip_mismatched_packets", 0)),
            "pcap_sha256": pcap_sha, "pcap_bytes": pcap_bytes, "pcap_retained": False,
            "raw_sha256": raw_sha, "raw_records": raw_records, "attribution_ok": attribution_ok,
            "tcpdump_exit_code": capture_info.get("exit_code"), "tcpdump_stderr_sha256": sha256_text(capture_info.get("stderr", "")),
        },
        "worker": {
            "completed": bool(result.get("completed")), "integrity_ok": bool(result.get("integrity_ok")),
            "timed_out": bool(result.get("timed_out", False)), "errors": result.get("errors", []),
            "worker_rc": worker_rc, "worker_timed_out": worker_timed_out,
            "flow_count": int(result.get("flow_count", result.get("flows", 0)) or 0),
            "bytes_sent": result.get("bytes_sent", 0), "bytes_received": result.get("bytes_received", 0),
        },
        "feature_window_us": int(window_us), "feature_row_sha256": feature_sha,
        "started_at_utc": started_at, "ended_at_utc": ended_at,
        "_feature_row": feat,
    }
    return ledger


def _write_block_result(block_dir: Path, records: list[dict[str, Any]], meta: dict[str, Any]) -> None:
    block_dir.mkdir(parents=True, exist_ok=True)
    ledger_rows = []
    for rec in records:
        sid = rec["session_id"]
        pure = {k: v for k, v in rec.items() if not k.startswith("_")}
        feature_row = rec.get("_feature_row")
        if feature_row is not None:
            write_json(block_dir / "features" / f"{sid}.json", feature_row)
        write_json(block_dir / "sessions" / f"{sid}.json", pure)
        ledger_rows.append(pure)
    write_json(block_dir / "block.json", {**meta, "records": ledger_rows})


def _execute_block_with_retry(block_id: str, run_attempt: Callable[[int], tuple[list[dict[str, Any]], bool]], out_dir: Path,
                              max_attempts: int) -> tuple[list[dict[str, Any]], int]:
    """Whole-block retry on infrastructure failure only; workload-integrity failures never retry."""
    last_errors: list[str] = []
    for attempt in range(1, max_attempts + 1):
        records, infra = run_attempt(attempt)
        block_dir = out_dir / "blocks" / block_id / f"attempt-{attempt}"
        _write_block_result(block_dir, records, {"block_id": block_id, "attempt": attempt, "infra_failure": bool(infra)})
        if not infra:
            return records, attempt
        last_errors = [e for r in records for e in r.get("errors", []) if "infra" in str(r.get("failure_class"))][:5]
    raise C1Error(f"block {block_id} infrastructure failure after {max_attempts} whole-block attempts: {last_errors}")


def preflight_gate(man: dict[str, Any], manifest_path: Path | str, approval_path: Path | str,
                   code_root: Path | str, deploy_root: Path | str, now: _dt.datetime | None = None,
                   require_linux_host: bool = True) -> dict[str, Any]:
    """Verify approval, code, artifacts and (on Linux) host/network readiness."""
    manifest_sha = sha256_file(manifest_path)
    approval = read_json(approval_path)
    window = validate_gate_approval(man, manifest_sha, approval, now=now, check_now=True)
    code = verify_gate_code_freeze(man, code_root)
    artifacts = verify_gate_artifacts(man, deploy_root)
    checks: dict[str, Any] = {"approval": {k: v for k, v in window.items() if k not in ("now",)}, "code_freeze": code, "artifacts": artifacts}
    if not require_linux_host:
        return checks
    _require(platform.system() == "Linux", "gate capture host must be Linux")
    _require(_normalize_arch(platform.machine()) == _normalize_arch(man["platform"]["arch"]), "host architecture differs from frozen manifest")
    _require(os.geteuid() == 0, "gate capture requires root/CAP_NET_ADMIN/CAP_NET_RAW")
    from .pilot import host_snapshot
    snap = host_snapshot("gate-preflight")
    _require(preflight_ncpu_matches(man, snap), "host CPU count differs from frozen manifest platform.cpu_count")
    _require(str(snap.get("hostname", socket.gethostname())) == man["platform"]["hostname"], "host hostname differs from frozen manifest platform.hostname")
    base = evaluate_host_load_baseline(snap, int(man["platform"]["cpu_count"]))
    _require(not base["anomalies"], f"host baseline load anomalies: {base['anomalies'][:3]}")
    free = int(snap["root_disk"]["free_bytes"])
    needed = int(man["budget"]["hard_disk_cap_bytes"]) + int(man["budget"]["disk_reserve_bytes"])
    _require(free >= needed, f"root disk free {free} < hard_disk_cap_bytes+reserve {needed}")
    for tool in ("ip", "tcpdump"):
        _require(shutil.which(tool) is not None, f"required host tool not found: {tool}")
    _require(Path(str(man["capture"].get("tcpdump_bin", GATE_DEFAULT_TCPDUMP))).is_file(), "capture.tcpdump_bin not found")
    _require((Path("/var/run/netns")).is_dir(), "/var/run/netns missing (iproute2 netns support required)")
    uplink = str(man["platform"]["ns_uplink"])
    _require((Path("/sys/class/net") / uplink).exists(), f"platform.ns_uplink {uplink} not found")
    out_root = Path(man["runtime"]["output_root"])
    _require(not out_root.exists(), f"refusing to reuse existing output_root {out_root}")
    checks.update({"linux_host": True, "ncpu": int(man["platform"]["cpu_count"]), "hostname": man["platform"]["hostname"],
                   "baseline_anomalies": [], "root_free_bytes": free, "needed_free_bytes": needed})
    return checks


def _assemble_success(capture_dir: Path, man: dict[str, Any], manifest_sha: str, approval_sha: str,
                      schedules: dict[str, Any], selected: dict[str, tuple[Path, int, list[dict[str, Any]]]],
                      load_summary: dict[str, Any], preflight: dict[str, Any], started: str, ended: str) -> dict[str, Any]:
    """Write final capture ledger + features file from successful block attempts."""
    all_sessions: list[dict[str, Any]] = []
    features_rows = 0
    for kind, sched in (("tunnel", schedules["tunnel"]), ("normal", schedules["normal"])):
        for row in execution_order(sched["sessions"]):
            block_key = f"{kind}-round-{int(row['round']):02d}"
            block_dir, attempt, _ = selected[block_key]
            sid = row["session_id"]
            session_file = block_dir / "sessions" / f"{sid}.json"
            feature_file = block_dir / "features" / f"{sid}.json"
            _require(session_file.is_file() and feature_file.is_file(), f"selected block missing session/feature for {sid}")
            rec = read_json(session_file)
            entry = dict(rec)
            entry["block_id"] = block_key
            entry["block_attempt"] = attempt
            entry["session_file"] = str(session_file.relative_to(capture_dir)).replace(os.sep, "/")
            entry["session_file_sha256"] = sha256_file(session_file)
            entry["feature_file"] = str(feature_file.relative_to(capture_dir)).replace(os.sep, "/")
            entry["feature_file_sha256"] = sha256_file(feature_file)
            all_sessions.append(entry)
            features_rows += 1
    # Stream features out in schedule order without loading all rows into memory.
    features_path = capture_dir / "features" / "all.jsonl"
    features_path.parent.mkdir(parents=True, exist_ok=True)
    if features_path.exists():
        raise C1Error(f"refusing to overwrite {features_path}")
    with open(features_path, "x", encoding="utf-8", newline="\n") as f:
        for entry in all_sessions:
            feat = read_json(capture_dir / entry["feature_file"])
            f.write(canonical_json(feat) + "\n")
    features_sha = sha256_file(features_path)
    ledger = {
        "schema": GATE_CAPTURE_SCHEMA + "-ledger", "gate_status": GATE_CAPTURE_STATUS, "run_id": man["run_id"],
        "manifest_sha256": manifest_sha, "approval_sha256": approval_sha,
        "tunnel_schedule_sha256": sha256_file(capture_dir / "schedules" / "tunnel-schedule.json"),
        "normal_schedule_sha256": sha256_file(capture_dir / "schedules" / "normal-schedule.json"),
        "sessions": all_sessions,
    }
    write_json(capture_dir / "capture-ledger.json", ledger)
    summary = {
        "schema": GATE_CAPTURE_SCHEMA, "gate_status": GATE_CAPTURE_STATUS, "run_id": man["run_id"],
        "manifest_sha256": manifest_sha, "approval_sha256": approval_sha,
        "started_at_utc": started, "ended_at_utc": ended, "final": True,
        "schedules": {"tunnel": "schedules/tunnel-schedule.json", "normal": "schedules/normal-schedule.json"},
        "features_path": "features/all.jsonl", "features_rows": features_rows, "features_sha256": features_sha,
        "capture_ledger_sha256": sha256_file(capture_dir / "capture-ledger.json"),
        "selected_blocks": {k: {"dir": str(v[0].relative_to(capture_dir)).replace(os.sep, "/"), "attempt": v[1]} for k, v in sorted(selected.items())},
        "host_load": load_summary, "preflight": preflight,
        "note": "Capture candidate only; not a gate verdict. Packaging/validation, primary evaluation, custodian and independent R1/R2 are still required.",
    }
    write_json(capture_dir / "capture-summary.json", summary)
    return summary


def run_gate_capture(manifest_path: Path | str, approval_path: Path | str, plan_dir: Path | str,
                     code_root: Path | str, deploy_root: Path | str, now: _dt.datetime | None = None) -> dict[str, Any]:
    """Execute release gate capture on an exclusive routed Linux host (requires exact-hash approval)."""
    mp = Path(manifest_path)
    man = validate_gate_manifest(read_json(mp))
    man.pop("_validated_projection", None)
    manifest_sha = sha256_file(mp)
    approval_sha = sha256_file(approval_path)
    preflight = preflight_gate(man, mp, approval_path, code_root, deploy_root, now=now, require_linux_host=True)
    pdir = Path(plan_dir)
    plan = read_json(pdir / "GATE-PLAN.json")
    _require(plan.get("schema") == GATE_PLAN_SCHEMA and plan.get("manifest_sha256") == manifest_sha, "plan does not belong to this frozen manifest SHA")
    for name in ("tunnel", "normal"):
        src = pdir / "schedules" / f"{name}-schedule.json"
        _require(src.is_file(), f"plan missing {name} schedule")
        _require(sha256_file(src) == plan[f"{name}_schedule_sha256"], f"{name} schedule hash differs from plan")
    t_sched = read_json(pdir / "schedules" / "tunnel-schedule.json")
    n_sched = read_json(pdir / "schedules" / "normal-schedule.json")
    _require(not schedule_minima_failures(t_sched["sessions"], n_sched["sessions"], target=False), "frozen schedules fail C1 minima")
    out_root = Path(man["runtime"]["output_root"])
    try:
        out_root.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise C1Error(f"refusing to reuse existing output_root {out_root}") from exc
    capture_dir = out_root / "capture"
    capture_dir.mkdir(parents=True)
    shutil.copytree(pdir / "schedules", capture_dir / "schedules")
    plan_copy = dict(plan)
    write_json(capture_dir / "GATE-PLAN.json", plan_copy)
    max_attempts = int(man["capture"]["max_block_attempts"])
    slots = int(man["normal"]["slots"])
    pool = [str(x) for x in man["platform"]["ipv4_pool"]]
    started_at = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    if now is not None:
        started_at = now
    load_dir = capture_dir / "load"
    stop_event = threading.Event()
    load_state = _load_monitor(load_dir, "gate", stop_event, sample_interval_s=5.0)
    selected: dict[str, tuple[Path, int, list[dict[str, Any]]]] = {}
    try:
        tunnel_rounds = sorted({int(r["round"]) for r in t_sched["sessions"]})
        normal_rounds = sorted({int(r["round"]) for r in n_sched["sessions"]})
        for r in tunnel_rounds:
            key = f"tunnel-round-{r:02d}"
            rows = [x for x in execution_order(t_sched["sessions"]) if int(x["round"]) == r]
            def attempt_tunnel(a: int, rows: list[dict[str, Any]] = rows, key: str = key) -> tuple[list[dict[str, Any]], bool]:
                records = []
                for idx, row in enumerate(rows):
                    ip = pool[idx % len(pool)]
                    rec = _run_one_gate_session(man, row, ip, capture_dir, {"attempt": a})
                    records.append(rec)
                    if rec["failure_class"] == "workload_integrity":
                        # Do not run further rows in this block; workload failure is not retried as infra.
                        break
                infra = any(x["failure_class"] == "infra" for x in records)
                return records, infra
            records, attempt = _execute_block_with_retry(key, attempt_tunnel, capture_dir, max_attempts)
            invalid = [x for x in records if not x.get("ok")]
            if invalid:
                raise C1Error(f"{key} has non-infra/workload-integrity failure (not retried): {invalid[0].get('errors')}")
            _require(len(records) == len(rows), f"{key} incomplete after retry")
            selected[key] = (capture_dir / "blocks" / key / f"attempt-{attempt}", attempt, records)
        for r in normal_rounds:
            key = f"normal-round-{r:02d}"
            rows = [x for x in execution_order(n_sched["sessions"]) if int(x["round"]) == r]
            def attempt_normal(a: int, rows: list[dict[str, Any]] = rows) -> tuple[list[dict[str, Any]], bool]:
                import queue
                ip_pool: "queue.Queue[str]" = queue.Queue()
                for ip in pool:
                    ip_pool.put(ip)
                def one(row: dict[str, Any]) -> dict[str, Any]:
                    ip = ip_pool.get()
                    try:
                        return _run_one_gate_session(man, row, ip, capture_dir, {"attempt": a})
                    finally:
                        ip_pool.put(ip)
                # Each round is a whole-block retry unit; within a round normal sessions share background load.
                with ThreadPoolExecutor(max_workers=slots) as ex:
                    futs = [ex.submit(one, row) for row in rows]
                    records = [f.result() for f in futs]
                infra = any(x["failure_class"] == "infra" for x in records)
                return records, infra
            records, attempt = _execute_block_with_retry(key, attempt_normal, capture_dir, max_attempts)
            invalid = [x for x in records if not x.get("ok")]
            if invalid:
                raise C1Error(f"{key} has non-infra failure: {invalid[0].get('errors')}")
            _require(len(records) == len(rows), f"{key} incomplete after retry")
            selected[key] = (capture_dir / "blocks" / key / f"attempt-{attempt}", attempt, records)
    finally:
        load_summary = _finish_load(load_state, load_dir, "gate")
    if load_summary.get("anomaly_detected"):
        write_json(capture_dir / "capture-summary.json", {
            "schema": GATE_CAPTURE_SCHEMA, "gate_status": GATE_CAPTURE_STATUS, "run_id": man["run_id"],
            "manifest_sha256": manifest_sha, "approval_sha256": approval_sha, "final": False,
            "host_load": load_summary, "reason": "host_load_anomaly_detected", "anomalies": load_summary.get("anomalies"),
        })
        raise C1Error(f"gate capture host-load anomaly detected; capture invalid (fail-closed): {load_summary.get('anomalies', [])[:3]}")
    ended_at = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    approval = read_json(approval_path)
    win = approval["granted_window_utc"]
    ws = _parse_utc(win["start"], "window.start"); we = _parse_utc(win["end"], "window.end")
    _require(ws <= started_at and ended_at <= we, "capture execution exceeded the lead-granted exclusive window")
    summary = _assemble_success(capture_dir, man, manifest_sha, approval_sha,
                                {"tunnel": t_sched, "normal": n_sched}, selected, load_summary, preflight,
                                _iso(started_at), _iso(ended_at))
    return {"gate_status": GATE_CAPTURE_STATUS, "capture_dir": str(capture_dir), "summary": summary}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="C1 release gate planning/capture (never writes approvals)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pv = sub.add_parser("validate"); pv.add_argument("--manifest", required=True)
    pl = sub.add_parser("plan"); pl.add_argument("--manifest", required=True); pl.add_argument("--out", required=True)
    pr = sub.add_parser("preflight"); pr.add_argument("--manifest", required=True); pr.add_argument("--approval", required=True)
    pr.add_argument("--code-root", required=True); pr.add_argument("--deploy-root", required=True); pr.add_argument("--offline-only", action="store_true")
    run = sub.add_parser("run"); run.add_argument("--manifest", required=True); run.add_argument("--approval", required=True)
    run.add_argument("--plan-dir", required=True); run.add_argument("--code-root", required=True); run.add_argument("--deploy-root", required=True)
    w = sub.add_parser("worker", help=argparse.SUPPRESS)
    w.add_argument("--kind", choices=["normal", "tunnel"], required=True); w.add_argument("--out", required=True)
    w.add_argument("--seed", type=int, required=True); w.add_argument("--target-host", required=True); w.add_argument("--target-port", type=int, required=True)
    w.add_argument("--profile", default=None); w.add_argument("--workload", default=None); w.add_argument("--duration-s", type=float, default=30.0)
    w.add_argument("--udp-port", type=int, default=None); w.add_argument("--proxy-host", default="127.0.0.1"); w.add_argument("--proxy-port", type=int, default=None)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "worker":
            wargs = [a for a in argv[1:]] if argv is not None else sys.argv[2:]
            return worker_main(wargs)
        if args.cmd == "validate":
            man = validate_gate_manifest(read_json(args.manifest))
            projection = man.pop("_validated_projection")
            print(json.dumps({"ok": True, "manifest_sha256": sha256_file(args.manifest), "projection": projection}, indent=2)); return 0
        if args.cmd == "plan":
            print(json.dumps(plan_gate_capture(args.manifest, args.out), indent=2)); return 0
        if args.cmd == "preflight":
            man = validate_gate_manifest(read_json(args.manifest)); man.pop("_validated_projection", None)
            res = preflight_gate(man, args.manifest, args.approval, args.code_root, args.deploy_root, require_linux_host=not args.offline_only)
            print(json.dumps({"ok": True, "checks": res}, indent=2)); return 0
        if args.cmd == "run":
            res = run_gate_capture(args.manifest, args.approval, args.plan_dir, args.code_root, args.deploy_root)
            print(json.dumps(res, indent=2)); return 0
        raise C1Error("unknown command")
    except C1Error as e:
        print(f"C1_ERROR: {e}", file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())
