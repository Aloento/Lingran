"""R2 section 2.4 routed ARM64 resource-only pilot (NON-GATE).

This module predeclares and, only after a separate lead approval matching the
frozen manifest hash, runs a bounded 210-session routed pilot on Linux arm64:

  * 150 normal sessions (30 x web/streaming/bulk/conferencing/api, 30 s each)
    through a direct routed capture point (ephemeral client/server netns veth);
  * 60 tunnel sessions (S2 and U2 x W1..W6 x 5) through each candidate's routed
    SOCKS path, using the frozen generator v2 workloads and capture/extractor.

It is explicitly NOT_A_GATE: pilot sessions never enter train/calibration/
holdout/model/red-team data and this code never produces a C1 gate claim.
No capture, A1 write, or other side effect occurs in plan/pure helper calls.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .capture import (
    PcapError,
    _l3_from_link,
    _parse_ip_packet,
    iter_pcap_packets,
    shape_records_from_pcap_file,
)
from .common import (
    C1Error,
    DEFAULT_SEED,
    EVALUATION_PROFILE_CI_SMALL,
    EVALUATION_PROFILE_LOW_SPEC,
    EVALUATION_PROFILE_STANDARD,
    EVALUATION_PROFILES,
    GATE_STATUS_NONGATE,
    JsonlStreamWriter,
    NORMAL_PROFILES,
    NORMAL_RATE_BURST_BYTES,
    NORMAL_RATE_CAP_VERSION,
    NORMAL_RATE_CAPS_MBPS,
    WORKLOADS,
    canonical_json,
    read_json,
    sha256_bytes,
    sha256_file,
    sha256_text,
    utc_now,
    write_json,
    write_jsonl,
)

_PILOT_ROOT = Path(__file__).resolve().parents[1]
_VENDOR_SITE = _PILOT_ROOT.parents[1] / "python"
if (_VENDOR_SITE / "numpy").is_dir() and str(_VENDOR_SITE) not in sys.path:
    sys.path.insert(0, str(_VENDOR_SITE))


def _pilot_pythonpath() -> str:
    parts = [str(_PILOT_ROOT)]
    if (_VENDOR_SITE / "numpy").is_dir():
        parts.append(str(_VENDOR_SITE))
    return os.pathsep.join(parts)


from .features import extract_raw_file, validate_feature_row
from .normal import run_normal_profile
from .target import TargetServer, UdpEchoServer
from .workloads import DirectTcpAdapter, Socks5TcpAdapter, run_workload

PILOT_SCHEMA = "c1-routed-arm64-resource-pilot-v1"
APPROVAL_SCHEMA = "c1-routed-arm64-resource-pilot-approval-v1"
SESSION_SCHEMA = "c1-routed-arm64-resource-pilot-session-v1"
PLAN_SCHEMA = "c1-routed-arm64-resource-pilot-plan-v1"
PROJECTION_SCHEMA = "c1-routed-arm64-resource-pilot-projection-v1"
PILOT_NORMAL_PER_PROFILE = 30
PILOT_NORMAL_TOTAL = 150
PILOT_TUNNEL_PER_CELL = 5
PILOT_TUNNEL_TOTAL = 60
PILOT_TOTAL = 210
PILOT_CANDIDATES = ("S2", "U2")
PILOT_WORKLOADS = ("W1", "W2", "W3", "W4", "W5", "W6")
PILOT_NORMAL_OBSERVATION_S = 30.0
PILOT_CAPTURE_DRAIN_S = 0.5
PILOT_BPF_TEMPLATE = "ip and host {client_ip} and host {server_ip}"
# R2 section 2.4 projection constants (decimal GB = 1e9 bytes, matching A1 disk math).
GB = 1_000_000_000
STORED_CAP_BYTES = 30 * GB
RESERVE_BYTES = 25 * GB
START_FREE_MIN_BYTES = 60 * GB
TRANSFER_CAP_BYTES = 100 * GB
ALLOWANCE_PACKAGES_MODELS_LOGS_BYTES = 500_000_000  # 0.5 GB
ALLOWANCE_TRANSIENT_WORKSPACE_BYTES = 3 * GB
ENVELOPE_FACTOR = 2.0
GATE_TARGET_NORMAL_PER_PROFILE = 10_000  # 50,000 / 5 profiles
GATE_MIN_NORMAL_PER_PROFILE = 6_000      # 30,000 / 5 profiles
GATE_TARGET_TUNNEL_PER_CELL = 120        # 2 candidates x 6 workloads x 120 = 1,440
GATE_MIN_TUNNEL_PER_CELL = 60            # 720
GATE_NORMAL_PROFILES = 5
GATE_TUNNEL_CELLS = 12
PILOT_RATE_CAPS = dict(NORMAL_RATE_CAPS_MBPS)
APPROVAL_DECISION = "APPROVED_RESOURCE_PILOT_ONLY"
REQUIRED_WORKLOADS = set(PILOT_WORKLOADS)
EXECUTABLE_BINARY_LABELS = frozenset({
    "candidate.server_host",
    "candidate.cli",
    "upstream.binaries.tsubasa_tun",
    "upstream.binaries.yamabiko",
})


def _utc_parse(value: Any, where: str) -> _dt.datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise C1Error(f"{where}: expected UTC timestamp ending in Z")
    try:
        return _dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
    except ValueError as exc:
        raise C1Error(f"{where}: invalid timestamp {value!r}") from exc


def _iso(dt: _dt.datetime) -> str:
    return dt.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now_dt() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def _file_entry(path: Path | str, sha256: str | None = None, size: int | None = None) -> dict[str, Any]:
    p = Path(path)
    return {"path": str(p), "sha256": sha256 or sha256_file(p), "size": p.stat().st_size if size is None else int(size)}


def validate_manifest(man: dict[str, Any]) -> dict[str, Any]:
    """Validate the frozen R2 2.4 pilot manifest. Raises C1Error on any deviation."""
    if not isinstance(man, dict):
        raise C1Error("manifest must be a JSON object")
    if man.get("schema") != PILOT_SCHEMA:
        raise C1Error(f"manifest.schema must be {PILOT_SCHEMA}")
    if man.get("mode") != "non_gate" or man.get("gate_status") != GATE_STATUS_NONGATE:
        raise C1Error("pilot manifest must be mode=non_gate and gate_status=NOT_A_GATE")
    if man.get("pilot_only") is not True:
        raise C1Error("manifest.pilot_only must be true (no gate corpus)")
    for key in ("run_id", "status", "purpose", "platform", "governing", "candidate", "upstream",
                "evaluator", "capture", "topology", "pilot", "projection_rule", "window_request", "runtime", "approval_request"):
        if key not in man:
            raise C1Error(f"manifest missing {key}")
    approval_req = man["approval_request"]
    if not isinstance(approval_req, dict) or approval_req.get("schema") != APPROVAL_SCHEMA or approval_req.get("decision") != APPROVAL_DECISION or approval_req.get("gate_status") != GATE_STATUS_NONGATE:
        raise C1Error("manifest.approval_request must carry the frozen approval schema/decision/NOT_A_GATE marker")
    if not isinstance(approval_req.get("scope"), str) or not approval_req["scope"].strip():
        raise C1Error("manifest.approval_request.scope must be a nonempty string")
    pilot = man["pilot"]
    if pilot.get("kind") != "resource_only_routed_arm64":
        raise C1Error("pilot.kind must be resource_only_routed_arm64")
    if pilot.get("no_u1") is not True or pilot.get("no_holdout") is not True or pilot.get("never_enters_c1_dataset") is not True:
        raise C1Error("pilot must declare no_u1=true, no_holdout=true, never_enters_c1_dataset=true")
    if pilot.get("total_sessions") != PILOT_TOTAL:
        raise C1Error(f"pilot.total_sessions must be {PILOT_TOTAL}")
    normal = pilot.get("normal", {})
    if normal.get("total") != PILOT_NORMAL_TOTAL or float(normal.get("observation_s", 0)) != PILOT_NORMAL_OBSERVATION_S:
        raise C1Error("pilot.normal must be 150 sessions at 30 s observation")
    profiles = normal.get("profiles")
    if not isinstance(profiles, dict) or set(profiles) != set(NORMAL_PROFILES) or any(int(profiles[p]) != PILOT_NORMAL_PER_PROFILE for p in NORMAL_PROFILES):
        raise C1Error("pilot.normal.profiles must be exactly 30 sessions for each of " + ", ".join(NORMAL_PROFILES))
    if normal.get("rate_cap_version") != NORMAL_RATE_CAP_VERSION:
        raise C1Error("pilot.normal.rate_cap_version must be " + NORMAL_RATE_CAP_VERSION)
    caps = normal.get("rate_caps_mbps")
    if not isinstance(caps, dict) or set(caps) != set(NORMAL_PROFILES):
        raise C1Error("pilot.normal.rate_caps_mbps must list all five profiles")
    for p in NORMAL_PROFILES:
        if abs(float(caps[p]) - PILOT_RATE_CAPS[p]) > 1e-12:
            raise C1Error(f"pilot.normal.rate_caps_mbps[{p}] must equal frozen {PILOT_RATE_CAPS[p]}")
    tunnel = pilot.get("tunnel", {})
    if list(tunnel.get("candidates", [])) != list(PILOT_CANDIDATES) or tunnel.get("sessions_per_cell") != PILOT_TUNNEL_PER_CELL or tunnel.get("total") != PILOT_TUNNEL_TOTAL:
        raise C1Error("pilot.tunnel must be exactly S2/U2 x W1..W6 x 5 = 60 (no U1, no holdout)")
    if list(tunnel.get("workloads", [])) != list(PILOT_WORKLOADS):
        raise C1Error("pilot.tunnel.workloads must be W1..W6")
    if "U1" in json.dumps(man.get("pilot", {})):
        raise C1Error("U1 is disabled for this pilot (root decision); U1 strings not allowed in pilot spec")
    pr = man["projection_rule"]
    expected_pr = {
        "envelope_factor": ENVELOPE_FACTOR,
        "stored_cap_bytes": STORED_CAP_BYTES,
        "reserve_bytes": RESERVE_BYTES,
        "start_free_min_bytes": START_FREE_MIN_BYTES,
        "transfer_cap_bytes": TRANSFER_CAP_BYTES,
        "allowance_packages_models_logs_bytes": ALLOWANCE_PACKAGES_MODELS_LOGS_BYTES,
        "allowance_transient_workspace_bytes": ALLOWANCE_TRANSIENT_WORKSPACE_BYTES,
        "gate_target_normal_per_profile": GATE_TARGET_NORMAL_PER_PROFILE,
        "gate_min_normal_per_profile": GATE_MIN_NORMAL_PER_PROFILE,
        "gate_target_tunnel_per_cell": GATE_TARGET_TUNNEL_PER_CELL,
        "gate_min_tunnel_per_cell": GATE_MIN_TUNNEL_PER_CELL,
        "require_target_projection_pass": True,
    }
    for k, v in expected_pr.items():
        if pr.get(k) != v and not (isinstance(v, float) and isinstance(pr.get(k), (int, float)) and float(pr[k]) == v):
            raise C1Error(f"projection_rule.{k} must equal predeclared {v!r}")
    cap = man["capture"]
    if cap.get("snaplen") != 96 or cap.get("orig_len_preserved") is not True or cap.get("keep_audit_pcap") is not False:
        raise C1Error("capture must freeze snaplen=96, orig_len_preserved=true, keep_audit_pcap=false")
    topo = man["topology"]
    if topo.get("client_ip") == topo.get("server_ip"):
        raise C1Error("topology client_ip/server_ip must differ")
    expected_bpf = pilot_bpf_filter(str(topo.get("client_ip")), str(topo.get("server_ip")))
    if cap.get("bpf_filter") != expected_bpf:
        raise C1Error("capture.bpf_filter must equal frozen IPv4-only filter: " + expected_bpf)
    if cap.get("bpf_filter_values") != {"client_ip": topo.get("client_ip"), "server_ip": topo.get("server_ip")}:
        raise C1Error("capture.bpf_filter_values must equal topology client_ip/server_ip")
    if isinstance(cap.get("post_worker_drain_s"), bool) or cap.get("post_worker_drain_s") != PILOT_CAPTURE_DRAIN_S:
        raise C1Error(f"capture.post_worker_drain_s must equal frozen {PILOT_CAPTURE_DRAIN_S}")
    target = topo.get("target")
    if not isinstance(target, dict):
        raise C1Error("topology.target must be an object")
    for port_key in ("tcp_port", "udp_port"):
        pv = target.get(port_key)
        if isinstance(pv, bool) or not isinstance(pv, int) or not (1 <= pv <= 65535):
            raise C1Error(f"topology.target.{port_key} must be an integer in 1..65535")
    runtime = man["runtime"]
    deploy_root = str(runtime.get("deploy_root", ""))
    if not deploy_root.startswith("/home/ubuntu/") or deploy_root.startswith("/tmp/"):
        raise C1Error("runtime.deploy_root must be on A1 root filesystem under /home/ubuntu/ (never /tmp tmpfs)")
    out_dir = str(runtime.get("out_dir", ""))
    if not out_dir.startswith("/home/ubuntu/") or out_dir.startswith("/tmp/"):
        raise C1Error("runtime.out_dir must be on A1 root filesystem under /home/ubuntu/ (never /tmp tmpfs)")
    if out_dir.rstrip("/") != deploy_root.rstrip("/") + "/results":
        raise C1Error("runtime.out_dir must equal runtime.deploy_root + '/results'")
    if man["platform"].get("os") != "linux" or man["platform"].get("arch") not in ("aarch64", "arm64"):
        raise C1Error("platform must be linux aarch64/arm64")
    cpu_count = man["platform"].get("cpu_count")
    if not isinstance(cpu_count, int) or cpu_count < 1:
        raise C1Error("platform.cpu_count must be a positive integer")
    if runtime.get("host_load_policy") != host_load_limits(cpu_count):
        raise C1Error("runtime.host_load_policy must equal the frozen host-load limits for platform.cpu_count")
    return man


def target_tcp_port(man: dict[str, Any]) -> int:
    """Return the validated target TCP port from the real manifest topology shape."""
    target = man.get("topology", {}).get("target")
    port = target.get("tcp_port") if isinstance(target, dict) else None
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise C1Error("topology.target.tcp_port must be an integer in 1..65535")
    return port


def pilot_bpf_filter(client_ip: str, server_ip: str) -> str:
    """Frozen IPv4-only capture filter: excludes ARP/non-IP frames at the kernel BPF."""
    return PILOT_BPF_TEMPLATE.format(client_ip=client_ip, server_ip=server_ip)


def pcap_attribution_ok(stats: dict[str, Any]) -> bool:
    """Fail closed on any skipped packet (non-IP or mismatched IP), not just drops."""
    return bool(
        int(stats.get("packets_matched", 0)) > 0
        and int(stats.get("packets_skipped", 0)) == 0
        and int(stats.get("non_ip_packets", 0)) == 0
        and int(stats.get("ip_mismatched_packets", 0)) == 0
    )


def planned_sessions(man: dict[str, Any]) -> list[dict[str, Any]]:
    """Deterministic pilot order: 150 normal then 60 tunnel (no random IDs needed for resource pilot)."""
    seed = int(man["pilot"].get("seed", 20261231))
    rows: list[dict[str, Any]] = []
    seq = 0
    for profile in NORMAL_PROFILES:
        for i in range(PILOT_NORMAL_PER_PROFILE):
            seq += 1
            rows.append({"seq": seq, "kind": "normal", "phase": "normal", "stratum": f"normal:{profile}",
                         "profile": profile, "candidate": None, "workload": None, "cell_idx": i + 1,
                         "capture_seed": seed + seq * 1009 + i})
    for candidate in PILOT_CANDIDATES:
        for workload in PILOT_WORKLOADS:
            for i in range(PILOT_TUNNEL_PER_CELL):
                seq += 1
                rows.append({"seq": seq, "kind": "tunnel", "phase": candidate.lower(), "stratum": f"tunnel:{candidate}:{workload}",
                             "profile": None, "candidate": candidate, "workload": workload, "cell_idx": i + 1,
                             "capture_seed": seed + seq * 1009 + i})
    if len(rows) != PILOT_TOTAL:
        raise C1Error(f"internal plan count {len(rows)} != {PILOT_TOTAL}")
    return rows


def _counts_from_plan(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["stratum"]] = counts.get(r["stratum"], 0) + 1
    return counts


def plan_pilot(manifest_path: Path | str, out_dir: Path | str) -> dict[str, Any]:
    mp = Path(manifest_path)
    man = validate_manifest(read_json(mp))
    rows = planned_sessions(man)
    counts = _counts_from_plan(rows)
    plan = {
        "schema": PLAN_SCHEMA, "run_id": man["run_id"], "gate_status": GATE_STATUS_NONGATE,
        "mode": "non_gate", "status": "PLAN_ONLY_NOT_RUN_AWAIT_ROOT_APPROVAL",
        "generated_at_utc": utc_now(), "manifest_sha256": sha256_file(mp),
        "total_sessions": len(rows), "normal_sessions": PILOT_NORMAL_TOTAL, "tunnel_sessions": PILOT_TUNNEL_TOTAL,
        "stratum_counts": counts, "session_order": rows,
        "estimated_pure_observation_s": {"normal": PILOT_NORMAL_TOTAL * 30, "tunnel": 2 * 5 * sum(float(WORKLOADS[w]["max_observation_s"]) for w in PILOT_WORKLOADS)},
        "note": "Pilot plan only; no capture or gate claim. Running requires separate approval JSON matching frozen manifest hash and lead-granted exclusive window.",
    }
    out = Path(out_dir)
    try:
        out.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise C1Error(f"refusing to overwrite existing plan directory {out}") from exc
    write_json(out / "PILOT-PLAN.json", plan)
    return plan


def validate_approval(man: dict[str, Any], manifest_sha256: str, approval: dict[str, Any], now: _dt.datetime | None = None) -> dict[str, Any]:
    if not isinstance(approval, dict) or approval.get("schema") != APPROVAL_SCHEMA:
        raise C1Error(f"approval.schema must be {APPROVAL_SCHEMA}")
    if approval.get("decision") != APPROVAL_DECISION or approval.get("gate_status") != GATE_STATUS_NONGATE:
        raise C1Error("approval must be decision=" + APPROVAL_DECISION + " and gate_status=NOT_A_GATE")
    if approval.get("approved_manifest_sha256") != manifest_sha256:
        raise C1Error("approval does not match the frozen manifest SHA-256 (approval required for exact manifest)")
    for k in ("granted_by", "granted_at_utc", "scope"):
        if not isinstance(approval.get(k), str) or not approval[k].strip():
            raise C1Error(f"approval.{k} requires a nonempty value from lead")
    now = now or _now_dt()
    granted_at = _utc_parse(approval.get("granted_at_utc"), "approval.granted_at_utc")
    if granted_at > now:
        raise C1Error("approval.granted_at_utc is in the future; approval must already have been granted")
    if approval["scope"].strip() != man["approval_request"]["scope"].strip():
        raise C1Error("approval.scope must equal manifest.approval_request.scope exactly")
    if approval.get("bench_lab_idle_confirmed") is not True or approval.get("no_gate_claim_acknowledged") is not True:
        raise C1Error("approval must confirm bench_lab_idle_confirmed=true and no_gate_claim_acknowledged=true")
    if approval.get("cross_published_s2_provenance_accepted") is not True:
        raise C1Error("approval must explicitly accept the frozen cross-published S2 ARM64 binary provenance (cross_published_s2_provenance_accepted=true)")
    win = approval.get("granted_window_utc")
    if not isinstance(win, dict):
        raise C1Error("approval.granted_window_utc required")
    start = _utc_parse(win.get("start"), "granted_window_utc.start")
    end = _utc_parse(win.get("end"), "granted_window_utc.end")
    if end <= start:
        raise C1Error("granted window end must be after start")
    req = man["window_request"]
    earliest = _utc_parse(req["earliest_start_utc"], "window_request.earliest_start_utc")
    latest = _utc_parse(req["latest_end_utc"], "window_request.latest_end_utc")
    max_hours = float(req["max_duration_hours"])
    if start < earliest or end > latest:
        raise C1Error("granted window is outside manifest window_request bounds")
    if (end - start).total_seconds() > max_hours * 3600.0:
        raise C1Error(f"granted window exceeds max_duration_hours={max_hours}")
    if not (start <= now < end):
        raise C1Error(f"current time {_iso(now)} is outside the lead-granted exclusive window {_iso(start)}..{_iso(end)}")
    return {"window_start": start, "window_end": end, "now": now}


def verify_binary_entries(man: dict[str, Any], deploy_root: Path | str) -> dict[str, Any]:
    root = Path(deploy_root).resolve()
    checked: dict[str, Any] = {}

    def visit(label: str, obj: Any) -> None:
        if isinstance(obj, dict):
            if "path" in obj and "sha256" in obj and "size" in obj:
                p = Path(obj["path"])
                if not p.is_absolute():
                    raise C1Error(f"{label}: binary path must be absolute")
                try:
                    p.resolve().relative_to(root)
                except ValueError as exc:
                    raise C1Error(f"{label}: path {p} is outside frozen deploy_root {root}") from exc
                if not p.is_file():
                    raise C1Error(f"{label}: missing binary {p}")
                st = p.stat()
                size = st.st_size
                sha = sha256_file(p)
                if size != int(obj["size"]) or sha != obj["sha256"]:
                    raise C1Error(f"{label}: hash/size mismatch for {p}: got {sha} {size}, expected {obj['sha256']} {obj['size']}")
                mode = st.st_mode & 0o777
                need_exec = label in EXECUTABLE_BINARY_LABELS
                if os.name == "posix":
                    if mode & 0o022:
                        raise C1Error(f"{label}: binary is group/world writable (mode {oct(mode)}): {p}")
                    if need_exec and not (mode & 0o100):
                        raise C1Error(f"{label}: entrypoint lacks owner execute bit (mode {oct(mode)}): {p}")
                checked[label] = {"path": str(p), "sha256": sha, "size": size, "mode": oct(mode), "executable_required": need_exec}
                return
            for k, v in obj.items():
                visit(f"{label}.{k}", v)
    visit("candidate", man["candidate"].get("binaries", {}))
    # Archives/checksum files are not listed as binaries. Only genuine entrypoints
    # require an execute bit; managed DLLs and shared libraries do not.
    for k, v in man["upstream"].get("binaries", {}).items():
        visit(f"upstream.binaries.{k}", v)
    return checked


def verify_evaluator_files(man: dict[str, Any], package_parent: Path | str) -> dict[str, Any]:
    base = Path(package_parent).resolve()
    spec = man["evaluator"].get("files")
    if not isinstance(spec, dict) or not spec:
        raise C1Error("evaluator.files must list frozen code files and hashes")
    checked: dict[str, Any] = {}
    for rel, meta in spec.items():
        rp = Path(rel)
        if rp.is_absolute() or ".." in rp.parts:
            raise C1Error(f"evaluator file path must be relative: {rel}")
        p = (base / rp).resolve()
        try:
            p.relative_to(base)
        except ValueError as exc:
            raise C1Error(f"evaluator path escapes package: {rel}") from exc
        if not p.is_file():
            raise C1Error(f"evaluator file missing: {rel}")
        sha = sha256_file(p); size = p.stat().st_size
        exp_sha = meta["sha256"] if isinstance(meta, dict) else meta
        exp_size = meta.get("size") if isinstance(meta, dict) else None
        if sha != exp_sha or (exp_size is not None and size != int(exp_size)):
            raise C1Error(f"evaluator file hash/size mismatch: {rel}: got {sha} {size}")
        checked[rel] = {"sha256": sha, "size": size}
    return checked


# ---------------------------------------------------------------------------
# Host/load snapshots (no secrets, no cmdline/environ reads)

MEM_AVAILABLE_MIN_BYTES = 4 * 1024 * 1024 * 1024  # keep >= 4 GiB available at peak
LOW_SPEC_MEM_AVAILABLE_MIN_BYTES = 1 * 1024 * 1024 * 1024  # low-spec host floor (>= 1 GiB available)
LOW_SPEC_ROOT_FREE_MIN_BYTES = 8 * 1024 * 1024 * 1024     # low-spec load-policy reserve floor (>= 8 GiB free)
LOW_SPEC_START_FREE_MIN_BYTES = 10 * 1024 * 1024 * 1024   # low-spec pre-capture free disk floor (>= 10 GiB free)
FORBIDDEN_PROC_SUBSTRINGS = ("bench-lab", "bench_lab", "benchlab", "lingran-bench")
HOST_CPU_BUSY_ABORT_PERCENT = 85.0


def _read_cpu_times() -> dict[str, int]:
    line = Path("/proc/stat").read_text(encoding="utf-8", errors="replace").splitlines()[0]
    parts = line.split()
    vals = [int(x) for x in parts[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals)
    return {"total": total, "idle": idle, "busy": total - idle}


def _read_meminfo() -> dict[str, int]:
    out: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
        if ":" not in line:
            continue
        k, rest = line.split(":", 1)
        parts = rest.strip().split()
        if parts and parts[0].isdigit():
            out[k] = int(parts[0]) * 1024  # kB -> bytes
    return out


def _read_psi() -> dict[str, Any]:
    """Read Linux PSI pressure files; missing/malformed values stay unavailable (fail-closed)."""
    out: dict[str, Any] = {}
    for resource in ("cpu", "io", "memory"):
        path = Path(f"/proc/pressure/{resource}")
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            out[resource] = {"available": False, "error": type(exc).__name__}
            continue
        parsed: dict[str, dict[str, float]] = {}
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 2 or parts[0] not in ("some", "full"):
                continue
            vals: dict[str, float] = {}
            for tok in parts[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    try:
                        vals[k] = float(v)
                    except ValueError:
                        pass
            parsed[parts[0]] = vals
        if "some" in parsed and "avg10" in parsed["some"] and "avg60" in parsed["some"]:
            out[resource] = {"available": True, **parsed}
        else:
            out[resource] = {"available": False, "error": "malformed"}
    out["available"] = all(isinstance(out.get(r), dict) and out[r].get("available") is True for r in ("cpu", "io", "memory"))
    return out


def _read_diskstats() -> dict[str, int]:
    sectors_read = sectors_written = io_ms = 0
    for line in Path("/proc/diskstats").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) < 14:
            continue
        name = parts[2]
        if name.startswith(("loop", "ram", "dm-", "sr", "zram")):
            continue
        try:
            sectors_read += int(parts[5]); sectors_written += int(parts[9]); io_ms += int(parts[12])
        except ValueError:
            continue
    return {"sectors_read": sectors_read, "sectors_written": sectors_written, "io_ms": io_ms,
            "bytes_read": sectors_read * 512, "bytes_written": sectors_written * 512}


def _read_netdev() -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for line in Path("/proc/net/dev").read_text(encoding="utf-8", errors="replace").splitlines()[2:]:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        cols = rest.split()
        if len(cols) >= 16:
            out[name.strip()] = {"rx_bytes": int(cols[0]), "rx_packets": int(cols[1]), "tx_bytes": int(cols[8]), "tx_packets": int(cols[9])}
    return out


def _process_snapshot() -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    co: list[dict[str, Any]] = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            comm = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        exe_base = ""
        try:
            exe_base = os.path.basename(os.readlink(f"/proc/{pid}/exe"))
        except OSError:
            pass
        low = (comm + " " + exe_base).lower()
        if any(s in low for s in FORBIDDEN_PROC_SUBSTRINGS):
            co.append({"pid": pid, "comm": comm, "exe": exe_base})
        entries.append({"pid": pid, "comm": comm, "exe": exe_base})
    return {"process_count": len(entries), "bench_lab_candidates": co,
            "process_names": sorted({e["comm"] for e in entries})}


def host_snapshot(label: str) -> dict[str, Any]:
    disk = shutil.disk_usage("/")
    mem = _read_meminfo()
    return {
        "label": label, "time_utc": utc_now(),
        "loadavg": list(os.getloadavg()),
        "ncpu": os.cpu_count() or 1,
        "cpu": _read_cpu_times(),
        "psi": _read_psi(),
        "mem_total_bytes": mem.get("MemTotal"), "mem_available_bytes": mem.get("MemAvailable"), "mem_free_bytes": mem.get("MemFree"),
        "swap_total_bytes": mem.get("SwapTotal"), "swap_free_bytes": mem.get("SwapFree"),
        "root_disk": {"total_bytes": disk.total, "used_bytes": disk.used, "free_bytes": disk.free},
        "diskstats": _read_diskstats(), "netdev": _read_netdev(), "processes": _process_snapshot(),
    }


def host_load_limits(ncpu: int, profile: str = EVALUATION_PROFILE_STANDARD) -> dict[str, Any]:
    """Predeclared host-load fail-closed thresholds (documented in manifest/report).

    The standard profile keeps the original 4 GiB available-memory and 25 GB root-reserve
    limits; low-spec and ci-small use 1 GiB and 8 GiB (ci-small is a distinct statistical
    profile, but shares the reduced host floors). Each profile is named explicitly on
    manifest/plan/capture/smoke artifacts.
    """
    if profile not in EVALUATION_PROFILES:
        raise C1Error(f"unknown evaluation profile {profile!r}")
    n = max(1, int(ncpu))
    low = profile in (EVALUATION_PROFILE_LOW_SPEC, EVALUATION_PROFILE_CI_SMALL)
    return {
        "ncpu": n,
        "baseline": {
            "loadavg1_max": max(1.5, 0.5 * n),
            "psi_some_avg10_max": {"cpu": 5.0, "io": 10.0, "memory": 5.0},
        },
        "during": {
            "cpu_busy_percent_max": HOST_CPU_BUSY_ABORT_PERCENT,
            "loadavg1_max": max(2.0, 0.75 * n),
            "psi_some_avg10_max": {"cpu": 10.0, "io": 20.0, "memory": 10.0},
        },
        "mem_available_min_bytes": LOW_SPEC_MEM_AVAILABLE_MIN_BYTES if low else MEM_AVAILABLE_MIN_BYTES,
        "root_free_min_bytes": LOW_SPEC_ROOT_FREE_MIN_BYTES if low else RESERVE_BYTES,
    }


def _host_anomaly(snap: Any, sample: str, kind: str, value: Any, threshold: Any = None) -> dict[str, Any]:
    out: dict[str, Any] = {"time_utc": snap.get("time_utc") if isinstance(snap, dict) else None,
                           "sample": sample, "kind": kind, "value": value}
    if threshold is not None:
        out["threshold"] = threshold
    return out


def _common_host_anomalies(snap: Any, sample: str, limits: dict[str, Any], baseline: bool) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    if not isinstance(snap, dict):
        return [_host_anomaly({}, sample, "snapshot_missing", None)]
    phase_limits = limits["baseline"] if baseline else limits["during"]
    avail = snap.get("mem_available_bytes")
    if not isinstance(avail, (int, float)):
        anomalies.append(_host_anomaly(snap, sample, "mem_available_missing", None))
    elif avail < limits["mem_available_min_bytes"]:
        anomalies.append(_host_anomaly(snap, sample, "low_mem_available", avail, limits["mem_available_min_bytes"]))
    root = snap.get("root_disk")
    free = root.get("free_bytes") if isinstance(root, dict) else None
    if not isinstance(free, (int, float)):
        anomalies.append(_host_anomaly(snap, sample, "root_disk_free_missing", None))
    elif free < limits["root_free_min_bytes"]:
        anomalies.append(_host_anomaly(snap, sample, "root_free_below_reserve", free, limits["root_free_min_bytes"]))
    for key in ("swap_total_bytes", "swap_free_bytes"):
        if not isinstance(snap.get(key), (int, float)):
            anomalies.append(_host_anomaly(snap, sample, "swap_fields_missing", {"field": key}))
    procs = snap.get("processes")
    cands = procs.get("bench_lab_candidates") if isinstance(procs, dict) else None
    if not isinstance(cands, list):
        anomalies.append(_host_anomaly(snap, sample, "process_snapshot_malformed", None))
    elif cands:
        anomalies.append(_host_anomaly(snap, sample, "bench_lab_process_detected", cands, 0))
    loadavg = snap.get("loadavg")
    l1 = loadavg[0] if isinstance(loadavg, list) and loadavg and isinstance(loadavg[0], (int, float)) else None
    lmax = phase_limits["loadavg1_max"]
    if l1 is None:
        anomalies.append(_host_anomaly(snap, sample, "loadavg_missing", None))
    elif l1 > lmax:
        anomalies.append(_host_anomaly(snap, sample, "baseline_loadavg_high" if baseline else "loadavg_high", l1, lmax))
    psi = snap.get("psi")
    if not isinstance(psi, dict) or psi.get("available") is not True:
        anomalies.append(_host_anomaly(snap, sample, "psi_unavailable", psi.get("available") if isinstance(psi, dict) else None))
    else:
        for resource, maxv in phase_limits["psi_some_avg10_max"].items():
            entry = psi.get(resource)
            some = entry.get("some") if isinstance(entry, dict) else None
            val = some.get("avg10") if isinstance(some, dict) else None
            if not isinstance(val, (int, float)):
                anomalies.append(_host_anomaly(snap, sample, "psi_value_missing", {"resource": resource}))
            elif val > maxv:
                anomalies.append(_host_anomaly(snap, sample, "baseline_psi_some_avg10_high" if baseline else "psi_some_avg10_high",
                                               {"resource": resource, "avg10": val}, maxv))
    return anomalies


def _cpu_busy_between(before: Any, after: Any, sample: str, threshold: float) -> dict[str, Any]:
    try:
        ta = float(before["cpu"]["total"]); ia = float(before["cpu"]["idle"])
        tb = float(after["cpu"]["total"]); ib = float(after["cpu"]["idle"])
    except (KeyError, TypeError, ValueError):
        return {"busy_percent": None, "anomaly": _host_anomaly(after, sample, "cpu_counters_missing", None)}
    dt = tb - ta
    if dt <= 0:
        return {"busy_percent": None, "anomaly": _host_anomaly(after, sample, "cpu_counter_stalled", dt, "> 0")}
    busy = max(0.0, (tb - ta) - (ib - ia))
    pct = max(0.0, min(100.0, 100.0 * busy / dt))
    anomaly = _host_anomaly(after, sample, "cpu_busy_high", pct, threshold) if pct >= threshold else None
    return {"busy_percent": pct, "anomaly": anomaly}


def preflight_ncpu_matches(man: dict[str, Any], snap: Any) -> bool:
    """Host CPU count must equal the frozen manifest platform.cpu_count exactly."""
    expected = man.get("platform", {}).get("cpu_count") if isinstance(man, dict) else None
    return bool(type(expected) is int and isinstance(snap, dict) and type(snap.get("ncpu")) is int and snap["ncpu"] == expected)


def evaluate_host_load_baseline(snapshot: Any, ncpu: int | None = None, profile: str = EVALUATION_PROFILE_STANDARD) -> dict[str, Any]:
    n = int(ncpu or (snapshot.get("ncpu") if isinstance(snapshot, dict) else None) or os.cpu_count() or 1)
    limits = host_load_limits(n, profile)
    return {"ncpu": n, "limits": limits, "anomalies": _common_host_anomalies(snapshot, "before", limits, True)}


def evaluate_host_load_phase(before: Any, samples: list[Any], after: Any, ncpu: int, check_baseline: bool = True,
                             profile: str = EVALUATION_PROFILE_STANDARD) -> dict[str, Any]:
    """Pure host-load evaluator over before/during/after snapshots; any anomaly fails closed."""
    limits = host_load_limits(ncpu, profile)
    anomalies: list[dict[str, Any]] = []
    anomalies.extend(_common_host_anomalies(before, "before", limits, bool(check_baseline)))
    prev = before
    cpu_intervals: list[dict[str, Any]] = []
    for i, snap in enumerate(samples):
        sample = f"during[{i}]"
        anomalies.extend(_common_host_anomalies(snap, sample, limits, False))
        cpu = _cpu_busy_between(prev, snap, sample, limits["during"]["cpu_busy_percent_max"])
        if cpu["anomaly"] is not None:
            anomalies.append(cpu["anomaly"])
        if cpu["busy_percent"] is not None:
            cpu_intervals.append({"sample": sample, "busy_percent": cpu["busy_percent"]})
        prev = snap
    anomalies.extend(_common_host_anomalies(after, "after", limits, False))
    bs = before.get("swap_free_bytes") if isinstance(before, dict) else None
    as_ = after.get("swap_free_bytes") if isinstance(after, dict) else None
    bt = before.get("swap_total_bytes") if isinstance(before, dict) else None
    if isinstance(bs, (int, float)) and isinstance(as_, (int, float)) and isinstance(bt, (int, float)) and bt > 0 and as_ < bs:
        anomalies.append(_host_anomaly(after, "before_to_after", "swap_activity",
                                       {"swap_free_before_bytes": bs, "swap_free_after_bytes": as_}, 0))
    agg = _cpu_busy_between(before, after, "before_to_after", limits["during"]["cpu_busy_percent_max"])
    if agg["anomaly"] is not None:
        an = dict(agg["anomaly"])
        if an["kind"] == "cpu_busy_high":
            an["kind"] = "cpu_busy_high_before_to_after"
        anomalies.append(an)
    return {"ncpu": int(ncpu), "limits": limits, "anomalies": anomalies, "cpu_intervals": cpu_intervals,
            "cpu_sample_busy_percent": [x["busy_percent"] for x in cpu_intervals],
            "cpu_util_percent_before_to_after": agg["busy_percent"]}


def _load_monitor(load_dir: Path, phase: str, stop_event: threading.Event, sample_interval_s: float = 5.0,
                  profile: str = EVALUATION_PROFILE_STANDARD) -> dict[str, Any]:
    """Background sampler. Every evaluation uses before/during/after checks and fails closed."""
    if profile not in EVALUATION_PROFILES:
        raise C1Error(f"unknown evaluation profile {profile!r}")
    load_dir.mkdir(parents=True, exist_ok=True)
    state: dict[str, Any] = {"snapshots": [], "anomalies": [], "sample_errors": [], "lock": threading.Lock(), "stop": stop_event, "profile": profile}
    before = host_snapshot(f"before-{phase}")
    write_json(load_dir / f"before-{phase}.json", before)
    state["before"] = before
    ncpu = int(before.get("ncpu") or os.cpu_count() or 1)
    state["ncpu"] = ncpu

    def sample_error_anomaly(entry: dict[str, Any]) -> dict[str, Any]:
        return {"time_utc": entry.get("time_utc"), "sample": "during", "kind": "host_snapshot_failed", "value": entry}

    def record_sample_error(exc: Exception) -> None:
        """A failed /proc snapshot must abort the run, never leave the monitor silently dead."""
        entry = {"time_utc": utc_now(), "error": f"{type(exc).__name__}: {exc}"}
        with state["lock"]:
            state["sample_errors"].append(entry)
            state["anomalies"].append(sample_error_anomaly(entry))

    def sample() -> None:
        try:
            snap = host_snapshot(f"during-{phase}")
            with state["lock"]:
                prior = list(state["snapshots"])
                ev = evaluate_host_load_phase(before, prior, snap, ncpu, check_baseline=True, profile=profile)
                state["snapshots"].append(snap)
                # A later successful snapshot recomputes anomalies from snapshots only; retain
                # structured fail-closed anomalies for every earlier transient monitor error.
                state["anomalies"] = ev["anomalies"] + [sample_error_anomaly(e) for e in state["sample_errors"]]
        except Exception as exc:
            record_sample_error(exc)

    def loop() -> None:
        next_t = time.monotonic() + sample_interval_s
        while not state["stop"].is_set():
            wait_s = max(0.0, next_t - time.monotonic())
            if state["stop"].wait(wait_s):
                break
            sample()
            next_t += sample_interval_s

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    state["thread"] = t
    return state


def _finish_load(state: dict[str, Any], load_dir: Path, phase: str, stop_flag: bool = True) -> dict[str, Any]:
    state["stop"].set()
    thread = state.get("thread")
    if thread is not None:
        thread.join(timeout=8.0)
    alive_check = getattr(thread, "is_alive", None)
    monitor_thread_stuck = bool(callable(alive_check) and alive_check())
    after_error: dict[str, Any] | None = None
    try:
        after = host_snapshot(f"after-{phase}")
        write_json(load_dir / f"after-{phase}.json", after)
    except Exception as exc:
        after_error = {"time_utc": utc_now(), "error": f"{type(exc).__name__}: {exc}"}
        after = state["before"]
        write_json(load_dir / f"after-{phase}.json", {"error": after_error})
    with state["lock"]:
        before = state["before"]
        snaps = list(state["snapshots"])
        sample_errors = list(state.get("sample_errors", []))
        ncpu = int(state.get("ncpu") or before.get("ncpu") or os.cpu_count() or 1)
    profile = state.get("profile", EVALUATION_PROFILE_STANDARD)
    evaluation = evaluate_host_load_phase(before, snaps, after, ncpu, check_baseline=True, profile=profile)
    anomalies = list(evaluation["anomalies"])
    # Preserve monitor failures even if a later successful snapshot recomputed anomalies.
    for entry in sample_errors:
        anomalies.append({"time_utc": entry.get("time_utc"), "sample": "during", "kind": "host_snapshot_failed", "value": entry})
    if after_error is not None:
        anomalies.append({"time_utc": after_error.get("time_utc"), "sample": "after", "kind": "host_snapshot_failed", "value": after_error})
    if monitor_thread_stuck:
        anomalies.append({"time_utc": utc_now(), "sample": "monitor", "kind": "load_monitor_thread_stuck", "value": 8.0})

    def net_totals(s: dict[str, Any]) -> dict[str, int]:
        rx = sum(v["rx_bytes"] for k, v in s["netdev"].items() if k != "lo")
        tx = sum(v["tx_bytes"] for k, v in s["netdev"].items() if k != "lo")
        rp = sum(v["rx_packets"] for k, v in s["netdev"].items() if k != "lo")
        tp = sum(v["tx_packets"] for k, v in s["netdev"].items() if k != "lo")
        return {"rx_bytes": rx, "tx_bytes": tx, "rx_packets": rp, "tx_packets": tp}

    all_snaps = [before] + snaps + [after]
    lo = min((s.get("mem_available_bytes") or 0) for s in all_snaps)
    free_min = min(s["root_disk"]["free_bytes"] for s in all_snaps)
    net_before = net_totals(before); net_after = net_totals(after)
    sample_utils = list(evaluation["cpu_sample_busy_percent"])
    summary = {
        "phase": phase, "started_utc": before["time_utc"], "ended_utc": after["time_utc"],
        "samples": len(snaps),
        "host_load_limits": evaluation["limits"],
        "cpu_util_percent_before_to_after": evaluation["cpu_util_percent_before_to_after"],
        "cpu_util_percent_sample_intervals": sample_utils,
        "cpu_util_percent_sample_max": max(sample_utils) if sample_utils else None,
        "loadavg_before": before["loadavg"], "loadavg_after": after["loadavg"],
        "loadavg_max_sample": max((s["loadavg"][0] for s in all_snaps), default=before["loadavg"][0]),
        "mem_available_min_bytes": lo, "mem_available_before_bytes": before.get("mem_available_bytes"), "mem_available_after_bytes": after.get("mem_available_bytes"),
        "root_free_before_bytes": before["root_disk"]["free_bytes"], "root_free_after_bytes": after["root_disk"]["free_bytes"], "root_free_min_bytes": free_min,
        "host_netdev_delta": {k: net_after[k] - net_before[k] for k in net_after},
        "diskstats_delta": {k: after["diskstats"][k] - before["diskstats"][k] for k in after["diskstats"]},
        "bench_lab_candidates_seen": sorted({(c["pid"], c["comm"]) for s in all_snaps for c in s["processes"]["bench_lab_candidates"]}),
        "sample_errors": sample_errors,
        "monitor_thread_stuck": monitor_thread_stuck,
        "anomalies": anomalies,
        "anomaly_detected": bool(anomalies),
        "note": "host netdev counters exclude netns veth traffic; they include evaluator SSH/control and any co-tenant traffic; all samples retained under load/. PSI/cpu/load/after checks are fail-closed.",
    }
    for a in anomalies:
        if isinstance(a.get("value"), list):
            a["value"] = [{"pid": x["pid"], "comm": x["comm"]} for x in a["value"]]
    with open(load_dir / f"during-{phase}.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for s in snaps:
            f.write(canonical_json(s) + "\n")
    write_json(load_dir / f"summary-{phase}.json", summary)
    return summary


# ---------------------------------------------------------------------------
# Network namespaces + target + capture

def _run(argv: list[str], timeout: float = 30.0, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout, env=env, check=False)


def _must(argv: list[str], timeout: float = 30.0, env: dict[str, str] | None = None, what: str = "") -> subprocess.CompletedProcess[str]:
    cp = _run(argv, timeout=timeout, env=env)
    if cp.returncode != 0:
        raise C1Error(f"command failed ({what or ' '.join(argv[:4])}): rc={cp.returncode}: {(cp.stderr or cp.stdout).strip()[:400]}")
    return cp


def ns_exec(ns: str, argv: list[str]) -> list[str]:
    return ["ip", "netns", "exec", ns] + argv


class NetnsTopology:
    """Ephemeral client/server network namespaces joined by a veth pair (IPv4 only)."""
    def __init__(self, tag: str, phase: str, client_ip: str, server_ip: str, prefix_len: int = 30) -> None:
        if not re.fullmatch(r"[a-z0-9]{2,8}", tag):
            raise C1Error("invalid run tag")
        self.ns_c = f"c1p-{tag}-{phase}-c"
        self.ns_s = f"c1p-{tag}-{phase}-s"
        if len(self.ns_c) > 15 or len(self.ns_s) > 15:
            raise C1Error("netns name too long")
        self.if_c = "c1pc"; self.if_s = "c1ps"
        self.client_ip = client_ip; self.server_ip = server_ip; self.prefix_len = int(prefix_len)
        self.created: list[str] = []
        self.events: list[dict[str, Any]] = []
        self.setup_done = False

    def _ev(self, event: str, **kw: Any) -> None:
        self.events.append({"time_utc": utc_now(), "event": event, **kw})

    def setup(self) -> "NetnsTopology":
        if platform.system() != "Linux":
            raise C1Error("netns topology requires Linux")
        if os.geteuid() != 0:
            raise C1Error("netns topology requires root (run via sudo -n)")
        for ns in (self.ns_c, self.ns_s):
            if (Path("/var/run/netns") / ns).exists():
                raise C1Error(f"refusing to reuse existing netns {ns}")
        try:
            for ns in (self.ns_c, self.ns_s):
                _must(["ip", "netns", "add", ns], what="ip netns add")
                self.created.append(ns)
            for ns in (self.ns_c, self.ns_s):
                _must(ns_exec(ns, ["ip", "link", "set", "lo", "up"]))
                # Disable IPv6 inside our own ephemeral namespace only (no host sysctl).
                _must(ns_exec(ns, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"]))
                _must(ns_exec(ns, ["sysctl", "-q", "-w", "net.ipv6.conf.default.disable_ipv6=1"]))
            _must(["ip", "link", "add", self.if_c, "type", "veth", "peer", "name", self.if_s])
            _must(["ip", "link", "set", self.if_c, "netns", self.ns_c])
            _must(["ip", "link", "set", self.if_s, "netns", self.ns_s])
            _must(ns_exec(self.ns_c, ["ip", "addr", "add", f"{self.client_ip}/{self.prefix_len}", "dev", self.if_c]))
            _must(ns_exec(self.ns_s, ["ip", "addr", "add", f"{self.server_ip}/{self.prefix_len}", "dev", self.if_s]))
            _must(ns_exec(self.ns_c, ["ip", "link", "set", self.if_c, "up"]))
            _must(ns_exec(self.ns_s, ["ip", "link", "set", self.if_s, "up"]))
            self.setup_done = True
            self._ev("topology_up", ns_client=self.ns_c, ns_server=self.ns_s, if_client=self.if_c, if_server=self.if_s,
                     client_ip=self.client_ip, server_ip=self.server_ip, prefix_len=self.prefix_len)
            return self
        except Exception:
            self.teardown()
            raise

    def teardown(self) -> dict[str, Any]:
        errors: list[dict[str, Any]] = []
        for ns in reversed(self.created):
            cp = _run(["ip", "netns", "del", ns], timeout=15.0)
            if cp.returncode != 0 and (Path("/var/run/netns") / ns).exists():
                errors.append({"ns": ns, "rc": cp.returncode, "stderr": (cp.stderr or cp.stdout).strip()[:300]})
        remaining = [ns for ns in (self.ns_c, self.ns_s) if (Path("/var/run/netns") / ns).exists()]
        self.created = []
        self.setup_done = False
        res = {"deleted": [self.ns_c, self.ns_s], "errors": errors, "remaining": remaining, "events": self.events}
        self._ev("topology_teardown", errors=errors, remaining=remaining)
        return res


def _ns_tcp_check(ns: str, host: str, port: int, timeout_s: float = 5.0) -> bool:
    code = ("import socket,sys; s=socket.create_connection((%r,%d),1.0); s.close()" % (host, int(port)))
    cp = _run(ns_exec(ns, [sys.executable, "-c", code]), timeout=timeout_s)
    return cp.returncode == 0


def target_main(args: argparse.Namespace) -> int:
    """Runs inside the ephemeral server namespace; synthetic TargetServer + UDP echo."""
    ready = Path(args.ready_file)
    stop = threading.Event()
    def handle(_sig: int, _frame: Any) -> None:
        stop.set()
    signal.signal(signal.SIGTERM, handle); signal.signal(signal.SIGINT, handle)
    tcp_srv = TargetServer("0.0.0.0", int(args.tcp_port))
    udp_srv = UdpEchoServer("0.0.0.0", int(args.udp_port))
    tcp_srv.start(); udp_srv.start()
    write_json(ready, {"pid": os.getpid(), "tcp_port": tcp_srv.port, "udp_port": udp_srv.port, "ready_at_utc": utc_now()})
    try:
        while not stop.wait(0.25):
            pass
    finally:
        tcp_srv.stop(); udp_srv.stop()
    return 0


def _open_log(path: Path) -> Any:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    return os.fdopen(fd, "wb")


class ManagedProc:
    def __init__(self, name: str, argv: list[str], log_path: Path, env: dict[str, str] | None = None, cwd: Path | str | None = None) -> None:
        self.name = name; self.argv = argv; self.log_path = log_path; self.proc: subprocess.Popen[bytes] | None = None
        self._logf: Any = None; self.env = env; self.cwd = cwd; self.started_utc: str | None = None

    def start(self) -> "ManagedProc":
        self._logf = _open_log(self.log_path)
        env = dict(os.environ)
        if self.env:
            env.update(self.env)
        self.proc = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL, stdout=self._logf, stderr=subprocess.STDOUT,
                                     env=env, cwd=self.cwd, start_new_session=True)
        self.started_utc = utc_now()
        return self

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def tail(self, n: int = 600) -> str:
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")[-n:]
        except OSError:
            return ""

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
        if self._logf is not None:
            try:
                self._logf.close()
            except Exception:
                pass
            self._logf = None
        return rc


def _wait_log_regex(proc: ManagedProc, pattern: str, timeout_s: float, flags: int = re.I) -> bool:
    rx = re.compile(pattern, flags)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if rx.search(proc.tail(200000)):
            return True
        if not proc.alive():
            return False
        time.sleep(0.10)
    return bool(rx.search(proc.tail(200000)))


class PilotTcpdump:
    """Per-session tcpdump inside the server namespace; records drop counters."""
    def __init__(self, ns: str, iface: str, bpf: str, pcap_path: Path, tcpdump_bin: str = "/usr/bin/tcpdump", snaplen: int = 96, buffer_kib: int = 4096) -> None:
        self.ns = ns; self.iface = iface; self.bpf = bpf; self.pcap_path = pcap_path
        self.tcpdump_bin = tcpdump_bin; self.snaplen = int(snaplen); self.buffer_kib = int(buffer_kib)
        self.proc: subprocess.Popen[bytes] | None = None
        self.stdout = b""; self.stderr = b""

    def start(self) -> "PilotTcpdump":
        if os.name != "posix":
            raise C1Error("tcpdump capture requires Linux/POSIX")
        if self.snaplen != 96:
            raise C1Error("pilot capture requires snaplen 96")
        if self.pcap_path.exists():
            raise C1Error(f"refusing to overwrite pcap {self.pcap_path}")
        self.pcap_path.parent.mkdir(parents=True, exist_ok=True)
        argv = ns_exec(self.ns, [self.tcpdump_bin, "-i", self.iface, "-s", str(self.snaplen), "-U", "-B", str(self.buffer_kib),
                                 "-w", str(self.pcap_path), self.bpf])
        self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self.stdout, self.stderr = self.proc.communicate()
                raise C1Error("tcpdump exited early rc=%r: %s" % (self.proc.returncode, self.stderr.decode("utf-8", "replace")[-400:]))
            if self.pcap_path.exists() and self.pcap_path.stat().st_size >= 24:
                return self
            time.sleep(0.05)
        self.stop()
        raise C1Error("tcpdump did not create pcap header within 8 s")

    def stop(self, timeout_s: float = 8.0) -> dict[str, Any]:
        if self.proc is None:
            return {"stdout": self.stdout.decode("utf-8", "replace"), "stderr": self.stderr.decode("utf-8", "replace")}
        p = self.proc
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGINT)
            except ProcessLookupError:
                pass
        try:
            self.stdout, self.stderr = p.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.stdout, self.stderr = p.communicate(timeout=5.0)
        self.proc = None
        return {"exit_code": p.returncode, "stdout": self.stdout.decode("utf-8", "replace"), "stderr": self.stderr.decode("utf-8", "replace")}

    def __enter__(self) -> "PilotTcpdump":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


def parse_tcpdump_summary(stderr_text: str) -> dict[str, int | None]:
    def grab(rx: str) -> int | None:
        m = re.search(rx, stderr_text)
        return int(m.group(1)) if m else None
    return {
        "packets_captured": grab(r"(\d+)\s+packets captured"),
        "packets_received_by_filter": grab(r"(\d+)\s+packets received by filter"),
        "packets_dropped_by_kernel": grab(r"(\d+)\s+packets dropped by kernel"),
    }


# ---------------------------------------------------------------------------
# Per-session outer pcap classification (observable fields only)

TCP_FIN = 0x01; TCP_SYN = 0x02; TCP_RST = 0x04; TCP_ACK = 0x10
QUIC_V1 = 0x00000001; QUIC_V2 = 0x6B3343CF


def _transport_from_packet(pkt: dict[str, Any]) -> tuple[dict[str, Any] | None, bytes]:
    l3 = _l3_from_link(pkt["raw"], pkt["network"])
    if l3 is None:
        return None, b""
    ethertype, b = l3
    if ethertype == 0x0800:
        if len(b) < 20 or (b[0] >> 4) != 4:
            return None, b""
        ihl = (b[0] & 0x0F) * 4
        if ihl < 20 or len(b) < ihl:
            return None, b""
        total_len = int.from_bytes(b[2:4], "big")
        proto = b[9]
        trans = b[ihl:]
    elif ethertype == 0x86DD:
        if len(b) < 40 or (b[0] >> 4) != 6:
            return None, b""
        payload_len = int.from_bytes(b[4:6], "big")
        proto = b[6]; off = 40
        while proto in (0, 43, 60) and len(b) >= off + 2:
            nxt = b[off]; hlen = (b[off + 1] + 1) * 8
            if hlen <= 0 or len(b) < off + hlen:
                return None, b""
            off += hlen; proto = nxt
        total_len = payload_len + 40
        trans = b[off:]
    else:
        return None, b""
    if len(trans) < 4:
        return None, b""
    sport, dport = int.from_bytes(trans[0:2], "big"), int.from_bytes(trans[2:4], "big")
    return {"proto": proto, "sport": sport, "dport": dport, "trans": trans,
            "ip_payload_len": max(0, total_len - (ihl if ethertype == 0x0800 else 40))}, trans


def _quic_long_header_info(udp_payload: bytes) -> dict[str, Any] | None:
    if len(udp_payload) < 7:
        return None
    first = udp_payload[0]
    if not (first & 0x80) or not (first & 0x40):
        return None
    version = int.from_bytes(udp_payload[1:5], "big")
    if version == 0:
        return {"version": 0, "kind": "version_negotiation"}
    if version not in (QUIC_V1, QUIC_V2):
        return None
    pos = 5
    if pos >= len(udp_payload):
        return {"version": version, "kind": "truncated"}
    dl = udp_payload[pos]; pos += 1
    if pos + dl + 1 > len(udp_payload):
        return {"version": version, "kind": "truncated"}
    dcid = udp_payload[pos:pos + dl]; pos += dl
    sl = udp_payload[pos]; pos += 1
    if pos + sl > len(udp_payload):
        return {"version": version, "kind": "truncated"}
    scid = udp_payload[pos:pos + sl]
    if version == QUIC_V1:
        ptype = (first & 0x30) >> 4
        kinds = {0: "initial", 1: "0rtt", 2: "handshake", 3: "retry"}
    else:
        ptype = (first & 0x30) >> 4
        kinds = {1: "initial", 2: "0rtt", 3: "handshake", 0: "retry"}
    return {"version": version, "kind": kinds.get(ptype, "unknown"), "dcid": dcid.hex(), "scid": scid.hex()}


def analyze_pcap_file(pcap_path: Path | str, client_ip: str, server_ip: str) -> dict[str, Any]:
    data = Path(pcap_path).read_bytes()
    stats: dict[str, Any] = {
        "packets_total": 0, "packets_matched": 0, "packets_skipped": 0,
        "non_ip_packets": 0, "ip_mismatched_packets": 0,
        "wire_bytes_total": 0, "wire_bytes_c2s": 0, "wire_bytes_s2c": 0,
        "wire_packets_c2s": 0, "wire_packets_s2c": 0,
        "tcp": {"packets": 0, "syn_packets": 0, "syn_ack_packets": 0, "ack_packets": 0, "pure_ack_packets": 0,
                "fin_packets": 0, "rst_packets": 0, "handshake_packets": 0, "teardown_packets": 0,
                "data_packets": 0, "retransmitted_data_or_synfin_packets": 0, "unique_tcp_flows": 0, "unique_tcp_flow_keys": []},
        "udp": {"datagrams": 0, "wire_bytes": 0, "quic_long_packets": 0, "quic_initial_packets": 0, "quic_initial_repeat_packets": 0,
                "quic_handshake_packets": 0, "quic_retry_packets": 0, "quic_0rtt_packets": 0,
                "quic_version_negotiation_packets": 0, "unique_udp_tuples": 0, "unique_udp_tuple_keys": []},
        "encrypted_transport_limitations": "QUIC ACK/CONNECTION_CLOSE/stream retransmissions are inside encrypted payload and are not observable with snaplen 96; UDP/QUIC long-header observations are reported separately; TCP ACK/FIN/RST and exact seq+len duplicates are observable.",
    }
    seen_tcp_retrans: set[tuple[str, int, int, int]] = set()
    tcp_flows: set[tuple[str, int, int]] = set()
    udp_tuples: set[tuple[str, int, int]] = set()
    seen_quic_initial: set[tuple[str, int, str]] = set()
    for pkt in iter_pcap_packets(data):
        stats["packets_total"] += 1
        ip = _parse_ip_packet(pkt)
        if ip is None:
            stats["packets_skipped"] += 1; stats["non_ip_packets"] += 1; continue
        direction = None
        if ip["src"] == client_ip and ip["dst"] == server_ip:
            direction = "c2s"
        elif ip["src"] == server_ip and ip["dst"] == client_ip:
            direction = "s2c"
        if direction is None:
            stats["packets_skipped"] += 1; stats["ip_mismatched_packets"] += 1; continue
        stats["packets_matched"] += 1
        wire = int(pkt["orig_len"])
        stats["wire_bytes_total"] += wire; stats[f"wire_bytes_{direction}"] += wire; stats[f"wire_packets_{direction}"] += 1
        meta, trans = _transport_from_packet(pkt)
        if meta is None:
            continue
        proto = meta["proto"]
        if proto == 6 and len(trans) >= 20:
            t = stats["tcp"]; t["packets"] += 1
            seq = int.from_bytes(trans[4:8], "big")
            doff = (trans[12] >> 4) * 4
            flags = trans[13]
            payload_len = max(0, int(meta["ip_payload_len"]) - max(doff, 20))
            syn = bool(flags & TCP_SYN); ack = bool(flags & TCP_ACK); fin = bool(flags & TCP_FIN); rst = bool(flags & TCP_RST)
            if syn and not ack:
                t["syn_packets"] += 1
                tcp_flows.add((direction, int(meta["sport"]), int(meta["dport"])))
            elif syn and ack:
                t["syn_ack_packets"] += 1
            if ack:
                t["ack_packets"] += 1
                if not syn and not fin and not rst and payload_len == 0:
                    t["pure_ack_packets"] += 1
            if fin:
                t["fin_packets"] += 1
            if rst:
                t["rst_packets"] += 1
            if syn:
                t["handshake_packets"] += 1
            if fin or rst:
                t["teardown_packets"] += 1
            if payload_len > 0:
                t["data_packets"] += 1
            if (payload_len > 0 or syn or fin) and doff >= 20:
                key = (direction, seq, payload_len, (1 if syn else 0) | (2 if fin else 0))
                if key in seen_tcp_retrans:
                    t["retransmitted_data_or_synfin_packets"] += 1
                else:
                    seen_tcp_retrans.add(key)
        elif proto == 17 and len(trans) >= 8:
            u = stats["udp"]; u["datagrams"] += 1; u["wire_bytes"] += wire
            udp_tuples.add((direction, int(meta["sport"]), int(meta["dport"])))
            udp_len = int.from_bytes(trans[4:6], "big")
            payload = trans[8:8 + max(0, udp_len - 8)] if udp_len >= 8 else b""
            info = _quic_long_header_info(payload)
            if info is not None:
                u["quic_long_packets"] += 1
                kind = info["kind"]
                if kind == "initial":
                    u["quic_initial_packets"] += 1
                    key = (direction, int(info.get("version", 0)), str(info.get("dcid", "")))
                    if key in seen_quic_initial:
                        u["quic_initial_repeat_packets"] += 1
                    else:
                        seen_quic_initial.add(key)
                elif kind == "handshake":
                    u["quic_handshake_packets"] += 1
                elif kind == "retry":
                    u["quic_retry_packets"] += 1
                elif kind == "0rtt":
                    u["quic_0rtt_packets"] += 1
                elif kind == "version_negotiation":
                    u["quic_version_negotiation_packets"] += 1
    stats["tcp"]["unique_tcp_flows"] = len(tcp_flows)
    stats["tcp"]["unique_tcp_flow_keys"] = [list(x) for x in sorted(tcp_flows)][:500]
    stats["udp"]["unique_udp_tuples"] = len(udp_tuples)
    stats["udp"]["unique_udp_tuple_keys"] = [list(x) for x in sorted(udp_tuples)][:100]
    return stats


# ---------------------------------------------------------------------------
# Worker entry points (normal + tunnel)

def worker_main(args: argparse.Namespace) -> int:
    result_path = Path(args.out)
    try:
        if args.kind == "normal":
            res = run_normal_profile(args.profile, DirectTcpAdapter(), args.target_host, int(args.target_port),
                                     seed=int(args.seed), duration_s=float(args.duration_s),
                                     udp_host=args.udp_host, udp_port=int(args.udp_port))
        elif args.kind == "tunnel":
            adapter = Socks5TcpAdapter(args.proxy_host, int(args.proxy_port))
            res = run_workload(args.workload, adapter, args.target_host, int(args.target_port), seed=int(args.seed))
        else:
            raise ValueError(f"unknown worker kind {args.kind}")
        write_json(result_path, res)
        ok = bool(res.get("completed")) and bool(res.get("integrity_ok")) and not res.get("errors") and not res.get("timed_out", False)
        return 0 if ok else 2
    except Exception as exc:
        write_json(result_path, {"completed": False, "integrity_ok": False, "errors": [f"{type(exc).__name__}: {exc}"], "exception": type(exc).__name__})
        return 2


# ---------------------------------------------------------------------------
# Projection math (R2 2.4)

def _envelope(values: list[float]) -> dict[str, Any]:
    if not values:
        raise C1Error("cannot compute envelope for empty sample")
    n = len(values); mean = statistics.fmean(values); mx = max(values)
    sd = statistics.stdev(values) if n >= 2 else None
    base = max(mx, mean + 3.0 * sd) if (sd is not None and sd > 0) else mx
    return {"n": n, "mean": mean, "stdev": sd, "observed_max": mx, "observed_min": min(values),
            "u_envelope": ENVELOPE_FACTOR * base, "sigma_zero_or_undefined": sd is None or sd == 0}


def compute_projection(sessions: list[dict[str, Any]], man: dict[str, Any], root_free_before_bytes: int, root_free_after_bytes: int) -> dict[str, Any]:
    """Apply the predeclared R2 2.4 projection rule to retained ledger sessions."""
    validate_manifest(man)
    failures: list[str] = []
    if len(sessions) != PILOT_TOTAL:
        failures.append(f"pilot session count {len(sessions)} != {PILOT_TOTAL}")
    normal_groups: dict[str, list[dict[str, Any]]] = {f"normal:{p}": [] for p in NORMAL_PROFILES}
    tunnel_groups: dict[str, list[dict[str, Any]]] = {f"tunnel:{c}:{w}": [] for c in PILOT_CANDIDATES for w in PILOT_WORKLOADS}
    invalid_sessions: list[str] = []
    for s in sessions:
        if s.get("gate_status") != GATE_STATUS_NONGATE:
            invalid_sessions.append(str(s.get("session_id")) + ":not_nongate")
        if not s.get("ok") or not s.get("integrity_ok"):
            invalid_sessions.append(str(s.get("session_id")) + ":session_failed")
        cap = s.get("capture", {})
        td = cap.get("tcpdump", {})
        if td.get("packets_dropped_by_kernel") != 0:
            invalid_sessions.append(str(s.get("session_id")) + ":drops")
        if cap.get("attribution", {}).get("bpf_attribution_ok") is not True:
            invalid_sessions.append(str(s.get("session_id")) + ":attribution")
        key = s.get("stratum")
        if s.get("kind") == "normal":
            if key in normal_groups:
                normal_groups[key].append(s)
            else:
                invalid_sessions.append(str(s.get("session_id")) + ":bad_normal_stratum")
        elif s.get("kind") == "tunnel":
            if key in tunnel_groups:
                tunnel_groups[key].append(s)
            else:
                invalid_sessions.append(str(s.get("session_id")) + ":bad_tunnel_stratum")
        else:
            invalid_sessions.append(str(s.get("session_id")) + ":bad_kind")
    for p in NORMAL_PROFILES:
        if len(normal_groups[f"normal:{p}"]) != PILOT_NORMAL_PER_PROFILE:
            invalid_sessions.append(f"normal:{p}:count={len(normal_groups[f'normal:{p}'])}")
    for k in tunnel_groups:
        if len(tunnel_groups[k]) != PILOT_TUNNEL_PER_CELL:
            invalid_sessions.append(f"{k}:count={len(tunnel_groups[k])}")

    def stats_for(group: list[dict[str, Any]]) -> dict[str, Any] | None:
        if not group:
            return None
        raw = [float(s["raw_shape"]["bytes"]) for s in group]
        wire = [float(s["capture"]["wire_bytes_total"]) for s in group]
        feat = [float(s["feature"]["row_bytes"]) for s in group]
        return {"raw_shape_bytes": _envelope(raw), "wire_bytes": _envelope(wire), "feature_row_bytes": _envelope(feat),
                "session_ids": [s["session_id"] for s in group]}

    normal_stats = {p: stats_for(normal_groups[f"normal:{p}"]) for p in NORMAL_PROFILES}
    tunnel_stats = {k: stats_for(tunnel_groups[k]) for k in tunnel_groups}
    all_feature_values = [float(s["feature"]["row_bytes"]) for s in sessions]
    feature_global = _envelope(all_feature_values) if all_feature_values else None

    def project(count_n: int, count_t: int) -> dict[str, Any]:
        raw_n = sum(count_n * normal_stats[p]["raw_shape_bytes"]["u_envelope"] for p in NORMAL_PROFILES if normal_stats[p] is not None)
        raw_t = sum(count_t * tunnel_stats[k]["raw_shape_bytes"]["u_envelope"] for k in tunnel_stats if tunnel_stats[k] is not None)
        total_sessions = GATE_NORMAL_PROFILES * count_n + GATE_TUNNEL_CELLS * count_t
        feat = (feature_global["u_envelope"] * total_sessions) if feature_global else 0.0
        stored = raw_n + raw_t + feat + ALLOWANCE_PACKAGES_MODELS_LOGS_BYTES + ALLOWANCE_TRANSIENT_WORKSPACE_BYTES
        wire_n = sum(count_n * normal_stats[p]["wire_bytes"]["u_envelope"] for p in NORMAL_PROFILES if normal_stats[p] is not None)
        wire_t = sum(count_t * tunnel_stats[k]["wire_bytes"]["u_envelope"] for k in tunnel_stats if tunnel_stats[k] is not None)
        transfer = wire_n + wire_t
        return {
            "counts": {"normal_per_profile": count_n, "tunnel_per_cell": count_t,
                       "normal_total": GATE_NORMAL_PROFILES * count_n, "tunnel_total": GATE_TUNNEL_CELLS * count_t,
                       "unsigned_total_sessions": total_sessions},
            "projected_raw_shape_bytes": raw_n + raw_t, "projected_raw_shape_normal_bytes": raw_n, "projected_raw_shape_tunnel_bytes": raw_t,
            "projected_feature_bytes": feat, "allowance_packages_models_logs_bytes": ALLOWANCE_PACKAGES_MODELS_LOGS_BYTES,
            "allowance_transient_workspace_bytes": ALLOWANCE_TRANSIENT_WORKSPACE_BYTES,
            "projected_stored_bytes": stored, "projected_transfer_bytes": transfer,
            "transfer_normal_bytes": wire_n, "transfer_tunnel_bytes": wire_t,
        }
    target = project(GATE_TARGET_NORMAL_PER_PROFILE, GATE_TARGET_TUNNEL_PER_CELL)
    minimum = project(GATE_MIN_NORMAL_PER_PROFILE, GATE_MIN_TUNNEL_PER_CELL)
    planning_start_free = min(int(root_free_before_bytes), int(root_free_after_bytes))
    projected_free_after = planning_start_free - target["projected_stored_bytes"]
    host_load_ok = True
    for s in sessions:
        if s.get("host_load", {}).get("anomaly_detected"):
            host_load_ok = False
    pilot_valid = not invalid_sessions
    checks = {
        "pilot_sessions_valid": pilot_valid,
        "capture_drops_zero": all(s.get("capture", {}).get("tcpdump", {}).get("packets_dropped_by_kernel") == 0 for s in sessions),
        "bpf_attribution_ok": all(s.get("capture", {}).get("attribution", {}).get("bpf_attribution_ok") is True for s in sessions),
        "host_load_clean": host_load_ok,
        "start_free_at_least_60GB": planning_start_free >= START_FREE_MIN_BYTES,
        "projected_stored_target_le_30GB": target["projected_stored_bytes"] <= STORED_CAP_BYTES,
        "projected_free_after_target_ge_25GB": projected_free_after >= RESERVE_BYTES,
        "projected_transfer_target_le_100GB": target["projected_transfer_bytes"] <= TRANSFER_CAP_BYTES,
        "projected_stored_minimum_le_30GB": minimum["projected_stored_bytes"] <= STORED_CAP_BYTES,
        "projected_transfer_minimum_le_100GB": minimum["projected_transfer_bytes"] <= TRANSFER_CAP_BYTES,
    }
    if not pilot_valid:
        status = "BLOCKED_PILOT_INVALID"
    elif all(checks.values()):
        status = "PASS_RESOURCE_PROJECTION_FIT"
    else:
        status = "BLOCKED_RESOURCE_PROJECTION"
    return {
        "schema": PROJECTION_SCHEMA, "run_id": man["run_id"], "gate_status": GATE_STATUS_NONGATE,
        "status": status, "pilot_only": True, "never_enters_c1_corpus": True,
        "generated_at_utc": utc_now(),
        "rule": "R2 section 2.4: U_s = 2.0 * max(observed max, mean + 3*sample stdev); if stdev zero/undefined use 2.0 * observed max; per-stratum normal and tunnel; feature projection global envelope x target/minimum total sessions; allowances 0.5GB+3GB; decimal GB.",
        "invalid_sessions": invalid_sessions[:100],
        "normal_stats": normal_stats, "tunnel_stats": tunnel_stats, "feature_global_envelope": feature_global,
        "target_projection": target, "minimum_projection": minimum,
        "root_free_before_pilot_bytes": int(root_free_before_bytes), "root_free_after_pilot_bytes": int(root_free_after_bytes),
        "planning_start_free_bytes": planning_start_free, "projected_free_after_target_bytes": projected_free_after,
        "checks": checks, "all_checks_pass": all(checks.values()),
        "note": "NON-GATE resource-only pilot projection. PASS_RESOURCE_PROJECTION_FIT is storage/transfer evidence only, not A1 gate authorization, not C1 execution, and not an anti-detect/superiority result.",
    }


# ---------------------------------------------------------------------------
# Runtime generation helpers

def _redact_logs(log_paths: list[Path], secrets_list: list[str]) -> dict[str, Any]:
    hits = 0; files = 0
    for p in log_paths:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        changed = False
        for sec in secrets_list:
            if sec and sec in text:
                hits += text.count(sec)
                text = text.replace(sec, "<REDACTED>"); changed = True
        if changed:
            p.write_text(text, encoding="utf-8"); files += 1
    return {"files_rewritten": files, "occurrences_redacted": hits}


def _make_pki(openssl: str, pki_dir: Path, server_ip: str) -> dict[str, Any]:
    pki_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(pki_dir, 0o700)
    ca_key = pki_dir / "ca-key.pem"; root = pki_dir / "root.pem"; key = pki_dir / "key.pem"; csr = pki_dir / "leaf.csr"
    cert = pki_dir / "cert.pem"; ext = pki_dir / "ext.cnf"; serial = pki_dir / "ca.srl"
    ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,IP:%s\n" % server_ip, encoding="utf-8")
    try:
        _must([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(root), "-days", "2", "-sha256",
               "-subj", "/CN=Lingran C1 Pilot Ephemeral Root", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"], timeout=30)
        _must([openssl, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr), "-subj", "/CN=localhost"], timeout=30)
        _must([openssl, "x509", "-req", "-in", str(csr), "-CA", str(root), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cert), "-days", "2", "-sha256", "-extfile", str(ext)], timeout=30)
        # Verify the leaf SAN before use; never log key material.
        san = _must([openssl, "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"]).stdout.strip()
        if f"IP Address:{server_ip}" not in san or "DNS:localhost" not in san:
            raise C1Error("generated leaf certificate lacks required SANs")
        for f in (ca_key, root, key, cert):
            os.chmod(f, 0o600)
        leaf_der = _must([openssl, "x509", "-in", str(cert), "-outform", "DER"]).stdout.encode("latin1") if False else subprocess.run([openssl, "x509", "-in", str(cert), "-outform", "DER"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        root_der = subprocess.run([openssl, "x509", "-in", str(root), "-outform", "DER"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        return {"dir": str(pki_dir), "cert_pem": str(cert), "key_pem": str(key), "root_pem": str(root), "cert_mode": oct(cert.stat().st_mode & 0o777),
                "key_mode": oct(key.stat().st_mode & 0o777), "root_mode": oct(root.stat().st_mode & 0o777), "dir_mode": oct(pki_dir.stat().st_mode & 0o777),
                "leaf_sha256": sha256_bytes(leaf_der), "root_sha256": sha256_bytes(root_der), "san": san.replace("\n", " ")}
    finally:
        for f in (ca_key, csr, ext, serial):
            try: f.unlink()
            except OSError: pass


def _write_mode(path: Path, obj: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(data)
    os.chmod(path, mode)


def _phase_configs(man: dict[str, Any], phase: str, out: Path, topo: NetnsTopology, client_proxy_port: int, listener_port: int) -> dict[str, Any]:
    """Create per-phase non-secret config files and return paths/args."""
    cfg_dir = out / "configs"; cfg_dir.mkdir(parents=True, exist_ok=True)
    server_ip = topo.server_ip; runtime = out / "runtime"; runtime.mkdir(parents=True, exist_ok=True); os.chmod(runtime, 0o700)
    target = man["topology"]["target"]
    if phase == "s2":
        pki = _make_pki(shutil.which("openssl") or "/usr/bin/openssl", runtime / "pki", server_ip)
        store = runtime / "s2-tokens"; store.mkdir(parents=True, exist_ok=True); os.chmod(store, 0o700)
        server_cfg = {
            "version": 1, "domains": ["localhost"],
            "listeners": [{"id": "primary", "bind": server_ip, "port": listener_port}],
            "certificate": {"kind": "manualPem", "certificate": {"path": pki["cert_pem"]}, "privateKey": {"path": pki["key_pem"]}},
            "cover": {"mode": "welcome", "welcome": {"brandName": "Anti-Detect Eval Pilot Cover"}},
            "quicStream": {"bind": server_ip, "port": listener_port, "profile": "http3Exit", "tokenStoreDirectory": str(store),
                           "allow": [{"cidr": f"{server_ip}/32", "ports": [target_tcp_port(man)]}], "congestionControl": "cubic"},
        }
        _write_mode(cfg_dir / "s2-server.json", server_cfg, 0o600)
        client_cfg = {
            "version": 1, "localProxy": {"bind": "127.0.0.1", "port": client_proxy_port},
            "nodes": [{"id": "pilot-edge", "name": "Pilot Edge", "endpoint": f"https://{server_ip}:{listener_port}/", "serverName": "localhost",
                       "credential": {"kind": "environment", "name": "LINGRAN_PILOT_TOKEN"}}],
            "pools": [{"id": "primary", "members": ["pilot-edge"], "selector": "failover"}],
            "policy": {"defaultPool": "primary", "rulesVersion": 1, "rules": [
                {"id": "pilot-target", "match": {"destinationCidr": [f"{server_ip}/32"], "destinationPorts": [target_tcp_port(man)], "transport": "tcp"},
                 "action": "route", "pool": "primary"}]},
            "quicStream": {"profile": "http3Exit", "lookProfile": "u2Look", "congestionControl": "cubic"},
        }
        _write_mode(cfg_dir / "s2-client.json", client_cfg, 0o600)
        return {"server_config": str(cfg_dir / "s2-server.json"), "client_config": str(cfg_dir / "s2-client.json"),
                "pki": pki, "token_store": str(store), "proxy_port": client_proxy_port, "listener_port": listener_port,
                "tunnel_target_host": server_ip, "token_env_name": "LINGRAN_PILOT_TOKEN"}
    if phase == "u2":
        yb = ("exits = [\"pilot=%s:%d\"]\nsocks-listen = \"127.0.0.1:%d\"\ntransport = \"udp\"\n"
              "look = \"quic\"\nlook-name = \"a.site.example\"\n[fec]\nenabled = true\n[streams]\ntcp = true\n[obfs]\nenabled = false\n") % (server_ip, listener_port, client_proxy_port)
        (cfg_dir / "u2-yamabiko.toml").write_text(yb, encoding="utf-8"); os.chmod(cfg_dir / "u2-yamabiko.toml", 0o600)
        return {"client_config": str(cfg_dir / "u2-yamabiko.toml"), "proxy_port": client_proxy_port, "listener_port": listener_port,
                "tunnel_target_host": "10.252.0.1", "password_env_name": "TSUBASA_PASSWORD"}
    raise C1Error(f"unknown tunnel phase {phase}")


def _capture_and_run_session(man: dict[str, Any], out: Path, topo: NetnsTopology, row: dict[str, Any], ctx: dict[str, Any],
                             tcpdump_bin: str, target_cfg: dict[str, Any], phase_load_state: dict[str, Any]) -> dict[str, Any]:
    """Run exactly one pilot session under per-session tcpdump and return its ledger record."""
    sid = "psid-" + secrets.token_hex(16)
    kind = row["kind"]; phase = row["phase"]
    cap = man["capture"]; topo_cfg = man["topology"]
    bpf = pilot_bpf_filter(topo.client_ip, topo.server_ip)
    pcap_path = out / "pcap-temp" / f"{sid}.pcap"
    result_path = out / "worker-results" / f"{sid}.json"
    worker_log = out / "logs" / phase / f"worker-{sid}.log"
    window_us = int(round(float(ctx["window_s"]) * 1_000_000))
    before = host_snapshot(f"session-before-{sid}")
    started = utc_now()
    cap_obj: dict[str, Any] | None = None
    tc: PilotTcpdump | None = None
    worker: ManagedProc | None = None
    worker_rc: int | None = None
    timed_out_worker = False
    run_exc: str | None = None
    t_cap0 = time.perf_counter()
    drain_s = float(cap.get("post_worker_drain_s", 0.0))
    drain_applied_s = 0.0
    try:
        tc = PilotTcpdump(topo.ns_s, topo.if_s, bpf, pcap_path, tcpdump_bin=tcpdump_bin, snaplen=96, buffer_kib=int(cap.get("buffer_kib", 4096)))
        tc.start()
        py = sys.executable
        wargs = [py, "-m", "c1.pilot", "worker", "--kind", kind, "--out", str(result_path), "--seed", str(row["capture_seed"])]
        if kind == "normal":
            wargs += ["--profile", row["profile"], "--target-host", topo.server_ip, "--target-port", str(target_cfg["tcp_port"]),
                      "--duration-s", str(ctx["window_s"]), "--udp-host", topo.server_ip, "--udp-port", str(target_cfg["udp_port"])]
        else:
            wargs += ["--workload", row["workload"], "--target-host", str(ctx["tunnel_target_host"]), "--target-port", str(target_tcp_port(man)),
                      "--proxy-host", "127.0.0.1", "--proxy-port", str(ctx["proxy_port"])]
        env = {"PYTHONPATH": _pilot_pythonpath(), "PYTHONDONTWRITEBYTECODE": "1"}
        worker = ManagedProc("worker", ns_exec(topo.ns_c, wargs), worker_log, env=env, cwd=Path(__file__).resolve().parents[1])
        worker.start()
        timeout_s = float(ctx["window_s"]) + 45.0
        try:
            worker_rc = worker.proc.wait(timeout=timeout_s) if worker.proc is not None else None
        except subprocess.TimeoutExpired:
            timed_out_worker = True
            worker.stop()
            worker_rc = worker.proc.poll() if worker.proc is not None else None
    except Exception as exc:
        run_exc = f"{type(exc).__name__}: {exc}"
    finally:
        if tc is not None:
            if drain_s > 0.0 and not timed_out_worker and run_exc is None:
                # Let tcpdump drain queued/tail packets (e.g. echo replies, ACKs/FINs)
                # after the worker exits before SIGINT; fail-closed attribution unchanged.
                time.sleep(drain_s)
                drain_applied_s = drain_s
            cap_obj = tc.stop()
        t_cap1 = time.perf_counter()
        if worker is not None:
            worker.stop()
    ended = utc_now()
    after = host_snapshot(f"session-after-{sid}")
    # Load result JSON and pcap analysis before deleting the bulky pcap.
    result: dict[str, Any] = {}
    if result_path.exists():
        try:
            result = read_json(result_path)
        except Exception as exc:
            run_exc = (run_exc + "; " if run_exc else "") + f"worker result parse: {exc}"
    else:
        run_exc = (run_exc + "; " if run_exc else "") + f"worker result missing (rc={worker_rc}, timed_out={timed_out_worker})"
    td = parse_tcpdump_summary(cap_obj.get("stderr", "")) if cap_obj else {}
    capture_records = {
        "capture_point": "server-side veth inside ephemeral pilot server netns; per-session tcpdump",
        "netns": topo.ns_s, "iface": topo.if_s, "bpf_filter": bpf, "snaplen": 96, "buffer_kib": int(cap.get("buffer_kib", 4096)),
        "tcpdump_bin": tcpdump_bin,
        "tcpdump": {
            "exit_code": cap_obj.get("exit_code") if cap_obj else None,
            "packets_captured": td.get("packets_captured"), "packets_received_by_filter": td.get("packets_received_by_filter"),
            "packets_dropped_by_kernel": td.get("packets_dropped_by_kernel"),
            "stderr_sha256": sha256_text(cap_obj.get("stderr", "")) if cap_obj else None,
            "stderr_tail": (cap_obj.get("stderr", "")[-800:] if cap_obj else ""),
        },
        "capture_seconds": round(t_cap1 - t_cap0, 3),
        "post_worker_drain_s": drain_s, "capture_drain_applied_s": drain_applied_s,
    }
    pcap_exists = pcap_path.exists()
    raw_path = out / "raw-shape" / f"{sid}.jsonl"
    feature_rec: dict[str, Any] = {}
    shape_stats: dict[str, Any] = {}
    pcap_analysis: dict[str, Any] = {}
    attr_ok = False
    raw_bytes = 0; feature_bytes = 0; feat: dict[str, Any] | None = None
    try:
        if not pcap_exists:
            raise C1Error("pcap file missing after capture")
        pcap_sha = sha256_file(pcap_path); pcap_size = pcap_path.stat().st_size
        shp = shape_records_from_pcap_file(pcap_path, sid, topo.client_ip, topo.server_ip, snaplen_expected=96)
        raw_n = write_jsonl(raw_path, shp["records"])
        raw_bytes = raw_path.stat().st_size
        shape_stats = shp["stats"]
        pcap_analysis = analyze_pcap_file(pcap_path, topo.client_ip, topo.server_ip)
        feat = extract_raw_file(raw_path, sid, window_us=window_us)
        validate_feature_row(feat)
        feature_bytes = len((canonical_json(feat) + "\n").encode("utf-8"))
        attr_ok = pcap_attribution_ok(shape_stats)
        capture_records.update({
            "pcap_sha256": pcap_sha, "pcap_bytes": pcap_size, "pcap_retained": False,
            "shape_stats": shape_stats, "wire_bytes_total": pcap_analysis["wire_bytes_total"],
            "wire_bytes_c2s": pcap_analysis["wire_bytes_c2s"], "wire_bytes_s2c": pcap_analysis["wire_bytes_s2c"],
            "wire_packets_total": shape_stats.get("packets_matched", 0),
            "wire_packets_c2s": pcap_analysis["wire_packets_c2s"], "wire_packets_s2c": pcap_analysis["wire_packets_s2c"],
            "attribution": {"isolation": "ephemeral veth pair; one pilot session at a time; no other workloads on this veth",
                            "bpf_filter": bpf, "bpf_attribution_ok": attr_ok,
                            "packets_total": shape_stats.get("packets_total"), "packets_matched": shape_stats.get("packets_matched"),
                            "packets_skipped": shape_stats.get("packets_skipped"),
                            "non_ip_packets": shape_stats.get("non_ip_packets"),
                            "ip_mismatched_packets": shape_stats.get("ip_mismatched_packets")},
        })
        capture_records["tcpdump"]["captured_equals_received_minus_dropped"] = (
            td.get("packets_captured") is not None and td.get("packets_received_by_filter") is not None and td.get("packets_dropped_by_kernel") is not None
            and td["packets_captured"] == max(0, td["packets_received_by_filter"] - td["packets_dropped_by_kernel"]))
    except Exception as exc:
        run_exc = (run_exc + "; " if run_exc else "") + f"pcap/extract: {type(exc).__name__}: {exc}"
    finally:
        if pcap_exists and not bool(cap.get("keep_audit_pcap", False)):
            try: pcap_path.unlink()
            except OSError: pass
    ok = bool(result.get("completed")) and bool(result.get("integrity_ok")) and not result.get("errors") and not result.get("timed_out", False) and worker_rc == 0 and run_exc is None and attr_ok and td.get("packets_dropped_by_kernel") == 0
    flow_count = int(result.get("flow_count", result.get("flows", 0)) or 0)
    session_load_eval = evaluate_host_load_phase(before, [], after, int(before.get("ncpu") or os.cpu_count() or 1), check_baseline=False)
    ledger = {
        "schema": SESSION_SCHEMA, "gate_status": GATE_STATUS_NONGATE, "session_id": sid, "ok": ok, "integrity_ok": bool(result.get("integrity_ok")) and worker_rc == 0 and run_exc is None,
        "seq": row["seq"], "kind": kind, "phase": phase, "stratum": row["stratum"], "candidate": row["candidate"], "profile": row["profile"],
        "workload": row["workload"], "cell_idx": row["cell_idx"], "capture_seed": row["capture_seed"],
        "started_at_utc": started, "ended_at_utc": ended, "duration_ms": result.get("duration_ms"),
        "feature_window_us": window_us, "flow_count": flow_count,
        "workload_result_path": str(result_path.relative_to(out)),
        "integrity": {"completed": bool(result.get("completed")), "timed_out": bool(result.get("timed_out", False)), "integrity_ok": bool(result.get("integrity_ok")),
                      "errors": result.get("errors", []), "bytes_sent": result.get("bytes_sent", 0), "bytes_received": result.get("bytes_received", result.get("bytes_received", 0)),
                      "bytes_total": result.get("bytes_total"), "worker_rc": worker_rc, "worker_timed_out": timed_out_worker, "run_error": run_exc},
        "capture": capture_records,
        "raw_shape": {"path": str(raw_path.relative_to(out)), "bytes": raw_bytes, "sha256": sha256_file(raw_path) if raw_path.exists() else None},
        "feature": {"row_bytes": feature_bytes, "row_sha256": sha256_text(canonical_json(feat) + "\n") if feat is not None else None, "window_us": window_us},
        "pcap_analysis": pcap_analysis,
        "host_load": {"before": before, "after": after,
                      "anomaly_detected": bool(phase_load_state.get("anomalies") or session_load_eval["anomalies"]),
                      "phase_anomalies_at_session_end": list(phase_load_state.get("anomalies", [])),
                      "session_anomalies": session_load_eval["anomalies"],
                      "session_cpu_util_percent_before_to_after": session_load_eval["cpu_util_percent_before_to_after"]},
        "raw_feature_row": feat,
    }
    return ledger


# ---------------------------------------------------------------------------
# Main pilot execution

def _preflight(man: dict[str, Any], deploy_root: Path, out: Path, approval: dict[str, Any], window: dict[str, Any]) -> dict[str, Any]:
    pre: dict[str, Any] = {"gate_status": GATE_STATUS_NONGATE, "time_utc": utc_now(), "checks": {}}
    checks = pre["checks"]
    checks["linux"] = platform.system() == "Linux"
    checks["aarch64"] = platform.machine() in ("aarch64", "arm64")
    checks["root"] = os.geteuid() == 0
    checks["hostname_matches"] = platform.node() == str(man["platform"].get("hostname"))
    if not checks["linux"] or not checks["aarch64"] or not checks["root"] or not checks["hostname_matches"]:
        pre["ok"] = False
        return pre
    for cmd in ("ip", "tcpdump", "openssl", "sysctl", "sudo"):
        checks[f"cmd_{cmd}"] = bool(shutil.which(cmd))
    for exe in ("/dev/net/tun",):
        checks[f"exists_{exe}"] = Path(exe).exists()
    checks["python_stdlib"] = True
    # Exact tool versions and binary/code verification.
    pre["tool_versions"] = {}
    for cmd, args in (("tcpdump", ["--version"]), ("openssl", ["version"]), ("ip", ["-V"]), ("python3", ["--version"])):
        try:
            exe = shutil.which(cmd) or cmd
            cp = _run([exe] + args, timeout=10)
            pre["tool_versions"][cmd] = (cp.stdout + cp.stderr).strip()[:300]
        except Exception as exc:
            pre["tool_versions"][cmd] = f"error: {exc}"
        checks[f"version_{cmd}"] = not str(pre["tool_versions"][cmd]).startswith("error:")
    try:
        pre["binaries_verified"] = verify_binary_entries(man, deploy_root)
        checks["binaries_verified"] = True
    except Exception as exc:
        checks["binaries_verified"] = str(exc)
    try:
        pre["evaluator_files_verified"] = verify_evaluator_files(man, Path(__file__).resolve().parents[1])
        checks["evaluator_files_verified"] = True
    except Exception as exc:
        checks["evaluator_files_verified"] = str(exc)
    snap = host_snapshot("pilot-preflight")
    pre["host_snapshot"] = snap
    checks["ncpu_matches"] = preflight_ncpu_matches(man, snap)
    baseline_eval = evaluate_host_load_baseline(snap, snap.get("ncpu"))
    pre["host_baseline_limits"] = baseline_eval["limits"]
    pre["host_baseline_anomalies"] = baseline_eval["anomalies"]
    checks["psi_available"] = bool(isinstance(snap.get("psi"), dict) and snap["psi"].get("available") is True)
    checks["host_baseline_clean"] = len(baseline_eval["anomalies"]) == 0
    checks["root_free_ge_60GB"] = snap["root_disk"]["free_bytes"] >= START_FREE_MIN_BYTES
    checks["mem_available_ge_4GiB"] = (snap.get("mem_available_bytes") or 0) >= MEM_AVAILABLE_MIN_BYTES
    checks["no_bench_lab_process"] = len(snap["processes"]["bench_lab_candidates"]) == 0
    checks["window_granted"] = window["window_start"] <= _now_dt() < window["window_end"]
    # Ensure out_dir path parent exists and is on root fs (not a symlink into /tmp).
    parent = out.parent.resolve()
    checks["out_parent_deploy_root"] = str(parent) == str(deploy_root.resolve()) and str(parent).startswith("/home/ubuntu/")
    pre["ok"] = all(v is True for k, v in checks.items())
    return pre


def _verify_target_ready(path: Path, timeout: float = 10.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            try:
                return read_json(path)
            except Exception:
                pass
        time.sleep(0.1)
    raise C1Error(f"target server did not create ready file {path}")


def _phase_proc_start(phase: str, man: dict[str, Any], topo: NetnsTopology, out: Path, ctx: dict[str, Any], target_ready: Path, py: str, pilot_root: Path, procs: dict[str, Any]) -> None:
    """Start phase-specific candidate processes into caller-owned procs for guaranteed cleanup."""
    target_proc = ManagedProc("target", ns_exec(topo.ns_s, [py, "-m", "c1.pilot", "target", "--tcp-port", str(target_tcp_port(man)),
                                                                            "--udp-port", str(man["topology"]["target"]["udp_port"]), "--ready-file", str(target_ready)]),
                              out / "logs" / phase / "target.log", env={"PYTHONPATH": _pilot_pythonpath(), "PYTHONDONTWRITEBYTECODE": "1"}, cwd=pilot_root)
    target_proc.start(); procs["target"] = target_proc
    _verify_target_ready(target_ready, timeout=10.0)
    if not _ns_tcp_check(topo.ns_c, topo.server_ip, target_tcp_port(man), timeout_s=6.0):
        raise C1Error("routed topology preflight failed: client ns cannot reach server target")
    if phase == "s2":
        bins = man["candidate"]["binaries"]
        server_host = bins["server_host"]["path"]; cli = bins["cli"]["path"]
        tok = _run([server_host, "token", "issue", "--store", ctx["token_store"], "--label", "pilot-arm64-resource", "--lifetime-days", "1"], timeout=20)
        token = None
        if tok.returncode == 0:
            for line in tok.stdout.splitlines():
                if line.startswith("token: "):
                    token = line[len("token: "):].strip(); break
        if not token:
            raise C1Error("S2 token issue failed or produced no token line (details redacted)")
        procs["secret_values"] = [token]
        server = ManagedProc("s2-server", ns_exec(topo.ns_s, [server_host, "serve", "--config", ctx["server_config"], "--allow-external-certificate-files"]),
                             out / "logs" / phase / "s2-server.log", env={"PYTHONPATH": _pilot_pythonpath()}, cwd=pilot_root)
        server.start(); procs["candidate"].append(server)
        if not _wait_log_regex(server, r"serve:\s*listening", 25.0) or not server.alive():
            raise C1Error("S2 server not ready: " + server.tail(500))
        if not _wait_log_regex(server, r"http3Exit|alpn=h3", 5.0):
            raise C1Error("S2 server did not report http3Exit/alpn=h3 profile")
        env = {"PYTHONPATH": _pilot_pythonpath(), ctx["token_env_name"]: token}
        client = ManagedProc("s2-client", ns_exec(topo.ns_c, [cli, "run", "--config", ctx["client_config"], "--trust-root", ctx["pki"]["root_pem"]]),
                             out / "logs" / phase / "s2-client.log", env=env, cwd=pilot_root)
        client.start(); procs["candidate"].append(client)
        if not _wait_log_regex(client, r"run:\s*listening on 127\.0\.0\.1:", 25.0) or not client.alive():
            raise C1Error("S2 client not ready: " + client.tail(500))
        if not _wait_log_regex(client, r"carrier:\s*QUIC-STREAM/1", 25.0) or not client.alive():
            raise C1Error("S2 client did not report carrier readiness: " + client.tail(500))
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not _ns_tcp_check(topo.ns_c, "127.0.0.1", int(ctx["proxy_port"]), timeout_s=3.0):
            if not client.alive():
                raise C1Error("S2 client exited before proxy ready: " + client.tail(500))
            time.sleep(0.2)
        if not _ns_tcp_check(topo.ns_c, "127.0.0.1", int(ctx["proxy_port"]), timeout_s=3.0):
            raise C1Error("S2 local proxy port not reachable inside client ns")
    elif phase == "u2":
        bins = man["upstream"]["binaries"]
        upstream_server = bins["tsubasa_tun"]["path"]; yamabiko = bins["yamabiko"]["path"]
        password = secrets.token_urlsafe(32)
        procs["secret_values"] = [password]
        server_argv = [upstream_server, "-mode", "server", "-listen", f"{topo.server_ip}:{ctx['listener_port']}", "-tun", "tsbup0",
                       "-tun-addr", "10.252.0.1/24", "-fec", "-streams", "-transport", "udp"]
        server = ManagedProc("u2-server", ns_exec(topo.ns_s, server_argv), out / "logs" / phase / "u2-server.log",
                             env={"PYTHONPATH": _pilot_pythonpath(), ctx["password_env_name"]: password}, cwd=pilot_root)
        server.start(); procs["candidate"].append(server)
        time.sleep(0.8)
        if not server.alive():
            raise C1Error("U2 server exited early: " + server.tail(500))
        client = ManagedProc("u2-client", ns_exec(topo.ns_c, [yamabiko, "-config", ctx["client_config"]]), out / "logs" / phase / "u2-client.log",
                             env={"PYTHONPATH": _pilot_pythonpath(), ctx["password_env_name"]: password}, cwd=pilot_root)
        client.start(); procs["candidate"].append(client)
        if not _wait_log_regex(client, r"the exit takes streams", 30.0) or not client.alive():
            raise C1Error("U2 yamabiko did not reach stream mode: " + client.tail(500))
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not _ns_tcp_check(topo.ns_c, "127.0.0.1", int(ctx["proxy_port"]), timeout_s=3.0):
            if not client.alive():
                raise C1Error("U2 client exited before proxy ready: " + client.tail(500))
            time.sleep(0.2)
        if not _ns_tcp_check(topo.ns_c, "127.0.0.1", int(ctx["proxy_port"]), timeout_s=3.0):
            raise C1Error("U2 local SOCKS port not reachable inside client ns")
def _stop_procs(procs: dict[str, Any], out: Path) -> dict[str, Any]:
    res: dict[str, Any] = {"stops": []}
    for key in ("candidate", "target"):
        items = procs.get(key) or []
        if key == "target" and items is not None and not isinstance(items, list):
            items = [items]
        for p in list(items or []):
            if isinstance(p, ManagedProc):
                rc = p.stop()
                res["stops"].append({"name": p.name, "rc": rc, "log": str(p.log_path.relative_to(out))})
    # redact any secret that accidentally reached a log
    secrets_list = [s for s in procs.get("secret_values", []) if s]
    if secrets_list:
        logs = list(out.glob("logs/**/*.log"))
        res["log_secret_redaction"] = _redact_logs(logs, secrets_list)
    return res


def run_pilot(manifest_path: Path | str, approval_path: Path | str, out_override: str | None = None) -> dict[str, Any]:
    mp = Path(manifest_path).resolve(); ap = Path(approval_path).resolve()
    man_bytes = mp.read_bytes(); man = validate_manifest(json.loads(man_bytes.decode("utf-8"))); man_sha = sha256_bytes(man_bytes)
    approval = read_json(ap)
    window = validate_approval(man, man_sha, approval)
    deploy_root = mp.parent
    out = Path(out_override) if out_override else Path(man["runtime"]["out_dir"])
    if out_override and out_override != man["runtime"]["out_dir"]:
        raise C1Error("--out override not allowed for the predeclared frozen pilot manifest")
    # Verify code/binaries before creating any output directory (fail closed).
    verify_evaluator_files(man, Path(__file__).resolve().parents[1])
    verify_binary_entries(man, deploy_root)
    if out.exists():
        raise C1Error(f"refusing to overwrite existing pilot out_dir {out}")
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        out.mkdir(parents=False, exist_ok=False)
    except FileExistsError as exc:
        raise C1Error(f"pilot out_dir appeared before run: {out}") from exc
    os.chmod(out, 0o700)
    write_json(out / "manifest.json", man); write_json(out / "approval.json", approval)
    (out / "manifest.source.json").write_bytes(man_bytes)
    rows = planned_sessions(man)
    tcpdump_bin = shutil.which("tcpdump") or ""
    py = sys.executable
    pilot_root = Path(__file__).resolve().parents[1]
    summary: dict[str, Any] = {
        "schema": "c1-routed-arm64-resource-pilot-summary-v1", "run_id": man["run_id"], "gate_status": GATE_STATUS_NONGATE,
        "status": "BLOCKED_PREFLIGHT", "pilot_only": True, "never_enters_c1_corpus": True,
        "started_at_utc": utc_now(), "manifest_sha256": man_sha, "planned_sessions": len(rows), "completed_sessions": 0,
        "approval": {"granted_by": approval.get("granted_by"), "granted_at_utc": approval.get("granted_at_utc"),
                     "granted_window_utc": approval.get("granted_window_utc"), "bench_lab_idle_confirmed": approval.get("bench_lab_idle_confirmed")},
    }
    preflight = _preflight(man, deploy_root, out, approval, window)
    write_json(out / "preflight.json", preflight)
    if not preflight.get("ok"):
        summary["error"] = "preflight failed: " + json.dumps(preflight["checks"], sort_keys=True)
        write_json(out / "summary.json", summary)
        return {"exit_code": 2, "summary": summary}
    start_free = preflight["host_snapshot"]["root_disk"]["free_bytes"]
    summary["root_free_before_pilot_bytes"] = start_free
    phase_specs = [
        ("normal", "n", {"window_s": PILOT_NORMAL_OBSERVATION_S, "proxy_port": None, "tunnel_target_host": None}),
        ("s2", "s2", {"window_s": None, "proxy_port": 21080, "tunnel_target_host": None}),
        ("u2", "u2", {"window_s": None, "proxy_port": 21080, "tunnel_target_host": None}),
    ]
    ledger_writer = None
    feature_writer = None
    sessions: list[dict[str, Any]] = []
    phase_summaries: list[dict[str, Any]] = []
    error: str | None = None
    run_tag = secrets.token_hex(2)
    summary["run_tag"] = run_tag
    checklist: list[dict[str, Any]] = []
    try:
        ledger_writer = JsonlStreamWriter(out / "sessions.jsonl")
        ledger_writer.__enter__()
        feature_writer = JsonlStreamWriter(out / "features" / "all.jsonl")
        feature_writer.__enter__()
        for phase, suffix, base_ctx in phase_specs:
            phase_rows = [r for r in rows if r["phase"] == phase]
            if not phase_rows:
                continue
            topo = NetnsTopology(run_tag, suffix, man["topology"]["client_ip"], man["topology"]["server_ip"], int(man["topology"].get("prefix_len", 30)))
            phase_stop = threading.Event()
            load_state: dict[str, Any] | None = None
            procs: dict[str, Any] = {"candidate": [], "target": None, "secret_values": []}
            ctx = dict(base_ctx)
            target_ready = out / "runtime" / f"target-ready-{phase}.json"
            try:
                topo.setup()
                load_state = _load_monitor(out / "load", phase, phase_stop)
                if phase == "normal":
                    ctx["proxy_port"] = None
                    target_proc = ManagedProc("target", ns_exec(topo.ns_s, [py, "-m", "c1.pilot", "target", "--tcp-port", str(target_tcp_port(man)),
                                                                                    "--udp-port", str(man["topology"]["target"]["udp_port"]), "--ready-file", str(target_ready)]),
                                              out / "logs" / phase / "target.log", env={"PYTHONPATH": _pilot_pythonpath(), "PYTHONDONTWRITEBYTECODE": "1"}, cwd=pilot_root)
                    target_proc.start()
                    procs["target"] = target_proc
                    _verify_target_ready(target_ready, timeout=10.0)
                    if not _ns_tcp_check(topo.ns_c, topo.server_ip, target_tcp_port(man), timeout_s=6.0):
                        raise C1Error("routed topology preflight failed for normal phase")
                else:
                    if phase == "s2":
                        ctx.update(_phase_configs(man, "s2", out, topo, int(base_ctx["proxy_port"]), 24443))
                    else:
                        ctx.update(_phase_configs(man, "u2", out, topo, int(base_ctx["proxy_port"]), 24443))
                    _phase_proc_start(phase, man, topo, out, ctx, target_ready, py, pilot_root, procs)
                    ctx["tunnel_target_host"] = (man["topology"]["server_ip"] if phase == "s2" else "10.252.0.1")
                for row in phase_rows:
                    if _now_dt() >= window["window_end"]:
                        raise C1Error("lead-granted exclusive window expired before next session")
                    if load_state["anomalies"]:
                        raise C1Error("host load/co-tenant anomaly detected: " + json.dumps(load_state["anomalies"][-1])[:400])
                    w = float(WORKLOADS[row["workload"]]["feature_window_s"]) if row["kind"] == "tunnel" else PILOT_NORMAL_OBSERVATION_S
                    ctx["window_s"] = w
                    rec = _capture_and_run_session(man, out, topo, row, ctx, tcpdump_bin, read_json(target_ready), load_state)
                    if _now_dt() >= window["window_end"]:
                        raise C1Error("lead-granted exclusive window expired during/after session " + rec["session_id"])
                    feat = rec.pop("raw_feature_row", None)
                    if feat is not None:
                        feature_writer.write(feat)
                    sessions.append(rec); ledger_writer.write(rec)
                    summary["completed_sessions"] = len(sessions)
                    write_json(out / "progress.json", {"gate_status": GATE_STATUS_NONGATE, "status": "RUNNING_NOT_A_GATE", "completed": len(sessions), "total": len(rows),
                                                       "phase": phase, "last_session_id": rec["session_id"], "updated_at_utc": utc_now()})
                    disk = shutil.disk_usage("/")
                    checklist.append({"time_utc": utc_now(), "phase": phase, "stratum": rec["stratum"], "completed": len(sessions),
                                      "cumulative_raw_shape_bytes": sum(s["raw_shape"]["bytes"] for s in sessions),
                                      "cumulative_feature_bytes": feature_writer.bytes_written, "root_free_bytes": disk.free,
                                      "drops_so_far": sum(int(s["capture"]["tcpdump"].get("packets_dropped_by_kernel") or 0) for s in sessions),
                                      "session_ok": rec["ok"]})
                    if disk.free < STORED_CAP_BYTES:
                        raise C1Error(f"root free dropped below 30GB hard checkpoint: {disk.free}")
                    if not rec["ok"] or rec["capture"]["tcpdump"].get("packets_dropped_by_kernel") != 0 or not rec["capture"].get("attribution", {}).get("bpf_attribution_ok"):
                        raise C1Error(f"session {rec['session_id']} failed/dropped/misattributed: {json.dumps(rec['integrity'])[:500]}")
                    # Block checkpoints happen naturally after each 30 normal or 5 tunnel sessions; log explicit events.
                    if (row["kind"] == "normal" and row["cell_idx"] == PILOT_NORMAL_PER_PROFILE) or (row["kind"] == "tunnel" and row["cell_idx"] == PILOT_TUNNEL_PER_CELL):
                        checklist[-1]["block_checkpoint"] = True
                        write_json(out / "checkpoints.json", {"gate_status": GATE_STATUS_NONGATE, "checkpoints": checklist})
            except Exception as exc:
                error = f"phase {phase}: {type(exc).__name__}: {exc}"
                break
            finally:
                stop_res = _stop_procs(procs or {}, out) if procs else {}
                teardown = topo.teardown() if topo.created else {"deleted": [], "errors": [], "remaining": []}
                load_summary = _finish_load(load_state, out / "load", phase) if load_state is not None else None
                phase_summaries.append({"phase": phase, "sessions_completed": len([s for s in sessions if s["phase"] == phase]),
                                        "process_stops": stop_res, "topology_teardown": teardown, "host_load": load_summary,
                                        "ctx_public": {k: v for k, v in ctx.items() if k in ("proxy_port", "listener_port", "tunnel_target_host", "window_s")}})
                if load_summary is not None:
                    write_json(out / "topology-and-load.json", {"gate_status": GATE_STATUS_NONGATE, "phases": phase_summaries})
        if error is None and any(ps["host_load"] and ps["host_load"].get("anomaly_detected") for ps in phase_summaries):
            error = "host load/co-tenant anomaly recorded"
        write_json(out / "checkpoints.json", {"gate_status": GATE_STATUS_NONGATE, "checkpoints": checklist})
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    finally:
        for w in (ledger_writer, feature_writer):
            if w is not None:
                try: w.__exit__(None, None, None)
                except Exception: pass
        # Clean ephemeral runtime secrets/tokens/pki and any leftover pcaps; keep configs & retained evidence.
        cleanup: dict[str, Any] = {}
        for name in ("pcap-temp", "runtime"):
            p = out / name
            if p.exists():
                try:
                    nbytes = sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
                    shutil.rmtree(p); cleanup[name] = {"removed": True, "bytes": nbytes}
                except Exception as exc:
                    cleanup[name] = {"removed": False, "error": str(exc)}
            else:
                cleanup[name] = {"removed": False, "absent": True}
        cleanup["configs_retained"] = True
        cleanup["pcap_policy"] = "pcap is unlinked after per-session extraction/hash; raw-shape, features, ledger and summaries retained on root fs for lead review"
        write_json(out / "cleanup.json", {"gate_status": GATE_STATUS_NONGATE, "cleanup": cleanup})
    end_free = shutil.disk_usage("/").free
    summary["root_free_after_pilot_bytes"] = end_free
    summary["ended_at_utc"] = utc_now()
    summary["phase_summaries"] = phase_summaries
    summary["cleanup"] = cleanup if "cleanup" in locals() else {}
    if error is None and _now_dt() >= window["window_end"]:
        error = "lead-granted exclusive window expired before final acceptance/projection"
    if error is not None:
        summary["status"] = "BLOCKED_PILOT_EXECUTION" if sessions else "BLOCKED_PREFLIGHT_OR_STARTUP"
        summary["error"] = error
        write_json(out / "summary.json", summary)
        return {"exit_code": 4, "summary": summary}
    projection = compute_projection(sessions, man, start_free, end_free)
    write_json(out / "projection.json", projection)
    summary["projection_status"] = projection["status"]
    summary["projection_all_checks_pass"] = projection["all_checks_pass"]
    summary["projection_checks"] = projection["checks"]
    summary["target_projection"] = projection["target_projection"]
    summary["minimum_projection"] = projection["minimum_projection"]
    if projection["status"] == "PASS_RESOURCE_PROJECTION_FIT":
        summary["status"] = "PASS_RESOURCE_PROJECTION_FIT"; code = 0
    elif projection["status"] == "BLOCKED_RESOURCE_PROJECTION":
        summary["status"] = "BLOCKED_RESOURCE_PROJECTION"; code = 3
    else:
        summary["status"] = "BLOCKED_PILOT_INVALID"; code = 4
    write_json(out / "summary.json", summary)
    return {"exit_code": code, "summary": summary, "projection": projection}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="C1 R2 2.4 routed ARM64 resource-only pilot (NOT_A_GATE)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan"); p.add_argument("--manifest", required=True); p.add_argument("--out", required=True)
    r = sub.add_parser("run"); r.add_argument("--manifest", required=True); r.add_argument("--approval", required=True); r.add_argument("--out", default=None)
    w = sub.add_parser("worker", add_help=False)
    w.add_argument("--kind", required=True); w.add_argument("--out", required=True); w.add_argument("--seed", type=int, default=DEFAULT_SEED)
    w.add_argument("--profile"); w.add_argument("--workload"); w.add_argument("--target-host", default=None); w.add_argument("--target-port", type=int, default=0)
    w.add_argument("--duration-s", type=float, default=PILOT_NORMAL_OBSERVATION_S); w.add_argument("--udp-host", default=None); w.add_argument("--udp-port", type=int, default=0)
    w.add_argument("--proxy-host", default="127.0.0.1"); w.add_argument("--proxy-port", type=int, default=0)
    t = sub.add_parser("target", add_help=False); t.add_argument("--tcp-port", type=int, required=True); t.add_argument("--udp-port", type=int, required=True); t.add_argument("--ready-file", required=True)
    p2 = sub.add_parser("project"); p2.add_argument("--manifest", required=True); p2.add_argument("--out", required=True); p2.add_argument("--root-free-before", type=int, required=True); p2.add_argument("--root-free-after", type=int, required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "worker":
            return worker_main(args)
        if args.cmd == "target":
            return target_main(args)
        if args.cmd == "plan":
            plan = plan_pilot(args.manifest, args.out)
            print(json.dumps({"schema": plan["schema"], "status": plan["status"], "total_sessions": plan["total_sessions"], "stratum_counts": plan["stratum_counts"]}, indent=2)); return 0
        if args.cmd == "run":
            res = run_pilot(args.manifest, args.approval, args.out)
            print(json.dumps({"exit_code": res["exit_code"], "status": res["summary"].get("status"), "projection_status": res["summary"].get("projection_status"), "completed_sessions": res["summary"].get("completed_sessions")}, indent=2)); return int(res["exit_code"])
        if args.cmd == "project":
            man = validate_manifest(read_json(args.manifest))
            out = Path(args.out); sessions = [json.loads(l) for l in (out / "sessions.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
            projection = compute_projection(sessions, man, int(args.root_free_before), int(args.root_free_after))
            write_json(out / "projection.json", projection)
            print(json.dumps({"status": projection["status"], "checks": projection["checks"]}, indent=2)); return 0 if projection["status"] == "PASS_RESOURCE_PROJECTION_FIT" else 3
    except C1Error as exc:
        print(f"C1_PILOT_ERROR: {exc}", file=sys.stderr); return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
