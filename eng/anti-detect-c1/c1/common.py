"""Shared constants and helpers for the C1 evaluation harness.

Gate status: this repository code prepares C1 execution. No artifact produced by this
code is a C1 gate result unless the lead-approved frozen corpus/manifest and custodian
and independent red-team protocol are followed. Every non-gate run carries GATE_STATUS.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Iterable

GATE_STATUS_NONGATE = "NOT_A_GATE"
GATE_STATUS_PREP = "C1_PREP_ONLY"
# Evaluation profiles: standard/low-spec keep the original C1 corpus and statistics
# (low-spec changes only host-resource floors and labels). ci-small is a separate reduced
# statistical profile: smaller corpus, lower calibration FPR points and its own labels.
# No profile may be reported as original C1 unless it is standard with all C1 requirements met.
EVALUATION_PROFILE_STANDARD = "standard"
EVALUATION_PROFILE_LOW_SPEC = "low-spec"
EVALUATION_PROFILE_CI_SMALL = "ci-small"
EVALUATION_PROFILES = (EVALUATION_PROFILE_STANDARD, EVALUATION_PROFILE_LOW_SPEC, EVALUATION_PROFILE_CI_SMALL)
DESIGN_SHA256 = "38388c0be0ba00210233297a4c73012f3d6d72f02164156c7d0cfaa93fc3933a"
PLAN_V12_SHA256 = "fcdc8031dd613ffbcc766dfc81700fd4b6c2150d6ea0dd60ca03892d675f7344"
FEATURE_VERSION = "c1-shape-v1"
ALPHA_GRID = (0.001, 0.01)
MIN_HOLDOUT_TUNNEL_PER_CELL = 30
TARGET_HOLDOUT_TUNNEL_PER_CELL = 60
MIN_NORMAL_TOTAL = 30000
MIN_NORMAL_HOLDOUT = 6000
TARGET_NORMAL_TOTAL = 50000
DEFAULT_BOOTSTRAP_REPLICATES = 10000
DEFAULT_SEED = 20261230

# CI-small reduced statistical profile (explicitly NOT original C1 and NOT low-spec):
# 3,000 normal sessions (600 per profile, whole-round 60/20/20 splits => 1,800/600/600),
# 360 tunnel sessions (15 rounds, 2 per cell per round => 15 train + 15 holdout per cell),
# calibration FPR points 5% and 10%. Feature extraction (281 features), LightGBM primary
# model selection, 10,000-replicate cluster bootstrap, custodian sealing and independent
# R1/R2 checks remain identical. Statistical power is lower; verdicts are ci-small only.
CI_SMALL_ALPHA_GRID = (0.05, 0.10)
CI_SMALL_NORMAL_TOTAL = 3000
CI_SMALL_NORMAL_CALIBRATION = 600
CI_SMALL_NORMAL_HOLDOUT = 600
CI_SMALL_TUNNEL_PER_CELL = 15
CI_SMALL_TUNNEL_PER_CELL_PER_ROUND = 2
CI_SMALL_ROUNDS = 15


def normalize_evaluation_profile(profile: Any) -> str:
    """Validate a profile name; omitted/None means the original standard profile."""
    value = EVALUATION_PROFILE_STANDARD if profile is None else profile
    if value not in EVALUATION_PROFILES:
        raise C1Error(f"evaluation_profile must be one of {list(EVALUATION_PROFILES)}")
    return str(value)


def profile_alpha_grid(profile: str = EVALUATION_PROFILE_STANDARD) -> tuple[float, ...]:
    """Frozen calibration FPR grid for a profile; standard and low-spec share 0.1%/1%."""
    value = normalize_evaluation_profile(profile)
    return CI_SMALL_ALPHA_GRID if value == EVALUATION_PROFILE_CI_SMALL else ALPHA_GRID


def profile_minima(profile: str = EVALUATION_PROFILE_STANDARD, target: bool = False) -> dict[str, Any]:
    """Frozen sampling minima/targets per profile (fail-closed inputs to all validators)."""
    value = normalize_evaluation_profile(profile)
    if value == EVALUATION_PROFILE_CI_SMALL:
        # ci-small has exactly one frozen size tier; "target" is the same as "minimum".
        return {
            "evaluation_profile": value, "tier": "ci-small-only",
            "normal_total": CI_SMALL_NORMAL_TOTAL, "normal_calibration": CI_SMALL_NORMAL_CALIBRATION,
            "normal_holdout": CI_SMALL_NORMAL_HOLDOUT, "tunnel_per_cell": CI_SMALL_TUNNEL_PER_CELL,
        }
    if target:
        return {
            "evaluation_profile": value, "tier": "target",
            "normal_total": TARGET_NORMAL_TOTAL, "normal_calibration": 10000,
            "normal_holdout": 10000, "tunnel_per_cell": TARGET_HOLDOUT_TUNNEL_PER_CELL,
        }
    return {
        "evaluation_profile": value, "tier": "minimum",
        "normal_total": MIN_NORMAL_TOTAL, "normal_calibration": 6000,
        "normal_holdout": MIN_NORMAL_HOLDOUT, "tunnel_per_cell": MIN_HOLDOUT_TUNNEL_PER_CELL,
    }

# Frozen workload definitions (design section 3). Lead interpretation (2026-12-30): the
# feature window is the workload's full declared observation duration from this table,
# not a blanket 30 s. W6 therefore includes the 30 s idle and second 512 KiB resume.
WORKLOADS: dict[str, dict[str, Any]] = {
    "W1": {"name": "idle", "cap_mbps": 0.0, "max_observation_s": 30, "feature_window_s": 30},
    "W2": {"name": "100_small_flows", "cap_mbps": 2.0, "max_observation_s": 120, "feature_window_s": 120},
    "W3": {"name": "1mb_up_down", "cap_mbps": 4.0, "max_observation_s": 90, "feature_window_s": 90},
    "W4": {"name": "30s_bulk", "cap_mbps": 4.0, "max_observation_s": 30, "feature_window_s": 30},
    "W5": {"name": "8_concurrent", "cap_mbps": 4.0, "max_observation_s": 60, "feature_window_s": 60},
    "W6": {"name": "resume_after_30s_idle", "cap_mbps": 4.0, "max_observation_s": 90, "feature_window_s": 90},
}


def feature_window_us_for_workload(workload_id: str) -> int:
    """Feature extraction window in microseconds: declared observation duration."""
    if workload_id not in WORKLOADS:
        raise C1Error(f"unknown workload {workload_id!r}")
    return int(round(float(WORKLOADS[workload_id]["feature_window_s"]) * 1_000_000))

NORMAL_PROFILES = ("web", "streaming", "bulk", "conferencing", "api")
# Generator v2 (branch v1/eval/anti-detect-c1-generator-v2): one session-level shared
# token bucket across all normal-profile flows and both directions. Caps are in decimal
# Mbit/s (1 Mbit/s = 1,000,000 bit/s); mean = 0.37 Mbit/s. These values are frozen for
# normal traffic generation only and do not change tunnel workload definitions, gate
# thresholds, sample counts, splits, classifier or verdict.
NORMAL_RATE_CAP_VERSION = "normal-shared-bucket-v2"
NORMAL_RATE_CAPS_MBPS = {
    "web": 0.35,
    "streaming": 0.45,
    "bulk": 0.40,
    "conferencing": 0.25,
    "api": 0.40,
}
NORMAL_RATE_BURST_BYTES = 8192
CANDIDATES_PRIMARY = ("S2", "U2")
CANDIDATES_ALL = ("S2", "U2", "U1")

RAW_SHAPE_KEYS = (
    "session_id", "direction", "relative_time_us", "packet_wire_length",
    "ip_payload_length", "udp_datagram_boundary",
)


class C1Error(RuntimeError):
    """Fail-closed C1 harness error."""


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path: Path | str, obj: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=False, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def read_json(path: Path | str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_jsonl(path: Path | str, rows: Iterable[dict[str, Any]]) -> int:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    tmp = p.with_name(p.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(canonical_json(row) + "\n")
            n += 1
    os.replace(tmp, p)
    return n


def read_jsonl(path: Path | str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise C1Error(f"{path}:{lineno}: invalid JSON: {e}") from e
    return rows


class JsonlStreamWriter:
    """Append-only streaming JSONL writer for linear-cost campaign feature output.

    Refuses to overwrite/append an existing file so a rerun cannot silently mix
    captures. Each row is written once; cumulative bytes written equal the final
    file size (unlike rewriting the whole list on every session).
    """

    def __init__(self, path: Path | str, flush_every: int = 1) -> None:
        self.path = Path(path)
        self.flush_every = max(1, int(flush_every))
        self.rows = 0
        self.bytes_written = 0
        self._f: Any = None

    def __enter__(self) -> "JsonlStreamWriter":
        if self.path.exists():
            raise C1Error(f"refusing to overwrite existing JSONL output {self.path}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._f = open(self.path, "x", encoding="utf-8", newline="\n")
        return self

    def write(self, row: dict[str, Any]) -> int:
        if self._f is None:
            raise C1Error("JsonlStreamWriter must be used as a context manager")
        line = canonical_json(row) + "\n"
        self._f.write(line)
        self.rows += 1
        n = len(line.encode("utf-8"))
        self.bytes_written += n
        if self.rows % self.flush_every == 0:
            self._f.flush()
        return n

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._f is not None:
            try:
                self._f.flush()
            finally:
                self._f.close()
                self._f = None


def assert_non_gate_marker(obj: dict[str, Any]) -> None:
    """Every pilot/mechanics artifact must explicitly carry the non-gate marker."""
    if obj.get("gate_status") != GATE_STATUS_NONGATE:
        raise C1Error("non-gate artifact must carry gate_status=NOT_A_GATE")


def fail(msg: str) -> "NoReturn":
    raise C1Error(msg)


def eprint(*args: Any) -> None:
    print(*args, file=sys.stderr)
