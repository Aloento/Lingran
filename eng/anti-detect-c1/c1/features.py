"""Fixed C1 packet-shape feature extractor (design section 5).

Only the allowlisted shape tuple enters this module:
  session_id, direction, relative_time_us, packet_wire_length,
  ip_payload_length, udp_datagram_boundary
No payload bytes, addresses, ports, SNI, ALPN, certificates, or protocol identity
are accepted or emitted as model features.
"""
from __future__ import annotations

from bisect import bisect_right
from pathlib import Path
from typing import Any, Iterable

import numpy as np

from .common import C1Error, FEATURE_VERSION, RAW_SHAPE_KEYS, read_jsonl, sha256_text

FEATURE_WINDOW_US = 30_000_000
LEN_BIN_EDGES = (0, 64, 128, 256, 512, 1024, 1280, 1452, 1500, 9000)
IAT_MS_BIN_EDGES = (0.0, 0.1, 1.0, 10.0, 100.0, 1000.0, 10000.0, 30000.0)
IDLE_GAP_THRESHOLDS_MS = (1.0, 10.0, 100.0, 1000.0)
BURST_MAX_GAP_US = 1000
FIRST_N = 64


def _build_names() -> list[str]:
    names: list[str] = []
    for d in ("c2s", "s2c"):
        names += [
            f"{d}_bytes_total", f"{d}_packets_total", f"{d}_udp_datagram_count",
            f"{d}_pkt_len_mean", f"{d}_pkt_len_std", f"{d}_pkt_len_min",
            f"{d}_pkt_len_median", f"{d}_pkt_len_p25", f"{d}_pkt_len_p75",
            f"{d}_pkt_len_iqr", f"{d}_pkt_len_max",
            f"{d}_iat_ms_mean", f"{d}_iat_ms_std", f"{d}_iat_ms_median",
            f"{d}_iat_ms_p95", f"{d}_iat_ms_max",
        ]
        names += [f"{d}_pkt_len_hist_{i}" for i in range(len(LEN_BIN_EDGES))]
        names += [f"{d}_iat_ms_hist_{i}" for i in range(len(IAT_MS_BIN_EDGES))]
    names += [
        "total_bytes", "total_packets", "upload_download_ratio",
        "dir_run_count", "dir_run_mean_pkts", "dir_run_max_pkts",
        "burst_count", "burst_mean_pkts", "burst_mean_bytes", "burst_mean_dur_ms",
        "burst_max_bytes", "burst_max_dur_ms",
    ]
    names += [f"idle_gap_ge_{int(t)}ms_count" for t in IDLE_GAP_THRESHOLDS_MS]
    names += [
        "obs_span_ms", "bytes_per_s", "packets_per_s", "mean_wire_len",
        "global_udp_datagram_count",
    ]
    names += [f"first_{i:02d}_wire_len" for i in range(FIRST_N)]
    names += [f"first_{i:02d}_dir_bit" for i in range(FIRST_N)]
    names += [f"first_{i:02d}_gap_us" for i in range(FIRST_N)]
    return names


FEATURE_NAMES: list[str] = _build_names()
FEATURE_NAMES_SHA256: str = sha256_text("\n".join(FEATURE_NAMES))


def _safe_float(x: Any) -> float:
    v = float(x)
    if not np.isfinite(v):
        return 0.0
    return max(-1e15, min(1e15, v))


def _hist_bin(value: float, edges: tuple[float, ...]) -> int:
    idx = bisect_right(edges, value) - 1
    if idx < 0:
        idx = 0
    if idx >= len(edges):
        idx = len(edges) - 1
    return idx


def _stats(values: np.ndarray) -> list[float]:
    if values.size == 0:
        return [0.0] * 5
    p95 = float(np.percentile(values, 95))
    return [_safe_float(np.mean(values)), _safe_float(np.std(values)),
            _safe_float(np.median(values)), _safe_float(p95), _safe_float(np.max(values))]


def _len_stats(values: np.ndarray) -> list[float]:
    if values.size == 0:
        return [0.0] * 8
    p25, med, p75 = np.percentile(values, [25, 50, 75])
    return [
        _safe_float(np.mean(values)), _safe_float(np.std(values)), _safe_float(np.min(values)),
        _safe_float(med), _safe_float(p25), _safe_float(p75),
        _safe_float(p75 - p25), _safe_float(np.max(values)),
    ]


def validate_raw_shape_row(row: dict[str, Any]) -> None:
    keys = set(row.keys())
    if keys != set(RAW_SHAPE_KEYS):
        extra = sorted(keys - set(RAW_SHAPE_KEYS))
        missing = sorted(set(RAW_SHAPE_KEYS) - keys)
        raise C1Error(f"raw shape row keys not allowlisted: extra={extra} missing={missing}")
    if row["direction"] not in ("c2s", "s2c"):
        raise C1Error(f"invalid direction: {row["direction"]!r}")
    if not isinstance(row["session_id"], str) or not row["session_id"]:
        raise C1Error("raw shape row requires non-empty session_id")
    t = row["relative_time_us"]
    if isinstance(t, bool) or not isinstance(t, int) or t < 0:
        raise C1Error(f"relative_time_us must be non-negative integer: {t!r}")
    for k in ("packet_wire_length", "ip_payload_length"):
        v = row[k]
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise C1Error(f"{k} must be non-negative integer: {v!r}")
    if not isinstance(row["udp_datagram_boundary"], bool):
        raise C1Error("udp_datagram_boundary must be bool")


def extract_feature_dict(
    rows: Iterable[dict[str, Any]],
    window_us: int = FEATURE_WINDOW_US,
) -> dict[str, float]:
    """Extract fixed-order features from raw shape rows (already one session)."""
    events: list[dict[str, Any]] = []
    for row in rows:
        validate_raw_shape_row(row)
        if row["relative_time_us"] <= window_us:
            events.append(row)
    events.sort(key=lambda r: (r["relative_time_us"], 0 if r["direction"] == "c2s" else 1))

    out: dict[str, float] = {}
    times = np.array([e["relative_time_us"] for e in events], dtype=np.float64)
    lengths = np.array([e["packet_wire_length"] for e in events], dtype=np.float64)
    dirs = np.array([1 if e["direction"] == "c2s" else 0 for e in events], dtype=np.int8)
    udp_flags = np.array([bool(e["udp_datagram_boundary"]) for e in events], dtype=bool)

    for dname, dbit in (("c2s", 1), ("s2c", 0)):
        mask = dirs == dbit
        idx = np.nonzero(mask)[0]
        lv = lengths[idx]
        tv = times[idx]
        out[f"{dname}_bytes_total"] = _safe_float(np.sum(lv))
        out[f"{dname}_packets_total"] = _safe_float(len(idx))
        out[f"{dname}_udp_datagram_count"] = _safe_float(np.sum(udp_flags[idx]))
        ls = _len_stats(lv)
        for nm, val in zip(("mean", "std", "min", "median", "p25", "p75", "iqr", "max"), ls):
            out[f"{dname}_pkt_len_{nm}"] = val
        iats_ms = np.diff(tv) / 1000.0 if idx.size >= 2 else np.array([], dtype=np.float64)
        ist = _stats(iats_ms)
        for nm, val in zip(("mean", "std", "median", "p95", "max"), ist):
            out[f"{dname}_iat_ms_{nm}"] = val
        lh = [0] * len(LEN_BIN_EDGES)
        for v in lv:
            lh[_hist_bin(float(v), LEN_BIN_EDGES)] += 1
        ih = [0] * len(IAT_MS_BIN_EDGES)
        for v in iats_ms:
            ih[_hist_bin(float(v), IAT_MS_BIN_EDGES)] += 1
        for i, c in enumerate(lh):
            out[f"{dname}_pkt_len_hist_{i}"] = _safe_float(c)
        for i, c in enumerate(ih):
            out[f"{dname}_iat_ms_hist_{i}"] = _safe_float(c)

    total_bytes = float(np.sum(lengths)) if events else 0.0
    c2s_bytes = out["c2s_bytes_total"]
    s2c_bytes = out["s2c_bytes_total"]
    out["total_bytes"] = _safe_float(total_bytes)
    out["total_packets"] = _safe_float(len(events))
    out["upload_download_ratio"] = _safe_float((c2s_bytes + 1.0) / (s2c_bytes + 1.0))

    # Direction run-lengths (regardless of gap).
    dir_runs: list[int] = []
    i = 0
    while i < len(events):
        j = i + 1
        while j < len(events) and events[j]["direction"] == events[i]["direction"]:
            j += 1
        dir_runs.append(j - i)
        i = j
    out["dir_run_count"] = _safe_float(len(dir_runs))
    out["dir_run_mean_pkts"] = _safe_float(np.mean(dir_runs) if dir_runs else 0.0)
    out["dir_run_max_pkts"] = _safe_float(max(dir_runs) if dir_runs else 0)

    # Bursts: consecutive packets with the same direction and gap <= 1 ms.
    bursts: list[tuple[int, int, float]] = []  # (packets, bytes, duration_ms)
    if events:
        start = 0
        for j in range(1, len(events) + 1):
            boundary = j == len(events)
            if not boundary:
                gap_us = events[j]["relative_time_us"] - events[j - 1]["relative_time_us"]
                boundary = (events[j]["direction"] != events[j - 1]["direction"] or gap_us > BURST_MAX_GAP_US)
            if boundary:
                seg = events[start:j]
                packets = len(seg)
                b = sum(e["packet_wire_length"] for e in seg)
                dur_ms = (seg[-1]["relative_time_us"] - seg[0]["relative_time_us"]) / 1000.0
                bursts.append((packets, b, dur_ms))
                start = j
    bp = [b[0] for b in bursts]
    bb = [b[1] for b in bursts]
    bd = [b[2] for b in bursts]
    out["burst_count"] = _safe_float(len(bursts))
    out["burst_mean_pkts"] = _safe_float(np.mean(bp) if bp else 0.0)
    out["burst_mean_bytes"] = _safe_float(np.mean(bb) if bb else 0.0)
    out["burst_mean_dur_ms"] = _safe_float(np.mean(bd) if bd else 0.0)
    out["burst_max_bytes"] = _safe_float(max(bb) if bb else 0.0)
    out["burst_max_dur_ms"] = _safe_float(max(bd) if bd else 0.0)

    gaps_ms = np.diff(times) / 1000.0 if times.size >= 2 else np.array([], dtype=np.float64)
    for thr in IDLE_GAP_THRESHOLDS_MS:
        out[f"idle_gap_ge_{int(thr)}ms_count"] = _safe_float(np.sum(gaps_ms >= thr))

    span_ms = float((times[-1] - times[0]) / 1000.0) if times.size >= 2 else 0.0
    span_s = max(span_ms / 1000.0, 1e-6)
    out["obs_span_ms"] = _safe_float(span_ms)
    out["bytes_per_s"] = _safe_float(total_bytes / span_s)
    out["packets_per_s"] = _safe_float(len(events) / span_s)
    out["mean_wire_len"] = _safe_float(np.mean(lengths) if events else 0.0)
    out["global_udp_datagram_count"] = _safe_float(np.sum(udp_flags))

    for i in range(FIRST_N):
        out[f"first_{i:02d}_wire_len"] = _safe_float(events[i]["packet_wire_length"]) if i < len(events) else 0.0
    for i in range(FIRST_N):
        out[f"first_{i:02d}_dir_bit"] = _safe_float(1 if events[i]["direction"] == "c2s" else 0) if i < len(events) else -1.0
    for i in range(FIRST_N):
        out[f"first_{i:02d}_gap_us"] = (_safe_float(events[i]["relative_time_us"] - events[i - 1]["relative_time_us"]) if i > 0 else 0.0) if i < len(events) else 0.0

    if list(out.keys()) != FEATURE_NAMES:
        raise C1Error("internal feature ordering mismatch")
    if len(out) != len(FEATURE_NAMES):
        raise C1Error("internal feature dimension mismatch")
    return out


def feature_vector(rows: Iterable[dict[str, Any]], window_us: int = FEATURE_WINDOW_US) -> list[float]:
    d = extract_feature_dict(rows, window_us=window_us)
    return [d[name] for name in FEATURE_NAMES]


def extract_raw_file(raw_path: Path | str, session_id: str, window_us: int = FEATURE_WINDOW_US) -> dict[str, Any]:
    rows = read_jsonl(raw_path)
    for row in rows:
        if row.get("session_id") != session_id:
            raise C1Error(f"raw file {raw_path} contains row for other session")
    d = extract_feature_dict(rows, window_us=window_us)
    return {
        "session_id": session_id,
        "extractor_version": FEATURE_VERSION,
        "feature_names_sha256": FEATURE_NAMES_SHA256,
        "features": [d[name] for name in FEATURE_NAMES],
    }


def validate_feature_row(row: dict[str, Any]) -> None:
    allowed = {"session_id", "extractor_version", "feature_names_sha256", "features"}
    if set(row.keys()) != allowed:
        raise C1Error(f"feature row keys not allowlisted: {sorted(row.keys())}")
    if row["extractor_version"] != FEATURE_VERSION:
        raise C1Error("feature extractor version mismatch")
    if row["feature_names_sha256"] != FEATURE_NAMES_SHA256:
        raise C1Error("feature names digest mismatch")
    feats = row["features"]
    if not isinstance(feats, list) or len(feats) != len(FEATURE_NAMES):
        raise C1Error(f"feature vector must have length {len(FEATURE_NAMES)}")
    for v in feats:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise C1Error("feature values must be numeric")
            


def feature_matrix(rows: list[dict[str, Any]], names: list[str] | None = None) -> np.ndarray:
    for row in rows:
        validate_feature_row(row)
    return np.asarray([row["features"] for row in rows], dtype=np.float64)


def forbidden_feature_names() -> list[str]:
    bad_tokens = ("sni", "alpn", "ip", "port", "payload", "cert", "address", "host", "domain", "protocol")
    hits: list[str] = []
    for name in FEATURE_NAMES:
        if any(tok in name.lower() for tok in bad_tokens):
            hits.append(name)
    return hits

